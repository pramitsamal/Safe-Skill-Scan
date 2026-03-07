"""Stage 3: LLM audit with automatic iteration.

Flow:
1. Light scan all PASS (2Q × 2M: haiku + GPT)
2. Every CHECKPOINT_INTERVAL skills:
   - Snapshot DB
   - Apply rules incrementally (additive only: PASS → REJECT/REVIEW, never reverse)
   - Continue scanning remaining PASS
3. Full audit remaining HUMAN_REVIEW (3Q × sonnet)

Safety:
- DB snapshot before every mutation
- Incremental rules ONLY reject/escalate PASS skills, never touch REJECT/HUMAN_REVIEW
- Resume-safe via llm_verdicts table
- pre_s3_verdict/pre_s3_stage saved before Stage 3 overwrites scan_results
- ERROR verdicts excluded from voting (not saved to llm_verdicts)
- Error rate monitor: auto-stops if >50% errors in a batch
"""

from __future__ import annotations

import asyncio
import gc
import logging
import re
import shutil
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.getLogger("httpx").setLevel(logging.WARNING)

from rich.console import Console
from rich.logging import RichHandler
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

console = Console()
logger = logging.getLogger("batch_scan_s3")

DATA_DIR = Path("data")
SKILL_CONCURRENCY = 5
CHECKPOINT_INTERVAL = 500  # Run iteration every N skills

# Keep last N snapshots
MAX_SNAPSHOTS = 5
SNAPSHOT_DIR = Path("scan_results")

# Error rate threshold: if >50% of API calls in a batch are errors, stop
ERROR_RATE_THRESHOLD = 0.50
# Minimum errors in a batch before threshold kicks in
MIN_ERRORS_TO_TRIGGER = 10


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False)],
    )


# === Snapshot management ===

def create_snapshot(label: str) -> Path:
    """Create timestamped DB snapshot. Returns snapshot path."""
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    src = SNAPSHOT_DIR / "scan.db"
    dst = SNAPSHOT_DIR / f"scan.db.snap-{ts}-{label}"
    shutil.copy2(src, dst)
    console.print(f"  [dim]Snapshot: {dst.name}[/dim]")
    _cleanup_old_snapshots()
    return dst


def _cleanup_old_snapshots():
    """Keep only the last MAX_SNAPSHOTS snapshots."""
    snaps = sorted(SNAPSHOT_DIR.glob("scan.db.snap-*"), key=lambda p: p.stat().st_mtime)
    while len(snaps) > MAX_SNAPSHOTS:
        old = snaps.pop(0)
        old.unlink()
        console.print(f"  [dim]Removed old snapshot: {old.name}[/dim]")


# === Safe incremental rule application ===

def apply_rules_incrementally(store, run_id: str, config) -> dict:
    """Apply new rules ONLY to PASS skills. Never touches REJECT or HUMAN_REVIEW.

    Returns dict with counts of newly rejected/escalated skills.
    """
    from skill_scanner.models import ScanResult, Verdict, Severity
    from skill_scanner.stages.stage1_rules import (
        load_rules, load_ioc_domains, run_rules_on_skill, get_stage1_verdict,
    )

    rules = load_rules(config.rules_dir)
    # Only rules from stage3_discovered.yaml
    new_rule_ids = {r["id"] for r in rules
                    if r["id"].startswith(("PI-", "SCAM-", "SCRAPE-", "SECRET-", "NET-003"))}
    new_rules = [r for r in rules if r["id"] in new_rule_ids]

    if not new_rules:
        return {"rejected": 0, "escalated": 0}

    ioc_domains = load_ioc_domains(config.rules_dir)

    c = store.conn.cursor()
    # CRITICAL: Only select PASS skills. This is the safety guarantee.
    c.execute("SELECT slug FROM scan_results WHERE final_verdict = 'PASS' AND run_id = ?", (run_id,))
    pass_slugs = set(r[0] for r in c.fetchall())

    mode = config.detect_input_mode()
    if mode == "sqlite":
        all_skills = store.load_skills_from_source_db(config.db_path)
    elif mode == "directory":
        all_skills = store.load_skills_from_directory(config.files_dir)
    else:
        all_skills = store.load_skills_from_jsonl(config.jsonl_path)
    pass_skills = [s for s in all_skills if s.slug in pass_slugs]

    rejected_slugs = []
    escalated_slugs = []
    now = datetime.now(timezone.utc).isoformat()

    for skill in pass_skills:
        result = run_rules_on_skill(skill, new_rules, ioc_domains, run_id)
        if not result.matches:
            continue

        verdict = get_stage1_verdict(result, run_id)
        has_high = any(m.severity in (Severity.CRITICAL, Severity.HIGH) for m in result.matches)
        has_fulltext = any("FULLTEXT" in m.rule_id for m in result.matches)

        if has_high:
            rejected_slugs.append(skill.slug)
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.REJECT, final_stage=1,
                overall_risk_score=result.risk_score,
                completed_at=now,
            ))
            store.batch_add_findings(verdict.findings)
        elif has_fulltext:
            escalated_slugs.append(skill.slug)
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.HUMAN_REVIEW, final_stage=1,
                overall_risk_score=result.risk_score,
                completed_at=now,
            ))
            store.batch_add_findings(verdict.findings)

    # Clean stale LLM verdicts for newly rejected skills
    if rejected_slugs:
        placeholders = ",".join("?" for _ in rejected_slugs)
        c.execute(f"DELETE FROM llm_verdicts WHERE slug IN ({placeholders}) AND run_id = ?",
                  rejected_slugs + [run_id])

    store.conn.commit()
    return {"rejected": len(rejected_slugs), "escalated": len(escalated_slugs),
            "rejected_slugs": rejected_slugs, "escalated_slugs": escalated_slugs}


# === Batch processing ===

class ErrorRateExceeded(Exception):
    """Raised when too many API errors in a batch."""
    pass


def _save_pre_s3_verdict(store, slug: str, run_id: str):
    """Save the current verdict as pre_s3 before Stage 3 overwrites it. Only saves once."""
    c = store.conn.cursor()
    c.execute("SELECT pre_s3_verdict FROM scan_results WHERE slug = ? AND run_id = ?", (slug, run_id))
    row = c.fetchone()
    if row and row[0] is not None:
        return  # Already saved
    c.execute("""UPDATE scan_results SET pre_s3_verdict = final_verdict, pre_s3_stage = final_stage
                 WHERE slug = ? AND run_id = ?""", (slug, run_id))


async def run_batch(slugs, skill_map, run_id, config, store, audit_fn, label, results_dict, progress, ptask):
    """Process skills in concurrent batches using the given audit function.

    Key safety features:
    - ERROR verdicts are NOT saved to llm_verdicts (only valid verdicts)
    - Voting only runs on valid (non-ERROR, non-FILTERED) verdicts
    - scan_results only updated when voting produces a real verdict (not None)
    - pre_s3_verdict saved before first Stage 3 overwrite
    - Error rate monitoring: stops if too many errors
    """
    from skill_scanner.models import ScanResult, Verdict
    from skill_scanner.stages.stage3_voting import aggregate_audit, get_stage3_verdict

    batch_errors = 0
    batch_total_calls = 0

    async def process_one(slug):
        skill = skill_map.get(slug)
        if not skill:
            return None
        verdicts = await audit_fn(skill, run_id, config)
        if not verdicts:
            return None
        return slug, skill, verdicts

    for i in range(0, len(slugs), SKILL_CONCURRENCY):
        batch = slugs[i:i + SKILL_CONCURRENCY]
        tasks = [process_one(slug) for slug in batch]
        batch_results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in batch_results:
            if r is None or isinstance(r, Exception):
                if isinstance(r, Exception):
                    logger.error("%s exception: %s", label, r)
                progress.advance(ptask)
                continue

            slug, skill, verdicts = r

            # Separate valid verdicts from errors
            valid_verdicts = [v for v in verdicts if v.verdict not in ("ERROR",)]
            error_verdicts = [v for v in verdicts if v.verdict == "ERROR"]

            batch_total_calls += len(verdicts)
            batch_errors += len(error_verdicts)

            # Only save valid verdicts to DB (ERROR verdicts are discarded)
            for v in valid_verdicts:
                store.add_llm_verdict(v)

            # Run voting only on valid verdicts
            result = aggregate_audit(skill, valid_verdicts, run_id, config)
            results_dict["total"] += 1
            results_dict["cost"] += result.total_cost_usd

            # If voting returned None (no valid signal), skip — don't touch scan_results
            if result.final_verdict is None:
                results_dict["skip"] = results_dict.get("skip", 0) + 1
                progress.advance(ptask)
                continue

            if result.final_verdict == Verdict.REJECT:
                results_dict["reject"] += 1
                console.print(f"  [red]REJECT[/red] {slug} (score={result.consensus_score:.3f})")
                _save_pre_s3_verdict(store, slug, run_id)
                store.upsert_result(ScanResult(
                    slug=slug, run_id=run_id,
                    final_verdict=Verdict.REJECT, final_stage=3,
                    overall_risk_score=result.consensus_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
            elif result.final_verdict == Verdict.HUMAN_REVIEW:
                results_dict["review"] += 1
                _save_pre_s3_verdict(store, slug, run_id)
                store.upsert_result(ScanResult(
                    slug=slug, run_id=run_id,
                    final_verdict=Verdict.HUMAN_REVIEW, final_stage=3,
                    overall_risk_score=result.consensus_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
            else:
                results_dict["pass"] += 1

            s3_verdict = get_stage3_verdict(result, run_id)
            if s3_verdict.findings:
                store.batch_add_findings(s3_verdict.findings)

            progress.advance(ptask)

        store.conn.commit()

        # Brief pause between batches to reduce rate limit pressure
        await asyncio.sleep(0.5)

        # Error rate check after each concurrent batch
        if batch_errors >= MIN_ERRORS_TO_TRIGGER and batch_total_calls > 0:
            error_rate = batch_errors / batch_total_calls
            if error_rate > ERROR_RATE_THRESHOLD:
                console.print(f"\n[bold red]ERROR RATE TOO HIGH: {batch_errors}/{batch_total_calls} "
                              f"({error_rate:.0%}) — stopping to prevent data pollution.[/bold red]")
                console.print(f"[yellow]Check network connectivity and API keys, then restart.[/yellow]")
                raise ErrorRateExceeded(
                    f"Error rate {error_rate:.0%} ({batch_errors}/{batch_total_calls}) "
                    f"exceeds threshold {ERROR_RATE_THRESHOLD:.0%}")


# === Main ===

async def main():
    setup_logging()
    t_total = time.time()

    sys.path.insert(0, str(Path(__file__).parent))
    from skill_scanner.config import ScannerConfig
    from skill_scanner.db.store import ScanStore
    from skill_scanner.models import Verdict
    from skill_scanner.stages.stage3_llm import spot_check_skill, audit_skill

    config = ScannerConfig(data_dir=DATA_DIR)
    store = ScanStore(config.scan_db_path)

    available_models = []
    if config.anthropic_api_key:
        available_models.append("claude")
    if config.openai_api_key:
        available_models.append("gpt")
    if config.google_api_key:
        available_models.append("gemini")

    if not available_models:
        console.print("[red]No API keys configured.[/red]")
        return

    console.print(f"Models: [bold cyan]{', '.join(available_models)}[/bold cyan]")
    console.print(f"Light: {config.light_scan_model} + {config.gpt_model}")
    console.print(f"Full:  {config.full_audit_model}")
    console.print(f"Concurrency: {SKILL_CONCURRENCY} | Checkpoint every: {CHECKPOINT_INTERVAL}")
    console.print(f"Error rate threshold: {ERROR_RATE_THRESHOLD:.0%} (min {MIN_ERRORS_TO_TRIGGER} errors)")

    run = store.get_latest_run()
    if not run:
        console.print("[red]No existing run found.[/red]")
        return
    run_id = run["run_id"]

    # Initial snapshot
    create_snapshot("s3-start")

    # === Phase 1: Light scan PASS with iteration ===

    iteration = 0
    total_light_results = {"total": 0, "reject": 0, "pass": 0, "review": 0, "cost": 0.0}

    try:
        while True:
            iteration += 1

            # Refresh: get current PASS pool (shrinks each iteration)
            c = store.conn.cursor()
            c.execute("SELECT DISTINCT slug FROM llm_verdicts WHERE run_id = ?", (run_id,))
            already_audited = set(r[0] for r in c.fetchall())

            c.execute("SELECT slug FROM scan_results WHERE final_verdict = 'PASS' AND run_id = ?", (run_id,))
            pass_slugs = [r[0] for r in c.fetchall() if r[0] not in already_audited]

            if not pass_slugs:
                console.print("No more PASS skills to scan")
                break

            console.print(f"\n[bold yellow]===== Phase 1 Iteration {iteration}: "
                          f"Light Scan PASS ({len(pass_slugs)} remaining) =====[/bold yellow]")

            # Load skill map
            mode = config.detect_input_mode()
            if mode == "sqlite":
                all_skills = store.load_skills_from_source_db(config.db_path)
            elif mode == "directory":
                all_skills = store.load_skills_from_directory(config.files_dir)
            else:
                all_skills = store.load_skills_from_jsonl(config.jsonl_path)
            skill_map = {s.slug: s for s in all_skills}
            del all_skills
            gc.collect()

            # Take up to CHECKPOINT_INTERVAL skills
            batch_slugs = pass_slugs[:CHECKPOINT_INTERVAL]
            light_results = {"total": 0, "reject": 0, "pass": 0, "review": 0, "cost": 0.0}

            with Progress(
                SpinnerColumn(), TextColumn(f"[bold blue]Light scan (iter {iteration})"),
                BarColumn(), TextColumn("{task.completed}/{task.total}"),
                TimeElapsedColumn(), TimeRemainingColumn(), console=console,
            ) as progress:
                ptask = progress.add_task("light", total=len(batch_slugs))
                await run_batch(
                    batch_slugs, skill_map, run_id, config, store,
                    spot_check_skill, "Light scan", light_results, progress, ptask,
                )

            # Accumulate
            for k in total_light_results:
                if k != "cost":
                    total_light_results[k] += light_results.get(k, 0)
                else:
                    total_light_results[k] += light_results.get(k, 0.0)

            skipped = light_results.get("skip", 0)
            console.print(f"  Batch: {light_results['total']} scanned, "
                          f"[red]{light_results['reject']} reject[/red], "
                          f"{light_results['review']} review, {light_results['pass']} pass"
                          + (f", {skipped} skipped (no valid verdicts)" if skipped else ""))

            # Checkpoint: snapshot + apply rules
            if light_results["reject"] > 0 or light_results["review"] > 0:
                console.print(f"\n[bold cyan]--- Checkpoint: Applying rules ---[/bold cyan]")
                create_snapshot(f"pre-rules-iter{iteration}")

                rule_result = apply_rules_incrementally(store, run_id, config)
                if rule_result["rejected"] > 0 or rule_result["escalated"] > 0:
                    console.print(f"  New rules: {rule_result['rejected']} rejected, "
                                  f"{rule_result['escalated']} escalated")
                    for slug in rule_result.get("rejected_slugs", [])[:10]:
                        console.print(f"    [red]REJECT[/red] {slug}")
                else:
                    console.print(f"  No additional skills caught by rules")

            # If all remaining done, break
            if len(batch_slugs) >= len(pass_slugs):
                break

    except ErrorRateExceeded as e:
        console.print(f"\n[bold red]Stage 3 stopped: {e}[/bold red]")
        create_snapshot("s3-error-stop")
        summary = store.get_summary(run_id)
        console.print(f"\n  Partial totals:")
        console.print(f"    PASS:         {summary.get('PASS', 0)}")
        console.print(f"    REJECT:       {summary.get('REJECT', 0)}")
        console.print(f"    HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")
        store.close()
        return

    # Phase 1 summary
    console.print(f"\n[green]Phase 1 complete: {total_light_results['total']} scanned, "
                  f"{total_light_results['reject']} reject, "
                  f"{total_light_results['review']} review, "
                  f"{total_light_results['pass']} pass[/green]")

    # === Phase 2: Full audit HUMAN_REVIEW ===

    console.print("\n[bold yellow]Phase 1 complete. Skipping Phase 2 (disabled).[/bold yellow]")
    console.print("[dim]To enable Phase 2, edit batch_scan_s3.py and remove the skip block.[/dim]")

    # --- Final summary (Phase 1 only) ---
    elapsed = time.time() - t_total
    summary = store.get_summary(run_id)
    create_snapshot("s3-phase1-complete")
    store.close()

    console.print(f"\n[bold green]===== Phase 1 Complete ({elapsed:.0f}s / {elapsed/60:.1f}m) =====[/bold green]")
    console.print(f"  Light scan: {total_light_results['reject']} reject, "
                  f"{total_light_results['review']} review, {total_light_results['pass']} pass")
    console.print(f"  Cost: ~${total_light_results['cost']:.2f}")
    console.print(f"\n  Current totals:")
    console.print(f"    PASS:         {summary.get('PASS', 0)}")
    console.print(f"    REJECT:       {summary.get('REJECT', 0)}")
    console.print(f"    HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")
    return

    # --- Phase 2 disabled above, code below preserved for re-enabling ---

    c = store.conn.cursor()

    # Full audit: HUMAN_REVIEW that haven't been fully audited
    c.execute("SELECT slug FROM scan_results WHERE final_verdict = 'HUMAN_REVIEW' AND run_id = ?", (run_id,))
    review_candidates = [r[0] for r in c.fetchall()]

    # Light scan = up to 4 verdicts (2M×2Q), full audit adds 3 more (sonnet×3Q)
    full_audit_slugs = []
    for slug in review_candidates:
        c.execute("SELECT COUNT(*) FROM llm_verdicts WHERE slug = ? AND run_id = ?", (slug, run_id))
        cnt = c.fetchone()[0]
        if cnt < 5:  # Not yet fully audited
            full_audit_slugs.append(slug)

    console.print(f"\n[bold yellow]===== Phase 2: Full Audit HUMAN_REVIEW "
                  f"({len(full_audit_slugs)}) =====[/bold yellow]")

    full_results = {"total": 0, "reject": 0, "pass": 0, "review": 0, "cost": 0.0}

    if full_audit_slugs:
        # Reload skill map
        mode = config.detect_input_mode()
        if mode == "sqlite":
            all_skills = store.load_skills_from_source_db(config.db_path)
        elif mode == "directory":
            all_skills = store.load_skills_from_directory(config.files_dir)
        else:
            all_skills = store.load_skills_from_jsonl(config.jsonl_path)
        skill_map = {s.slug: s for s in all_skills}
        del all_skills
        gc.collect()

        create_snapshot("pre-phase2")

        try:
            with Progress(
                SpinnerColumn(), TextColumn("[bold blue]Full audit"),
                BarColumn(), TextColumn("{task.completed}/{task.total}"),
                TimeElapsedColumn(), TimeRemainingColumn(), console=console,
            ) as progress:
                ptask = progress.add_task("full", total=len(full_audit_slugs))
                await run_batch(
                    full_audit_slugs, skill_map, run_id, config, store,
                    audit_skill, "Full audit", full_results, progress, ptask,
                )
        except ErrorRateExceeded as e:
            console.print(f"\n[bold red]Phase 2 stopped: {e}[/bold red]")

    # === Final Summary ===
    elapsed = time.time() - t_total
    summary = store.get_summary(run_id)
    create_snapshot("s3-complete")
    store.close()

    console.print(f"\n[bold green]===== Stage 3 Complete ({elapsed:.0f}s / {elapsed/60:.1f}m) =====[/bold green]")
    console.print(f"  Light scan: {total_light_results['reject']} reject, "
                  f"{total_light_results['review']} review, {total_light_results['pass']} pass")
    console.print(f"  Full audit: {full_results['reject']} reject, "
                  f"{full_results['pass']} pass, {full_results['review']} review")
    console.print(f"  Cost: ~${total_light_results['cost'] + full_results['cost']:.2f}")
    console.print(f"\n  Final totals:")
    console.print(f"    PASS:         {summary.get('PASS', 0)}")
    console.print(f"    REJECT:       {summary.get('REJECT', 0)}")
    console.print(f"    HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")


if __name__ == "__main__":
    asyncio.run(main())
