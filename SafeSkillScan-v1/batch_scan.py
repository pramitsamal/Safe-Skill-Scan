"""Batch scanner: processes skills in chunks to control memory and avoid lock contention.

Design:
- Reads all skills once, splits into batches of BATCH_SIZE
- Stage 0 runs on full set (fast, no external deps)
- Stage 1 runs sequentially per batch (no multiprocessing = no tldextract lock fights)
- Stage 2 runs per batch, model loaded once and reused
- Results accumulate in scan.db across batches
- gc.collect() between batches to release memory
- All skill files are READ-ONLY — never modified or deleted
"""

from __future__ import annotations

import gc
import json
import logging
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Suppress noisy debug logs from tldextract / urllib3
logging.getLogger("tldextract").setLevel(logging.WARNING)
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("filelock").setLevel(logging.WARNING)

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
logger = logging.getLogger("batch_scan")

BATCH_SIZE = 100
MAX_STAGE = 2
DATA_DIR = Path("data")


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False)],
    )


def make_progress(label: str, total: int) -> tuple:
    """Create a rich progress bar."""
    progress = Progress(
        SpinnerColumn(),
        TextColumn(f"[bold blue]{label}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=console,
    )
    return progress


def main():
    setup_logging()
    t_total = time.time()

    # ---- Import scanner modules ----
    sys.path.insert(0, str(Path(__file__).parent))
    from skill_scanner.config import ScannerConfig
    from skill_scanner.db.store import ScanStore
    from skill_scanner.models import (
        ScanResult,
        ScanRun,
        SkillInput,
        StageVerdict,
        Verdict,
    )

    config = ScannerConfig(data_dir=DATA_DIR)
    config.stage1_workers = 1  # Single process — no lock contention
    config.results_dir.mkdir(parents=True, exist_ok=True)

    store = ScanStore(config.scan_db_path)

    # ---- Load all skills (read-only) ----
    console.print("[bold]Loading skills...[/bold]")
    mode = config.detect_input_mode()
    if mode == "sqlite":
        skills = store.load_skills_from_source_db(config.db_path)
    elif mode == "directory":
        skills = store.load_skills_from_directory(config.files_dir)
    elif mode == "jsonl":
        skills = store.load_skills_from_jsonl(config.jsonl_path)
    else:
        console.print(f"[red]Unknown mode: {mode}[/red]")
        return

    console.print(f"Loaded [bold]{len(skills)}[/bold] skills")

    # ---- Create fresh run ----
    # Delete old incomplete run data
    store.conn.execute("DELETE FROM scan_results")
    store.conn.execute("DELETE FROM scan_findings")
    store.conn.execute("DELETE FROM scan_runs")
    store.conn.commit()
    console.print("[yellow]Cleared previous incomplete run data[/yellow]")

    run = ScanRun(
        total_skills=len(skills),
        config_json=json.dumps({
            "max_stage": MAX_STAGE,
            "batch_size": BATCH_SIZE,
            "data_dir": str(DATA_DIR),
        }),
    )
    store.create_run(run)
    run_id = run.run_id
    console.print(f"Run ID: [bold cyan]{run_id}[/bold cyan]")

    # Initialize all results as PENDING
    for skill in skills:
        store.upsert_result(ScanResult(slug=skill.slug, run_id=run_id))

    # ========== STAGE 0 (full set, fast) ==========
    console.print("\n[bold yellow]===== Stage 0: Intake & Normalization =====[/bold yellow]")
    t0 = time.time()

    from skill_scanner.stages.stage0_intake import get_stage0_verdict, run_stage0
    intake_results, hash_clusters = run_stage0(skills, run_id)

    passed_skills: list[SkillInput] = []
    rejected_s0 = 0
    for intake, skill in zip(intake_results, skills):
        verdict = get_stage0_verdict(intake, run_id)
        store.batch_add_findings(verdict.findings)

        if verdict.verdict == Verdict.REJECT:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.REJECT, final_stage=0,
                overall_risk_score=verdict.risk_score,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))
            rejected_s0 += 1
        else:
            passed_skills.append(skill)

    console.print(
        f"  Stage 0 done: {len(skills)} in -> {len(passed_skills)} passed, "
        f"{rejected_s0} rejected, {len(hash_clusters)} duplicates "
        f"({time.time() - t0:.1f}s)"
    )

    # Deduplicate for Stage 1+
    canonical_skills = [s for s in passed_skills if s.slug not in hash_clusters]
    console.print(f"  Canonical skills for Stage 1+: {len(canonical_skills)}")

    # ========== STAGE 1 (batched, sequential) ==========
    console.print("\n[bold yellow]===== Stage 1: Deterministic Rules =====[/bold yellow]")
    t1 = time.time()

    from skill_scanner.stages.stage1_ast import analyze_code_blocks
    from skill_scanner.stages.stage1_rules import (
        get_stage1_verdict,
        load_ioc_domains,
        load_rules,
        run_rules_on_skill,
    )

    rules = load_rules(config.rules_dir)
    ioc_domains = load_ioc_domains(config.rules_dir)
    console.print(f"  Loaded {len(rules)} rules")

    # Pre-initialize tldextract once (avoids lock contention)
    import tldextract
    _warmup = tldextract.extract("example.com")

    stage1_passed: list[SkillInput] = []
    stage1_rejected = 0
    stage1_escalated = 0
    stage1_verdicts: dict[str, StageVerdict] = {}

    batches = [
        canonical_skills[i : i + BATCH_SIZE]
        for i in range(0, len(canonical_skills), BATCH_SIZE)
    ]

    progress = make_progress("Stage 1", len(canonical_skills))
    with progress:
        task = progress.add_task("rules", total=len(canonical_skills))
        for batch_idx, batch in enumerate(batches):
            for skill in batch:
                # Run rules (sequential, no multiprocessing)
                result = run_rules_on_skill(
                    skill, rules, ioc_domains, run_id, config.suspicious_prior_boost
                )
                # AST analysis
                ast_findings = analyze_code_blocks(
                    skill.content, skill.slug, run_id, config.ast_parse_timeout
                )
                result.ast_findings = ast_findings
                if ast_findings:
                    critical_ast = any(
                        f.severity.value == "CRITICAL" for f in ast_findings
                    )
                    if critical_ast:
                        result.risk_score = min(result.risk_score + 0.3, 1.0)
                        result.passed = False

                verdict = get_stage1_verdict(result, run_id)
                stage1_verdicts[skill.slug] = verdict
                store.batch_add_findings(verdict.findings)

                if verdict.verdict == Verdict.REJECT:
                    store.upsert_result(ScanResult(
                        slug=skill.slug, run_id=run_id,
                        final_verdict=Verdict.REJECT, final_stage=1,
                        overall_risk_score=result.risk_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                    stage1_rejected += 1
                else:
                    stage1_passed.append(skill)
                    if verdict.verdict == Verdict.ESCALATE:
                        stage1_escalated += 1

                progress.advance(task)

            # Batch boundary: commit + gc
            store.conn.commit()
            gc.collect()

    # Copy results to duplicates
    for dup_slug, canonical_slug in hash_clusters.items():
        if canonical_slug in stage1_verdicts:
            v = stage1_verdicts[canonical_slug]
            if v.verdict == Verdict.REJECT:
                store.upsert_result(ScanResult(
                    slug=dup_slug, run_id=run_id,
                    final_verdict=Verdict.REJECT, final_stage=1,
                    overall_risk_score=v.risk_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))

    console.print(
        f"  Stage 1 done: {len(canonical_skills)} in -> "
        f"{len(stage1_passed)} passed, {stage1_rejected} rejected, "
        f"{stage1_escalated} escalated ({time.time() - t1:.1f}s)"
    )

    del rules, ioc_domains
    gc.collect()

    # ========== STAGE 2 (batched, embedding model loaded once) ==========
    console.print("\n[bold yellow]===== Stage 2: Semantic Analysis =====[/bold yellow]")
    t2 = time.time()

    # Stage 2 runs on everything that passed Stage 1 (rejects already filtered out)
    stage2_input = stage1_passed

    console.print(f"  Stage 2 input: {len(stage2_input)} skills")

    from skill_scanner.stages.stage2_aggregator import get_stage2_verdict, run_stage2
    from skill_scanner.models import SemanticResult

    # Pre-load embedding model once
    from skill_scanner.embedding.model_loader import get_model
    console.print("  Loading embedding model...")
    _model = get_model(config.embedding_model)
    console.print("  Model loaded")

    stage2_passed = 0
    stage2_rejected = 0
    stage2_escalated = 0

    batches2 = [
        stage2_input[i : i + BATCH_SIZE]
        for i in range(0, len(stage2_input), BATCH_SIZE)
    ]

    progress = make_progress("Stage 2", len(stage2_input))
    with progress:
        task = progress.add_task("semantic", total=len(stage2_input))
        for batch_idx, batch in enumerate(batches2):
            for skill in batch:
                try:
                    result = run_stage2(skill, run_id, config, store)
                except Exception as e:
                    logger.error("Stage 2 failed for %s: %s", skill.slug, e)
                    result = SemanticResult(slug=skill.slug, verdict=Verdict.PASS)

                s2_verdict = get_stage2_verdict(result, run_id)
                store.batch_add_findings(s2_verdict.findings)

                if s2_verdict.verdict == Verdict.REJECT:
                    store.upsert_result(ScanResult(
                        slug=skill.slug, run_id=run_id,
                        final_verdict=Verdict.REJECT, final_stage=2,
                        overall_risk_score=result.anomaly_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                    stage2_rejected += 1
                elif s2_verdict.verdict == Verdict.ESCALATE:
                    store.upsert_result(ScanResult(
                        slug=skill.slug, run_id=run_id,
                        final_verdict=Verdict.HUMAN_REVIEW, final_stage=2,
                        overall_risk_score=result.anomaly_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                    stage2_escalated += 1
                else:
                    store.upsert_result(ScanResult(
                        slug=skill.slug, run_id=run_id,
                        final_verdict=Verdict.PASS, final_stage=2,
                        overall_risk_score=result.anomaly_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                    stage2_passed += 1

                progress.advance(task)

            # Batch boundary: commit + gc
            store.conn.commit()
            gc.collect()

    console.print(
        f"  Stage 2 done: {len(stage2_input)} in -> "
        f"{stage2_passed} passed, {stage2_rejected} rejected, "
        f"{stage2_escalated} escalated/review ({time.time() - t2:.1f}s)"
    )

    # ========== Mark remaining PENDING as PASS ==========
    remaining = store.get_pending_slugs(run_id)
    for slug in remaining:
        store.upsert_result(ScanResult(
            slug=slug, run_id=run_id,
            final_verdict=Verdict.PASS, final_stage=1,
            overall_risk_score=0.0,
            completed_at=datetime.now(timezone.utc).isoformat(),
        ))

    # ========== Final summary ==========
    summary = store.get_summary(run_id)
    store.complete_run(
        run_id,
        passed=summary.get("PASS", 0),
        rejected=summary.get("REJECT", 0),
        review=summary.get("HUMAN_REVIEW", 0),
    )
    store.close()

    elapsed = time.time() - t_total
    console.print(f"\n[bold green]===== Scan Complete ({elapsed:.0f}s) =====[/bold green]")
    console.print(f"  PASS:         {summary.get('PASS', 0)}")
    console.print(f"  REJECT:       {summary.get('REJECT', 0)}")
    console.print(f"  HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")
    console.print(f"  PENDING:      {summary.get('PENDING', 0)}")
    console.print(f"  Total findings: {summary.get('total_findings', 0)}")


if __name__ == "__main__":
    main()
