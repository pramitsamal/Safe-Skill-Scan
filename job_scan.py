"""Ad-hoc scan job runner.

Usage:
    python3 job_scan.py <input.tar.gz> [--name <job_name>] [--stages 0,1,2,3] [--concurrency 5]

Creates an isolated job under jobs/<job_id>/ with its own scan.db and report.
Supports: .tar.gz, .tgz, .gz of SKILL.md files organized in directories.

Resume: re-run the same command to resume from where it left off.
Report only: python3 job_report.py <job_id>
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import gzip
import hashlib
import json
import logging
import shutil
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

logging.getLogger("httpx").setLevel(logging.WARNING)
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
logger = logging.getLogger("job_scan")

JOBS_DIR = Path("jobs")
BATCH_SIZE = 100
ERROR_RATE_THRESHOLD = 0.50
MIN_ERRORS_TO_TRIGGER = 10


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False)],
    )


def make_progress(label: str, total: int) -> Progress:
    return Progress(
        SpinnerColumn(),
        TextColumn(f"[bold blue]{label}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=console,
    )


# === Input extraction ===

def extract_skills_from_tar(tar_path: Path, output_dir: Path) -> int:
    """Extract SKILL.md files from tar.gz, flatten to output_dir/{slug}/SKILL.md."""
    output_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile() or not member.name.endswith("SKILL.md"):
                continue
            # slug = last directory component before SKILL.md
            parts = Path(member.name).parts
            if len(parts) < 2:
                continue
            slug = parts[-2]
            dest = output_dir / slug
            dest.mkdir(parents=True, exist_ok=True)
            # Extract content
            f = tf.extractfile(member)
            if f is None:
                continue
            content = f.read()
            (dest / "SKILL.md").write_bytes(content)
            count += 1
    return count


# === Job management ===

def create_job(name: str, input_path: Path, stages: list[int], concurrency: int) -> dict:
    """Create a new job or find existing one for the same input."""
    JOBS_DIR.mkdir(parents=True, exist_ok=True)

    # Job ID from input file hash (same file = same job = resume)
    file_hash = hashlib.sha256(input_path.read_bytes()).hexdigest()[:12]
    job_id = f"{name}-{file_hash}"
    job_dir = JOBS_DIR / job_id

    meta_path = job_dir / "job.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        console.print(f"[yellow]Resuming existing job:[/yellow] {job_id}")
        return meta

    job_dir.mkdir(parents=True, exist_ok=True)

    # Extract skills
    console.print(f"[bold]Extracting skills from {input_path.name}...[/bold]")
    files_dir = job_dir / "files"
    count = extract_skills_from_tar(input_path, files_dir)
    console.print(f"  Extracted [bold]{count}[/bold] skills")

    meta = {
        "job_id": job_id,
        "name": name,
        "input_file": str(input_path),
        "input_hash": file_hash,
        "total_skills": count,
        "stages": stages,
        "concurrency": concurrency,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "created",
        "job_dir": str(job_dir),
    }
    meta_path.write_text(json.dumps(meta, indent=2))
    return meta


def update_job_status(job_dir: Path, status: str, **extra):
    meta_path = job_dir / "job.json"
    meta = json.loads(meta_path.read_text())
    meta["status"] = status
    meta.update(extra)
    if status == "completed":
        meta["completed_at"] = datetime.now(timezone.utc).isoformat()
    meta_path.write_text(json.dumps(meta, indent=2))


# === Stage runners ===

def run_stage0(skills, run_id, store, ScanResult, Verdict):
    from skill_scanner.stages.stage0_intake import get_stage0_verdict, run_stage0

    intake_results, hash_clusters = run_stage0(skills, run_id)
    passed = []
    rejected = 0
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
            rejected += 1
        else:
            passed.append(skill)

    # Deduplicate
    canonical = [s for s in passed if s.slug not in hash_clusters]
    console.print(f"  S0: {len(skills)} in -> {len(passed)} passed, "
                  f"{rejected} rejected, {len(hash_clusters)} dups")
    console.print(f"  Canonical for S1+: {len(canonical)}")
    return canonical, hash_clusters


def run_stage1(skills, run_id, config, store, ScanResult, Verdict, hash_clusters):
    from skill_scanner.stages.stage1_ast import analyze_code_blocks
    from skill_scanner.stages.stage1_rules import (
        get_stage1_verdict, load_ioc_domains, load_rules, run_rules_on_skill,
    )

    rules = load_rules(config.rules_dir)
    ioc_domains = load_ioc_domains(config.rules_dir)
    console.print(f"  Loaded {len(rules)} rules")

    import tldextract
    tldextract.extract("example.com")

    passed = []
    rejected = 0
    escalated = 0
    verdicts_map = {}

    progress = make_progress("Stage 1", len(skills))
    with progress:
        task = progress.add_task("rules", total=len(skills))
        for skill in skills:
            result = run_rules_on_skill(skill, rules, ioc_domains, run_id,
                                        config.suspicious_prior_boost)
            ast_findings = analyze_code_blocks(
                skill.content, skill.slug, run_id, config.ast_parse_timeout)
            result.ast_findings = ast_findings
            if ast_findings:
                if any(f.severity.value == "CRITICAL" for f in ast_findings):
                    result.risk_score = min(result.risk_score + 0.3, 1.0)
                    result.passed = False

            verdict = get_stage1_verdict(result, run_id)
            verdicts_map[skill.slug] = verdict
            store.batch_add_findings(verdict.findings)

            if verdict.verdict == Verdict.REJECT:
                store.upsert_result(ScanResult(
                    slug=skill.slug, run_id=run_id,
                    final_verdict=Verdict.REJECT, final_stage=1,
                    overall_risk_score=result.risk_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
                rejected += 1
            else:
                passed.append(skill)
                if verdict.verdict == Verdict.ESCALATE:
                    escalated += 1
            progress.advance(task)
        store.conn.commit()

    # Copy to duplicates
    for dup_slug, canon_slug in hash_clusters.items():
        if canon_slug in verdicts_map:
            v = verdicts_map[canon_slug]
            if v.verdict == Verdict.REJECT:
                store.upsert_result(ScanResult(
                    slug=dup_slug, run_id=run_id,
                    final_verdict=Verdict.REJECT, final_stage=1,
                    overall_risk_score=v.risk_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))

    console.print(f"  S1: {len(skills)} in -> {len(passed)} passed, "
                  f"{rejected} rejected, {escalated} escalated")
    return passed


def run_stage2(skills, run_id, config, store, ScanResult, Verdict):
    from skill_scanner.stages.stage2_aggregator import get_stage2_verdict, run_stage2
    from skill_scanner.models import SemanticResult
    from skill_scanner.embedding.model_loader import get_model

    console.print("  Loading embedding model...")
    get_model(config.embedding_model)
    console.print("  Model loaded")

    passed = 0
    rejected = 0
    escalated = 0

    progress = make_progress("Stage 2", len(skills))
    with progress:
        task = progress.add_task("semantic", total=len(skills))
        for skill in skills:
            try:
                result = run_stage2(skill, run_id, config, store)
            except Exception as e:
                logger.error("S2 failed for %s: %s", skill.slug, e)
                result = SemanticResult(slug=skill.slug, verdict=Verdict.PASS)

            s2v = get_stage2_verdict(result, run_id)
            store.batch_add_findings(s2v.findings)

            if s2v.verdict == Verdict.REJECT:
                store.upsert_result(ScanResult(
                    slug=skill.slug, run_id=run_id,
                    final_verdict=Verdict.REJECT, final_stage=2,
                    overall_risk_score=result.anomaly_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
                rejected += 1
            elif s2v.verdict == Verdict.ESCALATE:
                store.upsert_result(ScanResult(
                    slug=skill.slug, run_id=run_id,
                    final_verdict=Verdict.HUMAN_REVIEW, final_stage=2,
                    overall_risk_score=result.anomaly_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
                escalated += 1
            else:
                store.upsert_result(ScanResult(
                    slug=skill.slug, run_id=run_id,
                    final_verdict=Verdict.PASS, final_stage=2,
                    overall_risk_score=result.anomaly_score,
                    completed_at=datetime.now(timezone.utc).isoformat(),
                ))
                passed += 1
            progress.advance(task)
        store.conn.commit()

    console.print(f"  S2: {len(skills)} in -> {passed} passed, "
                  f"{rejected} rejected, {escalated} review")
    gc.collect()


async def run_stage3(run_id, config, store, concurrency, ScanResult, Verdict):
    from skill_scanner.stages.stage3_llm import spot_check_skill, audit_skill
    from skill_scanner.stages.stage3_voting import aggregate_audit, get_stage3_verdict

    c = store.conn.cursor()

    # Phase 1: Light scan PASS
    c.execute("SELECT DISTINCT slug FROM llm_verdicts WHERE run_id = ?", (run_id,))
    already_audited = set(r[0] for r in c.fetchall())
    c.execute("SELECT slug FROM scan_results WHERE final_verdict = 'PASS' AND run_id = ?", (run_id,))
    pass_slugs = [r[0] for r in c.fetchall() if r[0] not in already_audited]

    # Load skills
    job_dir = config.results_dir.parent
    files_dir = job_dir / "files"
    all_skills = store.load_skills_from_directory(files_dir)
    skill_map = {s.slug: s for s in all_skills}
    del all_skills
    gc.collect()

    total_cost = 0.0

    if pass_slugs:
        console.print(f"\n  [bold]S3 Phase 1: Light scan {len(pass_slugs)} PASS[/bold]")
        total_cost += await _s3_batch(
            pass_slugs, skill_map, run_id, config, store, spot_check_skill,
            "Light", concurrency, ScanResult, Verdict)

    # Phase 2: Full audit HUMAN_REVIEW
    c.execute("SELECT slug FROM scan_results WHERE final_verdict = 'HUMAN_REVIEW' AND run_id = ?", (run_id,))
    review_slugs = []
    for (slug,) in c.fetchall():
        cnt = c.execute("SELECT COUNT(*) FROM llm_verdicts WHERE slug=? AND run_id=?",
                        (slug, run_id)).fetchone()[0]
        if cnt < 5:
            review_slugs.append(slug)

    if review_slugs:
        console.print(f"\n  [bold]S3 Phase 2: Full audit {len(review_slugs)} HUMAN_REVIEW[/bold]")
        total_cost += await _s3_batch(
            review_slugs, skill_map, run_id, config, store, audit_skill,
            "Full", concurrency, ScanResult, Verdict)

    console.print(f"  S3 cost: ~${total_cost:.3f}")


async def _s3_batch(slugs, skill_map, run_id, config, store, audit_fn,
                    label, concurrency, ScanResult, Verdict):
    from skill_scanner.stages.stage3_voting import aggregate_audit, get_stage3_verdict

    cost = 0.0
    stats = {"reject": 0, "review": 0, "pass": 0, "skip": 0}
    batch_errors = 0
    batch_total = 0

    async def process_one(slug):
        skill = skill_map.get(slug)
        if not skill:
            return None
        verdicts = await audit_fn(skill, run_id, config)
        return (slug, skill, verdicts) if verdicts else None

    progress = make_progress(f"S3 {label}", len(slugs))
    with progress:
        ptask = progress.add_task(label, total=len(slugs))
        for i in range(0, len(slugs), concurrency):
            batch = slugs[i:i + concurrency]
            results = await asyncio.gather(
                *[process_one(s) for s in batch], return_exceptions=True)

            for r in results:
                if r is None or isinstance(r, Exception):
                    if isinstance(r, Exception):
                        logger.error("S3 %s error: %s", label, r)
                    progress.advance(ptask)
                    continue

                slug, skill, verdicts = r
                valid = [v for v in verdicts if v.verdict != "ERROR"]
                errors = [v for v in verdicts if v.verdict == "ERROR"]
                batch_total += len(verdicts)
                batch_errors += len(errors)

                for v in valid:
                    store.add_llm_verdict(v)

                result = aggregate_audit(skill, valid, run_id, config)
                cost += result.total_cost_usd

                if result.final_verdict is None:
                    stats["skip"] += 1
                    progress.advance(ptask)
                    continue

                # Save pre_s3 verdict
                c = store.conn.cursor()
                c.execute("SELECT pre_s3_verdict FROM scan_results WHERE slug=? AND run_id=?",
                          (slug, run_id))
                row = c.fetchone()
                if row and row[0] is None:
                    c.execute("""UPDATE scan_results SET pre_s3_verdict=final_verdict,
                                pre_s3_stage=final_stage WHERE slug=? AND run_id=?""",
                              (slug, run_id))

                if result.final_verdict == Verdict.REJECT:
                    stats["reject"] += 1
                    console.print(f"    [red]REJECT[/red] {slug} ({result.consensus_score:.3f})")
                    store.upsert_result(ScanResult(
                        slug=slug, run_id=run_id,
                        final_verdict=Verdict.REJECT, final_stage=3,
                        overall_risk_score=result.consensus_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                elif result.final_verdict == Verdict.HUMAN_REVIEW:
                    stats["review"] += 1
                    store.upsert_result(ScanResult(
                        slug=slug, run_id=run_id,
                        final_verdict=Verdict.HUMAN_REVIEW, final_stage=3,
                        overall_risk_score=result.consensus_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                else:
                    stats["pass"] += 1

                s3v = get_stage3_verdict(result, run_id)
                if s3v.findings:
                    store.batch_add_findings(s3v.findings)

                progress.advance(ptask)

            store.conn.commit()

            # Error rate check
            if batch_errors >= MIN_ERRORS_TO_TRIGGER and batch_total > 0:
                rate = batch_errors / batch_total
                if rate > ERROR_RATE_THRESHOLD:
                    console.print(f"\n[bold red]ERROR RATE {rate:.0%} — stopping[/bold red]")
                    break

    console.print(f"  {label}: {stats['reject']} reject, {stats['review']} review, "
                  f"{stats['pass']} pass, {stats['skip']} skip")
    return cost


# === Report generation ===

def generate_report(job_dir: Path, run_id: str, store, elapsed: float):
    """Generate markdown report for the job."""
    meta = json.loads((job_dir / "job.json").read_text())
    summary = store.get_summary(run_id)

    lines = [
        f"# Scan Report: {meta['name']}",
        f"",
        f"- **Job ID**: `{meta['job_id']}`",
        f"- **Input**: `{meta['input_file']}`",
        f"- **Total skills**: {meta['total_skills']}",
        f"- **Scan time**: {elapsed:.0f}s ({elapsed/60:.1f}m)",
        f"- **Date**: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"",
        f"## Summary",
        f"",
        f"| Verdict | Count |",
        f"|---------|-------|",
        f"| PASS | {summary.get('PASS', 0)} |",
        f"| REJECT | {summary.get('REJECT', 0)} |",
        f"| HUMAN_REVIEW | {summary.get('HUMAN_REVIEW', 0)} |",
        f"| Total findings | {summary.get('total_findings', 0)} |",
        f"",
    ]

    # Rejected skills detail
    c = store.conn.cursor()
    c.execute("""SELECT slug, final_stage, overall_risk_score
                 FROM scan_results WHERE run_id=? AND final_verdict='REJECT'
                 ORDER BY overall_risk_score DESC""", (run_id,))
    rejects = c.fetchall()

    if rejects:
        lines.append("## Rejected Skills")
        lines.append("")
        lines.append("| # | Slug | Stage | Risk Score | Top Finding |")
        lines.append("|---|------|-------|------------|-------------|")
        for i, (slug, stage, score) in enumerate(rejects, 1):
            # Get top finding
            fc = store.conn.execute(
                """SELECT severity, description FROM scan_findings
                   WHERE slug=? AND run_id=? ORDER BY
                   CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                   WHEN 'MEDIUM' THEN 2 ELSE 3 END LIMIT 1""",
                (slug, run_id))
            fr = fc.fetchone()
            finding = f"[{fr[0]}] {fr[1][:80]}" if fr else "-"
            finding = finding.replace("|", "\\|")
            lines.append(f"| {i} | `{slug}` | S{stage} | {score:.3f} | {finding} |")
        lines.append("")

    # HUMAN_REVIEW detail
    c.execute("""SELECT slug, final_stage, overall_risk_score
                 FROM scan_results WHERE run_id=? AND final_verdict='HUMAN_REVIEW'
                 ORDER BY overall_risk_score DESC""", (run_id,))
    reviews = c.fetchall()

    if reviews:
        lines.append("## Skills Requiring Review")
        lines.append("")
        lines.append("| # | Slug | Stage | Risk Score | Top Finding |")
        lines.append("|---|------|-------|------------|-------------|")
        for i, (slug, stage, score) in enumerate(reviews, 1):
            fc = store.conn.execute(
                """SELECT severity, description FROM scan_findings
                   WHERE slug=? AND run_id=? ORDER BY
                   CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                   WHEN 'MEDIUM' THEN 2 ELSE 3 END LIMIT 1""",
                (slug, run_id))
            fr = fc.fetchone()
            finding = f"[{fr[0]}] {fr[1][:80]}" if fr else "-"
            finding = finding.replace("|", "\\|")
            lines.append(f"| {i} | `{slug}` | S{stage} | {score:.3f} | {finding} |")
        lines.append("")

    # All findings breakdown
    lines.append("## Findings by Severity")
    lines.append("")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        cnt = store.conn.execute(
            "SELECT COUNT(*) FROM scan_findings WHERE run_id=? AND severity=?",
            (run_id, sev)).fetchone()[0]
        if cnt > 0:
            lines.append(f"- **{sev}**: {cnt}")
    lines.append("")

    # Stage breakdown
    lines.append("## Rejections by Stage")
    lines.append("")
    for stage in range(4):
        cnt = store.conn.execute(
            "SELECT COUNT(*) FROM scan_results WHERE run_id=? AND final_verdict='REJECT' AND final_stage=?",
            (run_id, stage)).fetchone()[0]
        if cnt > 0:
            stage_names = {0: "Intake", 1: "Rules", 2: "Semantic", 3: "LLM"}
            lines.append(f"- **Stage {stage} ({stage_names[stage]})**: {cnt}")
    lines.append("")

    report_path = job_dir / "report.md"
    report_path.write_text("\n".join(lines))
    console.print(f"\n[bold green]Report saved: {report_path}[/bold green]")
    return report_path


# === Main ===

def main():
    setup_logging()

    parser = argparse.ArgumentParser(description="Run ad-hoc skill scan job")
    parser.add_argument("input", type=Path, help="Input .tar.gz file")
    parser.add_argument("--name", default=None, help="Job name (default: filename)")
    parser.add_argument("--stages", default="0,1,2,3", help="Stages to run (default: 0,1,2,3)")
    parser.add_argument("--concurrency", type=int, default=5, help="S3 concurrency (default: 5)")
    args = parser.parse_args()

    if not args.input.exists():
        console.print(f"[red]File not found: {args.input}[/red]")
        return 1

    name = args.name or args.input.stem.replace(".tar", "").replace(".", "-")
    stages = [int(s) for s in args.stages.split(",")]

    t_total = time.time()

    # Create/resume job
    meta = create_job(name, args.input, stages, args.concurrency)
    job_id = meta["job_id"]
    job_dir = Path(meta["job_dir"])

    sys.path.insert(0, str(Path(__file__).parent))
    from skill_scanner.config import ScannerConfig
    from skill_scanner.db.store import ScanStore
    from skill_scanner.models import ScanResult, ScanRun, Verdict

    # Config pointing to job's own DB
    config = ScannerConfig(
        data_dir=job_dir,
        results_dir=job_dir / "results",
    )
    config.stage1_workers = 1

    store = ScanStore(config.scan_db_path)

    # Load skills from extracted files
    files_dir = job_dir / "files"
    skills = store.load_skills_from_directory(files_dir)
    console.print(f"\n[bold cyan]Job: {job_id}[/bold cyan]")
    console.print(f"Skills: {len(skills)} | Stages: {stages} | Concurrency: {args.concurrency}")

    # Create or reuse run
    run = store.get_latest_run()
    if run:
        run_id = run["run_id"]
        console.print(f"[yellow]Resuming run {run_id}[/yellow]")
    else:
        run_obj = ScanRun(
            total_skills=len(skills),
            config_json=json.dumps({"stages": stages, "job_id": job_id}),
        )
        store.create_run(run_obj)
        run_id = run_obj.run_id
        # Initialize all as PENDING
        for skill in skills:
            store.upsert_result(ScanResult(slug=skill.slug, run_id=run_id))
        console.print(f"New run: {run_id}")

    update_job_status(job_dir, "running")

    # === Run stages ===

    if 0 in stages:
        # Check if S0 already done
        pending = store.get_pending_slugs(run_id)
        if len(pending) == len(skills):
            console.print("\n[bold yellow]===== Stage 0: Intake =====[/bold yellow]")
            canonical, hash_clusters = run_stage0(skills, run_id, store, ScanResult, Verdict)
        else:
            console.print("[dim]S0 already completed, skipping[/dim]")
            hash_clusters = {}
            canonical = skills
    else:
        hash_clusters = {}
        canonical = skills

    if 1 in stages:
        # Check if S1 already done (any non-PENDING, non-S0 results)
        c = store.conn.cursor()
        s1_done = c.execute(
            "SELECT COUNT(*) FROM scan_results WHERE run_id=? AND final_stage >= 1",
            (run_id,)).fetchone()[0]
        if s1_done == 0:
            console.print("\n[bold yellow]===== Stage 1: Rules =====[/bold yellow]")
            s1_passed = run_stage1(canonical, run_id, config, store,
                                   ScanResult, Verdict, hash_clusters)
        else:
            console.print("[dim]S1 already completed, skipping[/dim]")
            # Rebuild s1_passed from DB
            passed_slugs = set(r[0] for r in c.execute(
                "SELECT slug FROM scan_results WHERE run_id=? AND final_verdict != 'REJECT'",
                (run_id,)).fetchall())
            s1_passed = [s for s in canonical if s.slug in passed_slugs]
    else:
        s1_passed = canonical

    if 2 in stages:
        c = store.conn.cursor()
        s2_done = c.execute(
            "SELECT COUNT(*) FROM scan_results WHERE run_id=? AND final_stage >= 2",
            (run_id,)).fetchone()[0]
        if s2_done == 0:
            console.print("\n[bold yellow]===== Stage 2: Semantic =====[/bold yellow]")
            run_stage2(s1_passed, run_id, config, store, ScanResult, Verdict)
        else:
            console.print("[dim]S2 already completed, skipping[/dim]")

    # Mark remaining PENDING as PASS
    remaining = store.get_pending_slugs(run_id)
    for slug in remaining:
        store.upsert_result(ScanResult(
            slug=slug, run_id=run_id,
            final_verdict=Verdict.PASS, final_stage=1,
            overall_risk_score=0.0,
            completed_at=datetime.now(timezone.utc).isoformat(),
        ))

    if 3 in stages:
        console.print("\n[bold yellow]===== Stage 3: LLM Audit =====[/bold yellow]")
        available_models = []
        if config.anthropic_api_key:
            available_models.append("claude")
        if config.openai_api_key:
            available_models.append("gpt")
        if available_models:
            console.print(f"  Models: {', '.join(available_models)}")
            asyncio.run(run_stage3(run_id, config, store, args.concurrency,
                                   ScanResult, Verdict))
        else:
            console.print("  [yellow]No API keys, skipping S3[/yellow]")

    # === Final ===
    elapsed = time.time() - t_total
    summary = store.get_summary(run_id)
    store.complete_run(run_id, summary.get("PASS", 0),
                       summary.get("REJECT", 0), summary.get("HUMAN_REVIEW", 0))

    report_path = generate_report(job_dir, run_id, store, elapsed)
    store.close()

    update_job_status(job_dir, "completed",
                      summary=summary, elapsed_seconds=round(elapsed))

    console.print(f"\n[bold green]===== Job Complete ({elapsed:.0f}s) =====[/bold green]")
    console.print(f"  PASS:         {summary.get('PASS', 0)}")
    console.print(f"  REJECT:       {summary.get('REJECT', 0)}")
    console.print(f"  HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")
    console.print(f"  Report: {report_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
