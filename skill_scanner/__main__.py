"""Main entry point: python -m skill_scanner"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler

from .cli import build_parser
from .config import ScannerConfig
from .db.store import ScanStore
from .models import (
    Finding,
    ScanResult,
    ScanRun,
    SkillInput,
    StageVerdict,
    Verdict,
)

console = Console()
logger = logging.getLogger("skill_scanner")


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False)],
    )


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    setup_logging(getattr(args, "verbose", False))

    if args.command == "scan":
        run_scan(args)
    elif args.command == "report":
        run_report(args)
    elif args.command == "export-sandbox":
        run_export_sandbox(args)
    elif args.command == "import-sandbox":
        run_import_sandbox(args)


def run_scan(args) -> None:
    """Execute the scan pipeline."""
    config = ScannerConfig(
        data_dir=Path(getattr(args, "data_dir", "data")),
    )
    if args.db:
        config.db_path = Path(args.db)
    if args.workers:
        config.stage1_workers = args.workers

    max_stage = args.stage if args.stage is not None else 3

    # Initialize scan store
    config.results_dir.mkdir(parents=True, exist_ok=True)
    store = ScanStore(config.scan_db_path)

    # Load skills
    console.print("[bold]Loading skills...[/bold]")
    skills = _load_skills(config, args)
    if not skills:
        console.print("[red]No skills found to scan[/red]")
        return

    console.print(f"Loaded [bold]{len(skills)}[/bold] skills")

    # Create run
    run = ScanRun(
        total_skills=len(skills),
        config_json=json.dumps({
            "max_stage": max_stage,
            "data_dir": str(config.data_dir),
            "input_mode": config.detect_input_mode(),
        }),
    )
    store.create_run(run)
    run_id = run.run_id
    console.print(f"Scan run: [bold cyan]{run_id}[/bold cyan]")

    # Initialize results
    for skill in skills:
        store.upsert_result(ScanResult(slug=skill.slug, run_id=run_id))

    stage_verdicts: dict[str, dict[int, StageVerdict]] = {}
    t0 = time.time()

    # --- Stage 0 ---
    console.print("\n[bold yellow]Stage 0: Intake & Normalization[/bold yellow]")
    t_stage = time.time()
    from .stages.stage0_intake import get_stage0_verdict, run_stage0
    intake_results, hash_clusters = run_stage0(skills, run_id)

    passed_skills: list[SkillInput] = []
    for intake, skill in zip(intake_results, skills):
        verdict = get_stage0_verdict(intake, run_id)
        stage_verdicts.setdefault(skill.slug, {})[0] = verdict
        store.batch_add_findings(verdict.findings)

        if intake.is_empty:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.REJECT, final_stage=0,
                overall_risk_score=0.0,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))
        elif intake.is_duplicate:
            # Will copy results later
            passed_skills.append(skill)
        else:
            passed_skills.append(skill)

    _log_stage_stats(0, len(skills), len(passed_skills), time.time() - t_stage)

    if max_stage < 1:
        _finalize_pending(store, run_id)
        _finalize_run(store, run_id, stage_verdicts, time.time() - t0)
        return

    # --- Stage 1 ---
    console.print("\n[bold yellow]Stage 1: Deterministic Rules[/bold yellow]")
    t_stage = time.time()
    from .stages.stage1_ast import analyze_code_blocks
    from .stages.stage1_rules import get_stage1_verdict, run_stage1

    # Filter out duplicates for efficiency
    canonical_slugs = set()
    canonical_skills = []
    for s in passed_skills:
        if s.slug not in hash_clusters:
            canonical_slugs.add(s.slug)
            canonical_skills.append(s)

    rule_results = run_stage1(canonical_skills, run_id, config)

    # Build slug → result mapping (multiprocessing may return out of order)
    result_by_slug: dict[str, object] = {r.slug: r for r in rule_results}

    # Add AST findings
    for skill in canonical_skills:
        result = result_by_slug[skill.slug]
        ast_findings = analyze_code_blocks(
            skill.content, skill.slug, run_id, config.ast_parse_timeout
        )
        result.ast_findings = ast_findings
        if ast_findings:
            critical_ast = any(f.severity.value == "CRITICAL" for f in ast_findings)
            if critical_ast:
                result.risk_score = min(result.risk_score + 0.3, 1.0)
                result.passed = False

    stage1_passed: list[SkillInput] = []
    for skill in canonical_skills:
        result = result_by_slug[skill.slug]
        verdict = get_stage1_verdict(result, run_id)
        stage_verdicts.setdefault(skill.slug, {})[1] = verdict
        store.batch_add_findings(verdict.findings)

        if verdict.verdict == Verdict.REJECT:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.REJECT, final_stage=1,
                overall_risk_score=result.risk_score,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))
        else:
            stage1_passed.append(skill)

    # Copy results to duplicates
    for dup_slug, canonical_slug in hash_clusters.items():
        if canonical_slug in stage_verdicts:
            stage_verdicts.setdefault(dup_slug, {}).update(
                stage_verdicts[canonical_slug]
            )

    _log_stage_stats(1, len(canonical_skills), len(stage1_passed), time.time() - t_stage)

    if max_stage < 2:
        _finalize_pending(store, run_id)
        _finalize_run(store, run_id, stage_verdicts, time.time() - t0)
        return

    # --- Stage 2 ---
    console.print("\n[bold yellow]Stage 2: Semantic Analysis[/bold yellow]")
    t_stage = time.time()

    # Stage 2 only processes suspicious/escalated skills
    stage2_input = [
        s for s in stage1_passed
        if stage_verdicts.get(s.slug, {}).get(1, StageVerdict(slug=s.slug, stage=1)).verdict
        in (Verdict.ESCALATE, Verdict.HUMAN_REVIEW)
        or s.is_suspicious
    ]
    # If no escalated, take all that didn't pass clean
    if not stage2_input:
        stage2_input = stage1_passed

    from .stages.stage2_aggregator import get_stage2_verdict, run_stage2_batch
    semantic_results = run_stage2_batch(stage2_input, run_id, config, store)

    stage2_passed: list[SkillInput] = []
    for result, skill in zip(semantic_results, stage2_input):
        verdict = get_stage2_verdict(result, run_id)
        stage_verdicts.setdefault(skill.slug, {})[2] = verdict
        store.batch_add_findings(verdict.findings)

        if verdict.verdict == Verdict.REJECT:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.REJECT, final_stage=2,
                overall_risk_score=result.anomaly_score,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))
        elif verdict.verdict == Verdict.ESCALATE:
            stage2_passed.append(skill)
        else:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.PASS, final_stage=2,
                overall_risk_score=result.anomaly_score,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))

    _log_stage_stats(2, len(stage2_input), len(stage2_passed), time.time() - t_stage)

    if max_stage < 3:
        _finalize_pending(store, run_id)
        _finalize_run(store, run_id, stage_verdicts, time.time() - t0)
        return

    # --- Stage 3 ---
    console.print("\n[bold yellow]Stage 3: LLM Deep Audit[/bold yellow]")
    t_stage = time.time()

    if not any([config.anthropic_api_key, config.openai_api_key, config.google_api_key]):
        console.print("[yellow]No LLM API keys configured — skipping Stage 3[/yellow]")
        for skill in stage2_passed:
            store.upsert_result(ScanResult(
                slug=skill.slug, run_id=run_id,
                final_verdict=Verdict.HUMAN_REVIEW, final_stage=2,
                overall_risk_score=stage_verdicts.get(skill.slug, {}).get(
                    2, StageVerdict(slug=skill.slug, stage=2)
                ).risk_score,
                completed_at=datetime.now(timezone.utc).isoformat(),
            ))
    else:
        from .stages.stage3_llm import audit_skill
        from .stages.stage3_voting import aggregate_audit, get_stage3_verdict

        async def _run_stage3():
            for i, skill in enumerate(stage2_passed):
                try:
                    verdicts = await audit_skill(skill, run_id, config)
                    store.batch_add_llm_verdicts(verdicts)

                    result = aggregate_audit(skill, verdicts, run_id, config)
                    s3_verdict = get_stage3_verdict(result, run_id)
                    stage_verdicts.setdefault(skill.slug, {})[3] = s3_verdict
                    store.batch_add_findings(s3_verdict.findings)

                    store.upsert_result(ScanResult(
                        slug=skill.slug, run_id=run_id,
                        final_verdict=result.final_verdict, final_stage=3,
                        overall_risk_score=result.consensus_score,
                        completed_at=datetime.now(timezone.utc).isoformat(),
                    ))
                except Exception as e:
                    logger.error("Stage 3 failed for %s: %s", skill.slug, e)

                if (i + 1) % 10 == 0:
                    logger.info("Stage 3 progress: %d/%d", i + 1, len(stage2_passed))

        asyncio.run(_run_stage3())

    _log_stage_stats(3, len(stage2_passed), 0, time.time() - t_stage)

    # --- Finalize ---
    _finalize_pending(store, run_id)
    _finalize_run(store, run_id, stage_verdicts, time.time() - t0)

    store.close()


def _load_skills(config: ScannerConfig, args) -> list[SkillInput]:
    """Load skills based on input mode and CLI args."""
    store = ScanStore(config.scan_db_path)

    try:
        mode = config.detect_input_mode()
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        return []

    if mode == "sqlite":
        skills = store.load_skills_from_source_db(config.db_path)
    elif mode == "jsonl":
        skills = store.load_skills_from_jsonl(config.jsonl_path)
    elif mode == "directory":
        skills = store.load_skills_from_directory(config.files_dir)
    else:
        console.print(f"[red]Unknown input mode: {mode}[/red]")
        return []

    # Filter based on args
    if hasattr(args, "slug") and args.slug:
        skills = [s for s in skills if s.slug == args.slug]
    elif hasattr(args, "suspicious_only") and args.suspicious_only:
        skills = [s for s in skills if s.is_suspicious]

    store.close()
    return skills


def _finalize_pending(store: ScanStore, run_id: str) -> None:
    """Mark remaining PENDING skills as PASS (survived all stages)."""
    pending = store.get_pending_slugs(run_id)
    for slug in pending:
        store.upsert_result(ScanResult(
            slug=slug, run_id=run_id,
            final_verdict=Verdict.PASS, final_stage=1,
            overall_risk_score=0.0,
            completed_at=datetime.now(timezone.utc).isoformat(),
        ))


def _log_stage_stats(stage: int, input_count: int, passed: int, elapsed: float) -> None:
    """Log stage completion stats."""
    console.print(
        f"  [green]Stage {stage}[/green]: "
        f"{input_count} in → {passed} passed "
        f"({elapsed:.1f}s)"
    )


def _finalize_run(
    store: ScanStore,
    run_id: str,
    stage_verdicts: dict[str, dict[int, StageVerdict]],
    elapsed: float,
) -> None:
    """Finalize the scan run with summary stats."""
    summary = store.get_summary(run_id)
    store.complete_run(
        run_id,
        passed=summary.get("PASS", 0),
        rejected=summary.get("REJECT", 0),
        review=summary.get("HUMAN_REVIEW", 0),
    )

    console.print(f"\n[bold green]Scan complete[/bold green] ({elapsed:.1f}s)")
    console.print(f"  PASS:         {summary.get('PASS', 0)}")
    console.print(f"  REJECT:       {summary.get('REJECT', 0)}")
    console.print(f"  HUMAN_REVIEW: {summary.get('HUMAN_REVIEW', 0)}")
    console.print(f"  PENDING:      {summary.get('PENDING', 0)}")
    console.print(f"  Total findings: {summary.get('total_findings', 0)}")


def run_report(args) -> None:
    """Display scan results."""
    from .reports.dashboard import show_dashboard
    from .reports.export import export_csv, export_json

    config = ScannerConfig()
    store = ScanStore(config.scan_db_path)

    run_id = args.run_id
    if not run_id:
        run = store.get_latest_run()
        if not run:
            console.print("[red]No scan runs found[/red]")
            return
        run_id = run["run_id"]

    if args.summary or (not args.findings and not args.export_csv and not args.export_json):
        show_dashboard(store, run_id, console)

    if args.findings:
        findings = store.get_findings(
            run_id,
            slug=args.slug,
            severity=args.severity,
        )
        for f in findings:
            sev = f["severity"]
            color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan"}.get(sev, "white")
            console.print(
                f"[{color}]{sev:8}[/{color}] "
                f"[dim]{f['slug'][:30]:30}[/dim] "
                f"{f['rule_id']:20} {f['description'][:60]}"
            )

    if args.export_csv:
        export_csv(store, run_id, args.export_csv, severity=args.severity)
        console.print(f"Exported to {args.export_csv}")

    if args.export_json:
        export_json(store, run_id, args.export_json, severity=args.severity)
        console.print(f"Exported to {args.export_json}")

    store.close()


def run_export_sandbox(args) -> None:
    """Export Stage 4 sandbox package."""
    config = ScannerConfig()
    store = ScanStore(config.scan_db_path)

    run_id = args.run_id
    if not run_id:
        run = store.get_latest_run()
        if not run:
            console.print("[red]No scan runs found[/red]")
            return
        run_id = run["run_id"]

    console.print(f"Exporting sandbox package for run {run_id}...")
    from .sandbox.package_builder import build_sandbox_package

    # Load skills and reconstruct verdicts from DB
    skills = _load_skills(config, type("Args", (), {"slug": None, "suspicious_only": False})())
    stage_verdicts: dict[str, dict[int, StageVerdict]] = {}
    # Simplified: just export based on findings
    output = build_sandbox_package(skills, stage_verdicts, args.output, run_id)
    console.print(f"[green]Sandbox package exported to {output}[/green]")
    store.close()


def run_import_sandbox(args) -> None:
    """Import results from physical machine."""
    config = ScannerConfig()
    store = ScanStore(config.scan_db_path)

    run_id = args.run_id
    if not run_id:
        run = store.get_latest_run()
        if not run:
            console.print("[red]No scan runs found[/red]")
            return
        run_id = run["run_id"]

    from .sandbox.result_importer import import_sandbox_results
    results = import_sandbox_results(args.input, run_id, store)
    console.print(f"[green]Imported {len(results)} sandbox results[/green]")
    store.close()


if __name__ == "__main__":
    main()
