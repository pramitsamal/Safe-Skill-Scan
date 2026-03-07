"""Rich terminal dashboard for scan results."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ..db.store import ScanStore
from ..models import Verdict


def show_dashboard(store: ScanStore, run_id: str, console: Console) -> None:
    """Display a Rich dashboard with scan summary."""
    run = store.get_run(run_id)
    if not run:
        console.print(f"[red]Run {run_id} not found[/red]")
        return

    summary = store.get_summary(run_id)

    # Header
    console.print(Panel(
        f"[bold]Scan Run: {run_id}[/bold]\n"
        f"Started: {run['started_at']}\n"
        f"Completed: {run.get('completed_at', 'In Progress')}\n"
        f"Total Skills: {run['total_skills']}",
        title="Skill Security Scanner",
    ))

    # Verdict table
    verdict_table = Table(title="Verdict Summary")
    verdict_table.add_column("Verdict", style="bold")
    verdict_table.add_column("Count", justify="right")
    verdict_table.add_column("Percentage", justify="right")

    total = run["total_skills"] or 1
    for verdict, count in sorted(summary.items()):
        if verdict == "total_findings":
            continue
        color = {
            "PASS": "green",
            "REJECT": "red",
            "HUMAN_REVIEW": "yellow",
            "PENDING": "dim",
            "ESCALATE": "cyan",
        }.get(verdict, "white")
        pct = f"{100 * count / total:.1f}%"
        verdict_table.add_row(f"[{color}]{verdict}[/{color}]", str(count), pct)

    console.print(verdict_table)

    # Funnel
    console.print("\n[bold]Pipeline Funnel[/bold]")
    for stage in range(5):
        stage_results = store.get_results_by_stage(run_id, stage)
        if stage_results:
            rejected = sum(1 for r in stage_results if r["final_verdict"] == "REJECT")
            passed = sum(1 for r in stage_results if r["final_verdict"] == "PASS")
            review = sum(1 for r in stage_results if r["final_verdict"] == "HUMAN_REVIEW")
            console.print(
                f"  Stage {stage}: "
                f"[green]{passed} PASS[/green] / "
                f"[red]{rejected} REJECT[/red] / "
                f"[yellow]{review} REVIEW[/yellow]"
            )

    # Top findings by severity
    console.print(f"\n[bold]Total Findings: {summary.get('total_findings', 0)}[/bold]")

    for severity in ["CRITICAL", "HIGH", "MEDIUM"]:
        findings = store.get_findings(run_id, severity=severity)
        if findings:
            console.print(f"  {severity}: {len(findings)}")

    # Top risky skills
    rejects = store.get_results_by_verdict(run_id, verdict=Verdict.REJECT)
    if rejects:
        console.print("\n[bold red]Top Rejected Skills[/bold red]")
        top_table = Table()
        top_table.add_column("Slug")
        top_table.add_column("Risk Score", justify="right")
        top_table.add_column("Stage")
        for r in rejects[:10]:
            top_table.add_row(
                r["slug"][:40],
                f"{r['overall_risk_score']:.3f}",
                str(r["final_stage"]),
            )
        console.print(top_table)
