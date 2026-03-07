"""Generate or regenerate report for an existing scan job.

Usage:
    python3 job_report.py <job_id>           # Generate report for specific job
    python3 job_report.py --list             # List all jobs
    python3 job_report.py --latest           # Report for most recent job
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

console = Console()
JOBS_DIR = Path("jobs")


def list_jobs():
    """List all scan jobs with status."""
    if not JOBS_DIR.exists():
        console.print("[yellow]No jobs directory found[/yellow]")
        return

    table = Table(title="Scan Jobs")
    table.add_column("Job ID", style="cyan")
    table.add_column("Name")
    table.add_column("Skills", justify="right")
    table.add_column("Status")
    table.add_column("PASS", justify="right", style="green")
    table.add_column("REJECT", justify="right", style="red")
    table.add_column("REVIEW", justify="right", style="yellow")
    table.add_column("Created")

    for job_dir in sorted(JOBS_DIR.iterdir()):
        meta_path = job_dir / "job.json"
        if not meta_path.exists():
            continue
        meta = json.loads(meta_path.read_text())
        summary = meta.get("summary", {})
        status_style = {
            "completed": "[green]completed[/green]",
            "running": "[yellow]running[/yellow]",
            "created": "[dim]created[/dim]",
        }.get(meta.get("status", ""), meta.get("status", ""))

        table.add_row(
            meta["job_id"],
            meta.get("name", ""),
            str(meta.get("total_skills", "")),
            status_style,
            str(summary.get("PASS", "-")),
            str(summary.get("REJECT", "-")),
            str(summary.get("HUMAN_REVIEW", "-")),
            meta.get("created_at", "")[:16],
        )

    console.print(table)


def regenerate_report(job_id: str):
    """Regenerate report from existing scan DB."""
    job_dir = JOBS_DIR / job_id
    if not job_dir.exists():
        # Try partial match
        matches = [d for d in JOBS_DIR.iterdir() if job_id in d.name]
        if len(matches) == 1:
            job_dir = matches[0]
        elif matches:
            console.print(f"[yellow]Multiple matches:[/yellow]")
            for m in matches:
                console.print(f"  {m.name}")
            return 1
        else:
            console.print(f"[red]Job not found: {job_id}[/red]")
            return 1

    meta = json.loads((job_dir / "job.json").read_text())
    console.print(f"Regenerating report for [cyan]{meta['job_id']}[/cyan]")

    sys.path.insert(0, str(Path(__file__).parent))
    from skill_scanner.config import ScannerConfig
    from skill_scanner.db.store import ScanStore

    config = ScannerConfig(data_dir=job_dir, results_dir=job_dir / "results")
    store = ScanStore(config.scan_db_path)
    run = store.get_latest_run()
    if not run:
        console.print("[red]No run found in job DB[/red]")
        return 1

    # Import report generator from job_scan
    from job_scan import generate_report
    elapsed = meta.get("elapsed_seconds", 0)
    generate_report(job_dir, run["run_id"], store, elapsed)
    store.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description="Scan job report tool")
    parser.add_argument("job_id", nargs="?", help="Job ID (or partial match)")
    parser.add_argument("--list", action="store_true", help="List all jobs")
    parser.add_argument("--latest", action="store_true", help="Latest job")
    args = parser.parse_args()

    if args.list:
        list_jobs()
        return 0

    if args.latest:
        if not JOBS_DIR.exists():
            console.print("[red]No jobs found[/red]")
            return 1
        jobs = sorted(JOBS_DIR.iterdir(), key=lambda d: d.stat().st_mtime)
        if not jobs:
            console.print("[red]No jobs found[/red]")
            return 1
        meta_path = jobs[-1] / "job.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text())
            return regenerate_report(meta["job_id"])

    if args.job_id:
        return regenerate_report(args.job_id)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main() or 0)
