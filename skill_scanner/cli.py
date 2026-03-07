"""CLI argument parsing for the skill security scanner."""

from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill_scanner",
        description="Multi-stage security scanner for SKILL.md files",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # --- scan ---
    scan_p = subparsers.add_parser("scan", help="Run security scan pipeline")
    scan_group = scan_p.add_mutually_exclusive_group()
    scan_group.add_argument(
        "--all", action="store_true", help="Scan all skills"
    )
    scan_group.add_argument(
        "--suspicious-only", action="store_true",
        help="Only scan skills flagged as suspicious",
    )
    scan_group.add_argument(
        "--slug", type=str, help="Scan a single skill by slug",
    )
    scan_p.add_argument(
        "--stage", type=int, choices=[0, 1, 2, 3],
        help="Run only up to this stage",
    )
    scan_p.add_argument(
        "--resume", action="store_true",
        help="Resume from last incomplete run",
    )
    scan_p.add_argument(
        "--data-dir", type=str, default="data",
        help="Data directory (default: data/)",
    )
    scan_p.add_argument(
        "--db", type=str, help="Source database path (overrides auto-detection)",
    )
    scan_p.add_argument(
        "--workers", type=int, help="Number of parallel workers",
    )

    # --- report ---
    report_p = subparsers.add_parser("report", help="View scan results")
    report_p.add_argument(
        "--summary", action="store_true", help="Show summary dashboard",
    )
    report_p.add_argument(
        "--findings", action="store_true", help="Show detailed findings",
    )
    report_p.add_argument(
        "--severity", type=str, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Filter findings by severity",
    )
    report_p.add_argument(
        "--slug", type=str, help="Show findings for a specific skill",
    )
    report_p.add_argument(
        "--run-id", type=str, help="Specify run ID (default: latest)",
    )
    report_p.add_argument(
        "--export-csv", type=str, metavar="FILE",
        help="Export findings to CSV",
    )
    report_p.add_argument(
        "--export-json", type=str, metavar="FILE",
        help="Export findings to JSON",
    )

    # --- export-sandbox ---
    export_p = subparsers.add_parser(
        "export-sandbox", help="Export Stage 4 sandbox package",
    )
    export_p.add_argument(
        "--output", type=str, default="scan_results/sandbox_export",
        help="Output directory",
    )
    export_p.add_argument(
        "--run-id", type=str, help="Run ID to export from",
    )

    # --- import-sandbox ---
    import_p = subparsers.add_parser(
        "import-sandbox", help="Import sandbox test results",
    )
    import_p.add_argument(
        "--input", type=str, required=True,
        help="Results directory from physical machine",
    )
    import_p.add_argument(
        "--run-id", type=str, help="Run ID to associate results with",
    )

    # --- common ---
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable debug logging",
    )

    return parser
