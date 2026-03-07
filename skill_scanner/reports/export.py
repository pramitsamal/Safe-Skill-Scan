"""CSV and JSON export for scan results."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from ..db.store import ScanStore


def export_csv(
    store: ScanStore,
    run_id: str,
    output_path: str,
    severity: str | None = None,
    slug: str | None = None,
) -> None:
    """Export findings to CSV file."""
    findings = store.get_findings(run_id, slug=slug, severity=severity)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "id", "slug", "run_id", "stage", "rule_id",
                "severity", "category", "description",
                "evidence_json", "created_at",
            ],
        )
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding)


def export_json(
    store: ScanStore,
    run_id: str,
    output_path: str,
    severity: str | None = None,
    slug: str | None = None,
) -> None:
    """Export findings to JSON file."""
    findings = store.get_findings(run_id, slug=slug, severity=severity)

    # Also include summary
    summary = store.get_summary(run_id)
    run_info = store.get_run(run_id)

    output = {
        "run": run_info,
        "summary": summary,
        "findings": findings,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)


def export_results_csv(
    store: ScanStore,
    run_id: str,
    output_path: str,
) -> None:
    """Export scan results (per-skill verdicts) to CSV."""
    results = []
    for verdict_name in ["PASS", "REJECT", "HUMAN_REVIEW", "PENDING"]:
        from ..models import Verdict
        verdict = Verdict(verdict_name)
        results.extend(store.get_results_by_verdict(run_id, verdict))

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "slug", "run_id", "final_verdict", "final_stage",
                "overall_risk_score", "started_at", "completed_at",
            ],
        )
        writer.writeheader()
        for result in results:
            writer.writerow(result)
