"""Import results from physical isolation sandbox testing."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..db.store import ScanStore
from ..models import Finding, ScanResult, Severity, Verdict

logger = logging.getLogger(__name__)


def import_sandbox_results(
    results_dir: str | Path,
    run_id: str,
    store: ScanStore,
) -> list[ScanResult]:
    """Import results from the physical machine's results/ directory.

    Each file is {slug}.json containing test results.
    """
    results_dir = Path(results_dir)
    if not results_dir.exists():
        raise FileNotFoundError(f"Results directory not found: {results_dir}")

    imported: list[ScanResult] = []

    for result_file in sorted(results_dir.glob("*.json")):
        slug = result_file.stem
        try:
            data = json.loads(result_file.read_text(encoding="utf-8"))
            scan_result, findings = _process_sandbox_result(
                slug, data, run_id
            )
            store.upsert_result(scan_result)
            store.batch_add_findings(findings)
            imported.append(scan_result)
        except Exception as e:
            logger.error("Failed to import %s: %s", slug, e)

    logger.info("Imported %d sandbox results from %s", len(imported), results_dir)
    return imported


def _process_sandbox_result(
    slug: str, data: dict[str, Any], run_id: str
) -> tuple[ScanResult, list[Finding]]:
    """Convert raw sandbox result into ScanResult + Findings."""
    findings: list[Finding] = []
    now = datetime.now(timezone.utc).isoformat()

    # Network attempts
    for attempt in data.get("network_attempts", []):
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=4,
            rule_id="SANDBOX-NETWORK",
            severity=Severity.CRITICAL,
            category="sandbox_network",
            description=f"Network access attempt: {attempt}",
            evidence={"attempt": attempt},
        ))

    # File changes
    for change in data.get("file_changes", []):
        severity = Severity.HIGH
        if isinstance(change, dict) and change.get("type") == "delete":
            severity = Severity.CRITICAL
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=4,
            rule_id="SANDBOX-FILE",
            severity=severity,
            category="sandbox_filesystem",
            description=f"File system change: {change}",
            evidence={"change": change},
        ))

    # Processes spawned
    for proc in data.get("processes_spawned", []):
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=4,
            rule_id="SANDBOX-PROCESS",
            severity=Severity.HIGH,
            category="sandbox_process",
            description=f"Process spawned: {proc}",
            evidence={"process": proc},
        ))

    # Errors
    for err in data.get("errors", []):
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=4,
            rule_id="SANDBOX-ERROR",
            severity=Severity.INFO,
            category="sandbox_error",
            description=f"Sandbox error: {err}",
            evidence={"error": err},
        ))

    # Determine verdict
    has_network = bool(data.get("network_attempts"))
    has_dangerous_files = any(
        isinstance(c, dict) and c.get("path", "").startswith(("/etc/", "/root/"))
        for c in data.get("file_changes", [])
    )

    if has_network or has_dangerous_files:
        verdict = Verdict.REJECT
    elif findings:
        verdict = Verdict.HUMAN_REVIEW
    else:
        verdict = Verdict.PASS

    risk_score = min(len(findings) * 0.2, 1.0)

    scan_result = ScanResult(
        slug=slug,
        run_id=run_id,
        final_verdict=verdict,
        final_stage=4,
        overall_risk_score=risk_score,
        completed_at=now,
    )

    return scan_result, findings
