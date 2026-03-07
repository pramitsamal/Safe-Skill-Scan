"""Tests for Stage 4: Export + Import."""

import json

import pytest

from skill_scanner.models import (
    Finding,
    ScanResult,
    Severity,
    SkillInput,
    StageVerdict,
    Verdict,
)
from skill_scanner.sandbox.result_importer import import_sandbox_results
from skill_scanner.stages.stage4_export import (
    export_candidates,
    select_stage4_candidates,
)


@pytest.fixture
def skill_with_code():
    return SkillInput(
        slug="code-skill",
        content='---\nname: Code\n---\n# Code\n\n```python\nimport subprocess\nsubprocess.run(["ls"])\n```',
    )


@pytest.fixture
def safe_skill_no_code():
    return SkillInput(
        slug="no-code",
        content="---\nname: Text\n---\n# Text\n\nJust text, no code.",
    )


# --- Candidate selection ---

def test_select_candidates_with_code(skill_with_code):
    verdicts = {
        "code-skill": {
            1: StageVerdict(
                slug="code-skill", stage=1,
                verdict=Verdict.ESCALATE,
                findings=[
                    Finding(
                        slug="code-skill", run_id="run1", stage=1,
                        rule_id="AST-CALL-SUBPROCESS_RUN",
                        severity=Severity.HIGH,
                        description="subprocess.run detected",
                    ),
                ],
            ),
            3: StageVerdict(
                slug="code-skill", stage=3,
                verdict=Verdict.HUMAN_REVIEW,
            ),
        },
    }
    candidates = select_stage4_candidates([skill_with_code], verdicts)
    assert len(candidates) == 1
    assert candidates[0].slug == "code-skill"


def test_select_no_candidates_for_text(safe_skill_no_code):
    verdicts = {
        "no-code": {
            1: StageVerdict(slug="no-code", stage=1, verdict=Verdict.PASS),
        },
    }
    candidates = select_stage4_candidates([safe_skill_no_code], verdicts)
    assert len(candidates) == 0


def test_select_excludes_rejected(skill_with_code):
    verdicts = {
        "code-skill": {
            3: StageVerdict(slug="code-skill", stage=3, verdict=Verdict.REJECT),
        },
    }
    candidates = select_stage4_candidates([skill_with_code], verdicts)
    assert len(candidates) == 0


# --- Export ---

def test_export_creates_files(tmp_path, skill_with_code):
    verdicts = {"code-skill": {}}
    output = export_candidates([skill_with_code], verdicts, tmp_path / "export", "run1")

    assert (output / "manifest.json").exists()
    assert (output / "skills" / "code-skill" / "SKILL.md").exists()
    assert (output / "skills" / "code-skill" / "metadata.json").exists()
    assert (output / "runner" / "run_sandbox.py").exists()
    assert (output / "README_SANDBOX.md").exists()

    manifest = json.loads((output / "manifest.json").read_text())
    assert manifest["total_candidates"] == 1


# --- Import ---

def test_import_sandbox_results(tmp_path, tmp_db):
    # Create mock results
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    (results_dir / "test-skill.json").write_text(json.dumps({
        "slug": "test-skill",
        "network_attempts": ["GET https://evil.com/data"],
        "file_changes": [{"type": "delete", "path": "/etc/passwd"}],
        "processes_spawned": [],
        "errors": [],
    }))

    # Create a run first
    from skill_scanner.models import ScanRun
    run = ScanRun(run_id="import-run")
    tmp_db.create_run(run)

    results = import_sandbox_results(results_dir, "import-run", tmp_db)
    assert len(results) == 1
    assert results[0].final_verdict == Verdict.REJECT  # Network + dangerous file
    assert results[0].final_stage == 4


def test_import_clean_results(tmp_path, tmp_db):
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    (results_dir / "clean-skill.json").write_text(json.dumps({
        "slug": "clean-skill",
        "network_attempts": [],
        "file_changes": [],
        "processes_spawned": [],
        "errors": [],
    }))

    from skill_scanner.models import ScanRun
    run = ScanRun(run_id="clean-run")
    tmp_db.create_run(run)

    results = import_sandbox_results(results_dir, "clean-run", tmp_db)
    assert results[0].final_verdict == Verdict.PASS
