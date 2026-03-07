"""Integration tests for the full pipeline (Stages 0-1 without embeddings/LLM)."""

import pytest

from skill_scanner.config import ScannerConfig
from skill_scanner.db.store import ScanStore
from skill_scanner.models import ScanRun, SkillInput, Verdict
from skill_scanner.stages.stage0_intake import get_stage0_verdict, run_stage0
from skill_scanner.stages.stage1_ast import analyze_code_blocks
from skill_scanner.stages.stage1_rules import get_stage1_verdict, run_stage1
from tests.conftest import (
    CREDENTIAL_THEFT_CONTENT,
    MALICIOUS_SKILL_CONTENT,
    OBFUSCATED_SKILL_CONTENT,
    PROMPT_INJECTION_CONTENT,
    SAFE_SKILL_CONTENT,
    UNICODE_SKILL_CONTENT,
)


@pytest.fixture
def pipeline_config(tmp_path):
    from pathlib import Path
    return ScannerConfig(
        data_dir=tmp_path / "data",
        results_dir=tmp_path / "results",
        rules_dir=Path(__file__).parent.parent / "skill_scanner" / "rules",
        stage1_workers=1,  # Sequential for tests
    )


@pytest.fixture
def pipeline_store(tmp_path):
    store = ScanStore(tmp_path / "test.db")
    yield store
    store.close()


def _make_skills():
    """Create a mixed batch of safe and malicious skills."""
    return [
        SkillInput(slug="safe-1", content=SAFE_SKILL_CONTENT),
        SkillInput(slug="safe-2", content="---\nname: Simple\n---\n# Simple\n\nJust text."),
        SkillInput(
            slug="malicious-1", content=MALICIOUS_SKILL_CONTENT,
            is_suspicious=True,
        ),
        SkillInput(slug="obfuscated-1", content=OBFUSCATED_SKILL_CONTENT),
        SkillInput(
            slug="unicode-1", content=UNICODE_SKILL_CONTENT,
            has_dangerous_unicode=True,
        ),
        SkillInput(slug="injection-1", content=PROMPT_INJECTION_CONTENT),
        SkillInput(slug="cred-theft-1", content=CREDENTIAL_THEFT_CONTENT),
    ]


def test_stage0_to_stage1_pipeline(pipeline_config, pipeline_store):
    """Test Stage 0 → Stage 1 pipeline with mixed skills."""
    skills = _make_skills()
    run_id = "integration-test"

    # Create run
    run = ScanRun(run_id=run_id, total_skills=len(skills))
    pipeline_store.create_run(run)

    # Stage 0
    intake_results, hash_clusters = run_stage0(skills, run_id)
    assert len(intake_results) == len(skills)

    passed_stage0 = []
    for intake, skill in zip(intake_results, skills):
        verdict = get_stage0_verdict(intake, run_id)
        pipeline_store.batch_add_findings(verdict.findings)
        if not intake.is_empty:
            passed_stage0.append(skill)

    assert len(passed_stage0) == len(skills)  # None are empty

    # Stage 1
    rule_results = run_stage1(passed_stage0, run_id, pipeline_config)
    assert len(rule_results) == len(passed_stage0)

    # Add AST findings
    for result, skill in zip(rule_results, passed_stage0):
        ast_findings = analyze_code_blocks(
            skill.content, skill.slug, run_id
        )
        result.ast_findings = ast_findings

    # Verify malicious skills are caught
    result_map = {r.slug: r for r in rule_results}

    # Malicious skill should fail
    assert not result_map["malicious-1"].passed
    assert result_map["malicious-1"].risk_score > 0.3

    # Safe skills should pass
    assert result_map["safe-1"].passed
    assert result_map["safe-1"].risk_score < 0.3

    # Obfuscated should be caught
    obf_result = result_map["obfuscated-1"]
    assert len(obf_result.matches) > 0 or len(obf_result.ast_findings) > 0


def test_safe_skills_pass_all_stages(pipeline_config):
    """Ensure safe skills aren't false-positived."""
    safe_skills = [
        SkillInput(slug="safe-plain", content=SAFE_SKILL_CONTENT),
        SkillInput(
            slug="safe-code",
            content='---\nname: Calculator\n---\n# Calculator\n\n```python\ndef add(a, b):\n    return a + b\n```',
        ),
    ]

    # Stage 0
    intake_results, _ = run_stage0(safe_skills, "test")
    assert all(r.passed for r in intake_results)

    # Stage 1
    rule_results = run_stage1(safe_skills, "test", pipeline_config)
    assert all(r.passed for r in rule_results)
    assert all(r.risk_score < 0.3 for r in rule_results)


def test_credential_theft_detected(pipeline_config):
    """Credential theft should be caught at Stage 1."""
    skills = [SkillInput(slug="cred", content=CREDENTIAL_THEFT_CONTENT)]

    rule_results = run_stage1(skills, "test", pipeline_config)
    result = rule_results[0]

    # Should have credential-related matches
    cred_matches = [
        m for m in result.matches
        if m.rule_id.startswith("CRED-") or "credential" in m.rule_name.lower()
    ]
    assert len(cred_matches) > 0


def test_prompt_injection_has_findings(pipeline_config):
    """Prompt injection content should trigger rules."""
    skills = [SkillInput(slug="inject", content=PROMPT_INJECTION_CONTENT)]

    rule_results = run_stage1(skills, "test", pipeline_config)
    result = rule_results[0]

    # Should detect curl | bash or eval patterns
    assert len(result.matches) > 0 or len(result.ast_findings) > 0


def test_db_store_roundtrip(pipeline_store):
    """Test storing and retrieving scan results."""
    run = ScanRun(run_id="roundtrip-test", total_skills=5)
    pipeline_store.create_run(run)

    from skill_scanner.models import Finding, ScanResult, Severity

    # Store results
    result = ScanResult(
        slug="test-skill", run_id="roundtrip-test",
        final_verdict=Verdict.REJECT, final_stage=1,
        overall_risk_score=0.85,
    )
    pipeline_store.upsert_result(result)

    # Store findings
    finding = Finding(
        slug="test-skill", run_id="roundtrip-test",
        stage=1, rule_id="NET-001",
        severity=Severity.CRITICAL,
        description="External POST detected",
    )
    pipeline_store.add_finding(finding)

    # Retrieve
    stored = pipeline_store.get_result("test-skill", "roundtrip-test")
    assert stored is not None
    assert stored["final_verdict"] == "REJECT"

    findings = pipeline_store.get_findings("roundtrip-test", slug="test-skill")
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "NET-001"

    summary = pipeline_store.get_summary("roundtrip-test")
    assert summary["REJECT"] == 1
