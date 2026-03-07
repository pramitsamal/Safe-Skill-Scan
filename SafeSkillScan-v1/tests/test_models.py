"""Tests for data models."""

import pytest

from skill_scanner.models import (
    AuditResult,
    Finding,
    IntakeResult,
    LLMVerdict,
    RuleEngineResult,
    RuleMatch,
    ScanResult,
    ScanRun,
    SemanticResult,
    Severity,
    SkillInput,
    StageVerdict,
    Verdict,
)


def test_finding_creation():
    f = Finding(
        slug="test-skill",
        run_id="abc123",
        stage=0,
        rule_id="TEST-001",
        severity=Severity.HIGH,
        description="Test finding",
    )
    assert f.slug == "test-skill"
    assert f.severity == Severity.HIGH
    assert f.stage == 0
    assert f.created_at  # auto-generated


def test_scan_run_auto_id():
    run = ScanRun()
    assert len(run.run_id) == 12
    assert run.started_at


def test_skill_input():
    s = SkillInput(slug="test", content="# Hello\n\nWorld")
    assert s.slug == "test"
    assert not s.is_suspicious
    assert not s.has_dangerous_unicode


def test_verdict_enum():
    assert Verdict.PASS.value == "PASS"
    assert Verdict.REJECT.value == "REJECT"
    assert Verdict("HUMAN_REVIEW") == Verdict.HUMAN_REVIEW


def test_severity_ordering():
    assert Severity.CRITICAL.value == "CRITICAL"
    assert Severity.INFO.value == "INFO"


def test_stage_verdict():
    sv = StageVerdict(slug="test", stage=1)
    assert sv.verdict == Verdict.PENDING
    assert sv.risk_score == 0.0
    assert sv.findings == []


def test_scan_result():
    sr = ScanResult(slug="test", run_id="abc")
    assert sr.final_verdict == Verdict.PENDING
    assert sr.final_stage == 0


def test_intake_result():
    ir = IntakeResult(slug="test", content_sha256="abc123")
    assert ir.passed is True
    assert not ir.is_duplicate
    assert not ir.is_empty


def test_rule_match():
    rm = RuleMatch(
        rule_id="NET-001",
        rule_name="External POST",
        severity=Severity.CRITICAL,
        matched_text="curl -X POST",
    )
    assert rm.rule_id == "NET-001"


def test_semantic_result():
    sr = SemanticResult(slug="test")
    assert sr.anomaly_score == 0.0
    assert sr.verdict == Verdict.PENDING


def test_llm_verdict():
    lv = LLMVerdict(
        slug="test", run_id="abc",
        model_name="claude", question_id="Q1",
        verdict="SAFE",
    )
    assert lv.risk_score == 0.0


def test_audit_result():
    ar = AuditResult(slug="test")
    assert ar.final_verdict == Verdict.PENDING
    assert ar.total_cost_usd == 0.0
