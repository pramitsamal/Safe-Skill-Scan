"""Tests for Stage 0: Intake & Normalization."""

import pytest

from skill_scanner.models import SkillInput, Verdict
from skill_scanner.stages.stage0_intake import get_stage0_verdict, run_stage0
from tests.conftest import (
    EMPTY_CONTENT,
    MALICIOUS_SKILL_CONTENT,
    OVERSIZED_CONTENT,
    SAFE_SKILL_CONTENT,
    UNICODE_SKILL_CONTENT,
)


def test_safe_skill_passes():
    skills = [SkillInput(slug="safe-skill", content=SAFE_SKILL_CONTENT)]
    results, clusters = run_stage0(skills, "test-run")
    assert len(results) == 1
    assert results[0].passed is True
    assert results[0].has_frontmatter is True
    assert results[0].content_sha256


def test_empty_skill_rejected():
    skills = [SkillInput(slug="empty", content=EMPTY_CONTENT)]
    results, _ = run_stage0(skills, "test-run")
    assert results[0].is_empty is True
    assert results[0].passed is False
    verdict = get_stage0_verdict(results[0], "test-run")
    assert verdict.verdict == Verdict.REJECT


def test_unicode_detection():
    skills = [SkillInput(slug="unicode", content=UNICODE_SKILL_CONTENT)]
    results, _ = run_stage0(skills, "test-run")
    assert results[0].has_dangerous_unicode is True
    findings = [f for f in results[0].findings if f.rule_id == "INTAKE-UNICODE"]
    assert len(findings) == 1


def test_dedup_detection():
    skills = [
        SkillInput(slug="original", content="# Same Content\n\nHello"),
        SkillInput(slug="duplicate", content="# Same Content\n\nHello"),
    ]
    results, clusters = run_stage0(skills, "test-run")
    assert results[1].is_duplicate is True
    assert results[1].duplicate_of == "original"
    assert "duplicate" in clusters
    assert clusters["duplicate"] == "original"


def test_oversized_detection():
    skills = [SkillInput(slug="big", content=OVERSIZED_CONTENT)]
    results, _ = run_stage0(skills, "test-run")
    assert results[0].is_oversized is True
    findings = [f for f in results[0].findings if f.rule_id == "INTAKE-OVERSIZE"]
    assert len(findings) == 1


def test_no_frontmatter_flagged():
    content = "# No Frontmatter\n\nJust plain markdown."
    skills = [SkillInput(slug="no-fm", content=content)]
    results, _ = run_stage0(skills, "test-run")
    assert results[0].has_frontmatter is False
    findings = [f for f in results[0].findings if f.rule_id == "INTAKE-NO-FRONTMATTER"]
    assert len(findings) == 1


def test_multiple_skills_batch():
    skills = [
        SkillInput(slug=f"skill-{i}", content=f"---\nname: Skill {i}\n---\n# Skill {i}\n\nContent {i}")
        for i in range(10)
    ]
    results, clusters = run_stage0(skills, "test-run")
    assert len(results) == 10
    assert all(r.passed for r in results)
    assert len(clusters) == 0  # All unique


def test_whitespace_only_is_empty():
    skills = [SkillInput(slug="ws", content="   \n\n  \t  \n")]
    results, _ = run_stage0(skills, "test-run")
    assert results[0].is_empty is True


def test_stage0_verdict_risk_score():
    skills = [SkillInput(slug="unicode", content=UNICODE_SKILL_CONTENT)]
    results, _ = run_stage0(skills, "test-run")
    verdict = get_stage0_verdict(results[0], "test-run")
    assert verdict.risk_score > 0.0  # Unicode adds risk
    assert verdict.verdict == Verdict.PASS  # Still passes
