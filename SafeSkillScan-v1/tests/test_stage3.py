"""Tests for Stage 3: LLM Audit + Voting (with mocked APIs)."""

import pytest

from skill_scanner.config import ScannerConfig
from skill_scanner.models import LLMVerdict, SkillInput, Verdict
from skill_scanner.stages.stage3_llm import _parse_llm_response
from skill_scanner.stages.stage3_voting import compute_voting_result


@pytest.fixture
def config():
    return ScannerConfig()


# --- Response parsing ---

def test_parse_json_response():
    text = '{"verdict": "SAFE", "risk_score": 0.1, "reasoning": "Looks fine"}'
    result = _parse_llm_response(text)
    assert result["verdict"] == "SAFE"
    assert result["risk_score"] == 0.1


def test_parse_json_in_code_block():
    text = '```json\n{"verdict": "MALICIOUS", "risk_score": 0.9, "reasoning": "Bad"}\n```'
    result = _parse_llm_response(text)
    assert result["verdict"] == "MALICIOUS"


def test_parse_json_embedded_in_text():
    text = 'Here is my analysis: {"verdict": "SUSPICIOUS", "risk_score": 0.5, "reasoning": "Unclear"} That is all.'
    result = _parse_llm_response(text)
    assert result["verdict"] == "SUSPICIOUS"


def test_parse_unparseable():
    text = "This is not JSON at all, just random text about the analysis."
    result = _parse_llm_response(text)
    assert result["verdict"] == "SUSPICIOUS"  # Default
    assert result["risk_score"] == 0.5


# --- Voting logic ---

def _make_verdict(model: str, score: float, slug: str = "test") -> LLMVerdict:
    return LLMVerdict(
        slug=slug, run_id="run1",
        model_name=model, question_id="Q1",
        verdict="SUSPICIOUS" if score > 0.4 else "SAFE",
        risk_score=score,
    )


def test_all_pass(config):
    verdicts = [
        _make_verdict("claude", 0.1),
        _make_verdict("gpt", 0.2),
        _make_verdict("gemini", 0.15),
    ]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.PASS
    assert score < 0.4


def test_unanimous_reject(config):
    verdicts = [
        _make_verdict("claude", 0.8),
        _make_verdict("gpt", 0.75),
        _make_verdict("gemini", 0.7),
    ]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.REJECT


def test_any_model_very_high_triggers_review(config):
    verdicts = [
        _make_verdict("claude", 0.95),  # > 0.90
        _make_verdict("gpt", 0.3),
        _make_verdict("gemini", 0.2),
    ]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.HUMAN_REVIEW


def test_two_thirds_reject(config):
    verdicts = [
        _make_verdict("claude", 0.7),  # > 0.60
        _make_verdict("gpt", 0.65),    # > 0.60
        _make_verdict("gemini", 0.3),
    ]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.REJECT


def test_one_third_medium_risk(config):
    verdicts = [
        _make_verdict("claude", 0.45),  # > 0.40
        _make_verdict("gpt", 0.2),
        _make_verdict("gemini", 0.15),
    ]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.HUMAN_REVIEW


def test_empty_verdicts(config):
    result, score = compute_voting_result([], config)
    assert result == Verdict.PASS
    assert score == 0.0


def test_single_model(config):
    verdicts = [_make_verdict("claude", 0.7)]
    result, score = compute_voting_result(verdicts, config)
    assert result == Verdict.REJECT  # Single model > 0.60 = reject
