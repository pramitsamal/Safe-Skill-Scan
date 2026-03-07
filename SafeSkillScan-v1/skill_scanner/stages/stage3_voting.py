"""Stage 3: Three-model cross-validation voting.

Aggregates verdicts from Claude, GPT, and Gemini into a final decision.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from ..config import ScannerConfig
from ..models import (
    AuditResult,
    Finding,
    LLMVerdict,
    Severity,
    SkillInput,
    StageVerdict,
    Verdict,
)

logger = logging.getLogger(__name__)


def compute_voting_result(
    verdicts: list[LLMVerdict],
    config: ScannerConfig,
) -> tuple[Verdict | None, float]:
    """Apply voting logic to LLM verdicts.

    Voting rules (order matters):
    1. Any MALICIOUS verdict → REJECT
    2. ≥2 models avg > 0.60 (or 1/1 model > 0.60) → REJECT
    3. Any model avg > 0.40 → HUMAN_REVIEW
    4. All ≤ 0.40 → PASS
    """
    if not verdicts:
        return Verdict.PASS, 0.0

    # Exclude FILTERED and ERROR verdicts (no valid signal)
    active_verdicts = [v for v in verdicts if v.verdict not in ("FILTERED", "ERROR")]
    if not active_verdicts:
        # No valid signal at all → don't change verdict, caller should skip
        return None, 0.0

    # Group by model
    model_scores: dict[str, list[float]] = defaultdict(list)
    for v in active_verdicts:
        model_scores[v.model_name].append(v.risk_score)

    # Per-model average risk
    model_avg: dict[str, float] = {}
    for model, scores in model_scores.items():
        model_avg[model] = sum(scores) / len(scores)

    # Overall consensus score
    all_scores = [s for scores in model_scores.values() for s in scores]
    consensus_score = sum(all_scores) / max(len(all_scores), 1)

    num_models = len(model_avg)

    # Rule 1: Any MALICIOUS verdict → REJECT
    if any(v.verdict == "MALICIOUS" for v in active_verdicts):
        return Verdict.REJECT, consensus_score

    # Rule 2: ≥2 models avg > 0.60 → REJECT (or 1/1 model > 0.60)
    high_risk_count = sum(
        1 for avg in model_avg.values()
        if avg > config.stage3_reject_threshold
    )
    if high_risk_count >= 2 or (num_models == 1 and high_risk_count == 1):
        return Verdict.REJECT, consensus_score

    # Rule 3: Any model avg > 0.40 → HUMAN_REVIEW
    if any(avg > config.stage3_clarification_threshold for avg in model_avg.values()):
        return Verdict.HUMAN_REVIEW, consensus_score

    # Rule 4: All ≤ 0.40 → PASS
    return Verdict.PASS, consensus_score


def aggregate_audit(
    skill: SkillInput,
    verdicts: list[LLMVerdict],
    run_id: str,
    config: ScannerConfig,
) -> AuditResult:
    """Aggregate all LLM verdicts into a final audit result."""
    final_verdict, consensus_score = compute_voting_result(verdicts, config)
    total_cost = sum(v.cost_usd for v in verdicts)

    return AuditResult(
        slug=skill.slug,
        verdicts=verdicts,
        final_verdict=final_verdict,
        consensus_score=consensus_score,
        total_cost_usd=total_cost,
    )


def get_stage3_verdict(
    result: AuditResult, run_id: str
) -> StageVerdict:
    """Convert AuditResult to StageVerdict."""
    findings: list[Finding] = []

    # Create finding for each model's verdict
    model_results: dict[str, list[LLMVerdict]] = defaultdict(list)
    for v in result.verdicts:
        model_results[v.model_name].append(v)

    for model_name, mverdicts in model_results.items():
        avg_risk = sum(v.risk_score for v in mverdicts) / max(len(mverdicts), 1)
        severity = Severity.INFO
        if avg_risk > 0.8:
            severity = Severity.CRITICAL
        elif avg_risk > 0.6:
            severity = Severity.HIGH
        elif avg_risk > 0.4:
            severity = Severity.MEDIUM

        findings.append(Finding(
            slug=result.slug, run_id=run_id, stage=3,
            rule_id=f"LLM-{model_name.upper()[:10]}",
            severity=severity,
            category="llm_audit",
            description=(
                f"Model {model_name}: avg_risk={avg_risk:.3f}, "
                f"verdicts={[v.verdict for v in mverdicts]}"
            ),
            evidence={
                "model": model_name,
                "avg_risk": round(avg_risk, 4),
                "question_scores": {
                    v.question_id: v.risk_score for v in mverdicts
                },
            },
        ))

    return StageVerdict(
        slug=result.slug, stage=3,
        verdict=result.final_verdict,
        risk_score=result.consensus_score,
        findings=findings,
        metadata={
            "consensus_score": result.consensus_score,
            "total_cost_usd": result.total_cost_usd,
            "models_used": list(model_results.keys()),
        },
    )
