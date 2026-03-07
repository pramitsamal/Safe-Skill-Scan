"""Data models for the scanner pipeline."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, Enum):
    PASS = "PASS"
    REJECT = "REJECT"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    PENDING = "PENDING"
    ESCALATE = "ESCALATE"


class Finding(BaseModel):
    """A single security finding from any stage."""

    slug: str
    run_id: str
    stage: int
    rule_id: str = ""
    severity: Severity = Severity.INFO
    category: str = ""
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class StageVerdict(BaseModel):
    """Result from a single stage for a single skill."""

    slug: str
    stage: int
    verdict: Verdict = Verdict.PENDING
    risk_score: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Final scan result for a skill across all stages."""

    slug: str
    run_id: str
    final_verdict: Verdict = Verdict.PENDING
    final_stage: int = 0
    overall_risk_score: float = 0.0
    stage_verdicts: dict[int, StageVerdict] = Field(default_factory=dict)
    started_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""


class ScanRun(BaseModel):
    """A single scan run execution."""

    run_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    started_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""
    config_json: str = "{}"
    total_skills: int = 0
    skills_passed: int = 0
    skills_rejected: int = 0
    skills_review: int = 0


class SkillInput(BaseModel):
    """Normalized input skill for scanning."""

    slug: str
    content: str
    content_sha256: str = ""
    is_suspicious: bool = False
    has_dangerous_unicode: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class LLMVerdict(BaseModel):
    """A single LLM model's verdict on a skill."""

    slug: str
    run_id: str
    model_name: str
    question_id: str
    verdict: str
    risk_score: float = 0.0
    reasoning: str = ""
    tokens_used: int = 0
    cost_usd: float = 0.0


class IntakeResult(BaseModel):
    """Stage 0 output for a single skill."""

    slug: str
    content_sha256: str
    has_dangerous_unicode: bool = False
    has_frontmatter: bool = False
    frontmatter: dict[str, Any] = Field(default_factory=dict)
    is_duplicate: bool = False
    duplicate_of: str = ""
    is_empty: bool = False
    is_oversized: bool = False
    findings: list[Finding] = Field(default_factory=list)
    passed: bool = True


class RuleMatch(BaseModel):
    """A single rule match from Stage 1."""

    rule_id: str
    rule_name: str
    severity: Severity
    matched_text: str = ""
    line_number: int = 0
    context: str = ""


class RuleEngineResult(BaseModel):
    """Stage 1 output for a single skill."""

    slug: str
    matches: list[RuleMatch] = Field(default_factory=list)
    ast_findings: list[Finding] = Field(default_factory=list)
    ioc_hits: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    passed: bool = True


class SemanticResult(BaseModel):
    """Stage 2 output for a single skill."""

    slug: str
    anomaly_score: float = 0.0
    structural_entropy: float = 0.0
    semantic_coherence: float = 0.0
    url_density: float = 0.0
    description_consistency: float = 0.0
    drift_findings: list[Finding] = Field(default_factory=list)
    verdict: Verdict = Verdict.PENDING


class AuditResult(BaseModel):
    """Stage 3 output for a single skill."""

    slug: str
    verdicts: list[LLMVerdict] = Field(default_factory=list)
    final_verdict: Verdict = Verdict.PENDING
    consensus_score: float = 0.0
    total_cost_usd: float = 0.0
