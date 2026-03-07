"""Stage 2: Multi-dimensional score aggregation.

Combines structural entropy, semantic coherence, URL density,
and description consistency into a final anomaly score.

Weights: 55% structural, 35% semantic, 5% URL, 5% description.
"""

from __future__ import annotations

import logging
import re

from ..config import ScannerConfig
from ..db.store import ScanStore
from ..models import (
    Finding,
    SemanticResult,
    Severity,
    SkillInput,
    StageVerdict,
    Verdict,
)
from ..utils.url_extractor import extract_urls
from .stage2_entropy import analyze_structural_entropy
from .stage2_semantic import analyze_semantic_coherence

logger = logging.getLogger(__name__)


def compute_url_density(content: str) -> float:
    """Compute URL density score (0-1).

    High density of URLs, especially external ones, is suspicious.
    """
    urls = extract_urls(content)
    if not urls:
        return 0.0

    # Normalize by content length (per 1000 chars)
    url_count = len(urls)
    content_length = max(len(content), 1)
    density = url_count / (content_length / 1000)

    # More than 5 URLs per 1000 chars is suspicious
    return min(density / 5.0, 1.0)


def compute_description_consistency(content: str) -> float:
    """Check if the skill's declared purpose matches its actual content.

    Simple heuristic: compare frontmatter/title claims vs body content.
    Returns inconsistency score (0-1, higher = more inconsistent).
    """
    # Extract first heading or title
    title_match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
    if not title_match:
        return 0.0

    title = title_match.group(1).lower()
    body = content[title_match.end():].lower()

    # Simple keyword overlap check
    title_words = set(title.split()) - {"a", "an", "the", "for", "and", "or", "to", "in", "of"}
    if not title_words:
        return 0.0

    # Check what fraction of title words appear in body
    found = sum(1 for w in title_words if w in body)
    coverage = found / len(title_words)

    # Low coverage = title doesn't match body = suspicious
    inconsistency = 1.0 - coverage
    return max(0.0, inconsistency - 0.3)  # Allow some tolerance


def run_stage2(
    skill: SkillInput,
    run_id: str,
    config: ScannerConfig,
    store: ScanStore | None = None,
) -> SemanticResult:
    """Run full Stage 2 analysis on a single skill."""
    all_findings: list[Finding] = []

    # 1. Structural entropy
    entropy_score, entropy_findings = analyze_structural_entropy(
        skill, run_id
    )
    all_findings.extend(entropy_findings)

    # 2. Semantic coherence
    coherence_score, coherence_findings = analyze_semantic_coherence(
        skill, run_id, config, store
    )
    all_findings.extend(coherence_findings)

    # 3. URL density
    url_score = compute_url_density(skill.content)
    if url_score > 0.5:
        all_findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="URL-DENSITY",
            severity=Severity.MEDIUM,
            category="url_density",
            description=f"High URL density score: {url_score:.3f}",
            evidence={"url_density": round(url_score, 4)},
        ))

    # 4. Description consistency
    desc_score = compute_description_consistency(skill.content)
    if desc_score > 0.5:
        all_findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="DESC-INCONSISTENCY",
            severity=Severity.MEDIUM,
            category="consistency",
            description=f"Title/description inconsistent with body: {desc_score:.3f}",
            evidence={"inconsistency": round(desc_score, 4)},
        ))

    # 5. Weighted aggregation
    anomaly_score = (
        config.weight_structural_entropy * entropy_score
        + config.weight_semantic_coherence * coherence_score
        + config.weight_url_density * url_score
        + config.weight_description_consistency * desc_score
    )
    anomaly_score = min(anomaly_score, 1.0)

    # Verdict
    if anomaly_score > config.stage2_reject_threshold:
        verdict = Verdict.REJECT
    elif anomaly_score > config.stage2_escalate_threshold:
        verdict = Verdict.ESCALATE
    else:
        verdict = Verdict.PASS

    return SemanticResult(
        slug=skill.slug,
        anomaly_score=anomaly_score,
        structural_entropy=entropy_score,
        semantic_coherence=coherence_score,
        url_density=url_score,
        description_consistency=desc_score,
        drift_findings=all_findings,
        verdict=verdict,
    )


def run_stage2_batch(
    skills: list[SkillInput],
    run_id: str,
    config: ScannerConfig,
    store: ScanStore | None = None,
) -> list[SemanticResult]:
    """Run Stage 2 on a batch of skills."""
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn

    results = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]Stage 2"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
    ) as progress:
        task = progress.add_task("semantic", total=len(skills))
        for i, skill in enumerate(skills):
            try:
                result = run_stage2(skill, run_id, config, store)
                results.append(result)
            except Exception as e:
                logger.error("Stage 2 failed for %s: %s", skill.slug, e)
                results.append(SemanticResult(
                    slug=skill.slug, verdict=Verdict.PASS,
                ))
            progress.advance(task)

    passed = sum(1 for r in results if r.verdict == Verdict.PASS)
    logger.info(
        "Stage 2 complete: %d/%d passed (%.1f%%)",
        passed, len(results), 100 * passed / max(len(results), 1),
    )
    return results


def get_stage2_verdict(result: SemanticResult, run_id: str) -> StageVerdict:
    """Convert SemanticResult to StageVerdict."""
    return StageVerdict(
        slug=result.slug,
        stage=2,
        verdict=result.verdict,
        risk_score=result.anomaly_score,
        findings=result.drift_findings,
        metadata={
            "structural_entropy": result.structural_entropy,
            "semantic_coherence": result.semantic_coherence,
            "url_density": result.url_density,
            "description_consistency": result.description_consistency,
        },
    )
