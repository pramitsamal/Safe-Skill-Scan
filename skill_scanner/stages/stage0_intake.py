"""Stage 0: Intake & Normalization.

Hash dedup, Unicode detection, format validation, YAML frontmatter parsing.
Pure Python string operations — no code execution.

Expected: ~45 seconds for 14,712 skills, ~98% pass rate.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from ..models import Finding, IntakeResult, Severity, SkillInput, StageVerdict, Verdict
from ..utils.markdown_parser import compute_sha256, parse_frontmatter

# Import from clawhub_scraper if available, otherwise inline
try:
    from clawhub_scraper.sanitizer import (
        DANGEROUS_UNICODE,
        _detect_dangerous_unicode,
    )
except ImportError:
    # Inline fallback
    DANGEROUS_UNICODE = {
        "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
        "\u200e", "\u200f",
        "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
        "\u2066", "\u2067", "\u2068", "\u2069",
    }

    def _detect_dangerous_unicode(content: str, slug: str) -> bool:
        for ch in content:
            if ch in DANGEROUS_UNICODE:
                return True
            if 0xE0001 <= ord(ch) <= 0xE007F:
                return True
            if 0xE0100 <= ord(ch) <= 0xE01EF:
                return True
        return False


logger = logging.getLogger(__name__)


def run_stage0(
    skills: list[SkillInput],
    run_id: str,
) -> tuple[list[IntakeResult], dict[str, str]]:
    """Run Stage 0 on all skills.

    Returns:
        (intake_results, hash_clusters) where hash_clusters maps
        duplicate slugs to their canonical (first-seen) slug.
    """
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn

    results: list[IntakeResult] = []
    hash_map: dict[str, str] = {}  # sha256 -> first slug
    hash_clusters: dict[str, str] = {}  # dup slug -> canonical slug

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]Stage 0"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
    ) as progress:
        task = progress.add_task("intake", total=len(skills))
        for skill in skills:
            result = _process_single(skill, run_id, hash_map, hash_clusters)
            results.append(result)
            progress.advance(task)

    passed = sum(1 for r in results if r.passed)
    logger.info(
        "Stage 0 complete: %d/%d passed (%.1f%%), %d duplicates",
        passed, len(results), 100 * passed / max(len(results), 1),
        len(hash_clusters),
    )
    return results, hash_clusters


def _process_single(
    skill: SkillInput,
    run_id: str,
    hash_map: dict[str, str],
    hash_clusters: dict[str, str],
) -> IntakeResult:
    """Process a single skill through Stage 0."""
    findings: list[Finding] = []
    passed = True

    content = skill.content
    slug = skill.slug

    # --- Empty content check ---
    if not content or not content.strip():
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=0,
            rule_id="INTAKE-EMPTY",
            severity=Severity.LOW,
            category="format",
            description="Empty or whitespace-only content",
        ))
        return IntakeResult(
            slug=slug, content_sha256="", is_empty=True,
            findings=findings, passed=False,
        )

    # --- Content hash ---
    content_hash = skill.content_sha256 or compute_sha256(content)

    # --- Oversized check ---
    content_bytes = len(content.encode("utf-8"))
    is_oversized = content_bytes > 500 * 1024
    if is_oversized:
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=0,
            rule_id="INTAKE-OVERSIZE",
            severity=Severity.MEDIUM,
            category="format",
            description=f"Content exceeds 500KB ({content_bytes} bytes)",
            evidence={"size_bytes": content_bytes},
        ))

    # --- Duplicate detection ---
    is_duplicate = False
    duplicate_of = ""
    if content_hash in hash_map:
        is_duplicate = True
        duplicate_of = hash_map[content_hash]
        hash_clusters[slug] = duplicate_of
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=0,
            rule_id="INTAKE-DUPLICATE",
            severity=Severity.INFO,
            category="dedup",
            description=f"Duplicate content (same hash as '{duplicate_of}')",
            evidence={"duplicate_of": duplicate_of, "sha256": content_hash},
        ))
    else:
        hash_map[content_hash] = slug

    # --- Dangerous Unicode ---
    has_dangerous = skill.has_dangerous_unicode or _detect_dangerous_unicode(
        content, slug
    )
    if has_dangerous:
        # Collect specific dangerous chars and positions for audit trail
        dangerous_found = []
        for i, ch in enumerate(content):
            cp = ord(ch)
            if ch in DANGEROUS_UNICODE or (0xE0001 <= cp <= 0xE007F) or (0xE0100 <= cp <= 0xE01EF):
                dangerous_found.append({"pos": i, "codepoint": f"U+{cp:04X}", "context": content[max(0,i-20):i+20]})
                if len(dangerous_found) >= 10:
                    break
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=0,
            rule_id="INTAKE-UNICODE",
            severity=Severity.HIGH,
            category="unicode",
            description=f"Dangerous Unicode characters detected: {len(dangerous_found)} instance(s)",
            evidence={"chars": dangerous_found},
        ))

    # --- YAML Frontmatter ---
    frontmatter, _body = parse_frontmatter(content)
    has_frontmatter = bool(frontmatter)
    if not has_frontmatter:
        findings.append(Finding(
            slug=slug, run_id=run_id, stage=0,
            rule_id="INTAKE-NO-FRONTMATTER",
            severity=Severity.INFO,
            category="format",
            description="No YAML frontmatter found",
        ))

    # Dangerous unicode or oversized -> fail intake
    if has_dangerous or is_oversized:
        passed = False

    return IntakeResult(
        slug=slug,
        content_sha256=content_hash,
        has_dangerous_unicode=has_dangerous,
        has_frontmatter=has_frontmatter,
        frontmatter=frontmatter,
        is_duplicate=is_duplicate,
        duplicate_of=duplicate_of,
        is_empty=False,
        is_oversized=is_oversized,
        findings=findings,
        passed=passed,
    )


def get_stage0_verdict(result: IntakeResult, run_id: str) -> StageVerdict:
    """Convert IntakeResult to StageVerdict."""
    if result.is_empty:
        return StageVerdict(
            slug=result.slug, stage=0,
            verdict=Verdict.REJECT,
            risk_score=0.0,
            findings=result.findings,
            metadata={"reason": "empty_content"},
        )

    # Dangerous unicode or oversized -> REJECT at Stage 0
    if result.has_dangerous_unicode or result.is_oversized:
        risk = 0.5 if result.is_oversized else 0.0
        if result.has_dangerous_unicode:
            risk += 0.5
        return StageVerdict(
            slug=result.slug, stage=0,
            verdict=Verdict.REJECT,
            risk_score=risk,
            findings=result.findings,
            metadata={
                "reason": "dangerous_unicode" if result.has_dangerous_unicode else "oversized",
            },
        )

    # Duplicates pass but are flagged for result-copying
    return StageVerdict(
        slug=result.slug, stage=0,
        verdict=Verdict.PASS,
        risk_score=0.0,
        findings=result.findings,
        metadata={
            "content_sha256": result.content_sha256,
            "is_duplicate": result.is_duplicate,
            "duplicate_of": result.duplicate_of,
            "has_frontmatter": result.has_frontmatter,
        },
    )
