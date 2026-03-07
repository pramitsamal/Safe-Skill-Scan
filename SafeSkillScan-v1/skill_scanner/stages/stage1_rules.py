"""Stage 1: Deterministic Rule Engine.

YAML-based rules with AND/OR/NOT condition combinators.
Regex matching + IoC domain checking.

Expected: ~30 minutes (8 workers), ~72% pass rate.
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import yaml

from ..config import ScannerConfig
from ..models import (
    Finding,
    RuleEngineResult,
    RuleMatch,
    Severity,
    SkillInput,
    StageVerdict,
    Verdict,
)
from ..utils.markdown_parser import extract_code_blocks
from ..utils.url_extractor import extract_domains, extract_urls

logger = logging.getLogger(__name__)


# --- Rule loading ---


def load_rules(rules_dir: str | Path) -> list[dict[str, Any]]:
    """Load all YAML rule files from the rules directory."""
    rules_dir = Path(rules_dir)
    all_rules: list[dict[str, Any]] = []
    for yaml_file in sorted(rules_dir.glob("*.yaml")):
        if yaml_file.name == "ioc_domains.yaml":
            continue  # Loaded separately
        with open(yaml_file) as f:
            data = yaml.safe_load(f)
        if data and "rules" in data:
            all_rules.extend(data["rules"])
    logger.info("Loaded %d rules from %s", len(all_rules), rules_dir)
    return all_rules


def load_ioc_domains(rules_dir: str | Path) -> dict[str, list[str]]:
    """Load IoC domain lists from ioc_domains.yaml."""
    ioc_path = Path(rules_dir) / "ioc_domains.yaml"
    if not ioc_path.exists():
        return {}
    with open(ioc_path) as f:
        data = yaml.safe_load(f)
    return data or {}


# --- Condition evaluator ---


def _get_text_target(
    skill_content: str, target: str, code_blocks: list[tuple[str, str]]
) -> str:
    """Get the text to match against based on target type."""
    if target == "code_blocks":
        return "\n".join(code for _lang, code in code_blocks)
    return skill_content  # "all_text" default


def _find_all_match_positions(
    condition: dict[str, Any],
    skill_content: str,
    code_blocks: list[tuple[str, str]],
) -> list[tuple[int, str]]:
    """Find all match positions for a regex condition.

    Returns list of (start_position, matched_text).
    """
    cond_type = condition.get("type", "")
    if cond_type != "regex":
        # Non-regex: fall back to single boolean check
        matched, text = evaluate_condition(condition, skill_content, code_blocks)
        return [(0, text)] if matched else []

    target = condition.get("target", "all_text")
    text = _get_text_target(skill_content, target, code_blocks)
    pattern = condition["pattern"]
    try:
        return [
            (m.start(), m.group(0)[:200])
            for m in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
        ][:100]  # Cap to prevent explosion
    except re.error:
        return []


def _evaluate_proximity_and(
    condition: dict[str, Any],
    skill_content: str,
    code_blocks: list[tuple[str, str]],
    proximity: int,
) -> tuple[bool, str]:
    """Evaluate AND with proximity: all positive matches must be within
    `proximity` chars. NOT conditions checked within the same window."""
    from itertools import product as iproduct

    items = condition.get("items", [])
    positive_items = [i for i in items if i.get("type") != "NOT"]
    not_items = [i for i in items if i.get("type") == "NOT"]

    # Find all match positions for each positive item
    positive_match_lists: list[list[tuple[int, str]]] = []
    for item in positive_items:
        matches = _find_all_match_positions(item, skill_content, code_blocks)
        if not matches:
            return False, ""  # Required item has no matches
        positive_match_lists.append(matches)

    # Collect NOT match positions
    not_all_positions: list[list[int]] = []
    for item in not_items:
        inner = item.get("item", {})
        positions = _find_all_match_positions(inner, skill_content, code_blocks)
        not_all_positions.append([pos for pos, _ in positions])

    # Check combinations (cap to avoid explosion)
    combo_count = 1
    for ml in positive_match_lists:
        combo_count *= len(ml)
        if combo_count > 50000:
            # Too many combos — fall back to non-proximity AND
            return _evaluate_simple_and(condition, skill_content, code_blocks)

    for combo in iproduct(*positive_match_lists):
        positions = [pos for pos, _ in combo]
        min_pos = min(positions)
        max_pos = max(positions)

        if max_pos - min_pos > proximity:
            continue

        # Check NOT: negated patterns must NOT appear within proximity window
        window_start = min_pos - proximity
        window_end = max_pos + proximity
        not_violated = False
        for npositions in not_all_positions:
            for npos in npositions:
                if window_start <= npos <= window_end:
                    not_violated = True
                    break
            if not_violated:
                break

        if not not_violated:
            combined_text = " | ".join(text for _, text in combo)
            return True, combined_text

    return False, ""


def _evaluate_simple_and(
    condition: dict[str, Any],
    skill_content: str,
    code_blocks: list[tuple[str, str]],
) -> tuple[bool, str]:
    """Original full-text AND evaluation (no proximity)."""
    combined_text = ""
    for item in condition.get("items", []):
        matched, text = evaluate_condition(item, skill_content, code_blocks)
        if not matched:
            return False, ""
        combined_text += text + " | "
    return True, combined_text.rstrip(" | ")


def evaluate_condition(
    condition: dict[str, Any],
    skill_content: str,
    code_blocks: list[tuple[str, str]],
) -> tuple[bool, str]:
    """Evaluate a single condition or condition tree.

    Returns (matched, matched_text).
    """
    cond_type = condition.get("type", "")

    if cond_type == "regex":
        target = condition.get("target", "all_text")
        text = _get_text_target(skill_content, target, code_blocks)
        pattern = condition["pattern"]
        try:
            match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        except re.error:
            logger.warning("Invalid regex pattern: %s", pattern)
            return False, ""
        if match:
            return True, match.group(0)[:200]
        return False, ""

    elif cond_type == "AND":
        proximity = condition.get("proximity")
        if proximity is not None:
            return _evaluate_proximity_and(
                condition, skill_content, code_blocks, proximity
            )
        return _evaluate_simple_and(condition, skill_content, code_blocks)

    elif cond_type == "OR":
        for item in condition.get("items", []):
            matched, text = evaluate_condition(item, skill_content, code_blocks)
            if matched:
                return True, text
        return False, ""

    elif cond_type == "NOT":
        inner = condition.get("item", {})
        matched, text = evaluate_condition(inner, skill_content, code_blocks)
        return not matched, ""

    else:
        logger.warning("Unknown condition type: %s", cond_type)
        return False, ""


# --- Main rule engine ---


def run_rules_on_skill(
    skill: SkillInput,
    rules: list[dict[str, Any]],
    ioc_domains: dict[str, list[str]],
    run_id: str,
    suspicious_boost: float = 0.0,
) -> RuleEngineResult:
    """Apply all rules to a single skill."""
    matches: list[RuleMatch] = []
    findings: list[Finding] = []
    ioc_hits: list[str] = []

    content = skill.content
    code_blocks = extract_code_blocks(content)

    # Apply YAML rules
    for rule in rules:
        conditions = rule.get("conditions", {})
        matched, matched_text = evaluate_condition(conditions, content, code_blocks)
        if matched:
            severity = Severity(rule.get("severity", "MEDIUM"))
            matches.append(RuleMatch(
                rule_id=rule["id"],
                rule_name=rule.get("name", ""),
                severity=severity,
                matched_text=matched_text,
            ))
            findings.append(Finding(
                slug=skill.slug,
                run_id=run_id,
                stage=1,
                rule_id=rule["id"],
                severity=severity,
                category=rule.get("category", ""),
                description=rule.get("description", rule.get("name", "")),
                evidence={"matched_text": matched_text},
            ))
        elif rule.get("full_text_fallback") and conditions.get("proximity"):
            # Proximity didn't match — try full-text fallback
            ft_matched, ft_text = _evaluate_simple_and(conditions, content, code_blocks)
            if ft_matched:
                matches.append(RuleMatch(
                    rule_id=rule["id"] + "-FULLTEXT",
                    rule_name=rule.get("name", "") + " (full-text)",
                    severity=Severity.MEDIUM,
                    matched_text=ft_text,
                ))
                findings.append(Finding(
                    slug=skill.slug,
                    run_id=run_id,
                    stage=1,
                    rule_id=rule["id"] + "-FULLTEXT",
                    severity=Severity.MEDIUM,
                    category=rule.get("category", ""),
                    description=rule.get("description", "") + " (full-text, outside proximity)",
                    evidence={"matched_text": ft_text},
                ))

    # IoC domain check
    skill_domains = set(extract_domains(content))
    urls = extract_urls(content)
    for url_info in urls:
        skill_domains.add(url_info.registered_domain)

    all_ioc = set()
    for _category, domains in ioc_domains.items():
        all_ioc.update(d.lower() for d in domains)

    for domain in skill_domains:
        if domain.lower() in all_ioc:
            ioc_hits.append(domain)
            findings.append(Finding(
                slug=skill.slug,
                run_id=run_id,
                stage=1,
                rule_id="IOC-DOMAIN",
                severity=Severity.HIGH,
                category="ioc",
                description=f"IoC domain detected: {domain}",
                evidence={"domain": domain},
            ))

    # Calculate risk score
    risk_score = 0.0
    severity_weights = {
        Severity.CRITICAL: 0.4,
        Severity.HIGH: 0.25,
        Severity.MEDIUM: 0.15,
        Severity.LOW: 0.05,
        Severity.INFO: 0.0,
    }
    for m in matches:
        risk_score += severity_weights.get(m.severity, 0.1)
    risk_score += len(ioc_hits) * 0.2
    risk_score = min(risk_score, 1.0)

    # Apply suspicious prior boost
    if skill.is_suspicious:
        risk_score = min(risk_score + suspicious_boost, 1.0)

    has_critical_or_high = any(
        m.severity in (Severity.CRITICAL, Severity.HIGH) for m in matches
    )
    passed = risk_score < 0.3 and not has_critical_or_high

    return RuleEngineResult(
        slug=skill.slug,
        matches=matches,
        ast_findings=[],  # Filled by stage1_ast
        ioc_hits=ioc_hits,
        risk_score=risk_score,
        passed=passed,
    )


def _worker_fn(
    skill_data: dict[str, Any],
    rules: list[dict[str, Any]],
    ioc_domains: dict[str, list[str]],
    run_id: str,
    suspicious_boost: float,
) -> dict[str, Any]:
    """Multiprocessing worker function."""
    skill = SkillInput(**skill_data)
    result = run_rules_on_skill(skill, rules, ioc_domains, run_id, suspicious_boost)
    return result.model_dump()


def run_stage1(
    skills: list[SkillInput],
    run_id: str,
    config: ScannerConfig,
) -> list[RuleEngineResult]:
    """Run Stage 1 on all skills using multiprocessing."""
    rules = load_rules(config.rules_dir)
    ioc_domains = load_ioc_domains(config.rules_dir)

    results: list[RuleEngineResult] = []

    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]Stage 1"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
    ) as progress:
        task = progress.add_task("rules", total=len(skills))

        if len(skills) <= 10:
            # Small batch: run sequentially
            for skill in skills:
                result = run_rules_on_skill(
                    skill, rules, ioc_domains, run_id, config.suspicious_prior_boost
                )
                results.append(result)
                progress.advance(task)
        else:
            # Use multiprocessing
            skill_dicts = [s.model_dump() for s in skills]
            with ProcessPoolExecutor(max_workers=config.stage1_workers) as executor:
                futures = {
                    executor.submit(
                        _worker_fn, sd, rules, ioc_domains, run_id,
                        config.suspicious_prior_boost,
                    ): sd["slug"]
                    for sd in skill_dicts
                }
                for future in as_completed(futures):
                    slug = futures[future]
                    try:
                        result_data = future.result()
                        results.append(RuleEngineResult(**result_data))
                    except Exception as e:
                        logger.error("Stage 1 failed for %s: %s", slug, e)
                        results.append(RuleEngineResult(slug=slug, passed=False))
                    progress.advance(task)

    passed = sum(1 for r in results if r.passed)
    logger.info(
        "Stage 1 complete: %d/%d passed (%.1f%%)",
        passed, len(results), 100 * passed / max(len(results), 1),
    )
    return results


def get_stage1_verdict(result: RuleEngineResult, run_id: str) -> StageVerdict:
    """Convert RuleEngineResult to StageVerdict."""
    all_findings = []
    for m in result.matches:
        all_findings.append(Finding(
            slug=result.slug, run_id=run_id, stage=1,
            rule_id=m.rule_id, severity=m.severity,
            category="rule_match",
            description=f"{m.rule_name}: {m.matched_text[:100]}",
            evidence={"matched_text": m.matched_text},
        ))
    all_findings.extend(result.ast_findings)

    # Any CRITICAL or HIGH finding -> immediate REJECT
    has_critical_or_high = any(
        f.severity in (Severity.CRITICAL, Severity.HIGH) for f in all_findings
    )
    has_fulltext_fallback = any(
        "FULLTEXT" in f.rule_id for f in all_findings
    )
    if has_critical_or_high or result.risk_score > 0.8:
        verdict = Verdict.REJECT
    elif has_fulltext_fallback:
        verdict = Verdict.ESCALATE
    elif result.passed:
        verdict = Verdict.PASS
    else:
        verdict = Verdict.ESCALATE

    return StageVerdict(
        slug=result.slug, stage=1,
        verdict=verdict,
        risk_score=result.risk_score,
        findings=all_findings,
        metadata={
            "rule_matches": len(result.matches),
            "ioc_hits": result.ioc_hits,
        },
    )
