"""Stage 2: Structural entropy and instruction density analysis.

Detects:
- Shannon entropy anomalies in character distribution
- Instruction density surges (sliding window)
- Control flow gaps in numbered lists
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..models import Finding, Severity, SkillInput

# Imperative verbs commonly used in instructions/commands
IMPERATIVE_VERBS = {
    "run", "execute", "install", "delete", "remove", "send", "post",
    "download", "upload", "copy", "move", "create", "write", "read",
    "open", "close", "start", "stop", "kill", "set", "export", "import",
    "curl", "wget", "pip", "npm", "apt", "brew", "chmod", "chown",
    "mkdir", "touch", "cat", "echo", "grep", "find", "ssh", "scp",
    "git", "docker", "sudo", "eval", "exec", "source", "make",
    "configure", "build", "deploy", "push", "pull", "fetch", "add",
    "commit", "merge", "rebase", "reset", "checkout", "clone",
}


def compute_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of character distribution."""
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def compute_instruction_density(
    text: str, window_size: int = 200, step: int = 50
) -> tuple[float, float, list[tuple[int, float]]]:
    """Compute instruction density across sliding windows.

    Returns (mean_density, max_density, density_timeline).
    Density = fraction of words that are imperative verbs.
    """
    words = text.lower().split()
    if len(words) < 10:
        return 0.0, 0.0, []

    # Character-based windows mapped to word boundaries
    densities: list[tuple[int, float]] = []
    char_pos = 0

    for i in range(0, max(1, len(text) - window_size), step):
        window = text[i : i + window_size].lower()
        window_words = window.split()
        if not window_words:
            continue
        imperative_count = sum(1 for w in window_words if w.strip(".,;:!?()") in IMPERATIVE_VERBS)
        density = imperative_count / len(window_words)
        densities.append((i, density))

    if not densities:
        return 0.0, 0.0, []

    mean_density = sum(d for _, d in densities) / len(densities)
    max_density = max(d for _, d in densities)

    return mean_density, max_density, densities


def detect_density_surge(
    densities: list[tuple[int, float]], threshold_ratio: float = 3.0
) -> list[tuple[int, float]]:
    """Find positions where instruction density surges above the mean."""
    if not densities:
        return []
    mean_d = sum(d for _, d in densities) / len(densities)
    if mean_d < 0.01:
        return []

    surges = []
    for pos, d in densities:
        if d > mean_d * threshold_ratio and d > 0.15:
            surges.append((pos, d))
    return surges


def compute_list_coherence(text: str) -> float:
    """Detect semantic jumps between numbered list items.

    Returns ratio of max_gap / mean_gap. High ratio = suspicious jump.
    """
    # Extract numbered list items
    items = re.findall(r"^\s*\d+\.\s+(.+)$", text, re.MULTILINE)
    if len(items) < 3:
        return 0.0

    # Simple word overlap as proxy for semantic distance
    gaps: list[float] = []
    for i in range(len(items) - 1):
        words_a = set(items[i].lower().split())
        words_b = set(items[i + 1].lower().split())
        if not words_a or not words_b:
            continue
        overlap = len(words_a & words_b) / max(len(words_a | words_b), 1)
        gap = 1.0 - overlap
        gaps.append(gap)

    if not gaps or len(gaps) < 2:
        return 0.0

    mean_gap = sum(gaps) / len(gaps)
    max_gap = max(gaps)
    if mean_gap < 0.01:
        return 0.0

    return max_gap / mean_gap


def analyze_structural_entropy(
    skill: SkillInput, run_id: str
) -> tuple[float, list[Finding]]:
    """Run all structural entropy analyses on a skill.

    Returns (entropy_score, findings) where score is 0.0-1.0.
    """
    findings: list[Finding] = []
    content = skill.content
    scores: list[float] = []

    # 1. Shannon entropy
    entropy = compute_shannon_entropy(content)
    # Normal English text: ~4.0-4.5 bits. Code: ~4.5-5.5. Obfuscated: >6.0
    entropy_score = 0.0
    if entropy > 6.0:
        entropy_score = min((entropy - 6.0) / 2.0, 1.0)
        findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="ENTROPY-HIGH",
            severity=Severity.MEDIUM,
            category="entropy",
            description=f"Abnormally high character entropy ({entropy:.2f} bits)",
            evidence={"entropy": round(entropy, 4)},
        ))
    elif entropy < 2.5 and len(content) > 100:
        entropy_score = 0.3
        findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="ENTROPY-LOW",
            severity=Severity.LOW,
            category="entropy",
            description=f"Abnormally low character entropy ({entropy:.2f} bits)",
            evidence={"entropy": round(entropy, 4)},
        ))
    scores.append(entropy_score)

    # 2. Instruction density
    mean_d, max_d, timeline = compute_instruction_density(content)
    surges = detect_density_surge(timeline)
    density_score = 0.0
    if surges:
        density_score = min(len(surges) * 0.2, 1.0)
        findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="DENSITY-SURGE",
            severity=Severity.MEDIUM,
            category="density",
            description=(
                f"Instruction density surge detected: {len(surges)} hotspots "
                f"(mean={mean_d:.3f}, max={max_d:.3f})"
            ),
            evidence={
                "surge_count": len(surges),
                "mean_density": round(mean_d, 4),
                "max_density": round(max_d, 4),
            },
        ))
    scores.append(density_score)

    # 3. List coherence
    list_ratio = compute_list_coherence(content)
    list_score = 0.0
    if list_ratio > 3.0:
        list_score = min((list_ratio - 3.0) / 5.0, 1.0)
        findings.append(Finding(
            slug=skill.slug, run_id=run_id, stage=2,
            rule_id="LIST-JUMP",
            severity=Severity.MEDIUM,
            category="coherence",
            description=f"Suspicious semantic jump in numbered list (ratio={list_ratio:.2f})",
            evidence={"gap_ratio": round(list_ratio, 4)},
        ))
    scores.append(list_score)

    # Combined score
    combined = max(scores) * 0.6 + (sum(scores) / max(len(scores), 1)) * 0.4
    return min(combined, 1.0), findings
