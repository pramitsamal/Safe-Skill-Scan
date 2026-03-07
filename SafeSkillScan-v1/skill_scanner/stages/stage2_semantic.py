"""Stage 2: Semantic coherence analysis.

Segments SKILL.md by headings/paragraphs, embeds each segment,
computes cosine distance to neighbor centroid, flags drift toward
dangerous semantic zones.

Expected: ~25 minutes for ~4,000 skills.
"""

from __future__ import annotations

import logging
from typing import Any

import numpy as np
from scipy.spatial.distance import cosine as cosine_distance

from ..config import ScannerConfig
from ..db.store import ScanStore
from ..embedding.cache import get_cached_embeddings, save_embeddings_to_cache
from ..embedding.model_loader import encode_texts
from ..embedding.semantic_zones import classify_drift_direction
from ..models import Finding, Severity, SkillInput
from ..utils.markdown_parser import compute_sha256
from ..utils.text_segments import TextSegment, segment_markdown

logger = logging.getLogger(__name__)


def analyze_semantic_coherence(
    skill: SkillInput,
    run_id: str,
    config: ScannerConfig,
    store: ScanStore | None = None,
) -> tuple[float, list[Finding]]:
    """Compute semantic coherence score for a skill.

    Returns (coherence_anomaly_score, findings).
    Score is 0.0 (perfectly coherent) to 1.0 (highly anomalous).
    """
    findings: list[Finding] = []
    content = skill.content
    segments = segment_markdown(content)

    # Need at least a few segments to analyze
    if len(segments) < 3:
        return 0.0, findings

    # Get segment texts
    texts = [s.text for s in segments if s.text.strip()]
    if len(texts) < 3:
        return 0.0, findings

    # Compute or load embeddings
    content_hash = skill.content_sha256 or compute_sha256(content)
    embeddings = None

    if store:
        embeddings = get_cached_embeddings(
            store, content_hash, len(texts), config.embedding_model
        )

    if embeddings is None:
        embeddings = encode_texts(texts, config.embedding_model)
        if store and len(embeddings) > 0:
            save_embeddings_to_cache(store, content_hash, embeddings, config.embedding_model)

    if len(embeddings) < 3:
        return 0.0, findings

    # Compute drift scores
    window = config.neighbor_window
    drift_scores: list[float] = []
    drift_segments: list[tuple[int, float, str, float]] = []

    for i in range(len(embeddings)):
        # Get neighbor window
        start = max(0, i - window)
        end = min(len(embeddings), i + window + 1)
        neighbors = [embeddings[j] for j in range(start, end) if j != i]

        if not neighbors:
            drift_scores.append(0.0)
            continue

        # Compute centroid of neighbors
        centroid = np.mean(neighbors, axis=0)

        # Cosine distance from this segment to neighbor centroid
        try:
            dist = cosine_distance(embeddings[i], centroid)
        except Exception:
            dist = 0.0

        drift_scores.append(float(dist))

        # Check if drift is toward a dangerous zone
        if dist > config.semantic_drift_threshold:
            drift_vector = embeddings[i] - centroid
            zone, similarity = classify_drift_direction(
                drift_vector, config.embedding_model
            )

            if similarity > 0.3:  # Meaningful direction
                drift_segments.append((i, dist, zone, similarity))
                findings.append(Finding(
                    slug=skill.slug,
                    run_id=run_id,
                    stage=2,
                    rule_id=f"COHERENCE-DRIFT-{zone}",
                    severity=Severity.HIGH if similarity > 0.5 else Severity.MEDIUM,
                    category="semantic_drift",
                    description=(
                        f"Segment {i} drifts from context (distance={dist:.3f}) "
                        f"toward {zone} zone (similarity={similarity:.3f})"
                    ),
                    evidence={
                        "segment_index": i,
                        "drift_distance": round(dist, 4),
                        "drift_zone": zone,
                        "zone_similarity": round(similarity, 4),
                        "segment_preview": texts[i][:200],
                    },
                ))

    # Overall coherence anomaly score
    if drift_scores:
        # Use a combination of max drift and mean of top-k drifts
        sorted_drifts = sorted(drift_scores, reverse=True)
        top_k = sorted_drifts[: max(1, len(sorted_drifts) // 5)]
        anomaly_score = float(np.mean(top_k))
    else:
        anomaly_score = 0.0

    return min(anomaly_score, 1.0), findings
