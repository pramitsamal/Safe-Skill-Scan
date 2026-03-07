"""SQLite-backed embedding cache to avoid recomputation."""

from __future__ import annotations

import numpy as np

from ..db.store import ScanStore


def get_cached_embeddings(
    store: ScanStore,
    content_sha256: str,
    num_segments: int,
    model_name: str,
) -> np.ndarray | None:
    """Try to load all segment embeddings from cache.

    Returns full embedding matrix if all segments are cached, None otherwise.
    """
    embeddings = []
    for i in range(num_segments):
        blob = store.get_cached_embedding(content_sha256, i, model_name)
        if blob is None:
            return None
        embeddings.append(np.frombuffer(blob, dtype=np.float32))

    if not embeddings:
        return None
    return np.stack(embeddings)


def save_embeddings_to_cache(
    store: ScanStore,
    content_sha256: str,
    embeddings: np.ndarray,
    model_name: str,
) -> None:
    """Save all segment embeddings to cache."""
    entries = []
    for i in range(len(embeddings)):
        blob = embeddings[i].astype(np.float32).tobytes()
        entries.append((content_sha256, i, blob, model_name))
    store.batch_cache_embeddings(entries)
