"""Lazy-loading SentenceTransformer model singleton."""

from __future__ import annotations

import logging
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

_model: Any = None
_model_name: str = ""


def get_model(model_name: str = "all-MiniLM-L6-v2") -> Any:
    """Get or lazily load the SentenceTransformer model."""
    global _model, _model_name
    if _model is not None and _model_name == model_name:
        return _model

    logger.info("Loading embedding model: %s", model_name)
    from sentence_transformers import SentenceTransformer
    _model = SentenceTransformer(model_name)
    _model_name = model_name
    logger.info("Model loaded successfully")
    return _model


def encode_texts(
    texts: list[str],
    model_name: str = "all-MiniLM-L6-v2",
    batch_size: int = 64,
) -> np.ndarray:
    """Encode a list of texts into embeddings.

    Returns numpy array of shape (len(texts), embedding_dim).
    """
    if not texts:
        return np.array([])

    model = get_model(model_name)
    embeddings = model.encode(
        texts,
        batch_size=batch_size,
        show_progress_bar=False,
        convert_to_numpy=True,
    )
    return embeddings
