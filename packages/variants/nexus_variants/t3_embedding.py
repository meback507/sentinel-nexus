"""Tier 3 Code Embedding + Vector Similarity Search (pgvector-compatible 768-dim space)."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Sequence

EMBEDDING_DIM = 768
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[(){}\[\].=+\-*/<>]")


def embed_code(code: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Deterministic feature-hashed 768-dim unit vector (offline fallback when UniXcoder/ONNX is absent)."""
    vec = [0.0] * dim
    tokens = _WORD_RE.findall(code or "")
    if not tokens:
        return vec

    # Unigrams + bigrams capture semantic idiom similarities across renames/languages
    features = list(tokens) + [f"{tokens[i]}::{tokens[i+1]}" for i in range(len(tokens) - 1)]
    for feat in features:
        h = int(hashlib.blake2b(feat.lower().encode("utf-8"), digest_size=8).hexdigest(), 16)
        idx = h % dim
        sign = 1.0 if ((h >> 16) & 1) == 0 else -1.0
        vec[idx] += sign

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(max(0.0, min(1.0, dot / (na * nb))), 4)
