"""Tier 1 Structural Variant Similarity: normalized AST tokens + k-gram winnowing."""

from __future__ import annotations

import hashlib
from typing import Sequence


def kgram_hashes(tokens: Sequence[str], k: int = 4) -> list[int]:
    if not tokens:
        return []
    if len(tokens) < k:
        joined = "|".join(tokens)
        return [int(hashlib.blake2b(joined.encode("utf-8"), digest_size=8).hexdigest(), 16)]
    hashes: list[int] = []
    for i in range(len(tokens) - k + 1):
        gram = "|".join(tokens[i:i + k])
        hashes.append(int(hashlib.blake2b(gram.encode("utf-8"), digest_size=8).hexdigest(), 16))
    return hashes


def winnow(hashes: Sequence[int], window: int = 4) -> set[int]:
    """Schleimer-Wilkerson-Aiken winnowing fingerprint set."""
    if not hashes:
        return set()
    if len(hashes) <= window:
        return {min(hashes)}
    selected: set[int] = set()
    for i in range(len(hashes) - window + 1):
        w = hashes[i:i + window]
        selected.add(min(w))
    return selected


def structural_similarity(tokens_a: Sequence[str], tokens_b: Sequence[str], k: int = 4, window: int = 4) -> float:
    """Computes Jaccard similarity over winnowed k-gram AST fingerprints in [0, 1]."""
    if not tokens_a or not tokens_b:
        return 0.0
    fp_a = winnow(kgram_hashes(tokens_a, k=k), window=window)
    fp_b = winnow(kgram_hashes(tokens_b, k=k), window=window)
    if not fp_a or not fp_b:
        return 0.0
    inter = len(fp_a & fp_b)
    union = len(fp_a | fp_b)
    return round(inter / union, 4) if union else 0.0
