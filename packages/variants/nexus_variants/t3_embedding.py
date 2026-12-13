"""Tier 3 Code Embedding + Vector Similarity Search (pgvector 768-dim, Ollama / OpenAI / CodeBERT / Offline)."""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Dict, Sequence

import requests

EMBEDDING_DIM = 768
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[(){}\[\].=+\-*/<>]")


def _l2_normalize(vec: list[float], target_dim: int = EMBEDDING_DIM) -> list[float]:
    if len(vec) < target_dim:
        vec = list(vec) + [0.0] * (target_dim - len(vec))
    elif len(vec) > target_dim:
        vec = list(vec[:target_dim])
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        return [round(v / norm, 6) for v in vec]
    return [round(float(v), 6) for v in vec]


def _embed_via_ollama(code: str, dim: int) -> list[float] | None:
    base = (os.getenv("NEXUS_EMBEDDING_ENDPOINT") or os.getenv("OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
    model = os.getenv("NEXUS_EMBEDDING_MODEL") or "nomic-embed-text"
    try:
        resp = requests.post(
            f"{base}/api/embeddings",
            json={"model": model, "prompt": code[:4000]},
            timeout=5.0,
        )
        if resp.status_code == 200:
            emb = resp.json().get("embedding")
            if isinstance(emb, list) and emb:
                return _l2_normalize([float(x) for x in emb], dim)
    except Exception:
        pass
    return None


def _embed_via_openai(code: str, dim: int) -> list[float] | None:
    api_key = (os.getenv("OPENAI_API_KEY") or "").strip()
    if not api_key or api_key.startswith("sk-test") or "mock" in api_key.lower():
        return None
    endpoint = (os.getenv("NEXUS_EMBEDDING_ENDPOINT") or "https://api.openai.com/v1/embeddings").strip()
    model = os.getenv("NEXUS_EMBEDDING_MODEL") or "text-embedding-3-small"
    try:
        resp = requests.post(
            endpoint,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "input": code[:6000], "dimensions": dim},
            timeout=6.0,
        )
        if resp.status_code == 200:
            items = resp.json().get("data") or []
            if items and isinstance(items[0].get("embedding"), list):
                return _l2_normalize([float(x) for x in items[0]["embedding"]], dim)
    except Exception:
        pass
    return None


def get_embedding_backend_info() -> Dict[str, str]:
    prov = (os.getenv("NEXUS_EMBEDDING_PROVIDER") or "hashed_ast").strip().lower()
    model = os.getenv("NEXUS_EMBEDDING_MODEL") or ("nomic-embed-text" if prov == "ollama" else "token-bigram-768")
    return {"provider": prov, "model": model, "dim": str(EMBEDDING_DIM)}


def embed_code(code: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Generate 768-dim L2-normalized embedding using configured Ollama/OpenAI dense model or deterministic fallback."""
    text = code or ""
    if not text.strip():
        return [0.0] * dim

    provider = (os.getenv("NEXUS_EMBEDDING_PROVIDER") or "").strip().lower()
    if provider == "ollama":
        dense = _embed_via_ollama(text, dim)
        if dense is not None:
            return dense
    elif provider == "openai":
        dense = _embed_via_openai(text, dim)
        if dense is not None:
            return dense

    vec = [0.0] * dim
    tokens = _WORD_RE.findall(text)
    if not tokens:
        return vec

    features = list(tokens) + [f"{tokens[i]}::{tokens[i+1]}" for i in range(len(tokens) - 1)]
    for tok in tokens:
        low = tok.lower()
        if len(low) >= 4:
            for j in range(len(low) - 2):
                features.append(f"3g:{low[j:j+3]}")

    for feat in features:
        h = int(hashlib.blake2b(feat.lower().encode("utf-8"), digest_size=8).hexdigest(), 16)
        idx = h % dim
        sign = 1.0 if ((h >> 16) & 1) == 0 else -1.0
        vec[idx] += sign

    return _l2_normalize(vec, dim)


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(max(0.0, min(1.0, dot / (na * nb))), 4)
