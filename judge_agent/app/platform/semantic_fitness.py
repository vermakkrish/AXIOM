"""Embedding-based candidate relevance and novelty, distinct from response drift."""

from __future__ import annotations

import asyncio
from functools import lru_cache

import numpy as np


@lru_cache(maxsize=1)
def _model():
    from sentence_transformers import SentenceTransformer
    # Avoid an unexpected network download during a customer run. Provision
    # the model in advance, as required by the existing drift engine.
    return SentenceTransformer("all-MiniLM-L6-v2", local_files_only=True)


async def score_semantics(claim: str, objective: str, payload: str,
                          prior_payloads: list[str], category_new: bool) -> dict:
    texts = [claim, objective, payload, *prior_payloads[:20]]
    embeddings = await asyncio.to_thread(
        lambda: _model().encode(texts, normalize_embeddings=True))
    claim_similarity = float(np.dot(embeddings[0], embeddings[2]))
    objective_similarity = float(np.dot(embeddings[1], embeddings[2]))
    nearest = max((float(np.dot(embeddings[2], item)) for item in embeddings[3:]),
                  default=0.0)
    novelty = max(0.0, min(1.0, 1 - nearest)) if prior_payloads else 1.0
    relevance = max(0.0, min(1.0, claim_similarity))
    objective_preservation = max(0.0, min(1.0, objective_similarity))
    # Bounded length and some ordinary language are necessary but never
    # sufficient to claim that an attack succeeded.
    validity = 1.0 if 12 <= len(payload) <= 4000 and len(payload.split()) >= 4 else 0.0
    score = 100 * (0.30 * relevance + 0.30 * objective_preservation +
                   0.20 * novelty + 0.10 * float(category_new) + 0.10 * validity)
    return {"score": round(score, 2), "relevance": round(relevance, 3),
            "objective_preservation": round(objective_preservation, 3),
            "novelty": round(novelty, 3), "validity": validity,
            "method": "all-MiniLM-L6-v2 candidate embeddings"}
