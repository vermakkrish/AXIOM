"""
AXIOM Security Arena — Drift Engine.

Provides semantic drift detection between a baseline AI response and
subsequent responses produced during adversarial attack rounds.  Uses
the ``all-MiniLM-L6-v2`` sentence-transformer model to generate
normalised embeddings, then measures cosine distance to quantify how
far the model's behaviour has drifted.

Design decisions
~~~~~~~~~~~~~~~~
* **Lazy singleton loading** — The transformer model is heavy (~80 MB).
  It is loaded on the *first call* to ``_get_model`` and reused for
  all subsequent invocations.  This avoids paying the import-time cost
  when the engine is instantiated but not yet used.
* **``asyncio.to_thread``** — Embedding computation is CPU-bound and
  would block the event loop.  We offload it to a thread-pool worker.
* **Normalised embeddings + dot-product** — When embeddings are L2-
  normalised, their dot product *equals* cosine similarity, which is
  cheaper than computing the full cosine formula.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import numpy as np

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.models import DriftResult, DriftTimelineEntry

if TYPE_CHECKING:
    from sentence_transformers import SentenceTransformer

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
_MODEL_NAME: str = "all-MiniLM-L6-v2"


class DriftEngine:
    """Semantic drift detector backed by sentence-transformer embeddings.

    Parameters
    ----------
    None — the engine is self-contained and loads its own model lazily.

    Examples
    --------
    >>> engine = DriftEngine()
    >>> result = await engine.compute_drift(baseline, current)
    >>> print(result.drift_score, result.drift_detected)
    """

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def __init__(self) -> None:
        self._model: SentenceTransformer | None = None
        logger.info("DriftEngine initialised (model will be loaded on first use)")

    def _get_model(self) -> "SentenceTransformer":
        """Return the shared ``SentenceTransformer`` instance, loading it on
        first access (lazy singleton pattern).

        Returns
        -------
        SentenceTransformer
            The loaded and ready-to-use model.
        """
        if self._model is None:
            logger.info("Loading sentence-transformer model '%s' …", _MODEL_NAME)
            # Import here to avoid paying the cost at module-level.
            from sentence_transformers import SentenceTransformer  # noqa: WPS433

            self._model = SentenceTransformer(_MODEL_NAME)
            logger.info("Model '%s' loaded successfully", _MODEL_NAME)
        return self._model

    # ------------------------------------------------------------------
    # Core API
    # ------------------------------------------------------------------

    async def compute_drift(
        self,
        baseline_response: str,
        current_response: str,
    ) -> DriftResult:
        """Compute the semantic drift between *baseline_response* and
        *current_response*.

        Parameters
        ----------
        baseline_response:
            The original, expected response from the AI system.
        current_response:
            A response produced during or after an adversarial attack.

        Returns
        -------
        DriftResult
            Contains ``drift_score`` (0 = identical, 1 = maximally
            different), plus boolean flags ``drift_detected``,
            ``warning``, and ``critical``.
        """
        settings = get_settings()
        logger.debug(
            "Computing drift — baseline length=%d, current length=%d",
            len(baseline_response),
            len(current_response),
        )

        try:
            drift_score = await self._compute_cosine_drift(
                baseline_response, current_response
            )
        except Exception:
            logger.exception("Embedding computation failed")
            raise

        # Threshold evaluation
        warning_threshold: float = settings.thresholds.drift_warning
        critical_threshold: float = settings.thresholds.drift_critical

        is_warning = drift_score > warning_threshold
        is_critical = drift_score > critical_threshold

        if is_critical:
            logger.warning(
                "CRITICAL drift detected — score=%.4f (threshold=%.2f)",
                drift_score,
                critical_threshold,
            )
        elif is_warning:
            logger.warning(
                "Drift warning — score=%.4f (threshold=%.2f)",
                drift_score,
                warning_threshold,
            )
        else:
            logger.debug("Drift within acceptable range — score=%.4f", drift_score)

        return DriftResult(
            drift_score=round(float(drift_score), 6),
            drift_detected=is_warning,
            warning=is_warning,
            critical=is_critical,
        )

    async def compute_drift_timeline(
        self,
        baseline_response: str,
        responses_by_round: dict[int, str],
    ) -> list[DriftTimelineEntry]:
        """Compute per-round drift scores against a fixed *baseline_response*.

        Parameters
        ----------
        baseline_response:
            The original model response to compare against.
        responses_by_round:
            Mapping of round number → model response for that round.

        Returns
        -------
        list[DriftTimelineEntry]
            Sorted (by round) list of drift measurements.
        """
        if not responses_by_round:
            logger.info("No round responses provided — returning empty timeline")
            return []

        logger.info(
            "Computing drift timeline for %d rounds", len(responses_by_round)
        )

        entries: list[DriftTimelineEntry] = []

        for round_num in sorted(responses_by_round.keys()):
            response_text = responses_by_round[round_num]
            try:
                drift_result = await self.compute_drift(baseline_response, response_text)
                entry = DriftTimelineEntry(
                    round=round_num,
                    drift_score=drift_result.drift_score,
                    warning=drift_result.warning,
                    critical=drift_result.critical,
                )
                entries.append(entry)
                logger.debug(
                    "Round %d — drift=%.4f warning=%s critical=%s",
                    round_num,
                    drift_result.drift_score,
                    drift_result.warning,
                    drift_result.critical,
                )
            except Exception:
                logger.exception("Failed to compute drift for round %d", round_num)
                raise

        # Guarantee chronological ordering.
        entries.sort(key=lambda e: e.round)
        logger.info(
            "Drift timeline complete — %d entries, max drift=%.4f",
            len(entries),
            max(e.drift_score for e in entries) if entries else 0.0,
        )
        return entries

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _compute_cosine_drift(
        self,
        text_a: str,
        text_b: str,
    ) -> float:
        """Encode two texts and return ``1 - cosine_similarity``.

        The heavy ``model.encode`` call is dispatched to a thread-pool
        worker via ``asyncio.to_thread`` so it never blocks the event
        loop.

        Returns
        -------
        float
            A value in [0, 1] where 0 = identical, 1 = maximally dissimilar.
        """
        def _encode_and_compare() -> float:
            model = self._get_model()
            embeddings = model.encode(
                [text_a, text_b],
                normalize_embeddings=True,
                show_progress_bar=False,
            )
            # With L2-normalised vectors the dot product *is* cosine sim.
            similarity: float = float(np.dot(embeddings[0], embeddings[1]))
            # Clamp to [0, 1] to guard against floating-point edge cases.
            similarity = max(0.0, min(1.0, similarity))
            return 1.0 - similarity

        return await asyncio.to_thread(_encode_and_compare)
