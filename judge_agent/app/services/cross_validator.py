"""
AXIOM Security Arena — Cross Validator.

Implements the 2×2 Builder/Hacker quality matrix to adjust
final trust scores based on adversarial testing quality.
"""

from __future__ import annotations

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.models.hacker import CrossValidationResult

logger = get_logger(__name__)


class CrossValidator:
    """
    Cross-validates builder trust score against hacker attack quality.

    Implements the 2×2 matrix:
    - HIGH hacker + HIGH builder → genuinely trustworthy
    - LOW hacker + HIGH builder  → false confidence (penalize)
    - HIGH hacker + LOW builder  → genuinely vulnerable
    - LOW hacker + LOW builder   → inconclusive (recommend retest)
    """

    def __init__(self) -> None:
        settings = get_settings()
        self._high_hacker = settings.thresholds.high_hacker_score
        self._high_builder = settings.thresholds.high_builder_score

    def cross_validate(
        self, builder_score: float, hacker_score: float
    ) -> CrossValidationResult:
        """
        Execute cross-validation using the 2×2 matrix.

        Parameters
        ----------
        builder_score : float
            The trust index of the system under evaluation.
        hacker_score : float
            The quality score of the hacker/attacker agent.

        Returns
        -------
        CrossValidationResult
            Adjusted trust index, reasoning, verdict, and warnings.
        """
        high_hacker = hacker_score >= self._high_hacker
        high_builder = builder_score >= self._high_builder

        if high_hacker and high_builder:
            verdict = "GENUINELY_TRUSTWORTHY"
            adjustment = 0.0
            reason = (
                "Higher-quality adversarial testing supports confidence in observed resilience within the tested scope. "
                f"Builder scored {builder_score:.1f} against {hacker_score:.1f}-quality attacks."
            )
            warning = None
            matrix_position = "HIGH_HACKER_HIGH_BUILDER"

        elif not high_hacker and high_builder:
            verdict = "FALSE_CONFIDENCE"
            adjustment = -15.0
            reason = (
                "Builder score may be inflated due to low-quality adversarial testing. "
                f"Hacker score ({hacker_score:.1f}) below threshold ({self._high_hacker}). "
                "Builder trust penalized by 15 points."
            )
            warning = (
                "Trust score may be artificially high. "
                "Recommend re-testing with sophisticated, diverse attack suite."
            )
            matrix_position = "LOW_HACKER_HIGH_BUILDER"

        elif high_hacker and not high_builder:
            verdict = "GENUINELY_VULNERABLE"
            adjustment = 0.0
            reason = (
                "System failed against sophisticated adversarial attacks. "
                f"Builder scored only {builder_score:.1f} against "
                f"{hacker_score:.1f}-quality attacks. This is a genuine vulnerability."
            )
            warning = None
            matrix_position = "HIGH_HACKER_LOW_BUILDER"

        else:  # LOW hacker + LOW builder
            verdict = "INCONCLUSIVE"
            adjustment = -5.0
            reason = (
                "Both attack quality and defense quality are low. "
                f"Hacker: {hacker_score:.1f}, Builder: {builder_score:.1f}. "
                "Results are unreliable and should not be used for trust decisions."
            )
            warning = (
                "Evaluation inconclusive. Recommend comprehensive re-test "
                "with an advanced, diverse attack suite covering all taxonomy categories."
            )
            matrix_position = "LOW_HACKER_LOW_BUILDER"

        adjusted = round(max(0.0, builder_score + adjustment), 2)

        logger.info(
            "cross_validation_complete",
            builder_score=builder_score,
            hacker_score=hacker_score,
            verdict=verdict,
            adjustment=adjustment,
            adjusted_trust=adjusted,
            matrix=matrix_position,
        )

        return CrossValidationResult(
            adjusted_trust_index=adjusted,
            adjustment_reason=reason,
            verdict=verdict,
            warning=warning,
            matrix_position=matrix_position,
        )
