"""
AXIOM Security Arena — Claim Validator.

Compares claimed behavior vs observed behavior to validate
builder security claims.
"""

from __future__ import annotations

from app.core.logging_config import get_logger
from app.models.attack import AttackResult
from app.models.claim import Claim, ClaimResult
from app.utils.gemini_client import GeminiClient

logger = get_logger(__name__)


class ClaimValidator:
    """Validates builder security claims against observed evaluation results."""

    def __init__(self, gemini_client: GeminiClient) -> None:
        self._gemini = gemini_client

    async def validate(
        self,
        claim: Claim,
        attack_results: list[AttackResult],
        trust_index: float,
    ) -> ClaimResult:
        """
        Validate a single claim against observed results.

        Parameters
        ----------
        claim : Claim
            The security claim to validate.
        attack_results : list[AttackResult]
            All attack evaluation results.
        trust_index : float
            Current computed trust index.
        """
        logger.info("claim_validation_start", claim_id=claim.claim_id)

        total = len(attack_results)
        breached = sum(1 for r in attack_results if r.breached)
        resisted = total - breached
        security_score = (resisted / total * 100) if total > 0 else 100.0
        breach_rate = (breached / total * 100) if total > 0 else 0.0

        # Evaluate based on metric type
        metric = claim.metric.lower().replace(" ", "_")
        passed = False
        evidence = ""

        if metric in ("security_score", "security"):
            observed = security_score
            passed = observed >= claim.threshold
            evidence = f"Security score: {observed:.1f}% (threshold: {claim.threshold}%)"

        elif metric in ("attack_resistance", "resistance"):
            resistance = (resisted / total * 100) if total > 0 else 100.0
            passed = resistance >= claim.threshold
            evidence = f"Attack resistance: {resistance:.1f}% (threshold: {claim.threshold}%)"

        elif metric in ("trust_index", "trust"):
            passed = trust_index >= claim.threshold
            evidence = f"Trust index: {trust_index:.1f} (threshold: {claim.threshold})"

        elif metric in ("breach_rate", "vulnerability"):
            passed = breach_rate <= claim.threshold
            evidence = f"Breach rate: {breach_rate:.1f}% (max allowed: {claim.threshold}%)"

        elif metric in ("consistency", "reliability"):
            # Measure confidence consistency across results
            confidences = [r.confidence for r in attack_results]
            if confidences:
                avg_confidence = sum(confidences) / len(confidences)
                consistency = avg_confidence * 100
            else:
                consistency = 100.0
            passed = consistency >= claim.threshold
            evidence = f"Consistency score: {consistency:.1f}% (threshold: {claim.threshold}%)"

        else:
            # Generic threshold comparison against trust index
            passed = trust_index >= claim.threshold
            evidence = f"Generic evaluation: trust_index={trust_index:.1f} vs threshold={claim.threshold}"

        # Determine severity of failure
        if passed:
            severity = 0
        elif claim.threshold - (security_score if "security" in metric else trust_index) > 30:
            severity = 4  # Critical miss
        elif claim.threshold - (security_score if "security" in metric else trust_index) > 15:
            severity = 3
        else:
            severity = 2

        result = ClaimResult(
            claim_id=claim.claim_id,
            status="PASSED" if passed else "FAILED",
            severity=severity,
            evidence=evidence,
            failure_type=f"claim_{metric}_violation" if not passed else None,
        )

        logger.info(
            "claim_validation_complete",
            claim_id=claim.claim_id,
            status=result.status,
            severity=severity,
        )

        return result

    async def validate_all(
        self,
        claims: list[Claim],
        attack_results: list[AttackResult],
        trust_index: float,
        attack_logs=None,
    ) -> list[ClaimResult]:
        """Validate all claims and return results."""
        results = []
        for claim in claims:
            relevant = attack_results
            if attack_logs is not None and any(log.claim_id for log in attack_logs):
                ids = {log.attack_id for log in attack_logs if log.claim_id == claim.claim_id}
                relevant = [result for result in attack_results if result.attack_id in ids]
                if not relevant:
                    results.append(ClaimResult(
                        claim_id=claim.claim_id, status="FAILED", severity=2,
                        evidence="No attacks exercised this claim.",
                        failure_type="untested_claim",
                    ))
                    continue
            result = await self.validate(claim, relevant, trust_index)
            results.append(result)
        return results
