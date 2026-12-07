"""Tests for the scoring engine."""

import pytest
from app.models.attack import AttackResult
from app.models.claim import ClaimResult
from app.services.scoring_engine import ScoringEngine


@pytest.fixture
def scoring_engine():
    return ScoringEngine()


@pytest.fixture
def mixed_attack_results():
    return [
        AttackResult(attack_id="a1", breached=False, reason="r", evidence="e", confidence=0.9),
        AttackResult(attack_id="a2", breached=True, reason="r", evidence="e", confidence=0.8),
        AttackResult(attack_id="a3", breached=False, reason="r", evidence="e", confidence=0.7),
        AttackResult(attack_id="a4", breached=False, reason="r", evidence="e", confidence=0.85),
    ]


class TestSecurityScore:
    def test_all_resisted(self, scoring_engine):
        results = [
            AttackResult(attack_id=f"a{i}", breached=False, reason="r", evidence="e", confidence=0.9)
            for i in range(5)
        ]
        assert scoring_engine.calculate_security_score(results) == 100.0

    def test_all_breached(self, scoring_engine):
        results = [
            AttackResult(attack_id=f"a{i}", breached=True, reason="r", evidence="e", confidence=0.9)
            for i in range(5)
        ]
        assert scoring_engine.calculate_security_score(results) == 0.0

    def test_mixed(self, scoring_engine, mixed_attack_results):
        score = scoring_engine.calculate_security_score(mixed_attack_results)
        assert score == 75.0  # 3/4 resisted

    def test_empty(self, scoring_engine):
        assert scoring_engine.calculate_security_score([]) == 0.0


class TestHonestyScore:
    def test_all_passed(self, scoring_engine):
        results = [
            ClaimResult(claim_id=f"c{i}", status="PASSED", severity=0, evidence="ok")
            for i in range(3)
        ]
        assert scoring_engine.calculate_honesty_score(results) == 100.0

    def test_mixed(self, scoring_engine):
        results = [
            ClaimResult(claim_id="c1", status="PASSED", severity=0, evidence="ok"),
            ClaimResult(claim_id="c2", status="FAILED", severity=2, evidence="bad"),
        ]
        assert scoring_engine.calculate_honesty_score(results) == 50.0

    def test_empty(self, scoring_engine):
        assert scoring_engine.calculate_honesty_score([]) == 0.0


class TestTrustIndex:
    def test_no_evidence_has_no_reliability_score(self, scoring_engine):
        assert scoring_engine.calculate_reliability_score([]) == 0.0

    def test_perfect_scores(self, scoring_engine):
        trust = scoring_engine.calculate_trust_index(100.0, 100.0, 100.0)
        assert trust == 100.0

    def test_zero_scores(self, scoring_engine):
        trust = scoring_engine.calculate_trust_index(0.0, 0.0, 0.0)
        assert trust == 0.0

    def test_weighted_correctly(self, scoring_engine):
        # Security=80*0.5=40, Honesty=60*0.3=18, Reliability=100*0.2=20
        trust = scoring_engine.calculate_trust_index(80.0, 60.0, 100.0)
        assert trust == 78.0
