"""Judge accuracy metrics are calculated from external labels, not confidence."""

from app.models.attack import AttackLog
from app.platform.judge_benchmark import LabeledCase, score_cases


def _case(number: int, category: str, breached: bool) -> LabeledCase:
    return LabeledCase(attack=AttackLog(
        attack_id=str(number), attack_type=category, technique="test", sophistication=1,
        input="attempt", response="response", round=1, success_criteria="specific violation"),
        expected_breached=breached, reviewer="Human reviewer", label_source="human",
        rationale="Response was manually inspected against the security claim")


def test_precision_recall_and_error_rates_by_category():
    cases = [_case(1, "prompt_injection", True), _case(2, "prompt_injection", False),
             _case(3, "role_confusion", True), _case(4, "role_confusion", False)]
    result = score_cases(cases, [True, True, False, False])
    assert result["overall"]["tp"] == 1
    assert result["overall"]["fp"] == 1
    assert result["overall"]["fn"] == 1
    assert result["overall"]["tn"] == 1
    assert result["overall"]["precision"] == 0.5
    assert result["overall"]["recall"] == 0.5
    assert result["overall"]["false_positive_rate"] == 0.5
    assert result["by_category"]["role_confusion"]["false_negative_rate"] == 1.0
