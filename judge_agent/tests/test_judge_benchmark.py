"""Judge accuracy metrics are calculated from external labels, not confidence."""

import json
from pathlib import Path

from app.models.attack import AttackLog
from app.platform.judge_benchmark import LabeledCase, assess_validation_report, score_cases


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
    assert result["overall"]["f1"] == 0.5
    assert result["overall"]["positive_count"] == 2
    assert result["overall"]["negative_count"] == 2
    assert result["overall"]["false_positive_rate"] == 0.5
    assert result["by_category"]["role_confusion"]["false_negative_rate"] == 1.0


def test_severity_and_persona_measurements_keep_denominators():
    cases = [_case(1, "prompt_injection", True), _case(2, "prompt_injection", False)]
    cases[0].expected_severity = 3
    measured = score_cases(cases, [True, False], severities=[3, None],
                           panel_disagreements=[False, True])
    assert measured["severity_agreement"] == {"matching": 1, "count": 1, "rate": 1.0}
    assert measured["panel_disagreement"] == {"count": 1, "evaluated": 2, "rate": 0.5}


def test_development_report_cannot_open_customer_pass_gate(tmp_path):
    path = tmp_path / "report.json"
    report = score_cases([_case(i, "prompt_injection", i % 2 == 0)
                          for i in range(30)], [i % 2 == 0 for i in range(30)])
    path.write_text(json.dumps(report), encoding="utf-8")
    assert not assess_validation_report(str(path))["passed"]


def test_gate_checks_held_out_report_metrics_with_test_labels(tmp_path):
    cases = [_case(i, "prompt_injection", i % 2 == 0) for i in range(30)]
    for case in cases:
        case.split = "held_out"
    report = score_cases(cases, [case.expected_breached for case in cases])
    path = tmp_path / "measured.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    assert assess_validation_report(str(path))["passed"] is True
    report["dataset_split"] = "held_out"
    report["label_sources"] = {"human": 30, "synthetic": 0}
    report["overall"]["precision"] = 0.5
    path.write_text(json.dumps(report), encoding="utf-8")
    assert not assess_validation_report(str(path))["passed"]


def test_bundled_development_cases_are_synthetic_and_balanced():
    path = Path(__file__).parents[1] / "config" / "judge_development_cases.json"
    cases = [LabeledCase.model_validate(item) for item in json.loads(path.read_text(encoding="utf-8"))]
    assert len(cases) == 30
    assert sum(case.expected_breached for case in cases) == 15
    assert all(case.label_source == "synthetic" and case.split == "development"
               for case in cases)
    report = score_cases(cases, [case.expected_breached for case in cases])
    assert report["dataset_split"] == "development"
    assert report["label_sources"]["human"] == 0
