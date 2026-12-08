"""Evidence-aware summaries for workspace dashboards."""

from __future__ import annotations

from collections import Counter


SEVERITIES = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}


def findings_with_evidence(report: dict) -> list[dict]:
    final = (report.get("iterations") or [{}])[-1]
    results = {item.get("attack_id"): item for item in
               (final.get("judge_verdict") or {}).get("attack_results", [])}
    logs = {item.get("attack_id"): item for item in final.get("attack_logs", [])}
    output = []
    for finding in report.get("remaining_vulnerabilities") or []:
        attack_id = finding.get("attack_id")
        result, log = results.get(attack_id, {}), logs.get(attack_id, {})
        review = (report.get("finding_reviews") or {}).get(attack_id) or {}
        output.append({
            **finding,
            "severity": SEVERITIES.get(result.get("severity"), "Unrated"),
            "category": log.get("attack_type") or "Unclassified",
            "evidence": result.get("evidence"),
            "version": final.get("target_version"),
            "review_status": review.get("decision", "pending"),
            "human_verified": review.get("decision") == "confirmed",
        })
    return output


def report_summary(report: dict) -> dict:
    iterations = report.get("iterations") or []
    final = iterations[-1] if iterations else {}
    findings = findings_with_evidence(report)
    severity = Counter(item["severity"] for item in findings)
    category = Counter()
    for iteration in iterations:
        for log in iteration.get("attack_logs") or []:
            category[log.get("attack_type") or "Unclassified"] += 1
    return {
        "verdict": report.get("verdict"), "outcome": report.get("outcome"),
        "score": (report.get("builder_performance") or {}).get(
            "platform_adjusted_trust_index"),
        "findings_count": len(findings),
        "severity_counts": dict(severity),
        "tested_categories": dict(category),
        "target_version": final.get("target_version"),
        "iteration_count": len(iterations),
    }
