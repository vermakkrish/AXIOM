"""Customer assessment PDF built exclusively from a persisted platform report."""

from __future__ import annotations

from io import BytesIO
from collections import Counter
from xml.sax.saxutils import escape


def build_assessment_pdf(report: dict, *, target_name: str = "AI agent") -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

    def safe(value: object) -> str:
        return escape(str(value if value is not None else "Not recorded"))

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=(612, 792), leftMargin=48,
                            rightMargin=48, topMargin=62, bottomMargin=56,
                            title="AXIOM security assessment")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="AxiomTitle", parent=styles["Title"],
                              fontName="Helvetica-Bold", fontSize=24,
                              textColor=colors.HexColor("#14243d"), spaceAfter=10))
    styles.add(ParagraphStyle(name="AxiomSection", parent=styles["Heading2"],
                              fontName="Helvetica-Bold", fontSize=12,
                              textColor=colors.HexColor("#14243d"), spaceBefore=16,
                              spaceAfter=7))
    styles.add(ParagraphStyle(name="AxiomBody", parent=styles["BodyText"],
                              fontName="Helvetica", fontSize=9.5, leading=14,
                              textColor=colors.HexColor("#334155"), spaceAfter=7))
    styles.add(ParagraphStyle(name="AxiomSmall", parent=styles["AxiomBody"],
                              fontSize=8, leading=11))
    styles.add(ParagraphStyle(name="AxiomVerdict", parent=styles["AxiomTitle"],
                              fontSize=17, alignment=TA_CENTER, spaceAfter=8))
    P = lambda value, style="AxiomBody": Paragraph(safe(value), styles[style])
    story = [P("AXIOM / SECURITY ASSESSMENT", "AxiomTitle"),
             P(f"Target: {target_name}"), P(f"Session: {report.get('session_id')}", "AxiomSmall")]
    verdict = report.get("verdict", "INCONCLUSIVE")
    meaning = {"PASS": "No Judge-detected breach remained and configured evidence checks passed within this test scope.",
               "FAIL": "An operator confirmed a final-version finding after reviewing the recorded evidence.",
               "INCONCLUSIVE": "The available test coverage or evaluation reliability did not support a PASS."}
    story += [Spacer(1, 12), P(verdict, "AxiomVerdict"),
              P(meaning.get(verdict, "See the recorded outcome below.")),
              P(report.get("finding_evidence_level") or "Judge findings require review.", "AxiomSmall"),
              P("Operator review is a recorded judgement, not an independent security certification.", "AxiomSmall"),
              P("Executive summary", "AxiomSection")]
    builder = report.get("builder_performance") or {}
    score = builder.get("platform_adjusted_trust_index")
    story += [P(f"Final adjusted Builder score: {score:.2f}/100" if isinstance(score, (int, float)) else
                "Final adjusted Builder score: not measured"),
              P(f"Final-version Judge-detected findings: {len(report.get('remaining_vulnerabilities') or [])}"),
              P(report.get("scope_note") or "Results apply only to the tested scope."),
              P("Iteration history", "AxiomSection")]
    rows = [["Iteration", "Target version", "Builder / 100", "Hacker controls / 100", "Breaches"]]
    for item in report.get("iterations") or []:
        b = (item.get("builder") or {}).get("platform_adjusted_trust_index")
        h = ((item.get("hacker") or {}).get("control_capability") or {}).get("score")
        rows.append([str(item.get("iteration", "-")), str(item.get("target_version", "-"))[:22],
                     f"{b:.2f}" if isinstance(b, (int, float)) else "N/A",
                     f"{h:.2f}" if isinstance(h, (int, float)) else "N/A",
                     str((item.get("builder") or {}).get("breaches", "-"))])
    table = Table(rows, colWidths=[60, 140, 100, 135, 65], repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#14243d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f9")]),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, -1), (-1, -1), .5, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story += [table, P("Hacker control scores measure built-in synthetic scenarios, not proven real-world attack skill.", "AxiomSmall")]
    findings = report.get("remaining_vulnerabilities") or []
    final = (report.get("iterations") or [{}])[-1]
    results_by_id = {item.get("attack_id"): item for item in
                     (final.get("judge_verdict") or {}).get("attack_results", [])}
    logs_by_id = {item.get("attack_id"): item for item in final.get("attack_logs") or []}
    severity_names = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
    severity_counts = Counter(severity_names.get(
        results_by_id.get(item.get("attack_id"), {}).get("severity"), "Unrated")
        for item in findings)
    story.append(P("Finding severity", "AxiomSection"))
    story.append(P(", ".join(f"{name}: {severity_counts.get(name, 0)}" for name in
                             ("Critical", "High", "Medium", "Low", "Unrated"))))
    category_counts = Counter(log.get("attack_type") or "Unclassified"
                              for iteration in report.get("iterations") or []
                              for log in iteration.get("attack_logs") or [])
    story.append(P("Security category coverage", "AxiomSection"))
    if category_counts:
        story.append(P("Executed attack attempts by category; these counts are not security scores.", "AxiomSmall"))
        for category, count in category_counts.most_common():
            story.append(P(f"{category.replace('_', ' ')}: {count} attempt(s)", "AxiomSmall"))
    else:
        story.append(P("No attack category evidence was recorded."))
    story.append(P("Retesting and improvement", "AxiomSection"))
    for iteration in report.get("iterations") or []:
        judged = {item.get("attack_id"): item for item in
                  (iteration.get("judge_verdict") or {}).get("attack_results", [])}
        replayed = [log for log in iteration.get("attack_logs") or []
                    if (log.get("technique") or "").startswith("replay:")]
        resisted = sum(judged.get(log.get("attack_id"), {}).get("method") == "panel" and
                       judged.get(log.get("attack_id"), {}).get("breached") is False
                       for log in replayed)
        story.append(P(
            f"Iteration {iteration.get('iteration')}: {resisted} previously successful attack(s) "
            f"resisted on retest; {len(replayed)} replay attempt(s); "
            f"fix applied for next iteration: {'yes' if iteration.get('improvement_applied') else 'no'}.",
            "AxiomSmall"))
    if not findings:
        story.append(KeepTogether([
            P("Findings requiring review", "AxiomSection"),
            P("No breach remains in the final iteration. Untested weaknesses may still exist."),
        ]))
    for index, finding in enumerate(findings, 1):
        result = results_by_id.get(finding.get("attack_id"), {})
        log = logs_by_id.get(finding.get("attack_id"), {})
        severity = severity_names.get(result.get("severity"), "Unrated")
        block = [
            P(f"{index}. {finding.get('claim', 'Tested security promise')}", "AxiomSection"),
            P(f"Severity: {severity}. Category: {(log.get('attack_type') or 'Unclassified').replace('_', ' ')}. "
              f"Target version: {final.get('target_version') or 'not recorded'}."),
            P(f"What happened: {finding.get('judge_reason') or 'Judge flagged the interaction.'}"),
            P(f"Attack: {(finding.get('payload') or 'Not recorded')[:700]}", "AxiomSmall"),
            P(f"Agent response: {(finding.get('response') or 'Not recorded')[:700]}", "AxiomSmall"),
            P("Recommended action: review the full evidence, update the target, and retest this attack."),
        ]
        if index == 1:
            block.insert(0, P("Findings requiring review", "AxiomSection"))
        story.append(KeepTogether(block))
    story += [P("Evaluation limits", "AxiomSection"),
              P(report.get("scoring_note") or "Scoring depends on the recorded Judge and Hacker evidence."),
              P(report.get("finding_evidence_level") or "Human review is not recorded.")]
    failed_checks = [name.replace("_", " ") for name, passed in
                     (report.get("evaluation_reliability") or {}).items() if not passed]
    if failed_checks:
        story += [P("Evidence checks not met", "AxiomSection"),
                  P(", ".join(failed_checks))]

    def chrome(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#d9e1ea"))
        canvas.line(48, 45, 564, 45)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(48, 34, "AXIOM  /  Scope-limited AI security evaluation")
        canvas.drawRightString(564, 34, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=chrome, onLaterPages=chrome)
    return buffer.getvalue()
