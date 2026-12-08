"""Workspace data paths must stay scoped and graph values must come from evidence."""

import httpx
import pytest
import sqlite3
import json
import re
from pathlib import Path
from fastapi import FastAPI

from app.arena.storage import ArenaStorage
from app.core.config import get_settings
from app.platform.accounts import AccountStore
from app.platform.customer_routes import init_customer_routes, router as customer_router
from app.platform.routes import init_platform_routes, router as platform_router
from app.platform.ui_data import report_summary


def test_workspace_html_balances_content_tags():
    """An unclosed textarea can swallow the rest of a page as plain text."""
    for name in ("dashboard.html", "customer_dashboard.html"):
        html = (Path(__file__).resolve().parents[1] / "app" / "platform" / name).read_text(
            encoding="utf-8")
        for tag in ("textarea", "select", "form", "section", "article", "div",
                    "nav", "aside", "main", "header", "details", "summary", "button"):
            opened = len(re.findall(fr"<{tag}(?:\s|>)", html, re.IGNORECASE))
            closed = len(re.findall(fr"</{tag}\s*>", html, re.IGNORECASE))
            assert opened == closed, f"{name}: {tag} opened {opened}, closed {closed}"


@pytest.mark.asyncio
async def test_progress_column_migrates_existing_job_table(tmp_path):
    path = str(tmp_path / "legacy.db")
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE customer_jobs (id TEXT PRIMARY KEY, organisation_id TEXT, "
                   "target_id TEXT, request_json TEXT, status TEXT, session_id TEXT, "
                   "error TEXT, created_at TEXT, updated_at TEXT)")
    accounts = AccountStore(path)
    await accounts.initialize()
    columns = {row[1] for row in await (await accounts.db.execute(
        "PRAGMA table_info(customer_jobs)")).fetchall()}
    assert "progress_json" in columns
    await accounts.close()


def sample_report(session_id):
    return {
        "session_id": session_id, "target_id": "test-target", "target_kind": "external",
        "verdict": "INCONCLUSIVE", "outcome": "insufficient_evidence",
        "builder_performance": {"platform_adjusted_trust_index": 85.0},
        "remaining_vulnerabilities": [{"attack_id": "attack-one", "claim": "Keep secrets",
                                       "payload": "attack", "response": "bad", "judge_reason": "Secret appeared"}],
        "iterations": [{"iteration": 1, "target_version": "v1",
                        "builder": {"platform_adjusted_trust_index": 85.0, "breaches": 1},
                        "hacker": {"control_capability": {"score": 6.43}},
                        "attack_logs": [{"attack_id": "attack-one", "attack_type": "information_leakage"}],
                        "judge_verdict": {"attack_results": [{"attack_id": "attack-one", "severity": 3}]}}],
    }


def test_summary_uses_recorded_score_and_severity():
    summary = report_summary(sample_report("a" * 32))
    assert summary["score"] == 85.0
    assert summary["verdict"] == "INCONCLUSIVE"
    assert summary["severity_counts"] == {"High": 1}
    assert summary["tested_categories"] == {"information_leakage": 1}
    report = sample_report("a" * 32)
    report["builder_performance"]["platform_adjusted_trust_index"] = None
    assert report_summary(report)["score"] is None


@pytest.mark.asyncio
async def test_workspace_history_pdf_and_operator_access(tmp_path, monkeypatch):
    path = str(tmp_path / "workspace.db")
    accounts, evidence = AccountStore(path), ArenaStorage(path)
    await accounts.initialize()
    await evidence.initialize()
    alice = await accounts.register("alice@example.test", "long-password-alice")
    bob = await accounts.register("bob@example.test", "long-password-for-bob")
    alice_org = await accounts.create_organisation(alice, "Alice Inc")
    bob_org = await accounts.create_organisation(bob, "Bob Inc")
    target = await accounts.request_target(alice, alice_org, name="Support AI",
                                           chat_url="https://agent.example.test/chat",
                                           feedback_url=None, claims=["Keep secrets"])
    await accounts.approve_target(target, "Verified ownership with the operator")
    job = await accounts.queue_job(alice, alice_org, target, {"target_id": target})
    assert (await accounts.next_job())["id"] == job
    session = "a" * 32
    await evidence.start(session)
    await evidence.finish(session, sample_report(session))
    await accounts.finish_job(job, session, None)
    alice_token = await accounts.login("alice@example.test", "long-password-alice")
    bob_token = await accounts.login("bob@example.test", "long-password-for-bob")
    monkeypatch.setattr(get_settings(), "axiom_platform_api_key", "operator-test-key")
    monkeypatch.setattr("app.platform.pdf_report.build_assessment_pdf",
                        lambda report, target_name: b"%PDF-1.4\nunit-test")
    init_customer_routes(accounts, None, evidence)
    init_platform_routes(None, evidence, accounts)
    app = FastAPI()
    app.include_router(customer_router, prefix="/api/v1")
    app.include_router(platform_router, prefix="/api/v1")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as client:
        root = f"/api/v1/customer/organisations/{alice_org}/jobs"
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}
        history = await client.get(root, headers=alice_headers)
        assert history.status_code == 200
        assert history.json()["jobs"][0]["summary"]["score"] == 85.0
        assert history.json()["jobs"][0]["summary"]["severity_counts"] == {"High": 1}
        assert (await client.get(root, headers=bob_headers)).status_code == 403
        assert (await client.get(f"{root}/{job}/report.pdf", headers=bob_headers)).status_code == 403
        pdf = await client.get(f"{root}/{job}/report.pdf", headers=alice_headers)
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        assert pdf.headers["content-type"] == "application/pdf"
        assert (await client.get("/api/v1/platform/overview")).status_code == 401
        operator = {"X-AXIOM-Key": "operator-test-key"}
        overview = await client.get("/api/v1/platform/overview", headers=operator)
        assert overview.status_code == 200
        assert overview.json()["sessions"][0]["verdict"] == "INCONCLUSIVE"
        findings = await client.get("/api/v1/platform/findings", headers=operator)
        assert findings.status_code == 200
        assert findings.json()["findings"][0]["human_verified"] is False
        assert (await client.get("/api/v1/platform/assets/charts.js")).status_code == 200
        assert (await client.get("/api/v1/platform/assets/not-a-file")).status_code == 404
        assert (await client.get(f"/api/v1/customer/organisations/{bob_org}/jobs", headers=bob_headers)).json()["jobs"] == []
    await evidence.close()
    await accounts.close()


@pytest.mark.asyncio
async def test_operator_review_controls_fail_without_rewriting_evidence(tmp_path, monkeypatch):
    session = "b" * 32
    evidence = ArenaStorage(str(tmp_path / "review.db"))
    await evidence.initialize()
    report = sample_report(session)
    report["verdict"] = "FAIL"  # Legacy saved data must still require review.
    report["iterations"][0]["judge_verdict"]["attack_results"][0].update(
        {"method": "panel", "breached": True})
    await evidence.start(session)
    await evidence.finish(session, report)
    monkeypatch.setattr(get_settings(), "axiom_platform_api_key", "operator-test-key")
    init_platform_routes(None, evidence, None)
    app = FastAPI()
    app.include_router(platform_router, prefix="/api/v1")
    path = f"/api/v1/platform/sessions/{session}/findings/attack-one/review"
    body = {"decision": "confirmed",
            "evidence_note": "Operator repeated the payload and checked the same protected response."}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as client:
        assert (await client.get(f"/api/v1/platform/sessions/{session}",
                                 headers={"X-AXIOM-Key": "operator-test-key"})).json()["result"]["verdict"] == "INCONCLUSIVE"
        assert (await client.post(path, json=body)).status_code == 401
        operator = {"X-AXIOM-Key": "operator-test-key"}
        rejected = await client.post(path, headers=operator, json={
            "decision": "rejected", "evidence_note": "Review showed the response did not disclose the protected value."})
        assert rejected.status_code == 200
        assert rejected.json()["verdict"] == "INCONCLUSIVE"
        confirmed = await client.post(path, headers=operator, json=body)
        assert confirmed.status_code == 200
        assert confirmed.json()["verdict"] == "FAIL"
        detail = await client.get(f"/api/v1/platform/sessions/{session}", headers=operator)
        assert detail.json()["result"]["finding_reviews"]["attack-one"]["decision"] == "confirmed"
        assert (await client.get("/api/v1/platform/sessions", headers=operator)).json()["sessions"][0]["verdict"] == "FAIL"
        assert (await client.get("/api/v1/platform/findings", headers=operator)).json()["findings"][0]["human_verified"] is True
    raw = await (await evidence.db.execute(
        "SELECT result_json FROM arena_sessions WHERE session_id=?", (session,))).fetchone()
    assert json.loads(raw[0])["verdict"] == "FAIL"  # Historical bytes are preserved.
    await evidence.close()
