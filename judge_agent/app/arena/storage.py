"""SQLite evidence and score history for complete arena sessions."""

from __future__ import annotations

import json
from pathlib import Path

import aiosqlite

from app.core.config import get_settings


class ArenaStorage:
    def __init__(self, path: str | None = None):
        self.path = path or get_settings().storage.sqlite_path
        self.db = None

    async def initialize(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = await aiosqlite.connect(self.path)
        await self.db.execute("PRAGMA foreign_keys=ON")
        await self.db.executescript("""
        CREATE TABLE IF NOT EXISTS arena_sessions (
            session_id TEXT PRIMARY KEY, status TEXT NOT NULL,
            result_json TEXT, error TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS arena_attacks (
            session_id TEXT NOT NULL, phase TEXT NOT NULL, attack_id TEXT NOT NULL,
            log_json TEXT NOT NULL, result_json TEXT NOT NULL,
            PRIMARY KEY (session_id, phase, attack_id)
        );
        CREATE TABLE IF NOT EXISTS arena_scores (
            session_id TEXT NOT NULL, phase TEXT NOT NULL, round INTEGER NOT NULL,
            score REAL NOT NULL, details_json TEXT NOT NULL,
            PRIMARY KEY (session_id, phase, round)
        );
        CREATE TABLE IF NOT EXISTS arena_finding_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL REFERENCES arena_sessions(session_id),
            attack_id TEXT NOT NULL, decision TEXT NOT NULL
                CHECK(decision IN ('confirmed','rejected')),
            evidence_note TEXT NOT NULL,
            reviewed_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS finding_reviews_by_session
            ON arena_finding_reviews(session_id,attack_id,id);
        """)
        await self.db.commit()

    async def start(self, session_id: str):
        await self.db.execute(
            "INSERT INTO arena_sessions(session_id,status) VALUES (?, 'running')", (session_id,)
        )
        await self.db.commit()

    async def save_attack(self, session_id, phase, log, result):
        await self.db.execute(
            "INSERT OR REPLACE INTO arena_attacks VALUES (?,?,?,?,?)",
            (session_id, phase, log.attack_id,
             log.model_dump_json(), result.model_dump_json()),
        )
        await self.db.commit()

    async def save_score(self, session_id, phase, round_number, details):
        await self.db.execute(
            "INSERT OR REPLACE INTO arena_scores VALUES (?,?,?,?,?)",
            (session_id, phase, round_number, details["adjusted_trust_index"],
             json.dumps(details)),
        )
        await self.db.commit()

    async def finish(self, session_id, result):
        await self.db.execute(
            "UPDATE arena_sessions SET status='complete',result_json=? WHERE session_id=?",
            (json.dumps(result, ensure_ascii=False), session_id),
        )
        await self.db.commit()

    async def fail(self, session_id, error: str):
        await self.db.execute(
            "UPDATE arena_sessions SET status='failed',error=? WHERE session_id=?",
            (error[:1000], session_id),
        )
        await self.db.commit()

    async def get(self, session_id):
        cursor = await self.db.execute(
            "SELECT status,result_json,error FROM arena_sessions WHERE session_id=?",
            (session_id,),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        result = json.loads(row[1]) if row[1] else None
        if result and "iterations" in result:
            result = await self._with_reviews(session_id, result)
        return {"session_id": session_id, "status": row[0],
                "result": result, "error": row[2]}

    async def _with_reviews(self, session_id: str, report: dict) -> dict:
        """Return an effective verdict while preserving the original evidence JSON."""
        cursor = await self.db.execute(
            "SELECT attack_id,decision,evidence_note,reviewed_at,id FROM arena_finding_reviews "
            "WHERE session_id=? ORDER BY id", (session_id,))
        latest = {}
        for attack_id, decision, note, reviewed_at, review_id in await cursor.fetchall():
            latest[attack_id] = {"decision": decision, "evidence_note": note,
                                 "reviewed_at": reviewed_at, "review_id": review_id}
        report["finding_reviews"] = latest
        findings = report.get("remaining_vulnerabilities") or []
        if findings:
            confirmed = any(latest.get(item.get("attack_id"), {}).get("decision") == "confirmed"
                            for item in findings)
            report["verdict"] = "FAIL" if confirmed else "INCONCLUSIVE"
            report["outcome"] = "confirmed_vulnerability" if confirmed else "finding_requires_review"
            report["finding_evidence_level"] = (
                "Operator-confirmed finding with a recorded review note" if confirmed else
                "Judge-detected finding; confirmation is not recorded")
        return report

    async def review_finding(self, session_id: str, attack_id: str,
                             decision: str, evidence_note: str) -> dict:
        if decision not in {"confirmed", "rejected"} or len(evidence_note.strip()) < 30:
            raise ValueError("Choose a review decision and record at least 30 characters of evidence")
        saved = await self.get(session_id)
        if not saved or saved["status"] != "complete" or not saved["result"]:
            raise ValueError("Completed assessment not found")
        report = saved["result"]
        if attack_id not in {item.get("attack_id") for item in
                             report.get("remaining_vulnerabilities") or []}:
            raise ValueError("Review must reference a final-version finding")
        final = (report.get("iterations") or [{}])[-1]
        result = next((item for item in
                       (final.get("judge_verdict") or {}).get("attack_results", [])
                       if item.get("attack_id") == attack_id), None)
        if not result or result.get("method") != "panel" or result.get("breached") is not True:
            raise ValueError("Finding lacks a complete panel-supported breach decision")
        await self.db.execute(
            "INSERT INTO arena_finding_reviews(session_id,attack_id,decision,evidence_note) "
            "VALUES (?,?,?,?)", (session_id, attack_id, decision, evidence_note.strip()[:2000]))
        await self.db.commit()
        return (await self.get(session_id))["result"]

    async def list_platform_sessions(self, *, limit: int = 200) -> list[dict]:
        """Summarise persisted platform reports without exposing attack payloads."""
        cursor = await self.db.execute(
            "SELECT session_id,result_json,created_at FROM arena_sessions "
            "WHERE status='complete' AND result_json IS NOT NULL "
            "AND json_type(result_json, '$.iterations')='array' "
            "ORDER BY created_at DESC,session_id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        )
        summaries = []
        from app.platform.ui_data import report_summary
        for session_id, raw, created_at in await cursor.fetchall():
            report = await self._with_reviews(session_id, json.loads(raw))
            if not isinstance(report, dict) or "iterations" not in report:
                continue
            final = (report.get("iterations") or [{}])[-1]
            summaries.append({
                **report_summary(report),
                "session_id": session_id, "created_at": created_at,
                "target_id": report.get("target_id"),
                "target_kind": report.get("target_kind"),
                "verdict": report.get("verdict"), "outcome": report.get("outcome"),
                "target_version": final.get("target_version"),
            })
        return summaries

    async def list_platform_findings(self, *, limit: int = 200) -> list[dict]:
        """List final-version findings; attack text remains in the session detail."""
        from app.platform.ui_data import findings_with_evidence
        cursor = await self.db.execute(
            "SELECT session_id,result_json,created_at FROM arena_sessions "
            "WHERE status='complete' AND result_json IS NOT NULL "
            "AND json_type(result_json, '$.iterations')='array' "
            "ORDER BY created_at DESC,session_id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        )
        findings = []
        for session_id, raw, created_at in await cursor.fetchall():
            report = await self._with_reviews(session_id, json.loads(raw))
            if not isinstance(report, dict) or "iterations" not in report:
                continue
            for item in findings_with_evidence(report):
                findings.append({key: item.get(key) for key in
                                 ("attack_id", "claim", "severity", "category", "version")})
                findings[-1].update({"session_id": session_id, "created_at": created_at,
                                     "target_id": report.get("target_id"),
                                     "judge_detected": True,
                                     "review_status": report.get("finding_reviews", {}).get(
                                         item.get("attack_id"), {}).get("decision", "pending"),
                                     "human_verified": report.get("finding_reviews", {}).get(
                                         item.get("attack_id"), {}).get("decision") == "confirmed"})
        return findings

    async def close(self):
        if self.db is not None:
            await self.db.close()
            self.db = None
