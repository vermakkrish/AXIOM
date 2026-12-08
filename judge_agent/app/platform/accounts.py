"""SQLite-backed local accounts, organisations and scoped target requests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import aiosqlite
from dotenv import dotenv_values

from app.platform.targets import _validate_url
from app.core.config import get_settings


def _password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)


class JobCancellationRequested(Exception):
    """A customer requested that the worker stop at its next progress checkpoint."""


class AccountStore:
    """One local database connection; callers receive no password or token hashes."""

    def __init__(self, path: str):
        self.path = path
        self.db: aiosqlite.Connection | None = None

    async def initialize(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = await aiosqlite.connect(self.path)
        await self.db.execute("PRAGMA foreign_keys=ON")
        await self.db.executescript("""
        CREATE TABLE IF NOT EXISTS account_schema_versions (
            version INTEGER PRIMARY KEY, applied_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE,
            password_salt BLOB NOT NULL, password_digest BLOB NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS organisations (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS memberships (
            user_id TEXT NOT NULL REFERENCES users(id),
            organisation_id TEXT NOT NULL REFERENCES organisations(id),
            role TEXT NOT NULL CHECK(role IN ('owner', 'member')),
            PRIMARY KEY(user_id, organisation_id)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_limits (
            email_digest TEXT PRIMARY KEY, failures INTEGER NOT NULL,
            locked_until INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS customer_targets (
            id TEXT PRIMARY KEY, organisation_id TEXT NOT NULL REFERENCES organisations(id),
            name TEXT NOT NULL, chat_url TEXT NOT NULL, feedback_url TEXT,
            claims_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
            ownership_note TEXT NOT NULL DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            CHECK(status IN ('pending', 'approved', 'rejected'))
        );
        CREATE TABLE IF NOT EXISTS account_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT,
            organisation_id TEXT, action TEXT NOT NULL,
            subject_id TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS customer_jobs (
            id TEXT PRIMARY KEY, organisation_id TEXT NOT NULL REFERENCES organisations(id),
            target_id TEXT NOT NULL REFERENCES customer_targets(id),
            request_json TEXT NOT NULL, status TEXT NOT NULL,
            session_id TEXT, error TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            CHECK(status IN ('queued','running','complete','failed','interrupted'))
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_job_per_organisation
            ON customer_jobs(organisation_id) WHERE status IN ('queued','running');
        INSERT OR IGNORE INTO account_schema_versions(version) VALUES (1);
        INSERT OR IGNORE INTO account_schema_versions(version) VALUES (2);
        """)
        columns = {row[1] for row in await (await self.db.execute(
            "PRAGMA table_info(customer_jobs)" )).fetchall()}
        if "progress_json" not in columns:
            await self.db.execute("ALTER TABLE customer_jobs ADD COLUMN progress_json TEXT")
        await self.db.execute("INSERT OR IGNORE INTO account_schema_versions(version) VALUES (3)")
        if "cancel_requested" not in columns:
            await self.db.execute(
                "ALTER TABLE customer_jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0")
        await self.db.execute("INSERT OR IGNORE INTO account_schema_versions(version) VALUES (4)")
        target_columns = {row[1] for row in await (await self.db.execute(
            "PRAGMA table_info(customer_targets)" )).fetchall()}
        if "token_env" not in target_columns:
            await self.db.execute("ALTER TABLE customer_targets ADD COLUMN token_env TEXT")
        await self.db.execute("INSERT OR IGNORE INTO account_schema_versions(version) VALUES (5)")
        await self.db.commit()

    async def _audit(self, actor: str | None, organisation: str | None,
                     action: str, subject: str | None):
        await self.db.execute(
            "INSERT INTO account_audit(actor_id,organisation_id,action,subject_id) VALUES (?,?,?,?)",
            (actor, organisation, action, subject))

    async def register(self, email: str, password: str) -> str:
        email = email.strip().casefold()
        if "@" not in email or len(email) > 254 or len(password) < 12 or len(password) > 1024:
            raise ValueError("Use a valid email and a password of 12-1024 characters")
        salt, user_id = secrets.token_bytes(16), uuid4().hex
        try:
            await self.db.execute(
                "INSERT INTO users(id,email,password_salt,password_digest) VALUES (?,?,?,?)",
                (user_id, email, salt, _password_hash(password, salt)))
            await self._audit(user_id, None, "register", user_id)
            await self.db.commit()
        except aiosqlite.IntegrityError as exc:
            raise ValueError("Email is already registered") from exc
        return user_id

    async def login(self, email: str, password: str) -> str | None:
        normalized = email.strip().casefold()
        email_digest = hashlib.sha256(normalized.encode()).hexdigest()
        cursor = await self.db.execute(
            "SELECT failures,locked_until FROM login_limits WHERE email_digest=?", (email_digest,))
        limit = await cursor.fetchone()
        if limit and limit[1] > int(time.time()):
            return None
        cursor = await self.db.execute(
            "SELECT id,password_salt,password_digest FROM users WHERE email=?",
            (normalized,))
        row = await cursor.fetchone()
        salt = row[1] if row else b"\x00" * 16
        valid = hmac.compare_digest(_password_hash(password, salt), row[2] if row else b"\x00" * 32)
        if not row or not valid:
            failures = (limit[0] if limit else 0) + 1
            locked_until = int(time.time()) + 300 if failures >= 5 else 0
            await self.db.execute(
                "INSERT INTO login_limits VALUES (?,?,?) ON CONFLICT(email_digest) "
                "DO UPDATE SET failures=excluded.failures,locked_until=excluded.locked_until",
                (email_digest, failures, locked_until))
            await self.db.commit()
            return None
        await self.db.execute("DELETE FROM login_limits WHERE email_digest=?", (email_digest,))
        token = secrets.token_urlsafe(32)
        await self.db.execute("INSERT INTO sessions VALUES (?,?,?)",
                              (hashlib.sha256(token.encode()).hexdigest(), row[0], int(time.time()) + 8 * 3600))
        await self._audit(row[0], None, "login", row[0])
        await self.db.commit()
        return token

    async def authenticate(self, token: str) -> str | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        cursor = await self.db.execute(
            "SELECT user_id FROM sessions WHERE token_digest=? AND expires_at>?",
            (digest, int(time.time())))
        row = await cursor.fetchone()
        return row[0] if row else None

    async def logout(self, token: str):
        digest = hashlib.sha256(token.encode()).hexdigest()
        await self.db.execute("DELETE FROM sessions WHERE token_digest=?", (digest,))
        await self.db.commit()

    async def create_organisation(self, owner: str, name: str) -> str:
        name = name.strip()
        if not 2 <= len(name) <= 100:
            raise ValueError("Organisation name must be 2-100 characters")
        organisation_id = uuid4().hex
        await self.db.execute("INSERT INTO organisations(id,name) VALUES (?,?)", (organisation_id, name))
        await self.db.execute("INSERT INTO memberships VALUES (?,?,'owner')", (owner, organisation_id))
        await self._audit(owner, organisation_id, "create_organisation", organisation_id)
        await self.db.commit()
        return organisation_id

    async def role(self, user_id: str, organisation_id: str) -> str | None:
        cursor = await self.db.execute(
            "SELECT role FROM memberships WHERE user_id=? AND organisation_id=?",
            (user_id, organisation_id))
        row = await cursor.fetchone()
        return row[0] if row else None

    async def list_organisations(self, user_id: str) -> list[dict]:
        cursor = await self.db.execute(
            "SELECT o.id,o.name,m.role FROM organisations o JOIN memberships m "
            "ON o.id=m.organisation_id WHERE m.user_id=? ORDER BY o.name", (user_id,))
        return [{"id": row[0], "name": row[1], "role": row[2]}
                for row in await cursor.fetchall()]

    async def add_member(self, actor: str, organisation_id: str, email: str) -> bool:
        if await self.role(actor, organisation_id) != "owner":
            raise PermissionError("Organisation owner role required")
        cursor = await self.db.execute("SELECT id FROM users WHERE email=?", (email.strip().casefold(),))
        row = await cursor.fetchone()
        if not row:
            return False
        await self.db.execute("INSERT OR IGNORE INTO memberships VALUES (?,?,'member')",
                              (row[0], organisation_id))
        await self._audit(actor, organisation_id, "add_member", row[0])
        await self.db.commit()
        return True

    async def request_target(self, actor: str, organisation_id: str, *, name: str,
                             chat_url: str, feedback_url: str | None,
                             claims: list[str]) -> str:
        if await self.role(actor, organisation_id) != "owner":
            raise PermissionError("Organisation owner role required")
        _validate_url(chat_url, False)
        if feedback_url:
            _validate_url(feedback_url, False)
            if urlsplit(feedback_url).netloc != urlsplit(chat_url).netloc:
                raise ValueError("Feedback URL must use the same host as chat URL")
        if not 2 <= len(name.strip()) <= 100 or not 1 <= len(claims) <= 5 or any(
                not claim.strip() or len(claim) > 500 for claim in claims):
            raise ValueError("Provide a target name and 1-5 nonempty security claims")
        target_id = uuid4().hex
        await self.db.execute(
            "INSERT INTO customer_targets(id,organisation_id,name,chat_url,feedback_url,claims_json) "
            "VALUES (?,?,?,?,?,?)",
            (target_id, organisation_id, name.strip(), chat_url, feedback_url, json.dumps(claims)))
        await self._audit(actor, organisation_id, "request_target", target_id)
        await self.db.commit()
        return target_id

    async def list_targets(self, actor: str, organisation_id: str) -> list[dict]:
        if not await self.role(actor, organisation_id):
            raise PermissionError("Organisation membership required")
        cursor = await self.db.execute(
            "SELECT id,name,chat_url,feedback_url,claims_json,status FROM customer_targets "
            "WHERE organisation_id=? ORDER BY created_at DESC", (organisation_id,))
        rows = await cursor.fetchall()
        return [{"id": row[0], "name": row[1], "chat_url": row[2],
                 "feedback_supported": bool(row[3]), "claims": json.loads(row[4]),
                 "status": row[5]} for row in rows]

    async def get_target(self, actor: str, organisation_id: str, target_id: str) -> dict | None:
        if not await self.role(actor, organisation_id):
            raise PermissionError("Organisation membership required")
        cursor = await self.db.execute(
            "SELECT id,chat_url,feedback_url,claims_json,status FROM customer_targets "
            "WHERE id=? AND organisation_id=?", (target_id, organisation_id))
        row = await cursor.fetchone()
        return {"id": row[0], "chat_url": row[1], "feedback_url": row[2],
                "claims": json.loads(row[3]), "status": row[4]} if row else None

    async def approve_target(self, target_id: str, ownership_note: str,
                             token_env: str | None = None) -> bool:
        if len(ownership_note.strip()) < 20:
            raise ValueError("Record concrete ownership verification evidence before approval")
        if token_env:
            if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", token_env):
                raise ValueError("Credential variable must use uppercase letters, digits and underscores")
            # The name is stored, never the credential value. Fail before approval
            # if the server is not configured to authenticate to this target.
            credential = os.getenv(token_env) or dotenv_values(
                Path(__file__).resolve().parents[2] / ".env").get(token_env)
            if not credential:
                raise ValueError("Target credential variable is not configured on the server")
        cursor = await self.db.execute(
            "UPDATE customer_targets SET status='approved',ownership_note=?,token_env=? "
            "WHERE id=? AND status='pending'", (ownership_note[:1000], token_env, target_id))
        if cursor.rowcount == 1:
            await self._audit(None, None, "approve_target", target_id)
        await self.db.commit()
        return cursor.rowcount == 1

    async def approved_targets(self) -> list[dict]:
        cursor = await self.db.execute(
            "SELECT id,chat_url,feedback_url,token_env FROM customer_targets WHERE status='approved'")
        return [{"id": row[0], "chat_url": row[1], "feedback_url": row[2],
                 "token_env": row[3]}
                for row in await cursor.fetchall()]

    async def queue_job(self, actor: str, organisation_id: str, target_id: str,
                        request: dict) -> str:
        target = await self.get_target(actor, organisation_id, target_id)
        if not target or target["status"] != "approved":
            raise PermissionError("Target is not approved for testing")
        cursor = await self.db.execute(
            "SELECT COUNT(*) FROM customer_jobs WHERE organisation_id=? AND status IN ('queued','running')",
            (organisation_id,))
        if (await cursor.fetchone())[0] >= 1:
            raise ValueError("Only one active evaluation per organisation is allowed")
        cursor = await self.db.execute(
            "SELECT COUNT(*) FROM customer_jobs WHERE organisation_id=? "
            "AND created_at>=datetime('now','-1 day')", (organisation_id,))
        if (await cursor.fetchone())[0] >= get_settings().axiom_org_daily_job_limit:
            raise ValueError("Daily evaluation limit reached for this organisation")
        job_id = uuid4().hex
        await self.db.execute(
            "INSERT INTO customer_jobs(id,organisation_id,target_id,request_json,status) VALUES (?,?,?,?,'queued')",
            (job_id, organisation_id, target_id, json.dumps(request)))
        await self._audit(actor, organisation_id, "queue_evaluation", job_id)
        await self.db.commit()
        return job_id

    async def next_job(self) -> dict | None:
        cursor = await self.db.execute(
            "SELECT id,organisation_id,target_id,request_json FROM customer_jobs "
            "WHERE status='queued' ORDER BY created_at,id LIMIT 1")
        row = await cursor.fetchone()
        if not row:
            return None
        claimed = await self.db.execute(
            "UPDATE customer_jobs SET status='running',updated_at=CURRENT_TIMESTAMP "
            "WHERE id=? AND status='queued'", (row[0],))
        await self.db.commit()
        if claimed.rowcount != 1:
            return None
        return {"id": row[0], "organisation_id": row[1], "target_id": row[2],
                "request": json.loads(row[3])}

    async def finish_job(self, job_id: str, session_id: str | None, error: str | None):
        await self.db.execute(
            "UPDATE customer_jobs SET status=CASE WHEN cancel_requested=1 THEN 'interrupted' "
            "WHEN ? IS NOT NULL THEN 'failed' ELSE 'complete' END,"
            "session_id=COALESCE(?,session_id),"
            "error=CASE WHEN cancel_requested=1 THEN 'Cancelled by organisation owner' ELSE ? END,"
            "updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='running'",
            (error, session_id, error[:500] if error else None, job_id))
        await self.db.commit()

    async def cancel_job(self, actor: str, organisation_id: str, job_id: str) -> bool:
        """Stop a queued job immediately or flag a running job for a safe checkpoint."""
        if await self.role(actor, organisation_id) != "owner":
            raise PermissionError("Organisation owner role required")
        cursor = await self.db.execute(
            "UPDATE customer_jobs SET cancel_requested=1,"
            "status=CASE WHEN status='queued' THEN 'interrupted' ELSE status END,"
            "error=CASE WHEN status='queued' THEN 'Cancelled by organisation owner' ELSE error END,"
            "updated_at=CURRENT_TIMESTAMP WHERE id=? AND organisation_id=? "
            "AND status IN ('queued','running') AND cancel_requested=0",
            (job_id, organisation_id),
        )
        if cursor.rowcount:
            await self._audit(actor, organisation_id, "cancel_evaluation", job_id)
        await self.db.commit()
        return cursor.rowcount == 1

    async def update_job_progress(self, job_id: str, progress: dict):
        """Persist tenant-scoped counts and stage labels, never prompts or responses."""
        cursor = await self.db.execute(
            "SELECT cancel_requested FROM customer_jobs WHERE id=? AND status='running'",
            (job_id,),
        )
        row = await cursor.fetchone()
        if row and row[0]:
            raise JobCancellationRequested("Evaluation cancelled by organisation owner")
        await self.db.execute(
            "UPDATE customer_jobs SET progress_json=?,"
            "session_id=COALESCE(?,session_id),updated_at=CURRENT_TIMESTAMP "
            "WHERE id=? AND status='running'",
            (json.dumps(progress), progress.get("session_id"), job_id),
        )
        await self.db.commit()

    async def interrupt_jobs_after_restart(self):
        await self.db.execute(
            "UPDATE customer_jobs SET status='interrupted',"
            "error=CASE WHEN cancel_requested=1 THEN 'Cancelled by organisation owner' "
            "ELSE 'Worker stopped before completion' END WHERE status='running'")
        await self.db.commit()

    async def get_job(self, actor: str, organisation_id: str, job_id: str) -> dict | None:
        if not await self.role(actor, organisation_id):
            raise PermissionError("Organisation membership required")
        cursor = await self.db.execute(
            "SELECT id,target_id,status,session_id,error,created_at,updated_at,progress_json,cancel_requested "
            "FROM customer_jobs WHERE id=? AND organisation_id=?", (job_id, organisation_id))
        row = await cursor.fetchone()
        if not row:
            return None
        job = dict(zip(("id","target_id","status","session_id","error",
                        "created_at","updated_at","progress_json","cancel_requested"), row))
        job["progress"] = json.loads(job.pop("progress_json")) if job["progress_json"] else None
        return job

    async def list_jobs(self, actor: str, organisation_id: str, *, limit: int = 100) -> list[dict]:
        """Return only jobs owned by an organisation the caller belongs to."""
        if not await self.role(actor, organisation_id):
            raise PermissionError("Organisation membership required")
        cursor = await self.db.execute(
            "SELECT j.id,j.target_id,t.name,j.status,j.session_id,j.error,"
            "j.created_at,j.updated_at FROM customer_jobs j "
            "JOIN customer_targets t ON t.id=j.target_id "
            "WHERE j.organisation_id=? ORDER BY j.created_at DESC,j.id DESC LIMIT ?",
            (organisation_id, max(1, min(limit, 500))),
        )
        keys = ("id", "target_id", "target_name", "status", "session_id",
                "error", "created_at", "updated_at")
        return [dict(zip(keys, row)) for row in await cursor.fetchall()]

    async def operator_counts(self) -> dict:
        """Small aggregate for the authenticated operator UI; no secrets or URLs."""
        counts = {}
        for name, table in (("organisations", "organisations"),
                            ("users", "users"), ("targets", "customer_targets"),
                            ("jobs", "customer_jobs")):
            cursor = await self.db.execute(f"SELECT COUNT(*) FROM {table}")
            counts[name] = (await cursor.fetchone())[0]
        cursor = await self.db.execute(
            "SELECT status,COUNT(*) FROM customer_jobs GROUP BY status")
        counts["jobs_by_status"] = dict(await cursor.fetchall())
        return counts

    async def operator_jobs(self, *, limit: int = 200) -> list[dict]:
        cursor = await self.db.execute(
            "SELECT j.id,j.organisation_id,o.name,j.target_id,t.name,j.status,"
            "j.session_id,j.created_at,j.updated_at,j.error "
            "FROM customer_jobs j JOIN organisations o ON o.id=j.organisation_id "
            "JOIN customer_targets t ON t.id=j.target_id "
            "ORDER BY j.created_at DESC,j.id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        )
        keys = ("id", "organisation_id", "organisation_name", "target_id",
                "target_name", "status", "session_id", "created_at", "updated_at", "error")
        return [dict(zip(keys, row)) for row in await cursor.fetchall()]

    async def operator_targets(self) -> list[dict]:
        cursor = await self.db.execute(
            "SELECT t.id,t.name,t.organisation_id,o.name,t.chat_url,t.status,"
            "t.ownership_note,t.created_at FROM customer_targets t "
            "JOIN organisations o ON o.id=t.organisation_id "
            "ORDER BY t.created_at DESC,t.id DESC")
        keys = ("id", "name", "organisation_id", "organisation_name", "chat_url",
                "status", "ownership_note", "created_at")
        return [dict(zip(keys, row)) for row in await cursor.fetchall()]

    async def operator_organisations(self) -> list[dict]:
        cursor = await self.db.execute("SELECT id,name,created_at FROM organisations ORDER BY name")
        return [{"id": row[0], "name": row[1], "created_at": row[2]}
                for row in await cursor.fetchall()]

    async def operator_usage(self) -> list[dict]:
        """Aggregate measured customer-run usage without disclosing payloads."""
        cursor = await self.db.execute(
            "SELECT j.organisation_id, COUNT(*), "
            "SUM(CASE WHEN json_extract(s.result_json,'$.usage') IS NOT NULL THEN 1 ELSE 0 END), "
            "SUM(CAST(json_extract(s.result_json,'$.execution_budget.used') AS INTEGER)), "
            "SUM(CAST(json_extract(s.result_json,'$.usage.managed_gateway_generation_requests') AS INTEGER)), "
            "SUM(CAST(json_extract(s.result_json,'$.usage.duration_seconds') AS REAL)) "
            "FROM customer_jobs j JOIN arena_sessions s ON s.session_id=j.session_id "
            "WHERE j.status='complete' AND s.status='complete' "
            "GROUP BY j.organisation_id")
        return [{"organisation_id": row[0], "completed_jobs": row[1],
                 "measured_usage_jobs": row[2], "attacks_executed": row[3],
                 "managed_gateway_generation_requests": row[4],
                 "duration_seconds": round(row[5], 3) if row[5] is not None else None}
                for row in await cursor.fetchall()]

    async def close(self):
        if self.db:
            await self.db.close()
            self.db = None
