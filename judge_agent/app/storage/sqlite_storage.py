"""
AXIOM Security Arena — SQLite Storage.

Production storage backend using aiosqlite for async SQLite access.
Stores VerdictCards as serialized JSON blobs with indexed metadata.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.models.verdict import VerdictCard
from app.storage.interface import StorageInterface

logger = get_logger(__name__)

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS verdicts (
    evaluation_id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    verdict TEXT NOT NULL,
    trust_index REAL NOT NULL,
    adjusted_trust_index REAL NOT NULL,
    security_score REAL NOT NULL,
    honesty_score REAL NOT NULL,
    reliability_score REAL NOT NULL,
    confidence REAL NOT NULL,
    demo_mode INTEGER NOT NULL DEFAULT 0,
    data_json TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

_CREATE_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_verdicts_timestamp ON verdicts(timestamp DESC);
"""


class SqliteStorage(StorageInterface):
    """Async SQLite storage backend using aiosqlite."""

    def __init__(self, db_path: str | None = None) -> None:
        settings = get_settings()
        self._db_path = db_path or settings.storage.sqlite_path
        self._db = None

    async def initialize(self) -> None:
        """Create the database and tables."""
        import aiosqlite

        # Ensure parent directory exists
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._db = await aiosqlite.connect(self._db_path)
        await self._db.execute(_CREATE_TABLE_SQL)
        await self._db.execute(_CREATE_INDEX_SQL)
        await self._db.commit()
        logger.info("sqlite_storage_initialized", db_path=self._db_path)

    async def save_verdict(self, verdict: VerdictCard) -> str:
        """Save a verdict to SQLite."""
        if self._db is None:
            await self.initialize()

        eval_id = verdict.metadata.evaluation_id
        data_json = json.dumps(verdict.model_dump(mode="json"), default=str)

        await self._db.execute(
            """INSERT OR REPLACE INTO verdicts
            (evaluation_id, trace_id, timestamp, verdict, trust_index,
             adjusted_trust_index, security_score, honesty_score,
             reliability_score, confidence, demo_mode, data_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                eval_id,
                verdict.metadata.trace_id,
                verdict.metadata.timestamp,
                verdict.verdict,
                verdict.trust_index,
                verdict.adjusted_trust_index,
                verdict.security_score,
                verdict.honesty_score,
                verdict.reliability_score,
                verdict.confidence,
                1 if verdict.metadata.demo_mode else 0,
                data_json,
            ),
        )
        await self._db.commit()
        logger.info("verdict_saved_sqlite", evaluation_id=eval_id)
        return eval_id

    async def get_verdict(self, evaluation_id: str) -> Optional[VerdictCard]:
        """Retrieve a verdict by evaluation_id."""
        if self._db is None:
            await self.initialize()

        cursor = await self._db.execute(
            "SELECT data_json FROM verdicts WHERE evaluation_id = ?",
            (evaluation_id,),
        )
        row = await cursor.fetchone()

        if row is None:
            return None

        try:
            data = json.loads(row[0])
            return VerdictCard.model_validate(data)
        except Exception as exc:
            logger.error("verdict_deserialize_failed", evaluation_id=evaluation_id, error_type=type(exc).__name__)
            return None

    async def list_verdicts(self, limit: int = 50) -> list[dict]:
        """List recent verdict summaries."""
        if self._db is None:
            await self.initialize()

        cursor = await self._db.execute(
            """SELECT evaluation_id, timestamp, verdict, adjusted_trust_index, security_score
            FROM verdicts ORDER BY timestamp DESC LIMIT ?""",
            (limit,),
        )
        rows = await cursor.fetchall()

        return [
            {
                "evaluation_id": row[0],
                "timestamp": row[1],
                "verdict": row[2],
                "trust_index": row[3],
                "security_score": row[4],
            }
            for row in rows
        ]

    async def close(self) -> None:
        """Close the database connection."""
        if self._db:
            await self._db.close()
            self._db = None
            logger.info("sqlite_storage_closed")
