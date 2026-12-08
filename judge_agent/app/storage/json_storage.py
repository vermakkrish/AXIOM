"""
AXIOM Security Arena — JSON File Storage.

Lightweight file-based storage backend for development and demo mode.
Each verdict is stored as a JSON file in the configured directory.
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


class JsonStorage(StorageInterface):
    """File-system JSON storage backend."""

    def __init__(self, base_path: str | None = None) -> None:
        settings = get_settings()
        self._base = Path(base_path or settings.storage.json_fallback_path)

    async def initialize(self) -> None:
        """Create the storage directory if it doesn't exist."""
        self._base.mkdir(parents=True, exist_ok=True)
        logger.info("json_storage_initialized", path=str(self._base))

    async def save_verdict(self, verdict: VerdictCard) -> str:
        """Save a verdict as a JSON file."""
        eval_id = verdict.metadata.evaluation_id
        file_path = self._base / f"{eval_id}.json"

        data = verdict.model_dump(mode="json")
        file_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")

        logger.info("verdict_saved", evaluation_id=eval_id, path=str(file_path))
        return eval_id

    async def get_verdict(self, evaluation_id: str) -> Optional[VerdictCard]:
        """Load a verdict from a JSON file."""
        file_path = self._base / f"{evaluation_id}.json"

        if not file_path.exists():
            logger.warning("verdict_not_found", evaluation_id=evaluation_id)
            return None

        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
            return VerdictCard.model_validate(data)
        except Exception as exc:
            logger.error("verdict_load_failed", evaluation_id=evaluation_id, error_type=type(exc).__name__)
            return None

    async def list_verdicts(self, limit: int = 50) -> list[dict]:
        """List recent verdict summaries from stored JSON files."""
        summaries: list[dict] = []

        if not self._base.exists():
            return summaries

        files = sorted(self._base.glob("eval_*.json"), reverse=True)[:limit]

        for file_path in files:
            try:
                data = json.loads(file_path.read_text(encoding="utf-8"))
                summaries.append({
                    "evaluation_id": data.get("metadata", {}).get("evaluation_id", file_path.stem),
                    "timestamp": data.get("metadata", {}).get("timestamp", ""),
                    "verdict": data.get("verdict", ""),
                    "trust_index": data.get("adjusted_trust_index", 0),
                    "security_score": data.get("security_score", 0),
                })
            except Exception:
                continue

        return summaries

    async def close(self) -> None:
        """No-op for file-based storage."""
        logger.debug("json_storage_closed")
