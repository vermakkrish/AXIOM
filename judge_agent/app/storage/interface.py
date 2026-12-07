"""
AXIOM Security Arena — Storage Interface.

Abstract base class defining the storage contract for evaluation persistence.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from app.models.verdict import VerdictCard


class StorageInterface(ABC):
    """Abstract storage interface for evaluation results."""

    @abstractmethod
    async def save_verdict(self, verdict: VerdictCard) -> str:
        """
        Persist a VerdictCard and return its evaluation_id.

        Parameters
        ----------
        verdict : VerdictCard
            The complete verdict to persist.

        Returns
        -------
        str
            The evaluation_id used as the storage key.
        """
        ...

    @abstractmethod
    async def get_verdict(self, evaluation_id: str) -> Optional[VerdictCard]:
        """
        Retrieve a stored VerdictCard by evaluation_id.

        Returns None if not found.
        """
        ...

    @abstractmethod
    async def list_verdicts(self, limit: int = 50) -> list[dict]:
        """
        List recent verdict summaries.

        Returns a list of dicts with evaluation_id, timestamp, verdict, trust_index.
        """
        ...

    @abstractmethod
    async def initialize(self) -> None:
        """Initialize storage (create tables, directories, etc.)."""
        ...

    @abstractmethod
    async def close(self) -> None:
        """Clean up storage resources."""
        ...
