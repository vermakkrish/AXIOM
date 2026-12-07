"""
AXIOM Security Arena — FastAPI Dependency Injection.

Provides cached dependency functions for use with FastAPI's Depends().
"""

from __future__ import annotations

from functools import lru_cache

from app.core.config import Settings, get_settings


@lru_cache(maxsize=1)
def get_gemini_client():
    """Get the singleton GeminiClient instance."""
    from app.utils.gemini_client import GeminiClient
    return GeminiClient()


@lru_cache(maxsize=1)
def get_storage():
    """Get the singleton storage instance."""
    settings = get_settings()
    if settings.storage.type == "sqlite":
        from app.storage.sqlite_storage import SqliteStorage
        return SqliteStorage()
    else:
        from app.storage.json_storage import JsonStorage
        return JsonStorage()
