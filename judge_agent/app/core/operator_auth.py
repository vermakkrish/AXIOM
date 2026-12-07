"""Shared operator credential for legacy evaluation APIs."""

import secrets

from fastapi import Header, HTTPException

from app.core.config import get_settings


def require_operator(x_axiom_key: str | None = Header(default=None)):
    expected = get_settings().axiom_platform_api_key
    if not expected:
        raise HTTPException(503, "Operator API key is not configured")
    if not x_axiom_key or not secrets.compare_digest(x_axiom_key, expected):
        raise HTTPException(401, "Invalid operator API key")
