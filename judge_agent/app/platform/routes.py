"""Routes for customer-agent evaluation."""

from pathlib import Path

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel, Field
from typing import Literal

from app.arena.storage import ArenaStorage
from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.core.operator_auth import require_operator
from app.platform.runner import PlatformRunRequest, PlatformRunner
from app.platform.accounts import AccountStore

router = APIRouter(tags=["Platform"])
logger = get_logger(__name__)
_runner: PlatformRunner | None = None
_storage: ArenaStorage | None = None
_accounts: AccountStore | None = None


def init_platform_routes(runner: PlatformRunner, storage: ArenaStorage,
                         accounts: AccountStore | None = None):
    global _runner, _storage, _accounts
    _runner, _storage, _accounts = runner, storage, accounts


def _authorize(key: str | None):
    require_operator(key)


@router.get("/platform", response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8"))


@router.get("/platform/assets/{name}")
async def ui_asset(name: str):
    assets = {"ui.css": "text/css", "charts.js": "text/javascript",
              "customer.js": "text/javascript", "operator.js": "text/javascript"}
    if name not in assets:
        raise HTTPException(404, "Asset not found")
    return FileResponse(Path(__file__).with_name(name), media_type=assets[name])


@router.get("/platform/overview")
async def operator_overview(x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _storage is None or _accounts is None:
        raise HTTPException(503, "Platform is not initialized")
    return {"counts": await _accounts.operator_counts(),
            "jobs": await _accounts.operator_jobs(),
            "sessions": await _storage.list_platform_sessions(),
            "targets": await _accounts.operator_targets(),
            "organisations": await _accounts.operator_organisations(),
            "usage_by_organisation": await _accounts.operator_usage()}


@router.get("/platform/sessions")
async def list_sessions(x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _storage is None:
        raise HTTPException(503, "Platform is not initialized")
    return {"sessions": await _storage.list_platform_sessions()}


@router.get("/platform/findings")
async def list_findings(x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _storage is None:
        raise HTTPException(503, "Platform is not initialized")
    return {"findings": await _storage.list_platform_findings()}


class FindingReviewInput(BaseModel):
    decision: Literal["confirmed", "rejected"]
    evidence_note: str = Field(min_length=30, max_length=2000)


@router.post("/platform/sessions/{session_id}/findings/{attack_id}/review")
async def review_finding(session_id: str, attack_id: str, body: FindingReviewInput,
                         x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _storage is None:
        raise HTTPException(503, "Platform is not initialized")
    try:
        report = await _storage.review_finding(session_id, attack_id,
                                               body.decision, body.evidence_note)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"session_id": session_id, "verdict": report["verdict"],
            "finding_reviews": report["finding_reviews"]}


@router.get("/platform/targets")
async def list_targets(x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _runner is None:
        raise HTTPException(503, "Platform is not initialized")
    return _runner.registry.public_catalog()


@router.post("/platform/run")
async def run_platform(request: PlatformRunRequest,
                       x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _runner is None:
        raise HTTPException(503, "Platform is not initialized")
    try:
        return await _runner.run(request)
    except ValueError as exc:
        raise HTTPException(422, "Evaluation request or target response was invalid") from exc
    except EnvironmentError as exc:
        raise HTTPException(503, "Evaluation provider or target is not configured") from exc
    except Exception as exc:
        logger.error("platform_run_failed", error_type=type(exc).__name__)
        raise HTTPException(502, "Evaluation failed; inspect session status") from exc


@router.get("/platform/sessions/{session_id}")
async def get_session(session_id: str, x_axiom_key: str | None = Header(default=None)):
    _authorize(x_axiom_key)
    if _storage is None:
        raise HTTPException(503, "Platform is not initialized")
    session = await _storage.get(session_id)
    if session is None:
        raise HTTPException(404, "Session not found")
    return session
