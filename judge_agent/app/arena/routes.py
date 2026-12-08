"""HTTP entry points for the integrated live arena."""

from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import HTMLResponse

from app.arena.runner import ArenaRunRequest, ArenaRunner
from app.arena.storage import ArenaStorage
from app.core.logging_config import get_logger
from app.core.operator_auth import require_operator

router = APIRouter(tags=["Arena"])
logger = get_logger(__name__)
_runner: ArenaRunner | None = None
_storage: ArenaStorage | None = None


def init_arena_routes(runner: ArenaRunner, storage: ArenaStorage) -> None:
    global _runner, _storage
    _runner, _storage = runner, storage


@router.post("/arena/run")
async def run_arena(request: ArenaRunRequest, _operator=Depends(require_operator)):
    if _runner is None:
        raise HTTPException(503, "Arena is not initialized")
    try:
        return await _runner.run(request)
    except EnvironmentError as exc:
        raise HTTPException(503, "Evaluation provider is not configured") from exc
    except Exception as exc:
        logger.error("arena_run_failed", error_type=type(exc).__name__)
        raise HTTPException(502, "Arena run failed; inspect session status") from exc


@router.get("/arena", response_class=HTMLResponse)
async def arena_dashboard():
    return HTMLResponse(Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8"))


@router.get("/arena/sessions/{session_id}")
async def get_arena_session(session_id: str, _operator=Depends(require_operator)):
    if _storage is None:
        raise HTTPException(503, "Arena is not initialized")
    session = await _storage.get(session_id)
    if session is None:
        raise HTTPException(404, "Session not found")
    return session
