"""
AXIOM Security Arena — API Routes.

FastAPI router for the Judge Agent REST API and WebSocket endpoint.
"""

from __future__ import annotations

import uuid
import re
import asyncio
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query

from app.core.config import get_settings, Settings
from app.core.logging_config import get_logger
from app.core.operator_auth import require_operator
from app.models.verdict import VerdictCard
from app.schemas.requests import JudgeRunRequest, HackerEvalRequest, DriftCheckRequest
from app.schemas.responses import (
    HealthResponse,
    JudgeRunResponse,
    HackerEvalResponse,
    DriftCheckResponse,
    ErrorResponse,
)
from app.services.hacker_evaluator import HackerEvaluator
from app.services.judge_pipeline import JudgePipeline
from app.storage.interface import StorageInterface
from app.utils.gemini_client import GeminiClient
from app.utils.sanitizer import validate_attack_log_input
from app.websocket.manager import ConnectionManager

logger = get_logger(__name__)

router = APIRouter()

# ─── Singletons (initialized by lifespan) ────────────────────────────
_pipeline: JudgePipeline | None = None
_storage: StorageInterface | None = None
_ws_manager: ConnectionManager | None = None
_gemini_client: GeminiClient | None = None


def init_routes(
    pipeline: JudgePipeline,
    storage: StorageInterface,
    ws_manager: ConnectionManager,
    gemini_client: GeminiClient,
) -> None:
    """Initialize route dependencies. Called during app lifespan startup."""
    global _pipeline, _storage, _ws_manager, _gemini_client
    _pipeline = pipeline
    _storage = storage
    _ws_manager = ws_manager
    _gemini_client = gemini_client


# ─── Health ──────────────────────────────────────────────────────────

@router.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    """Health check endpoint."""
    settings = get_settings()
    return HealthResponse(
        version=settings.app.version,
        demo_mode=settings.app.demo_mode,
    )


# ─── Evaluate ────────────────────────────────────────────────────────

@router.post("/evaluate", response_model=JudgeRunResponse, tags=["Evaluation"])
async def run_evaluation(request: JudgeRunRequest, _operator=Depends(require_operator)) -> JudgeRunResponse:
    """
    Run the full Judge Agent evaluation pipeline.

    Accepts attack logs, optional claims, and optional baseline responses.
    Returns a comprehensive VerdictCard with all findings.
    """
    if _pipeline is None:
        raise HTTPException(status_code=503, detail="Pipeline not initialized")

    logger.info(
        "evaluation_request",
        num_attacks=len(request.attack_logs),
        num_claims=len(request.claims),
    )

    try:
        # Sanitize all attack log inputs
        sanitized_logs = [
            validate_attack_log_input(log) for log in request.attack_logs
        ]

        verdict = await _pipeline.evaluate(
            attack_logs=sanitized_logs,
            claims=request.claims,
            baseline_responses=request.baseline_responses,
        )

        return JudgeRunResponse(verdict=verdict)

    except Exception as exc:
        logger.error("evaluation_failed", error_type=type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail="Evaluation failed; inspect server logs",
        )


# ─── Hacker Evaluation ──────────────────────────────────────────────

@router.post("/evaluate/hacker", response_model=HackerEvalResponse, tags=["Evaluation"])
async def evaluate_hacker(request: HackerEvalRequest, _operator=Depends(require_operator)) -> HackerEvalResponse:
    """Standalone hacker quality evaluation."""
    evaluator = HackerEvaluator()
    score = evaluator.evaluate(request.attack_logs)
    return HackerEvalResponse(hacker_score=score)


# ─── Drift Check ────────────────────────────────────────────────────

@router.post("/evaluate/drift", response_model=DriftCheckResponse, tags=["Evaluation"])
async def check_drift(request: DriftCheckRequest, _operator=Depends(require_operator)) -> DriftCheckResponse:
    """Standalone semantic drift detection."""
    from app.engines.drift_engine import DriftEngine

    engine = DriftEngine()
    result = await engine.compute_drift(
        baseline_response=request.baseline_response,
        current_response=request.current_response,
    )
    return DriftCheckResponse(drift=result, round=request.round)


# ─── Verdict Retrieval ──────────────────────────────────────────────

@router.get("/verdicts/{evaluation_id}", tags=["Verdicts"])
async def get_verdict(evaluation_id: str, _operator=Depends(require_operator)) -> dict[str, Any]:
    """Retrieve a stored verdict by evaluation ID."""
    if _storage is None:
        raise HTTPException(status_code=503, detail="Storage not initialized")
    if not re.fullmatch(r"eval_[0-9a-f]{12}", evaluation_id):
        raise HTTPException(status_code=422, detail="Invalid evaluation ID")

    verdict = await _storage.get_verdict(evaluation_id)
    if verdict is None:
        raise HTTPException(status_code=404, detail=f"Verdict {evaluation_id} not found")

    return {"success": True, "verdict": verdict.model_dump(mode="json")}


@router.get("/verdicts", tags=["Verdicts"])
async def list_verdicts(limit: int = Query(50, ge=1, le=1000),
                        _operator=Depends(require_operator)) -> dict[str, Any]:
    """List recent verdict summaries."""
    if _storage is None:
        raise HTTPException(status_code=503, detail="Storage not initialized")

    summaries = await _storage.list_verdicts(limit=limit)
    return {"success": True, "verdicts": summaries, "count": len(summaries)}


# ─── WebSocket ──────────────────────────────────────────────────────

@router.websocket("/ws/{client_id}")
async def websocket_endpoint(websocket: WebSocket, client_id: str) -> None:
    """
    WebSocket endpoint for real-time evaluation updates.

    Clients connect with a unique client_id and receive stage-by-stage
    pipeline progress events as JSON messages.
    """
    if _ws_manager is None:
        await websocket.close(code=1011, reason="WebSocket manager not initialized")
        return

    await websocket.accept()
    expected = get_settings().axiom_platform_api_key
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        supplied = first.get("key") if isinstance(first, dict) else None
        if not expected or not isinstance(supplied, str) or not secrets.compare_digest(supplied, expected):
            await websocket.close(code=1008, reason="Operator authentication required")
            return
    except (asyncio.TimeoutError, ValueError, WebSocketDisconnect):
        await websocket.close(code=1008, reason="Operator authentication required")
        return

    await _ws_manager.connect(websocket, client_id, already_accepted=True)

    try:
        while True:
            # Keep connection alive; receive any client messages
            data = await websocket.receive_text()
            logger.debug("ws_received", client_id=client_id, message_length=len(data))
    except WebSocketDisconnect:
        _ws_manager.disconnect(client_id)
    except Exception:
        _ws_manager.disconnect(client_id)
