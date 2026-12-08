"""
AXIOM Security Arena — Application Entry Point.

Configures the FastAPI application with lifespan management,
CORS, routers, and all subsystem initialization.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import asyncio

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import init_routes, router
from app.core.config import get_settings
from app.core.logging_config import get_logger, setup_logging
from app.services.judge_pipeline import JudgePipeline
from app.storage.json_storage import JsonStorage
from app.storage.sqlite_storage import SqliteStorage
from app.utils.gemini_client import GeminiClient
from app.websocket.manager import ConnectionManager
from app.arena.routes import init_arena_routes, router as arena_router
from app.arena.runner import ArenaRunner
from app.arena.storage import ArenaStorage
from app.platform.runner import PlatformRunner
from app.platform.routes import init_platform_routes, router as platform_router
from app.platform.accounts import AccountStore
from app.platform.customer_routes import (
    customer_worker, init_customer_routes, router as customer_router,
)
from app.platform.targets import TargetRegistration

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — startup and shutdown hooks."""
    settings = get_settings()

    # ─── Setup logging ───────────────────────────────────────────
    setup_logging(settings.app.log_level)
    logger.info(
        "app_starting",
        name=settings.app.name,
        version=settings.app.version,
        demo_mode=settings.app.demo_mode,
    )

    # ─── Initialize storage ──────────────────────────────────────
    if settings.storage.type == "sqlite":
        storage = SqliteStorage()
    else:
        storage = JsonStorage()
    await storage.initialize()
    arena_storage = ArenaStorage()
    await arena_storage.initialize()

    # ─── Initialize Gemini client ────────────────────────────────
    gemini_client = GeminiClient()

    # ─── Initialize WebSocket manager ────────────────────────────
    ws_manager = ConnectionManager()

    # ─── Initialize Judge Pipeline ───────────────────────────────
    pipeline = JudgePipeline(
        gemini_client=gemini_client,
        storage=storage,
        ws_manager=ws_manager,
    )
    arena_runner = ArenaRunner(pipeline, arena_storage, ws_manager)
    platform_runner = PlatformRunner(pipeline, arena_storage, ws=ws_manager)
    accounts = AccountStore(settings.storage.sqlite_path)
    await accounts.initialize()
    for item in await accounts.approved_targets():
        platform_runner.registry.register(TargetRegistration(
            item["id"], item["chat_url"], item["feedback_url"], item["token_env"]))

    # ─── Wire up API routes ──────────────────────────────────────
    init_routes(pipeline, storage, ws_manager, gemini_client)
    init_arena_routes(arena_runner, arena_storage)
    init_platform_routes(platform_runner, arena_storage, accounts)
    init_customer_routes(accounts, platform_runner, arena_storage)
    worker = asyncio.create_task(customer_worker(accounts, platform_runner))

    logger.info("app_ready", msg="All subsystems initialized")

    yield

    # ─── Shutdown ────────────────────────────────────────────────
    worker.cancel()
    try:
        await worker
    except asyncio.CancelledError:
        pass
    await accounts.close()
    await storage.close()
    await arena_storage.close()
    logger.info("app_shutdown", msg="Clean shutdown complete")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.app.name,
        version=settings.app.version,
        description=(
            "AXIOM adversarial evaluation platform: registered customer agents or "
            "managed Gemini targets, iterative Hacker and defender feedback, "
            "the ZIP Judge's 11-stage evaluation, WebSocket observations and "
            "SQLite evidence. Results apply only to the tested scope."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ─── CORS ────────────────────────────────────────────────────
    origins = [o.strip() for o in settings.cors_origins.split(",")]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ─── Routers ─────────────────────────────────────────────────
    app.include_router(router, prefix="/api/v1")
    app.include_router(arena_router, prefix="/api/v1")
    app.include_router(platform_router, prefix="/api/v1")
    app.include_router(customer_router, prefix="/api/v1")

    return app


# ─── Module-level app for uvicorn ────────────────────────────────────
app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=8000,
        reload=settings.app.demo_mode,
        log_level=settings.app.log_level.lower(),
    )
