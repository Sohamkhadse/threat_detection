import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .auth import ensure_single_admin
from .config import get_settings
from .database import close_db, connect_db
from .routers import agents, auth, dashboard, intelligence, scans, watchdog
from .services.watchdog_service import start_watchdog_task, stop_watchdog_task
from .ws_manager import ws_manager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("ai_agent_hunter")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logger.info("Starting %s — connecting to MongoDB (%s)...", settings.APP_NAME, settings.MONGODB_DB_NAME)
    await connect_db()
    logger.info("MongoDB connected and indexes ensured.")
    await ensure_single_admin()
    start_watchdog_task()
    logger.info("24/7 AI Threat Watchdog background service initialized.")
    yield
    await stop_watchdog_task()
    await close_db()
    logger.info("MongoDB connection closed.")


settings = get_settings()
app = FastAPI(
    title="AI Agent Hunter API",
    description=(
        "Full-stack AI cybersecurity intelligence platform. "
        "Discover. Monitor. Detect. Secure. "
        "Passive-by-default security assessments backed by real internet integrations and MongoDB."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(agents.router)
app.include_router(scans.router)
app.include_router(intelligence.router)
app.include_router(watchdog.router)


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "tagline": "Discover. Monitor. Detect. Secure.",
        "version": "1.0.0",
    }


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive; ignore client pings
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)

