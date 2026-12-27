"""FastAPI entrypoint for VeriGuild unified local server."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, SessionLocal, engine, ensure_schema_upgrades, get_db
from app.routers.api_v1 import router as api_router
from app.schemas import HealthResponse
from app.seed import seed_network

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite tables and cold-start 9-agent roster on boot."""
    Base.metadata.create_all(bind=engine)
    ensure_schema_upgrades()
    db = SessionLocal()
    try:
        seed_network(db)
    finally:
        db.close()
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["X-Operator-Token", "X-Operator-Id", "Content-Type"],
)

app.include_router(api_router)


@app.get(f"{settings.api_prefix}/health", response_model=HealthResponse, tags=["health"])
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Verify API and SQLite connectivity."""
    db.execute(text("SELECT 1"))
    return HealthResponse(
        status="ok",
        db="connected",
        demo_mode=settings.demo_mode or not bool(settings.gemini_api_key),
    )


_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/", include_in_schema=False)
    def serve_spa() -> FileResponse:
        """Serve the built React UI from http://127.0.0.1:8000."""
        return FileResponse(str(_FRONTEND_DIST / "index.html"))
