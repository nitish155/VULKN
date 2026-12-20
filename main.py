"""VULKN Main FastAPI Backend Application."""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from auth_service.router import router as auth_router
from database import init_db
from routers.reports import router as reports_router
from routers.scan import router as scan_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if os.getenv("SKIP_DB_INIT", "false").lower() not in ("1", "true"):
        init_db()
    yield


app = FastAPI(
    title="VULKN",
    description="AI-Powered Web Application Security Scanner",
    version="0.2.0",
    lifespan=lifespan,
)

cors_origins_env = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
allowed_origins = [origin.strip() for origin in cors_origins_env.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)

app.include_router(auth_router)
app.include_router(scan_router)
app.include_router(reports_router)


@app.get("/health")
def health():
    return {
        "status": "online",
        "service": "VULKN API",
        "version": "0.2.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
