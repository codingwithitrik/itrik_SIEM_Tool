from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.bootstrap import bootstrap_admin
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine, ensure_alert_mitre_columns

# Importing the models registers every table on Base.metadata.
from app import models  # noqa: F401

from app.api.ai import router as ai_router
from app.api.alerts import router as alerts_router
from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.events import ingest_router, router as events_router
from app.api.health import router as health_router
from app.api.rules import router as rules_router
from app.api.tickets import router as tickets_router
from app.api.stats import router as stats_router
from app.api.users import router as users_router


@asynccontextmanager
async def lifespan(app: FastAPI):

    # Creates missing tables on startup (fine for development).
    # Add Alembic migrations before a production deployment.
    Base.metadata.create_all(bind=engine)
    ensure_alert_mitre_columns()

    db = SessionLocal()
    try:
        bootstrap_admin(db)
    finally:
        db.close()

    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Security Information and Event Management platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

for router in (
    health_router,
    auth_router,
    events_router,
    ingest_router,
    alerts_router,
    rules_router,
    tickets_router,
    users_router,
    audit_router,
    ai_router,
    stats_router,
):
    app.include_router(router, prefix=settings.API_PREFIX)


@app.get("/")
def root():
    return {
        "application": "SOC Central",
        "message": "SIEM API is running",
        "documentation": "/docs",
    }
