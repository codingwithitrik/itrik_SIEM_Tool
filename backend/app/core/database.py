from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from sqlalchemy.pool import StaticPool

from app.core.config import settings


_url = settings.DATABASE_URL
_engine_args: dict = {"pool_pre_ping": True}

if _url.startswith("sqlite"):
    # SQLite is used by the automated tests only.
    _engine_args["connect_args"] = {"check_same_thread": False}
    if _url in ("sqlite://", "sqlite:///") or ":memory:" in _url:
        _engine_args["poolclass"] = StaticPool
else:
    _engine_args["pool_size"] = 10
    _engine_args["max_overflow"] = 10

engine = create_engine(_url, **_engine_args)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


ALERT_MITRE_COLUMNS = {
    "mitre_tactic_id": "VARCHAR(10)",
    "mitre_tactic": "VARCHAR(100)",
    "mitre_technique_id": "VARCHAR(12)",
    "mitre_technique": "VARCHAR(255)",
}


def ensure_alert_mitre_columns() -> None:
    """create_all() never alters an existing table, so databases created before
    MITRE support need the new alert columns added. Safe to run on every start.
    Replace with an Alembic migration before a production deployment."""
    from sqlalchemy import inspect, text

    existing = {c["name"] for c in inspect(engine).get_columns("alerts")}
    with engine.begin() as conn:
        for name, ddl in ALERT_MITRE_COLUMNS.items():
            if name not in existing:
                conn.execute(text(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}"))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_alerts_mitre_tactic_id ON alerts (mitre_tactic_id)"
        ))
