"""SQLAlchemy 2.0 database engine and session management."""

from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

settings = get_settings()

connect_args = (
    {"check_same_thread": False, "timeout": 15}
    if settings.database_url.startswith("sqlite")
    else {}
)
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)


@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
    """Enforce SQLite foreign key constraints and WAL mode on every connection."""
    if settings.database_url.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


class Base(DeclarativeBase):
    """Declarative base for all VeriGuild ORM models."""


def ensure_schema_upgrades() -> None:
    """Apply lightweight backward-compatible SQLite column additions if upgrading an older DB."""
    if not settings.database_url.startswith("sqlite"):
        return
    with engine.begin() as conn:
        agent_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(agents)")).fetchall()}
        if agent_cols and "external_url" not in agent_cols:
            conn.execute(text("ALTER TABLE agents ADD COLUMN external_url VARCHAR(256)"))

        task_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(tasks)")).fetchall()}
        if task_cols:
            if "policy_invariants_json" not in task_cols:
                conn.execute(text("ALTER TABLE tasks ADD COLUMN policy_invariants_json TEXT NOT NULL DEFAULT '{}'"))
            if "policy_envelope_hash" not in task_cols:
                conn.execute(text("ALTER TABLE tasks ADD COLUMN policy_envelope_hash CHAR(64) NOT NULL DEFAULT ''"))
            if "policy_envelope_json" not in task_cols:
                conn.execute(text("ALTER TABLE tasks ADD COLUMN policy_envelope_json TEXT NOT NULL DEFAULT '{}'"))

        ticket_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(delegation_tickets)")).fetchall()}
        if ticket_cols and "policy_envelope_hash" not in ticket_cols:
            conn.execute(text("ALTER TABLE delegation_tickets ADD COLUMN policy_envelope_hash CHAR(64) NOT NULL DEFAULT ''"))


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
