"""Ensure veriguild.db is restored to a clean 9-agent seeded state after pytest finishes."""

from collections.abc import Generator

import pytest

from app.database import Base, SessionLocal, engine
from app.seed import seed_network


@pytest.fixture(scope="session", autouse=True)
def _restore_clean_seed_after_suite() -> Generator[None, None, None]:
    yield
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_network(db, force_reset=True)
    finally:
        db.close()
