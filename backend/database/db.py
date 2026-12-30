"""SQLAlchemy database engine and session management."""

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from backend.config import get_settings

settings = get_settings()

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Yield a SQLAlchemy session and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all database tables and safely add new columns if upgrading an existing DB."""
    from sqlalchemy import text
    from backend.models import scan  # noqa: F401
    Base.metadata.create_all(bind=engine)
    # Safe migration for existing SQLite databases created before redaction_count was added
    with engine.connect() as conn:
        cols = [row[1] for row in conn.execute(text("PRAGMA table_info(scan_records)")).fetchall()]
        if "redaction_count" not in cols:
            conn.execute(text("ALTER TABLE scan_records ADD COLUMN redaction_count INTEGER NOT NULL DEFAULT 0"))
            conn.commit()
