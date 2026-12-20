"""Database configuration for PostgreSQL (SQLAlchemy) and MongoDB (PyMongo)."""

import os
from urllib.parse import quote_plus
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from pymongo import MongoClient

load_dotenv()


def build_postgres_url() -> str:
    """Builds the PostgreSQL connection string from DATABASE_URL or POSTGRES_* vars."""
    explicit_url = os.getenv("DATABASE_URL")
    if explicit_url:
        return explicit_url

    user = os.getenv("POSTGRES_USER", "vulkn_user")
    password = quote_plus(os.getenv("POSTGRES_PASSWORD", "vulkn_pass"))
    db_name = os.getenv("POSTGRES_DB", "vulkn")
    host = os.getenv("POSTGRES_HOST", "localhost")
    port = os.getenv("POSTGRES_PORT", "5432")
    return f"postgresql://{user}:{password}@{host}:{port}/{db_name}"


POSTGRES_URL = build_postgres_url()

_engine_kwargs = {"pool_pre_ping": True}
if POSTGRES_URL.startswith("sqlite"):
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(POSTGRES_URL, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """FastAPI dependency yielding a SQLAlchemy database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Creates all SQLAlchemy tables in the configured database."""
    import models  # noqa: F401
    Base.metadata.create_all(bind=engine)


MONGO_URL = os.getenv("MONGO_URL", "mongodb://localhost:27017/vulkn")
mongo_client = MongoClient(MONGO_URL, serverSelectionTimeoutMS=5000)
mongo_db = mongo_client.get_default_database(default="vulkn")
scan_results_collection = mongo_db["scan_results"]


def get_scan_results_collection():
    """Returns the MongoDB collection used for raw scan evidence documents."""
    return scan_results_collection
