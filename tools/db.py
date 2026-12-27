"""
Database connection and session management for SentinelForge.
Uses SQLAlchemy with psycopg2 against the sentinelforge Postgres DB.
"""
import os
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

DB_USER = os.getenv("SF_DB_USER", "sentinelforge_user")
DB_PASSWORD = os.getenv("SF_DB_PASSWORD", "")
DB_HOST = os.getenv("SF_DB_HOST", "localhost")
DB_PORT = os.getenv("SF_DB_PORT", "5432")
DB_NAME = os.getenv("SF_DB_NAME", "sentinelforge")

DATABASE_URL = f"postgresql+psycopg2://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

Base = declarative_base()


@contextmanager
def get_session():
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db():
    import schemas.models
    Base.metadata.create_all(bind=engine)
