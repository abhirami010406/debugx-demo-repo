import os
from pathlib import Path
from functools import lru_cache

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

load_dotenv(Path(__file__).resolve().parent / ".env")


class Base(DeclarativeBase):
    pass


def build_database_url():
    required = [
        "DEBUGX_DB_USER",
        "DEBUGX_DB_PASSWORD",
        "DEBUGX_DB_HOST",
        "DEBUGX_DB_PORT",
        "DEBUGX_DB_NAME",
    ]

    missing = [key for key in required if not os.getenv(key)]
    if missing:
        raise RuntimeError(
            "Missing database configuration: " + ", ".join(missing)
        )

    return URL.create(
        drivername="mysql+pymysql",
        username=os.environ["DEBUGX_DB_USER"],
        password=os.environ["DEBUGX_DB_PASSWORD"],
        host=os.environ["DEBUGX_DB_HOST"],
        port=int(os.environ["DEBUGX_DB_PORT"]),
        database=os.environ["DEBUGX_DB_NAME"],
        query={"charset": "utf8mb4"},
    )


def get_connect_args():
    ssl_enabled = os.getenv("DEBUGX_DB_SSL", "false").lower() == "true"

    if not ssl_enabled:
        return {}

    return {
        "ssl_ca": os.getenv(
            "DEBUGX_DB_SSL_CA",
            "/etc/ssl/certs/ca-certificates.crt",
        ),
        "ssl_verify_cert": True,
        "ssl_verify_identity": True,
    }


@lru_cache(maxsize=1)
def get_engine():
    return create_engine(
        build_database_url(),
        connect_args=get_connect_args(),
        pool_pre_ping=True,
        pool_recycle=1800,
        pool_size=5,
        max_overflow=10,
    )


@lru_cache(maxsize=1)
def get_session_factory():
    return sessionmaker(
        bind=get_engine(),
        autoflush=False,
        expire_on_commit=False,
    )


def get_db():
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()