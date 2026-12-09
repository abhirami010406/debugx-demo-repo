from sqlalchemy import (
    DateTime,
    Integer,
    String,
    Boolean,
    func,
)
from sqlalchemy.dialects.mysql import JSON
from sqlalchemy.orm import Mapped, mapped_column

from backend.database import Base


class IncidentRecord(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    error_type: Mapped[str | None] = mapped_column(String(255), index=True)
    severity: Mapped[str | None] = mapped_column(String(32), index=True)
    priority: Mapped[str | None] = mapped_column(String(32), index=True)
    repository: Mapped[str | None] = mapped_column(String(512), index=True)
    environment: Mapped[str | None] = mapped_column(String(128), index=True)
    created_at: Mapped[str | None] = mapped_column(String(64), index=True)
    last_seen_at: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)

    updated_at: Mapped[object] = mapped_column(
        DateTime,
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class FixHistoryRecord(Base):
    __tablename__ = "fix_history"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    repository: Mapped[str | None] = mapped_column(String(512), index=True)
    status: Mapped[str | None] = mapped_column(String(64), index=True)
    created_at: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)


class FailureMemoryRecord(Base):
    __tablename__ = "failure_memory"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    error_type: Mapped[str | None] = mapped_column(String(255), index=True)

    created_at: Mapped[object] = mapped_column(
        DateTime,
        server_default=func.now(),
        nullable=False,
    )

    payload: Mapped[dict] = mapped_column(JSON, nullable=False)


class UserRecord(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
    Boolean,
    default=True,
    nullable=False,
)

    role: Mapped[str] = mapped_column(
    String(20),
    default="developer",
    nullable=False,
)

    created_at: Mapped[object] = mapped_column(
        DateTime,
        server_default=func.now(),
        nullable=False,
    )