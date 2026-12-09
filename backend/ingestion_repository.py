import hashlib

from sqlalchemy import select, text

from backend.database import get_session_factory
from backend.db_models import IncidentRecord


def record_ingested_incident(data):
    fingerprint = data["fingerprint"]
    lock_name = "debugx:" + hashlib.sha256(
        fingerprint.encode("utf-8")
    ).hexdigest()[:57]

    Session = get_session_factory()
    session = Session()

    try:
        lock_acquired = session.scalar(
            text("SELECT GET_LOCK(:name, 15)"),
            {"name": lock_name},
        )
        session.commit()

        if lock_acquired != 1:
            raise RuntimeError("Could not acquire incident ingestion lock.")

        try:
            with session.begin():
                existing = session.scalar(
                    select(IncidentRecord)
                    .where(IncidentRecord.fingerprint == fingerprint)
                    .with_for_update()
                )

                if existing:
                    updated = dict(existing.payload)
                    updated["occurrence_count"] = (
                        int(updated.get("occurrence_count", 1)) + 1
                    )
                    updated["last_seen_at"] = data["last_seen_at"]

                    for field in (
                        "stack_trace", "source_file", "affected_file",
                        "affected_line", "affected_function",
                        "affected_location",
                    ):
                        if data.get(field) not in (None, ""):
                            updated[field] = data[field]

                    for field in ("source_code", "fixed_code", "fix_preview"):
                        if data.get(field):
                            updated[field] = data[field]

                    existing.payload = updated
                    existing.error_type = updated.get("error_type")
                    existing.severity = updated.get("severity")
                    existing.priority = updated.get("priority")
                    existing.repository = updated.get("repository")
                    existing.environment = updated.get("environment")
                    existing.last_seen_at = updated.get("last_seen_at")
                    result = dict(updated)
                else:
                    session.add(
                        IncidentRecord(
                            incident_id=str(data["incident_id"]),
                            fingerprint=fingerprint,
                            error_type=data.get("error_type"),
                            severity=data.get("severity"),
                            priority=data.get("priority"),
                            repository=data.get("repository"),
                            environment=data.get("environment"),
                            created_at=data.get("created_at"),
                            last_seen_at=data.get("last_seen_at"),
                            payload=dict(data),
                        )
                    )
                    result = dict(data)

            return result
        finally:
            session.execute(
                text("SELECT RELEASE_LOCK(:name)"),
                {"name": lock_name},
            )
            session.commit()
    finally:
        session.close()

