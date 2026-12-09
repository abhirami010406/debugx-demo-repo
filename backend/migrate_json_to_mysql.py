import json
from pathlib import Path

from sqlalchemy import select

from backend.database import Base, get_engine, get_session_factory
from backend.db_models import (
    IncidentRecord,
    FixHistoryRecord,
    FailureMemoryRecord,
)

DATA_DIR = Path(__file__).resolve().parent / "data"


def read_json(filename):
    path = DATA_DIR / filename
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def migrate():
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    Session = get_session_factory()

    incidents = read_json("incidents.json")
    fix_history = read_json("fix_history.json")
    failure_memory = read_json("failure_memory.json")

    with Session.begin() as session:
        for item in incidents:
            incident_id = str(item.get("incident_id") or "")
            if not incident_id:
                continue

            existing = session.get(IncidentRecord, incident_id)
            if existing:
                continue

            fingerprint = item.get("fingerprint") or None
            if fingerprint:
                duplicate = session.scalar(
                    select(IncidentRecord).where(
                        IncidentRecord.fingerprint == fingerprint
                    )
                )
                if duplicate:
                    fingerprint = None

            session.add(
                IncidentRecord(
                    incident_id=incident_id,
                    fingerprint=fingerprint,
                    error_type=item.get("error_type"),
                    severity=item.get("severity"),
                    priority=item.get("priority"),
                    repository=item.get("repository"),
                    environment=item.get("environment"),
                    created_at=item.get("created_at"),
                    last_seen_at=item.get("last_seen_at"),
                    payload=item,
                )
            )

        for item in fix_history:
            incident_id = str(item.get("incident_id") or "")
            if not incident_id:
                continue

            if session.get(FixHistoryRecord, incident_id):
                continue

            session.add(
                FixHistoryRecord(
                    incident_id=incident_id,
                    repository=item.get("repository"),
                    status=item.get("status"),
                    created_at=item.get("created_at"),
                    payload=item,
                )
            )

        existing_memory_count = session.scalar(
            select(FailureMemoryRecord.id).limit(1)
        )

        if existing_memory_count is None:
            for item in reversed(failure_memory[-500:]):
                session.add(
                    FailureMemoryRecord(
                        error_type=item.get("error_type"),
                        payload=item,
                    )
                )

    with Session() as session:
        print("Migration complete.")
        print("Incidents:", session.query(IncidentRecord).count())
        print("Fix history:", session.query(FixHistoryRecord).count())
        print("Failure memory:", session.query(FailureMemoryRecord).count())


if __name__ == "__main__":
    migrate()
