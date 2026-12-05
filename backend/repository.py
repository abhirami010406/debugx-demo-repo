from sqlalchemy import select, delete
from sqlalchemy.dialects.mysql import insert

from backend.database import get_session_factory
from backend.db_models import IncidentRecord, FixHistoryRecord


def get_incidents():
    Session = get_session_factory()
    with Session() as session:
        rows = session.scalars(
            select(IncidentRecord).order_by(IncidentRecord.created_at)
        ).all()
        return [row.payload for row in rows]


def get_incident(incident_id):
    Session = get_session_factory()
    with Session() as session:
        row = session.get(IncidentRecord, incident_id)
        return row.payload if row else None


def save_incident(data):
    incident_id = str(data["incident_id"])
    values = {
        "incident_id": incident_id,
        "fingerprint": data.get("fingerprint") or None,
        "error_type": data.get("error_type"),
        "severity": data.get("severity"),
        "priority": data.get("priority"),
        "repository": data.get("repository"),
        "environment": data.get("environment"),
        "created_at": data.get("created_at"),
        "last_seen_at": data.get("last_seen_at"),
        "payload": data,
    }

    Session = get_session_factory()
    with Session.begin() as session:
        row = session.get(IncidentRecord, incident_id)
        if row:
            for key, value in values.items():
                if key != "incident_id":
                    setattr(row, key, value)
        else:
            session.add(IncidentRecord(**values))


def delete_incident(incident_id):
    Session = get_session_factory()
    with Session.begin() as session:
        result = session.execute(
            delete(IncidentRecord).where(
                IncidentRecord.incident_id == incident_id
            )
        )
        return result.rowcount > 0


def delete_all_incidents():
    Session = get_session_factory()
    with Session.begin() as session:
        session.execute(delete(IncidentRecord))


def get_fix_history():
    Session = get_session_factory()
    with Session() as session:
        rows = session.scalars(
            select(FixHistoryRecord).order_by(FixHistoryRecord.created_at)
        ).all()
        return [row.payload for row in rows]


def save_fix_history(record):
    Session = get_session_factory()
    with Session.begin() as session:
        existing = session.get(FixHistoryRecord, record["incident_id"])
        payload = dict(record)

        if existing:
            payload["created_at"] = (
                existing.payload.get("created_at")
                or payload.get("created_at")
            )
            existing.repository = payload.get("repository")
            existing.status = payload.get("status")
            existing.created_at = payload.get("created_at")
            existing.payload = payload
        else:
            session.add(
                FixHistoryRecord(
                    incident_id=record["incident_id"],
                    repository=payload.get("repository"),
                    status=payload.get("status"),
                    created_at=payload.get("created_at"),
                    payload=payload,
                )
            )
        return payload
