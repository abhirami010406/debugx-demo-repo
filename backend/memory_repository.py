from sqlalchemy import delete, select

from backend.database import get_session_factory
from backend.db_models import FailureMemoryRecord


def load_memory():
    Session = get_session_factory()

    with Session() as session:
        records = session.scalars(
            select(FailureMemoryRecord)
            .order_by(FailureMemoryRecord.id.desc())
            .limit(500)
        ).all()

        return [
            dict(record.payload)
            for record in records
            if isinstance(record.payload, dict)
        ]


def save_memory(memory):
    Session = get_session_factory()

    records = [
        item for item in memory[:500]
        if isinstance(item, dict)
    ]

    with Session.begin() as session:
        session.execute(
            delete(FailureMemoryRecord)
        )

        for item in reversed(records):
            session.add(
                FailureMemoryRecord(
                    error_type=item.get("error_type"),
                    payload=item,
                )
            )
