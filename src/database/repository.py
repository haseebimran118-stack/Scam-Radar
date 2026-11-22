
from urllib.parse import urlparse
from datetime import datetime, timezone

from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert as pg_insert

from src.database.schema import MaliciousURL, URLStatusSnapshot


def parse_date(value):
    """Convert API date strings into Python datetime."""

    if not value:
        return None

    try:
        value = str(value).strip()

        if value.endswith(" UTC"):
            value = value[:-4] + "+00:00"

        elif value.endswith("Z"):
            value = value[:-1] + "+00:00"

        return datetime.fromisoformat(value).replace(tzinfo=None)

    except (ValueError, TypeError):
        return None


def save_urlhaus_records(db: Session, records: list):
    """Save URLhaus records using PostgreSQL bulk upsert."""

    if not records:
        return {
            "processed": 0,
            "snapshots": 0
        }

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    rows = []

    for record in records:
        rows.append({
            "url": record["url"],
            "host": record["host"],
            "url_status": record.get("url_status") or "unknown",
            "threat": record.get("threat"),
            "tags": record.get("tags") or [],
            "date_added": parse_date(record.get("date_added")),
            "first_seen": now,
            "last_seen": now,
            "source": "URLhaus"
        })

    try:
        statement = pg_insert(MaliciousURL).values(rows)

        statement = statement.on_conflict_do_update(
            index_elements=[MaliciousURL.url],
            set_={
                "url_status": statement.excluded.url_status,
                "threat": statement.excluded.threat,
                "tags": statement.excluded.tags,
                "date_added": statement.excluded.date_added,
                "last_seen": now
            }
        )

        db.execute(statement)

        urls = [record["url"] for record in records]

        existing_records = (
            db.query(MaliciousURL.id, MaliciousURL.url)
            .filter(MaliciousURL.url.in_(urls))
            .all()
        )

        status_by_url = {
            record["url"]: record.get("url_status") or "unknown"
            for record in records
        }

        snapshots = [
            {
                "malicious_url_id": record_id,
                "url_status": status_by_url[url],
                "observed_at": now
            }
            for record_id, url in existing_records
        ]

        if snapshots:
            db.execute(
                pg_insert(URLStatusSnapshot),
                snapshots
            )

        db.commit()

        return {
            "processed": len(rows),
            "snapshots": len(snapshots)
        }

    except Exception:
        db.rollback()
        raise


def save_openphish_record(db: Session, url: str):
    """Save a confirmed OpenPhish URL."""

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    parsed_url = urlparse(url)
    host = parsed_url.hostname

    if not host:
        raise ValueError("Invalid URL: hostname not found")

    existing = (
        db.query(MaliciousURL)
        .filter(MaliciousURL.url == url)
        .first()
    )

    if existing:
        existing.last_seen = now
        existing.threat = "Phishing"

        existing.tags = list(
            set((existing.tags or []) + ["OpenPhish"])
        )

        if existing.source and "OpenPhish" not in existing.source:
            existing.source += ", OpenPhish"

        record_id = existing.id

    else:
        new_record = MaliciousURL(
            url=url,
            host=host,
            url_status="unknown",
            threat="Phishing",
            tags=["OpenPhish"],
            first_seen=now,
            last_seen=now,
            source="OpenPhish"
        )

        db.add(new_record)
        db.flush()

        record_id = new_record.id

    db.add(
        URLStatusSnapshot(
            malicious_url_id=record_id,
            url_status="unknown",
            observed_at=now
        )
    )

    db.commit()
