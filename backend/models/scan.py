import uuid
from datetime import datetime, timezone

from database.db_connection import db


class Scan(db.Model):

    __tablename__ = "scans"

    scan_id = db.Column(
        db.String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )

    scan_type = db.Column(db.String(20), nullable=False)

    scan_source = db.Column(db.String(50))

    risk_score = db.Column(db.Integer)

    risk_level = db.Column(db.String(20))

    final_verdict = db.Column(db.String(30))

    scanned_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )