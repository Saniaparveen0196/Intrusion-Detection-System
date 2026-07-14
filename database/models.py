from datetime import datetime

from database.db import db


class Detection(db.Model):

    __tablename__ = "detections"

    id = db.Column(db.Integer, primary_key=True)

    timestamp = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    source_ip = db.Column(db.String(50))

    destination_ip = db.Column(db.String(50))

    protocol = db.Column(db.String(20))

    prediction = db.Column(db.String(100))

    confidence = db.Column(db.Float)

    status = db.Column(db.String(20))