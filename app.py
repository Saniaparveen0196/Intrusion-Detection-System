from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import os

from config import DATABASE_PATH
from database.db import db
from database.models import Detection

from detection.predictor import predict_csv

# -------------------------------------------------
# Flask App
# -------------------------------------------------

app = Flask(__name__)
CORS(app)

app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DATABASE_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

with app.app_context():
    db.create_all()

# -------------------------------------------------
# Dashboard
# -------------------------------------------------

@app.route("/")
def home():
    return jsonify({
        "message": "IDS Backend Running"
    })


# -------------------------------------------------
# CSV Prediction
# -------------------------------------------------

@app.route("/predict", methods=["POST"])
def predict():

    if "file" not in request.files:
        return "No file uploaded", 400

    file = request.files["file"]

    if file.filename == "":
        return "No file selected", 400

    os.makedirs("uploads", exist_ok=True)

    path = os.path.join(
        "uploads",
        file.filename
    )

    file.save(path)

    labels, confidence = predict_csv(path)

    results = []

    attack_count = 0

    for label, score in zip(labels, confidence):

        status = "Benign" if label == "Benign" else "Attack"

        if status == "Attack":
            attack_count += 1

        detection = Detection(

            source_ip="-",

            destination_ip="-",

            protocol="-",

            prediction=label,

            confidence=float(score),

            status=status

        )

        db.session.add(detection)

        results.append({

            "prediction": label,

            "confidence": float(score)

        })

    db.session.commit()

    return render_template(

        "results.html",

        results=results,

        total=len(results),

        attacks=attack_count,

        benign=len(results) - attack_count

    )


# -------------------------------------------------
# History Page
# -------------------------------------------------

@app.route("/history")
def history():

    detections = Detection.query.order_by(
        Detection.id.desc()
    ).all()

    return render_template(

        "history.html",

        detections=detections

    )


# -------------------------------------------------
# API for Next.js Dashboard
# -------------------------------------------------

@app.route("/api/dashboard")
def dashboard_api():

    total = Detection.query.count()

    attacks = Detection.query.filter_by(
        status="Attack"
    ).count()

    benign = Detection.query.filter_by(
        status="Benign"
    ).count()

    latest = Detection.query.order_by(
        Detection.id.desc()
    ).limit(10).all()

    return jsonify({

        "total": total,

        "attacks": attacks,

        "benign": benign,

        "latest": [

            {

                "id": row.id,

                "timestamp": row.timestamp.strftime("%Y-%m-%d %H:%M:%S"),

                "source_ip": row.source_ip,

                "destination_ip": row.destination_ip,

                "protocol": row.protocol,

                "prediction": row.prediction,

                "confidence": round(row.confidence * 100, 2),

                "status": row.status

            }

            for row in latest

        ]

    })


# -------------------------------------------------
# Run Server
# -------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )