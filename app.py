from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import os

from config import DATABASE_PATH
from database.db import db
from database.models import Detection
from werkzeug.utils import secure_filename
from detection.predictor import predict_csv



app = Flask(__name__)
# Maximum upload size: 10 MB
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

# Allowed file extensions
ALLOWED_EXTENSIONS = {"csv"}


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": [
                "http://localhost:3000",
                "http://127.0.0.1:3000"
            ]
        },
        r"/predict": {
            "origins": [
                "http://localhost:3000",
                "http://127.0.0.1:3000"
            ]
        }
    }
)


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

    # -----------------------------
    # Validate Upload
    # -----------------------------

    if "file" not in request.files:
        return jsonify({
            "error": "No file uploaded"
        }), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({
            "error": "No file selected"
        }), 400

    # Secure filename
    filename = secure_filename(file.filename)

    if not filename:
        return jsonify({
            "error": "Invalid filename"
        }), 400

    # Validate extension
    if not allowed_file(filename):
        return jsonify({
            "error": "Only CSV files are allowed"
        }), 400

    # -----------------------------
    # Save File
    # -----------------------------

    upload_dir = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "uploads"
    )

    os.makedirs(upload_dir, exist_ok=True)

    path = os.path.join(
        upload_dir,
        filename
    )

    try:

        file.save(path)

        # -----------------------------
        # Run Prediction
        # -----------------------------

        labels, confidence = predict_csv(path)

        results = []

        attack_count = 0

        for label, score in zip(
            labels,
            confidence
        ):

            status = (
                "Benign"
                if label == "Benign"
                else "Attack"
            )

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

                "confidence": round(
                    float(score) * 100,
                    2
                ),

                "status": status

            })

        # Save detections
        db.session.commit()

        # -----------------------------
        # Return JSON Response
        # -----------------------------

        return jsonify({

            "success": True,

            "total": len(results),

            "attacks": attack_count,

            "benign": (
                len(results)
                - attack_count
            ),

            "results": results

        })

    except Exception as e:

        # Rollback database on error
        db.session.rollback()

        print(
            "Prediction Error:",
            e
        )

        return jsonify({

            "success": False,

            "error": "Prediction failed"

        }), 500

    finally:

        # Delete temporary uploaded file
        if os.path.exists(path):

            os.remove(path)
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
        host="127.0.0.1",
        port=5000,
        debug=False
    )