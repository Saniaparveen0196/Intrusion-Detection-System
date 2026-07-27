
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from functools import wraps
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
import os

from database.db import db
from database.models import Detection
from detection.predictor import predict_csv
from config import (
    DATABASE_URI,
    MAX_CONTENT_LENGTH,
    CORS_ORIGINS,
    DEBUG,
    HOST,
    PORT
)

# ============================================================
# LOAD ENVIRONMENT VARIABLES
# ============================================================

load_dotenv()

API_KEY = os.getenv("IDS_API_KEY")

if not API_KEY:
    raise RuntimeError(
        "IDS_API_KEY is not configured."
    )


# ============================================================
# FLASK APP
# ============================================================

app = Flask(__name__)
# -------------------------------------------------
# Rate Limiting
# -------------------------------------------------

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# ============================================================
# FILE UPLOAD CONFIGURATION
# ============================================================

app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH


# Allowed file extensions
ALLOWED_EXTENSIONS = {"csv"}


def allowed_file(filename):
    """
    Check whether the uploaded file has an allowed extension.
    """

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


# ============================================================
# API KEY AUTHENTICATION
# ============================================================

def require_api_key(f):
    """
    Protect API endpoints using an API key.

    The client must send:

    X-API-Key: <your-api-key>
    """

    @wraps(f)
    def decorated_function(*args, **kwargs):

        provided_key = request.headers.get(
            "X-API-Key"
        )

        # API key missing
        if not provided_key:
            return jsonify({
                "error": "Missing API key"
            }), 401

        # API key incorrect
        if provided_key != API_KEY:
            return jsonify({
                "error": "Invalid API key"
            }), 403

        # API key valid
        return f(*args, **kwargs)

    return decorated_function


# ============================================================
# CORS CONFIGURATION
# ============================================================

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": CORS_ORIGINS
        },
        r"/predict": {
            "origins": CORS_ORIGINS
        }
    }
)


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URI

app.config[
    "SQLALCHEMY_TRACK_MODIFICATIONS"
] = False


db.init_app(app)


# Create database tables
with app.app_context():
    print("DATABASE:", app.config["SQLALCHEMY_DATABASE_URI"])
    print("MODELS:", db.metadata.tables.keys())

    db.create_all()

    print("Tables created successfully!")


# ============================================================
# HOME / HEALTH ENDPOINT
# ============================================================

@app.route("/")
def home():

    return jsonify({
        "message": "IDS Backend Running"
    })


# ============================================================
# CSV PREDICTION
# ============================================================

@app.route("/predict",methods=["POST"])
@limiter.limit("100 per minute")
@require_api_key
def predict():

    # --------------------------------------------------------
    # Validate Upload
    # --------------------------------------------------------

    if "file" not in request.files:

        return jsonify({
            "error": "No file uploaded"
        }), 400


    file = request.files["file"]


    if file.filename == "":

        return jsonify({
            "error": "No file selected"
        }), 400


    # --------------------------------------------------------
    # Secure Filename
    # --------------------------------------------------------

    filename = secure_filename(
        file.filename
    )


    if not filename:

        return jsonify({
            "error": "Invalid filename"
        }), 400


    # --------------------------------------------------------
    # Validate File Extension
    # --------------------------------------------------------

    if not allowed_file(filename):

        return jsonify({
            "error": "Only CSV files are allowed"
        }), 400


    # --------------------------------------------------------
    # Create Upload Directory
    # --------------------------------------------------------

    upload_dir = os.path.join(
        os.path.dirname(
            os.path.abspath(__file__)
        ),
        "uploads"
    )


    os.makedirs(
        upload_dir,
        exist_ok=True
    )


    # --------------------------------------------------------
    # Create File Path
    # --------------------------------------------------------

    path = os.path.join(
        upload_dir,
        filename
    )


    try:

        # ----------------------------------------------------
        # Save Uploaded File
        # ----------------------------------------------------

        file.save(path)


        # ----------------------------------------------------
        # Run Prediction
        # ----------------------------------------------------

        labels, confidence = predict_csv(
            path
        )


        results = []

        attack_count = 0


        # ----------------------------------------------------
        # Process Predictions
        # ----------------------------------------------------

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


            # ------------------------------------------------
            # Save Detection
            # ------------------------------------------------

            detection = Detection(

                source_ip="-",

                destination_ip="-",

                protocol="-",

                prediction=label,

                confidence=float(
                    score
                ),

                status=status

            )


            db.session.add(
                detection
            )


            # ------------------------------------------------
            # Add Result
            # ------------------------------------------------

            results.append({

                "prediction": label,

                "confidence": round(
                    float(score) * 100,
                    2
                ),

                "status": status

            })


        # ----------------------------------------------------
        # Save All Detections
        # ----------------------------------------------------

        db.session.commit()


        # ----------------------------------------------------
        # Return JSON Response
        # ----------------------------------------------------

        return jsonify({

            "success": True,

            "total": len(
                results
            ),

            "attacks": attack_count,

            "benign": (
                len(results)
                - attack_count
            ),

            "results": results

        })


    except Exception as e:

        # ----------------------------------------------------
        # Rollback Database
        # ----------------------------------------------------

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

        # ----------------------------------------------------
        # Delete Temporary Uploaded File
        # ----------------------------------------------------

        if os.path.exists(path):

            os.remove(path)


# ============================================================
# HISTORY PAGE
# ============================================================

@app.route(
    "/history"
)
@require_api_key
@limiter.limit("100 per minute")
def history():

    detections = (
        Detection.query
        .order_by(
            Detection.id.desc()
        )
        .all()
    )


    return render_template(

        "history.html",

        detections=detections

    )


# ============================================================
# API FOR NEXT.JS DASHBOARD
# ============================================================

@app.route(
    "/api/dashboard"
)
@require_api_key
@limiter.limit("100 per minute")
def dashboard_api():

    # --------------------------------------------------------
    # Total Detections
    # --------------------------------------------------------

    total = Detection.query.count()


    # --------------------------------------------------------
    # Attack Count
    # --------------------------------------------------------

    attacks = (
        Detection.query
        .filter_by(
            status="Attack"
        )
        .count()
    )


    # --------------------------------------------------------
    # Benign Count
    # --------------------------------------------------------

    benign = (
        Detection.query
        .filter_by(
            status="Benign"
        )
        .count()
    )


    # --------------------------------------------------------
    # Latest Detections
    # --------------------------------------------------------

    latest = (
        Detection.query
        .order_by(
            Detection.id.desc()
        )
        .limit(10)
        .all()
    )


    # --------------------------------------------------------
    # Return Dashboard Data
    # --------------------------------------------------------

    return jsonify({

        "total": total,

        "attacks": attacks,

        "benign": benign,

        "latest": [

            {

                "id": row.id,

                "timestamp": (
                    row.timestamp.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                ),

                "source_ip": (
                    row.source_ip
                ),

                "destination_ip": (
                    row.destination_ip
                ),

                "protocol": (
                    row.protocol
                ),

                "prediction": (
                    row.prediction
                ),

                "confidence": round(
                    row.confidence * 100,
                    2
                ),

                "status": (
                    row.status
                )

            }

            for row in latest

        ]

    })


# ============================================================
# RUN SERVER
# ============================================================

if __name__ == "__main__":
    app.run(
        host=HOST,
        port=PORT,
        debug=DEBUG
    )

