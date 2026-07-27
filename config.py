import os
from dotenv import load_dotenv


# ============================================================
# Load Environment Variables
# ============================================================
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")


# ============================================================
# Base Directory
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)


# ============================================================
# Application Environment
# ============================================================

APP_ENV = os.getenv(
    "APP_ENV",
    "development"
)


# ============================================================
# Model Paths
# ============================================================

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "ids_model.keras"
)

SCALER_PATH = os.path.join(
    BASE_DIR,
    "model",
    "scaler.pkl"
)

ENCODER_PATH = os.path.join(
    BASE_DIR,
    "model",
    "label_encoder.pkl"
)


# ============================================================
# Database Configuration
# ============================================================


DATABASE_URI = os.getenv(
    "DATABASE_URL"
)

if not DATABASE_URI:
    raise RuntimeError(
        "DATABASE_URL is not configured. "
        "Please set DATABASE_URL in your .env file."
    )


# ============================================================
# Flask Configuration
# ============================================================

DEBUG = os.getenv(
    "DEBUG",
    "False"
).lower() == "true"


HOST = os.getenv(
    "HOST",
    "127.0.0.1"
)


PORT = int(
    os.getenv(
        "PORT",
        "5000"
    )
)


# ============================================================
# Upload Configuration
# ============================================================

MAX_CONTENT_LENGTH = int(
    os.getenv(
        "MAX_CONTENT_LENGTH",
        10 * 1024 * 1024
    )
)


# ============================================================
# CORS Configurations
# ============================================================

CORS_ORIGINS = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000"
).split(",")