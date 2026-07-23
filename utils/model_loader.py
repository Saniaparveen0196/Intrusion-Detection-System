import joblib
from tensorflow.keras.models import load_model

from config import MODEL_PATH, SCALER_PATH, ENCODER_PATH

from utils.logger import logger

logger.info("Loading IDS model...")

model = load_model(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
label_encoder = joblib.load(ENCODER_PATH)

logger.info("Model loaded successfully.")