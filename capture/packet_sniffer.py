from flask import Flask
from scapy.all import sniff

from capture.flow import update_flow, get_finished_flows
from capture.cicids_features import CICFeatureExtractor

from detection.predictor import predict_live, FEATURE_NAMES
from config import DATABASE_PATH
from database.db import db
from database.models import Detection
from utils.logger import logger
# ---------------------------------------
# Flask App
# ---------------------------------------

app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DATABASE_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)
with app.app_context():
    db.create_all()
# ---------------------------------------
# Packet Processing
# ---------------------------------------

def process_packet(packet):

    update_flow(packet)

    finished_flows = get_finished_flows()

    for flow in finished_flows:

        extractor = CICFeatureExtractor(flow)

        features = extractor.extract()

        logger.info(f"Number of Features: {len(features)}")
        logger.info("========== LIVE FEATURE VALUES ==========")

        for name, value in zip(FEATURE_NAMES, features):
            logger.info(f"{name}: {value}")

        logger.info("==========================================")
        try:

            prediction, confidence = predict_live(features)

            logger.info("=" * 60)
            logger.info("Flow Completed")
            logger.info(f"Source      : {flow['src_ip']}")
            logger.info(f"Destination : {flow['dst_ip']}")
            logger.info(f"Packets     : {len(flow['packets'])}")
            logger.info(f"Prediction  : {prediction}")
            logger.info(f"Confidence  : {confidence:.4f}")
            logger.info("=" * 60)

            # ---------------------------------------
            # Save Prediction into Database
            # ---------------------------------------

            with app.app_context():

                attack = Detection(

                    source_ip=flow["src_ip"],

                    destination_ip=flow["dst_ip"],

                    protocol=str(flow["protocol"]),

                    prediction=prediction,

                    confidence=float(confidence),

                    status="Attack" if prediction != "Benign" else "Benign"

                )

                db.session.add(attack)

                db.session.commit()
                logger.info(f"Saved Detection ID: {attack.id}")
        except Exception as e:

            logger.exception("Prediction Error")


# ---------------------------------------
# Start Sniffer
# ---------------------------------------

def start_capture():
    

    logger.info("=" * 60)
    logger.info("AI Intrusion Detection System Started")
    logger.info("Waiting for live network traffic...")
    logger.info("=" * 60) 

    sniff(
        prn=process_packet,
        store=False
    )


# ---------------------------------------

if __name__ == "__main__":
    start_capture()