from flask import Flask
from scapy.all import sniff

from capture.flow import update_flow, get_finished_flows
from capture.cicids_features import CICFeatureExtractor

from detection.predictor import predict_live
from config import DATABASE_PATH
from database.db import db
from database.models import Detection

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

        print("Number of Features:", len(features))

        try:

            prediction, confidence = predict_live(features)

            print("\n" + "=" * 60)
            print("Flow Completed")
            print(f"Source      : {flow['src_ip']}")
            print(f"Destination : {flow['dst_ip']}")
            print(f"Packets     : {len(flow['packets'])}")
            print(f"Prediction  : {prediction}")
            print(f"Confidence  : {confidence:.4f}")
            print("=" * 60)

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
                print("Saved:", attack.id)
        except Exception as e:

            print("Prediction Error:", e)


# ---------------------------------------
# Start Sniffer
# ---------------------------------------

def start_capture():

    print("=" * 60)
    print("AI Intrusion Detection System Started")
    print("Waiting for live network traffic...")
    print("=" * 60)

    sniff(
        prn=process_packet,
        store=False
    )


# ---------------------------------------

if __name__ == "__main__":
    start_capture()