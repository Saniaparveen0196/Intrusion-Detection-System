import numpy as np
import pandas as pd

from utils.model_loader import model, scaler, label_encoder


# ============================================================
# Canonical Feature Schema
# Must match the exact order used during model training
# ============================================================

FEATURE_NAMES = [
    "Protocol",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Fwd Packets Length Total",
    "Bwd Packets Length Total",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Min",
    "Packet Length Max",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Avg Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes",
    "Fwd Act Data Packets",
    "Fwd Seg Size Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


# ============================================================
# Startup Validation
# ============================================================

if len(FEATURE_NAMES) != 77:
    raise RuntimeError(
        f"Internal feature schema error: "
        f"expected 77 features, found {len(FEATURE_NAMES)}"
    )


if scaler.n_features_in_ != len(FEATURE_NAMES):
    raise RuntimeError(
        f"Model/scaler mismatch: scaler expects "
        f"{scaler.n_features_in_} features, but the application "
        f"defines {len(FEATURE_NAMES)} features."
    )


# Verify that our schema matches the scaler training schema
EXPECTED_SCALER_FEATURES = list(scaler.feature_names_in_)

if FEATURE_NAMES != EXPECTED_SCALER_FEATURES:
    raise RuntimeError(
        "Feature schema mismatch between application and trained scaler.\n"
        f"Application schema: {FEATURE_NAMES}\n"
        f"Scaler schema: {EXPECTED_SCALER_FEATURES}"
    )


# ============================================================
# Live Network Prediction
# ============================================================

def predict_live(features):

    # --------------------------------------------------------
    # Validate input type
    # --------------------------------------------------------

    if not isinstance(features, (list, tuple, np.ndarray)):
        raise ValueError(
            "Features must be a list, tuple, or numpy array."
        )

    # --------------------------------------------------------
    # Validate number of features
    # --------------------------------------------------------

    if len(features) != len(FEATURE_NAMES):
        raise ValueError(
            f"Feature mismatch. "
            f"Expected {len(FEATURE_NAMES)} features, "
            f"received {len(features)}."
        )

    # --------------------------------------------------------
    # Create DataFrame using canonical feature names
    # --------------------------------------------------------

    df = pd.DataFrame(
        [features],
        columns=FEATURE_NAMES
    )

    # --------------------------------------------------------
    # Explicitly enforce feature order
    # --------------------------------------------------------

    df = df[EXPECTED_SCALER_FEATURES]

    # --------------------------------------------------------
    # Validate numeric values
    # --------------------------------------------------------

    if df.isnull().any().any():
        raise ValueError(
            "Feature vector contains missing or NaN values."
        )

    # --------------------------------------------------------
    # Scale features
    # --------------------------------------------------------

    X = scaler.transform(df)

    # --------------------------------------------------------
    # Run model prediction
    # --------------------------------------------------------

    prediction = model.predict(
        X,
        verbose=0
    )

    # --------------------------------------------------------
    # Get predicted class
    # --------------------------------------------------------

    pred = int(
        np.argmax(prediction, axis=1)[0]
    )

    label = label_encoder.inverse_transform(
        [pred]
    )[0]

    # --------------------------------------------------------
    # Get confidence
    # --------------------------------------------------------

    confidence = float(
        np.max(prediction)
    )

    # --------------------------------------------------------
    # DEBUG: Print Full Prediction Probabilities
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("LIVE MODEL PREDICTION")
    print("=" * 70)

    print("Predicted Class :", label)
    print("Predicted Index :", pred)
    print("Confidence      :", confidence)

    print("\nClass Probabilities:")

    for index, probability in enumerate(prediction[0]):

        class_name = label_encoder.inverse_transform(
            [index]
        )[0]

        print(
            f"{class_name:<35} "
            f"{float(probability):.6f}"
        )

    print("=" * 70)

    return label, confidence


# ============================================================
# CSV Prediction
# ============================================================

def predict_csv(csv_path):

    # --------------------------------------------------------
    # Load CSV
    # --------------------------------------------------------

    df = pd.read_csv(csv_path)

    # --------------------------------------------------------
    # Check required columns
    # --------------------------------------------------------

    missing_columns = [
        column
        for column in EXPECTED_SCALER_FEATURES
        if column not in df.columns
    ]

    if missing_columns:

        raise ValueError(
            "CSV is missing required features: "
            + ", ".join(missing_columns)
        )

    # --------------------------------------------------------
    # Select columns in exact training order
    # --------------------------------------------------------

    df = df[EXPECTED_SCALER_FEATURES]

    # --------------------------------------------------------
    # Validate missing values
    # --------------------------------------------------------

    if df.isnull().any().any():

        raise ValueError(
            "CSV contains missing or NaN values."
        )

    # --------------------------------------------------------
    # Scale features
    # --------------------------------------------------------

    X = scaler.transform(df)

    # --------------------------------------------------------
    # Model prediction
    # --------------------------------------------------------

    prediction = model.predict(
        X,
        verbose=0
    )

    # --------------------------------------------------------
    # Convert predictions to labels
    # --------------------------------------------------------

    pred = np.argmax(
        prediction,
        axis=1
    )

    labels = label_encoder.inverse_transform(
        pred
    )

    # --------------------------------------------------------
    # Confidence
    # --------------------------------------------------------

    confidence = np.max(
        prediction,
        axis=1
    )

    return labels, confidence