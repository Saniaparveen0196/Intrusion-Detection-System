import pandas as pd

# ============================================================
# Canonical CICIDS2017 Feature Schema
# This is the ONLY feature order used by training and inference.
# ============================================================

FEATURE_COLUMNS = [
    'Protocol',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Fwd Packets Length Total',
    'Bwd Packets Length Total',
    'Fwd Packet Length Max',
    'Fwd Packet Length Min',
    'Fwd Packet Length Mean',
    'Fwd Packet Length Std',
    'Bwd Packet Length Max',
    'Bwd Packet Length Min',
    'Bwd Packet Length Mean',
    'Bwd Packet Length Std',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Flow IAT Max',
    'Flow IAT Min',
    'Fwd IAT Total',
    'Fwd IAT Mean',
    'Fwd IAT Std',
    'Fwd IAT Max',
    'Fwd IAT Min',
    'Bwd IAT Total',
    'Bwd IAT Mean',
    'Bwd IAT Std',
    'Bwd IAT Max',
    'Bwd IAT Min',
    'Fwd PSH Flags',
    'Bwd PSH Flags',
    'Fwd URG Flags',
    'Bwd URG Flags',
    'Fwd Header Length',
    'Bwd Header Length',
    'Fwd Packets/s',
    'Bwd Packets/s',
    'Packet Length Min',
    'Packet Length Max',
    'Packet Length Mean',
    'Packet Length Std',
    'Packet Length Variance',
    'FIN Flag Count',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'URG Flag Count',
    'CWE Flag Count',
    'ECE Flag Count',
    'Down/Up Ratio',
    'Avg Packet Size',
    'Avg Fwd Segment Size',
    'Avg Bwd Segment Size',
    'Fwd Avg Bytes/Bulk',
    'Fwd Avg Packets/Bulk',
    'Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk',
    'Bwd Avg Packets/Bulk',
    'Bwd Avg Bulk Rate',
    'Subflow Fwd Packets',
    'Subflow Fwd Bytes',
    'Subflow Bwd Packets',
    'Subflow Bwd Bytes',
    'Init Fwd Win Bytes',
    'Init Bwd Win Bytes',
    'Fwd Act Data Packets',
    'Fwd Seg Size Min',
    'Active Mean',
    'Active Std',
    'Active Max',
    'Active Min',
    'Idle Mean',
    'Idle Std',
    'Idle Max',
    'Idle Min'
]


# ============================================================
# Validate Schema
# ============================================================

if len(FEATURE_COLUMNS) != 77:
    raise ValueError(
        f"Invalid feature schema. "
        f"Expected 77 features, found {len(FEATURE_COLUMNS)}."
    )


# ============================================================
# Convert Feature Dictionary to DataFrame
# ============================================================

def prepare_features(feature_dict):

    if not isinstance(feature_dict, dict):
        raise ValueError(
            "feature_dict must be a dictionary."
        )

    missing_features = [
        col for col in FEATURE_COLUMNS
        if col not in feature_dict
    ]

    if missing_features:
        raise ValueError(
            "Missing required features: "
            + ", ".join(missing_features)
        )

    # Explicitly enforce canonical order
    row = {
        col: feature_dict[col]
        for col in FEATURE_COLUMNS
    }

    df = pd.DataFrame([row])

    # Final schema validation
    if list(df.columns) != FEATURE_COLUMNS:
        raise ValueError(
            "Feature column order does not match "
            "the canonical training schema."
        )

    return df