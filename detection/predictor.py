import numpy as np
import pandas as pd

from utils.model_loader import model, scaler, label_encoder
from detection.preprocessing import FEATURE_COLUMNS


# ============================================================
# CANONICAL FEATURE SCHEMA
# ============================================================
# The feature schema is defined ONLY in preprocessing.py.
# This prevents duplicate feature lists from becoming inconsistent.
#
# Training order:
# X = df.drop("Label", axis=1)
#
# Therefore, FEATURE_COLUMNS must exactly match the 77 columns
# used when fitting the scaler and model.
# ============================================================

FEATURE_NAMES = FEATURE_COLUMNS


# ============================================================
# STARTUP VALIDATION
# ============================================================

# Validate application schema
if len(FEATURE_NAMES) != 77:
    raise RuntimeError(
        f"Internal feature schema error: "
        f"expected 77 features, found {len(FEATURE_NAMES)}"
    )


# Validate scaler feature count
if scaler.n_features_in_ != len(FEATURE_NAMES):
    raise RuntimeError(
        f"Model/scaler mismatch: scaler expects "
        f"{scaler.n_features_in_} features, but the application "
        f"defines {len(FEATURE_NAMES)} features."
    )


# ============================================================
# VERIFY TRAINING SCHEMA
# ============================================================
# Since the scaler was fitted using a pandas DataFrame,
# sklearn stores the original training column names in
# scaler.feature_names_in_.
#
# This check ensures that:
#
# Training columns
#       =
# preprocessing.py columns
#       =
# inference columns
#
# If they differ, the application will fail immediately
# instead of silently making incorrect predictions.
# ============================================================

if not hasattr(scaler, "feature_names_in_"):
    raise RuntimeError(
        "Scaler does not contain feature_names_in_. "
        "The scaler may have been trained using a NumPy array "
        "instead of a pandas DataFrame."
    )


EXPECTED_SCALER_FEATURES = list(
    scaler.feature_names_in_
)


if FEATURE_NAMES != EXPECTED_SCALER_FEATURES:
    raise RuntimeError(
        "Feature schema mismatch between application and "
        "trained scaler.\n\n"
        f"Application schema:\n{FEATURE_NAMES}\n\n"
        f"Scaler training schema:\n{EXPECTED_SCALER_FEATURES}"
    )


# ============================================================
# HELPER: VALIDATE FEATURE DATA
# ============================================================

def validate_features(df):
    """
    Validate that the input DataFrame contains exactly
    the required model features in the correct order.
    """

    # --------------------------------------------------------
    # Check that all required columns exist
    # --------------------------------------------------------

    missing_columns = [
        column
        for column in FEATURE_NAMES
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            "Missing required features: "
            + ", ".join(missing_columns)
        )

    # --------------------------------------------------------
    # Select columns in exact training order
    # --------------------------------------------------------

    df = df[FEATURE_NAMES].copy()

    # --------------------------------------------------------
    # Validate numeric values
    # --------------------------------------------------------

    # Convert values to numeric.
    # Invalid strings become NaN.
    for column in FEATURE_NAMES:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    # --------------------------------------------------------
    # Check for NaN / missing values
    # --------------------------------------------------------

    if df.isnull().any().any():

        invalid_columns = df.columns[
            df.isnull().any()
        ].tolist()

        raise ValueError(
            "Input contains missing or non-numeric values "
            "in the following features: "
            + ", ".join(invalid_columns)
        )

    # --------------------------------------------------------
    # Final column order validation
    # --------------------------------------------------------

    if list(df.columns) != FEATURE_NAMES:
        raise ValueError(
            "Feature column order does not match "
            "the canonical training schema."
        )

    return df


# ============================================================
# LIVE NETWORK PREDICTION
# ============================================================

def predict_live(features):
    """
    Predict a single live network flow.

    Parameters
    ----------
    features : list, tuple, or numpy.ndarray
        77 extracted CICIDS2017-style features.

    Returns
    -------
    label : str
        Predicted attack class.

    confidence : float
        Prediction confidence between 0 and 1.
    """

    # --------------------------------------------------------
    # Validate input type
    # --------------------------------------------------------

    if not isinstance(
        features,
        (list, tuple, np.ndarray)
    ):
        raise ValueError(
            "Features must be a list, tuple, or numpy array."
        )

    # --------------------------------------------------------
    # Convert NumPy array to list if required
    # --------------------------------------------------------

    features = list(features)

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
    # Validate and enforce canonical schema
    # --------------------------------------------------------

    df = validate_features(df)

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
    # Get predicted class index
    # --------------------------------------------------------

    pred = int(
        np.argmax(
            prediction,
            axis=1
        )[0]
    )

    # --------------------------------------------------------
    # Convert class index to original label
    # --------------------------------------------------------

    label = label_encoder.inverse_transform(
        [pred]
    )[0]

    # --------------------------------------------------------
    # Get prediction confidence
    # --------------------------------------------------------

    confidence = float(
        np.max(prediction)
    )

    # --------------------------------------------------------
    # Debug: Print prediction details
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("LIVE MODEL PREDICTION")
    print("=" * 70)

    print(
        "Predicted Class :",
        label
    )

    print(
        "Predicted Index :",
        pred
    )

    print(
        "Confidence      :",
        confidence
    )

    print("\nClass Probabilities:")

    for index, probability in enumerate(
        prediction[0]
    ):

        class_name = (
            label_encoder.inverse_transform(
                [index]
            )[0]
        )

        print(
            f"{class_name:<35} "
            f"{float(probability):.6f}"
        )

    print("=" * 70)

    return label, confidence


# ============================================================
# CSV PREDICTION
# ============================================================

def predict_csv(csv_path):
    """
    Predict attack classes for a CICIDS2017-style CSV file.

    The CSV must contain the same 77 features used during
    model training.
    """

    # --------------------------------------------------------
    # Load CSV
    # --------------------------------------------------------

    df = pd.read_csv(
        csv_path
    )

    # --------------------------------------------------------
    # Validate and enforce feature schema
    # --------------------------------------------------------

    df = validate_features(df)

    # --------------------------------------------------------
    # Scale features
    # --------------------------------------------------------

    X = scaler.transform(
        df
    )

    # --------------------------------------------------------
    # Model prediction
    # --------------------------------------------------------

    prediction = model.predict(
        X,
        verbose=0
    )

    # --------------------------------------------------------
    # Convert predictions to class indices
    # --------------------------------------------------------

    pred = np.argmax(
        prediction,
        axis=1
    )

    # --------------------------------------------------------
    # Convert class indices to original labels
    # --------------------------------------------------------

    labels = label_encoder.inverse_transform(
        pred
    )

    # --------------------------------------------------------
    # Get confidence for each prediction
    # --------------------------------------------------------

    confidence = np.max(
        prediction,
        axis=1
    )

    return labels, confidence