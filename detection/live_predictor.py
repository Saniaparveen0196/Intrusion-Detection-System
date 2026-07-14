import pandas as pd

from utils.model_loader import model, scaler, label_encoder


def predict_live(features):

    df = pd.DataFrame([features])

    expected = scaler.feature_names_in_

    for col in expected:
        if col not in df.columns:
            df[col] = 0

    df = df[expected]

    X = scaler.transform(df)

    pred = model.predict(X, verbose=0)

    attack = label_encoder.inverse_transform(
        [pred.argmax()]
    )[0]

    confidence = float(pred.max())

    return attack, confidence