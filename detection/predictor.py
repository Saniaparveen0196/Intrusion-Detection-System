import numpy as np
import pandas as pd

from utils.model_loader import model, scaler, label_encoder


def predict_live(features):

    X = np.array(features).reshape(1, -1)

    X = scaler.transform(X)

    prediction = model.predict(X, verbose=0)

    pred = np.argmax(prediction)

    label = label_encoder.inverse_transform([pred])[0]

    confidence = float(np.max(prediction))

    return label, confidence


def predict_csv(csv_path):

    df = pd.read_csv(csv_path)

    X = scaler.transform(df)

    prediction = model.predict(X, verbose=0)

    pred = np.argmax(prediction, axis=1)

    labels = label_encoder.inverse_transform(pred)

    confidence = np.max(prediction, axis=1)

    return labels, confidence