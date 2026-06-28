import os
print("A")

import pandas as pd
print("B")

import joblib
print("C")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, "models")
print("D")

xgb_model = None
label_encoder = None
print("E")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, "models")

xgb_model = None
label_encoder = None


def load_models():
    global xgb_model, label_encoder

    if xgb_model is None:
        print("Loading XGBoost model...")
        xgb_model = joblib.load(
            os.path.join(MODEL_DIR, "chronosentinel_xgboost.pkl")
        )
        print("XGBoost model loaded.")

    if label_encoder is None:
        print("Loading Label Encoder...")
        label_encoder = joblib.load(
            os.path.join(MODEL_DIR, "label_encoder.pkl")
        )
        print("Label Encoder loaded.")


def predict_attack(csv_file):

    load_models()

    df = pd.read_csv(csv_file)

    df.columns = (
        df.columns.astype(str)
        .str.strip()
        .str.replace("'", "", regex=False)
        .str.replace('"', "", regex=False)
    )

    if "Label" in df.columns:
        X = df.drop("Label", axis=1)
    else:
        X = df.copy()

    X.columns = (
        X.columns.astype(str)
        .str.strip()
        .str.replace("'", "", regex=False)
        .str.replace('"', "", regex=False)
    )

    expected_features = xgb_model.get_booster().feature_names

    for col in expected_features:
        if col not in X.columns:
            X[col] = 0

    X = X[expected_features]

    predictions = xgb_model.predict(X)

    predicted_labels = label_encoder.inverse_transform(predictions)

    df["Predicted_Label"] = predicted_labels

    return df


def generate_csv_report(csv_file):

    result = predict_attack(csv_file)

    prediction_counts = result["Predicted_Label"].value_counts()

    dominant_attack = prediction_counts.idxmax()

    if dominant_attack == "Normal":
        threat = "LOW"
        risk = 20

    elif dominant_attack in ["Port_Scan", "Web_Crwling"]:
        threat = "MEDIUM"
        risk = 50

    elif dominant_attack in ["HTTP_DDoS", "ICMP_Flood"]:
        threat = "HIGH"
        risk = 80

    else:
        threat = "CRITICAL"
        risk = 95

    return {
        "Total Records": len(result),
        "Attack Summary": prediction_counts.to_dict(),
        "Dominant Attack": dominant_attack,
        "Threat Level": threat,
        "Risk Score": risk,
    }