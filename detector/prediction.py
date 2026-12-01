
import joblib
from pathlib import Path

from detector.feature_extraction import extract_features


# Locate the saved model
BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "web_intrusion_detector.pkl"


class IntrusionDetector:

    def __init__(self):
        self.model_bundle = joblib.load(MODEL_PATH)

        self.model = self.model_bundle["model"]
        self.threshold = self.model_bundle["threshold"]

    def predict(self, method, url, body=""):

        # Extract request features
        features = extract_features(method, url, body)

        # Obtain SVM decision score
        decision_score = float(
            self.model.decision_function(features)[0]
        )

        # Apply the saved threshold
        prediction = int(
            decision_score >= self.threshold
        )

        # Convert decision score into a display-only risk indicator.
        # This is NOT a calibrated probability.
        risk_score = round(
            100 / (1 + pow(2.718281828, -decision_score)), 2
        )

        result = {
            "prediction": prediction,
            "classification": (
                "Anomalous" if prediction == 1 else "Normal"
            ),
            "decision_score": round(decision_score, 4),
            "risk_score": risk_score,
            "threshold": self.threshold
        }

        return result
