
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


BASE_DIR = Path(__file__).resolve().parent.parent
ALERT_LOG = BASE_DIR / "logs" / "alerts.log"


class AlertManager:

    def __init__(self):
        ALERT_LOG.parent.mkdir(
            parents=True,
            exist_ok=True
        )

    def generate_alert(self, method, url, result):

        if result.get("prediction") != 1:
            return None

        parsed_url = urlsplit(url)

        alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "HIGH",
            "alert_type": "Web Intrusion Detected",
            "classification": result["classification"],
            "method": method,
            "path": parsed_url.path[:500],
            "decision_score": result["decision_score"],
            "risk_score": result["risk_score"],
            "message": "Anomalous HTTP request detected by the ML model."
        }

        with open(ALERT_LOG, "a", encoding="utf-8") as file:
            file.write(json.dumps(alert) + "\n")

        return alert
