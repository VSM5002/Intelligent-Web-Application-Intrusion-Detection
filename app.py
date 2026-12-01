import os
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, request, jsonify, render_template
from detector.prediction import IntrusionDetector
from simulator.attack_simulator import AttackSimulator
from detector.alert_manager import AlertManager

# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KB


# --------------------------------------------------
# LOGGING CONFIGURATION
# --------------------------------------------------

logging.basicConfig(
    filename=str(LOG_DIR / "detection.log"),
    level=logging.INFO,
    format="%(asctime)s %(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)


# --------------------------------------------------
# LOAD MACHINE LEARNING DETECTOR
# --------------------------------------------------

try:
    detector = IntrusionDetector()
    MODEL_AVAILABLE = True
    logger.info("ML intrusion detection model loaded successfully.")

except Exception:
    detector = None
    MODEL_AVAILABLE = False
    logger.exception("Failed to load ML detection model.")

alert_manager = AlertManager()

# --------------------------------------------------
# HELPER: DETECTION LOGGING
# --------------------------------------------------


def log_detection(method, url, result):

    parsed_url = urlsplit(url)

    # Store only the path, not query parameters or credentials.
    safe_path = parsed_url.path[:500]

    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": method,
        "path": safe_path,
        "classification": result["classification"],
        "decision_score": result["decision_score"],
        "risk_score": result["risk_score"]
    }

    logger.info(json.dumps(log_entry))

    # Generate an alert for anomalous requests.
    alert = alert_manager.generate_alert(
        method,
        url,
        result
    )

    return alert


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    return response


@app.errorhandler(413)
def handle_request_too_large(error):
    return jsonify({
        "error": "Request payload exceeds the 16 KB limit."
    }), 413


# --------------------------------------------------
# HOME DASHBOARD
# --------------------------------------------------

@app.route("/")
def index():

    return render_template(
        "index.html",
        model_available=MODEL_AVAILABLE
    )


# --------------------------------------------------
# REQUEST DETECTION API
# --------------------------------------------------

@app.route("/api/detect", methods=["POST"])
def detect_request():

    if not MODEL_AVAILABLE:
        return jsonify({
            "error": "ML detection model is unavailable."
        }), 503

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON object is required."
        }), 400

    method = str(data.get("method", "GET")).upper()
    url = data.get("url", "")
    body = data.get("body", "")

    # Validate input types
    if not isinstance(url, str) or not isinstance(body, str):
        return jsonify({
            "error": "URL and request body must be strings."
        }), 400

    url = url.strip()

    if method not in {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"
    }:
        return jsonify({
            "error": "Unsupported HTTP method."
        }), 400

    if not url or len(url) > 2048 or len(body) > 4096:
        return jsonify({
            "error": "Invalid URL or request body length."
        }), 400

    # Validate URL format and allow only HTTP/HTTPS URLs
    try:
        parsed_url = urlsplit(url)

        if (
            parsed_url.scheme.lower() not in ("http", "https")
            or not parsed_url.netloc
            or not parsed_url.hostname
            or any(char.isspace() or ord(char) < 32 for char in url)
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            return jsonify({
                "error": "Only valid HTTP or HTTPS URLs are allowed."
            }), 400

        # Validate port if supplied
        if parsed_url.port is not None:
            if not 1 <= parsed_url.port <= 65535:
                return jsonify({
                    "error": "Invalid URL port."
                }), 400

    except ValueError:
        return jsonify({
            "error": "Invalid URL format."
        }), 400

    # Run ML detection only after validation succeeds
    try:
        result = detector.predict(
            method=method,
            url=url,
            body=body
        )

        alert = log_detection(method, url, result)

        return jsonify({
            "status": "success",
            "method": method,
            "classification": result["classification"],
            "prediction": result["prediction"],
            "decision_score": result["decision_score"],
            "risk_score": result["risk_score"],
            "threshold": result["threshold"],
            "alert_generated": alert is not None
        })

    except Exception:
        logger.exception("Request detection failed.")

        return jsonify({
            "error": "An internal detection error occurred."
        }), 500


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------


@app.route("/api/alerts", methods=["GET"])
def alert_history():

    alert_file = LOG_DIR / "alerts.log"
    alerts = []

    if not alert_file.exists():
        return jsonify({
            "total": 0,
            "alerts": []
        })

    try:
        with open(alert_file, "r", encoding="utf-8") as file:

            for line in file:
                try:
                    alert = json.loads(line.strip())
                    alerts.append(alert)

                except json.JSONDecodeError:
                    continue

        # Return the latest 50 alerts first.
        alerts = alerts[-50:][::-1]

        return jsonify({
            "total": len(alerts),
            "alerts": alerts
        })

    except OSError:
        logger.exception("Could not retrieve security alerts.")

        return jsonify({
            "error": "Unable to retrieve security alerts."
        }), 500


@app.route("/api/history", methods=["GET"])
def detection_history():
    log_file = LOG_DIR / "detection.log"
    records = []

    if not log_file.exists():
        return jsonify({"total": 0, "records": []})

    try:
        with open(log_file, "r", encoding="utf-8") as file:
            for line in file:
                # Extract the JSON portion after the logging prefix.
                json_start = line.find("{")

                if json_start == -1:
                    continue

                try:
                    record = json.loads(line[json_start:])
                    records.append(record)
                except json.JSONDecodeError:
                    continue

        # Show the latest 50 records first.
        records = records[-50:][::-1]

        return jsonify({
            "total": len(records),
            "records": records
        })

    except OSError:
        logger.exception("Could not read detection history.")
        return jsonify({"error": "Unable to retrieve detection history."}), 500


@app.route("/api/stats", methods=["GET"])
def detection_stats():
    log_file = LOG_DIR / "detection.log"

    total = 0
    normal = 0
    anomalous = 0

    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8") as file:
                for line in file:
                    json_start = line.find("{")

                    if json_start == -1:
                        continue

                    try:
                        record = json.loads(line[json_start:])
                    except json.JSONDecodeError:
                        continue

                    classification = record.get("classification")

                    if classification == "Normal":
                        normal += 1
                    elif classification == "Anomalous":
                        anomalous += 1
                    else:
                        continue

                    total += 1

        except OSError:
            logger.exception("Could not calculate detection statistics.")
            return jsonify({
                "error": "Unable to retrieve statistics."
            }), 500

    detection_rate = (
        round((anomalous / total) * 100, 2)
        if total > 0 else 0
    )

    return jsonify({
        "total_requests": total,
        "normal_requests": normal,
        "anomalous_requests": anomalous,
        "detection_rate": detection_rate
    })



@app.route("/api/simulate", methods=["POST"])
def simulate_attacks():
    try:
        data = request.get_json(silent=True) or {}
        count = data.get("count_per_category", 1)

        if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 50:
            return jsonify({
                "status": "error",
                "message": "Count must be between 1 and 50."
            }), 400

        simulator = AttackSimulator()
        simulation_data = simulator.run_simulation(count)

        logger.info("Simulator return type: %s", type(simulation_data).__name__)

        results = simulation_data["results"]
        summary = simulation_data["summary"]

        successful = sum(
            1 for result in results
            if "detector_result" in result
        )

        return jsonify({
            "status": "success",
            "total_simulated": len(results),
            "successful": successful,
            "failed": len(results) - successful,
            "results": results,
            "summary": summary
        })

    except Exception:
        logger.exception("Attack simulation failed.")
        return jsonify({
            "status": "error",
            "message": "Attack simulation failed. Check server logs."
        }), 500


@app.route("/health")
def health():

    return jsonify({
        "application": "Web Intrusion Detection System",
        "status": "running",
        "model_available": MODEL_AVAILABLE,
        "model": "TF-IDF Linear SVM"
    })


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    print("\n==========================================")
    print(" WEB APPLICATION INTRUSION DETECTION")
    print("==========================================")
    print("Model available:", MODEL_AVAILABLE)
    print("Server: http://127.0.0.1:5000")
    print("==========================================\n")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
