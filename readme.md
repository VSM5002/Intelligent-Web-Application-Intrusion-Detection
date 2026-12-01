# Intelligent Web Application Intrusion Detection System

An ML-powered web application intrusion detection system that analyzes HTTP requests, identifies potentially anomalous traffic, generates security alerts, and provides a dashboard for monitoring detection activity.

## Project Overview

Web applications are frequently targeted by attacks such as SQL injection, cross-site scripting (XSS), path traversal, and command injection.

This project uses machine learning and text-based feature extraction to distinguish normal HTTP requests from anomalous requests. It also includes a controlled attack simulator to test the detection pipeline locally.

### Key Features

- **Machine Learning Detection:** Uses a trained TF-IDF and Linear Support Vector Machine (Linear SVM) pipeline.
- **HTTP Request Analysis:** Analyzes request methods, URLs, and request bodies.
- **Feature Extraction:** Extracts text and numerical features from incoming requests.
- **Attack Simulation:** Generates controlled normal and attack-like HTTP request samples.
- **Security Alerts:** Generates alerts when requests are classified as anomalous.
- **Detection History:** Records request classifications, timestamps, decision scores, and risk indicators.
- **Dashboard Statistics:** Displays total requests, normal requests, anomalous requests, and detection rate.
- **Input Validation:** Validates HTTP methods, URL formats, request data, and payload sizes.
- **Security Headers:** Adds protective HTTP response headers.
- **JSON API:** Provides endpoints for detection, simulation, history, alerts, and statistics.

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Web framework | Flask |
| Machine learning | Scikit-learn |
| Classification algorithm | Linear Support Vector Machine |
| Text feature extraction | TF-IDF |
| Data processing | Pandas, NumPy |
| Model serialization | Joblib |
| HTTP communication | Requests |
| Frontend | HTML, CSS, JavaScript |
| Dataset | CSIC 2010 HTTP Dataset |

## Dataset

The project uses the **CSIC 2010 HTTP Dataset**, which contains normal and anomalous HTTP requests intended for web application intrusion detection research.

Dataset summary:

- Total HTTP requests: 61,065
- Normal requests: 36,000
- Anomalous requests: 25,065
- Classification labels:
  - `0` — Normal
  - `1` — Anomalous

The dataset was used for model training and evaluation. It is not included in this repository.

The dataset does not provide reliable individual attack-family labels for every request. Therefore, the current model performs **binary classification**, rather than identifying the exact attack type.

## Machine Learning Approach

The trained model uses a combination of text and numerical features.

### Text features

The request URL and body are combined into a text field and processed using two TF-IDF vectorizers:

- Word-level TF-IDF using unigrams and bigrams.
- Character-level TF-IDF using character n-grams.

### Numerical features

The model also uses:

- URL length
- Request body length
- Special character count
- Encoded character count
- Parameter count
- SQL keyword indicator
- Script keyword indicator
- Command keyword indicator
- POST method indicator
- PUT method indicator

The extracted features are passed through a preprocessing pipeline and then classified using Linear SVM.

### Prediction output

The detector returns:

- Prediction (`0` or `1`)
- Classification (`Normal` or `Anomalous`)
- SVM decision score
- Risk indicator
- Configured classification threshold

**Note:** The risk indicator is a sigmoid transformation of the SVM decision score. It is not a calibrated probability that a request is malicious.

## Model Evaluation

A group-aware cross-validation approach was used to reduce the risk of identical HTTP request patterns appearing in both training and validation folds.

The preliminary out-of-fold results at a threshold of `0.50` were:

| Metric | Result |
|---|---:|
| Accuracy | 91.51% |
| Precision | 87.04% |
| Recall | 93.19% |
| F1-score | 90.01% |

**Evaluation limitation:** The threshold was selected using the same out-of-fold predictions on which these results were calculated. These figures are therefore preliminary threshold-selection results, not an unbiased final performance estimate. A separate untouched group-based test set or nested validation is needed for final reporting.

The controlled simulator tests verify application functionality; they should not be interpreted as independent model accuracy measurements.

## Project Structure

```text
Web_detection/
│
├── app.py
├── requirements.txt
├── README.md
│
├── detector/
│   ├── feature_extraction.py
│   ├── prediction.py
│   └── alert_manager.py
│
├── simulator/
│   └── attack_simulator.py
│
├── models/
│   └── web_intrusion_detector.pkl
│
├── templates/
│   └── index.html
│
└── logs/
    └── detection.log
```

The log file is generated when the application runs. Your local project may also contain a virtual environment and other development files; these should not be committed to GitHub.

## Installation and Setup

### 1. Clone the repository

```bash
git clone <your-repository-url>
cd Web_detection
```

### 2. Create a virtual environment

Python 3.13 is used for development.

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 5. Check the model file

Ensure that the trained model bundle exists at:

```text
models/web_intrusion_detector.pkl
```

The model file is required for ML predictions. It must be supplied separately if it is not included in the repository.

### 6. Run the application

```bash
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

Keep the Flask server running while using the dashboard and attack simulator.

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Loads the web dashboard |
| `/api/detect` | POST | Analyzes an HTTP request |
| `/api/simulate` | POST | Runs controlled attack simulations |
| `/api/history` | GET | Retrieves detection history |
| `/api/alerts` | GET | Retrieves generated security alerts |
| `/api/stats` | GET | Retrieves dashboard statistics |

### Example: Detect an HTTP request

Send a POST request to:

```text
http://127.0.0.1:5000/api/detect
```

Example JSON body:

```json
{
  "method": "GET",
  "url": "http://localhost:8080/search.jsp?q=test",
  "body": ""
}
```

The API returns the prediction, classification, decision score, risk indicator, threshold, and alert status.

## Attack Simulation

The application includes a controlled attack simulator with five sample categories:

1. Normal HTTP requests
2. SQL injection
3. Cross-site scripting
4. Path traversal
5. Command injection

The simulator sends generated samples to the local Flask detection API at:

```text
http://127.0.0.1:5000/api/detect
```

The URLs contained in the samples are analyzed as request data. The simulator does not execute attack payloads against external websites or contact the sample target URLs.

## Security Measures

The application includes the following defensive measures:

- HTTP and HTTPS URL validation.
- HTTP method validation.
- JSON request validation.
- Request URL and body length checks.
- A maximum request payload size of 16 KB.
- JSON error handling for oversized requests.
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cache-Control: no-store`
- Logging of detection events without storing URL query parameters in the detection history.

These controls improve the application's defensive behavior, but do not make it production-ready. Further work is required for deployment security, authentication, persistent storage, and comprehensive security testing.

## Testing

The following application-level tests have been performed:

- Normal and anomalous request prediction.
- Controlled attack simulation across all five categories.
- Invalid URL rejection.
- Unsupported HTTP method rejection.
- Invalid JSON rejection.
- Missing URL validation.
- Oversized request rejection with HTTP 413.
- Security response header verification.
- Detection history retrieval.
- Security alert retrieval.
- Dashboard statistics retrieval.
- End-to-end detection and alert generation.

These tests validate the current application's functionality. They do not establish that every real-world attack will be detected.

## Limitations and Future Enhancements

Potential future improvements include:

- Evaluate the model on an untouched group-based test set.
- Improve precision while maintaining strong recall.
- Add attack-family classification using a dataset with reliable family labels.
- Introduce persistent storage for detection history and alerts.
- Add authentication and role-based access control.
- Add configurable alert severity levels.
- Improve model monitoring and false-positive analysis.
- Conduct additional security and performance testing.
- Explore deployment using a production-grade WSGI server.

## Disclaimer

This project is developed for academic research, demonstration, and controlled cybersecurity testing.

All attack simulations are intended to run against the local detection application. Do not use the simulator or sample payloads against systems without explicit authorization.
