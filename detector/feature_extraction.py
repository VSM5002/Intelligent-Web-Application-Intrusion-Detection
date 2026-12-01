
import re
import pandas as pd
from urllib.parse import urlparse, parse_qs


def extract_features(method, url, body=""):
    """
    Extract the exact features expected by the trained
    CSIC 2010 web intrusion detection model.
    """

    # Handle missing values
    method = str(method).upper()
    url = str(url)
    body = "" if pd.isna(body) else str(body)

    # Combine URL and request body
    request_text = url + " " + body

    # Numerical feature extraction
    url_length = len(url)
    body_length = len(body)

    special_char_count = len(
        re.findall(r"[^a-zA-Z0-9\s]", request_text)
    )

    encoded_char_count = len(
        re.findall(r"%[0-9a-fA-F]{2}", request_text)
    )

    parameter_count = len(
        parse_qs(urlparse(url).query)
    )

    has_sql_keywords = int(
        bool(re.search(
            r"\b(?:select|union|insert|update|delete|drop|or|and)\b",
            request_text,
            re.IGNORECASE
        ))
    )

    has_script_keywords = int(
        bool(re.search(
            r"<script|javascript:|onerror|onload|alert\s*\(",
            request_text,
            re.IGNORECASE
        ))
    )

    has_command_keywords = int(
        bool(re.search(
            r"\b(?:cmd|exec|system|bash|wget|curl)\b",
            request_text,
            re.IGNORECASE
        ))
    )

    is_post = int(method == "POST")
    is_put = int(method == "PUT")

    # Build input in the exact training feature order
    features = {
        "tfidf_text": request_text,
        "url_length": url_length,
        "body_length": body_length,
        "special_char_count": special_char_count,
        "encoded_char_count": encoded_char_count,
        "parameter_count": parameter_count,
        "has_sql_keywords": has_sql_keywords,
        "has_script_keywords": has_script_keywords,
        "has_command_keywords": has_command_keywords,
        "is_post": is_post,
        "is_put": is_put
    }

    return pd.DataFrame([features])
