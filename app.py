
"""TrustBridge AI Flask API.

Uses the consistent 24-feature model trained with feature_extractor.py.
Keep this file in the same project folder as:
- feature_extractor.py
- enhanced_scam_detection_model_consistent.pkl
"""

from pathlib import Path
import time
import re
from urllib.parse import urlparse
import os
import secrets
from datetime import timedelta

from auth import (
    auth_bp,
    init_auth_db,
    csrf_protect,
    login_required,
)
import joblib
import numpy as np
import pandas as pd
from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

from feature_extractor import extract_features, FEATURES


# ---------------------------------------------------------------------
# Application and model configuration
# ---------------------------------------------------------------------

app = Flask(__name__)

app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)

CORS(app)

app.register_blueprint(auth_bp)
init_auth_db(app)

MODEL_FILE = Path(__file__).resolve().with_name(
    "enhanced_scam_detection_model_consistent.pkl"
)

print("\n" + "=" * 64)
print("TRUSTBRIDGE AI - STARTING")
print("=" * 64)
print("Loading model:", MODEL_FILE.name)

if not MODEL_FILE.is_file():
    raise FileNotFoundError(
        f"Required model file was not found: {MODEL_FILE}. "
        "Keep it in the same folder as app.py."
    )

MODEL_BUNDLE = joblib.load(MODEL_FILE)

if isinstance(MODEL_BUNDLE, dict):
    MODEL = MODEL_BUNDLE.get("model")
    PHISHING_THRESHOLD = float(
        MODEL_BUNDLE.get("phishing_threshold", 0.5)
    )
    BUNDLE_FEATURES = MODEL_BUNDLE.get("features", FEATURES)
    saved_mapping = MODEL_BUNDLE.get(
        "class_mapping",
        {0: "PHISHING", 1: "LEGITIMATE"}
    )
else:
    MODEL = MODEL_BUNDLE
    PHISHING_THRESHOLD = 0.5
    BUNDLE_FEATURES = FEATURES
    saved_mapping = {0: "PHISHING", 1: "LEGITIMATE"}

if MODEL is None or not hasattr(MODEL, "predict"):
    raise TypeError(
        "The model bundle does not contain a valid prediction model."
    )

FEATURE_NAMES = list(FEATURES)

if list(BUNDLE_FEATURES) != FEATURE_NAMES:
    raise ValueError(
        "The model bundle feature order does not match "
        "feature_extractor.py."
    )

if hasattr(MODEL, "n_features_in_"):
    if MODEL.n_features_in_ != len(FEATURE_NAMES):
        raise ValueError(
            f"Model expects {MODEL.n_features_in_} features, "
            f"but extractor defines {len(FEATURE_NAMES)}."
        )

if hasattr(MODEL, "feature_names_in_"):
    if list(MODEL.feature_names_in_) != FEATURE_NAMES:
        raise ValueError(
            "The model's recorded feature names/order "
            "do not match FEATURES."
        )

CLASS_MAPPING = {}

for key, value in dict(saved_mapping).items():
    try:
        CLASS_MAPPING[int(key)] = str(value)
    except (TypeError, ValueError):
        continue

CLASS_MAPPING.setdefault(0, "PHISHING")
CLASS_MAPPING.setdefault(1, "LEGITIMATE")

print("Model loaded:", type(MODEL).__name__)
print("Feature count:", len(FEATURE_NAMES))
print("Phishing threshold:", PHISHING_THRESHOLD)
print("Model classes:", getattr(MODEL, "classes_", "not exposed"))
print("=" * 64 + "\n")


# ---------------------------------------------------------------------
# Configured official-domain roots
# ---------------------------------------------------------------------

TRUSTED_DOMAINS = {
    "google.com",
    "apple.com",
    "microsoft.com",
    "amazon.com",
    "alibaba.com",
    "aliexpress.com",
    "1688.com",
    "taobao.com",
    "temu.com",
    "pinduoduo.com",
    "ebay.com",
    "github.com",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "wikipedia.org",
    "mozilla.org",
    "paypal.com",
    "adobe.com",
    "cloudflare.com",
    "ibm.com",
    "oracle.com",
    "intel.com",
    "nvidia.com",
    "cisco.com",
    "zoom.us",
}


# ---------------------------------------------------------------------
# URL normalization and domain recognition
# ---------------------------------------------------------------------

def normalized_url(url):
    """Return a URL with a scheme for hostname parsing."""

    value = str(url).strip()

    if not value.lower().startswith(("http://", "https://")):
        value = "https://" + value

    return value

def canonicalize_url_for_model(url):
    """
    Make bare root URLs consistent for model prediction.
    Preserve meaningful paths, query strings, and fragments.
    """
    value = normalized_url(url)
    parsed = urlparse(value)

    if parsed.path in ("", "/"):
        parsed = parsed._replace(path="")

    return parsed.geturl()
def get_hostname(url):
    """Extract a normalized hostname safely."""

    try:
        parsed = urlparse(normalized_url(url))
        hostname = parsed.hostname

        if not hostname:
            return ""

        hostname = hostname.lower().rstrip(".")
        hostname = hostname.encode("idna").decode("ascii")

        return hostname

    except (ValueError, UnicodeError):
        return ""


def get_matching_official_domain(url):
    """
    Return the matching configured domain root.

    Exact hostname matches and genuine subdomains are accepted.
    Lookalike suffixes are rejected.
    """

    hostname = get_hostname(url)

    if not hostname:
        return None

    for domain in TRUSTED_DOMAINS:
        if hostname == domain or hostname.endswith("." + domain):
            return domain

    return None


def validate_url_input(url):
    """Return an error message for an unusable URL, otherwise None."""

    if len(url) > 2048:
        return "The URL is too long (maximum 2048 characters)."

    if re.search(r"\s", url):
        return "The URL must not contain spaces."

    hostname = get_hostname(url)

    if not hostname:
        return "The URL does not contain a valid hostname."

    is_ip = bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hostname))

    if "." not in hostname and not is_ip:
        return "The URL must contain a full domain name, such as example.com."

    return None


def is_trusted_domain(url):
    """Check whether the hostname matches a configured domain root."""

    return get_matching_official_domain(url) is not None


# ---------------------------------------------------------------------
# Possible brand impersonation detection
# ---------------------------------------------------------------------


def detect_brand_impersonation(hostname):
    """
    Detect possible brand impersonation in an unrecognized hostname.
    This is a rule-based warning, not proof of phishing.
    """

    if not hostname:
        return None

    suspicious_terms = {
        "login", "signin", "sign-in", "secure", "verify",
        "verification", "account", "payment", "wallet",
        "support", "update", "auth", "password"
    }

    hostname = hostname.lower().rstrip(".")
    hostname_parts = hostname.split(".")

    for domain in TRUSTED_DOMAINS:
        brand = domain.split(".")[0]

        # Ignore genuine official domains and their subdomains.
        if hostname == domain or hostname.endswith("." + domain):
            continue

        # Detect official-looking domain embedded in another hostname.
        official_looking = (
            domain in hostname_parts
            or any(
                hostname_parts[i] + "." + hostname_parts[i + 1] == domain
                for i in range(len(hostname_parts) - 1)
            )
        )

        # Detect the brand as a whole word inside another hostname label
        # (e.g. "evil-alibaba"). Whole-word matching avoids false alarms
        # for short brand names such as "ibm" or "intel".
        label_tokens = set()
        for part in hostname_parts[:-1]:
            label_tokens.update(t for t in re.split(r"[-_]", part) if t)

        brand_present = brand in label_tokens

        suspicious_word_present = any(
            term in hostname
            for term in suspicious_terms
        )

        if official_looking:
            return brand

        if brand_present and (suspicious_word_present or len(brand) >= 5):
            return brand

    return None



def get_domain_assessment(url):
    """
    Return official-domain recognition and possible
    brand impersonation information.
    """

    hostname = get_hostname(url)
    matching_domain = get_matching_official_domain(url)

    recognized = matching_domain is not None

    possible_impersonation = None

    if not recognized:
        possible_impersonation = detect_brand_impersonation(hostname)

    return {
        "hostname": hostname or None,
        "domain_recognized": recognized,
        "domain_status": (
            "MATCHED_CONFIGURED_OFFICIAL_DOMAIN"
            if recognized
            else "NOT_IN_CONFIGURED_OFFICIAL_DOMAIN_LIST"
        ),
        "recognized_domain_root": matching_domain,
        "domain_match_source": "LOCAL_CONFIGURED_DOMAIN_LIST",
        "possible_brand_impersonation": (
            possible_impersonation is not None
        ),
        "suspected_brand": possible_impersonation,
    }


# ---------------------------------------------------------------------
# Model feature preparation
# ---------------------------------------------------------------------

def prepare_features(raw_features):
    """Build a one-row DataFrame in the exact model feature order."""

    if isinstance(raw_features, dict):

        missing = [
            name for name in FEATURE_NAMES
            if name not in raw_features
        ]

        if missing:
            raise ValueError(
                "Extractor output is missing features: "
                + ", ".join(missing)
            )

        values = [
            raw_features[name]
            for name in FEATURE_NAMES
        ]

    elif isinstance(raw_features, (list, tuple, np.ndarray)):
        values = list(raw_features)

    else:
        raise TypeError(
            f"Unsupported feature output type: "
            f"{type(raw_features).__name__}"
        )

    if len(values) != len(FEATURE_NAMES):
        raise ValueError(
            f"Expected {len(FEATURE_NAMES)} features, "
            f"received {len(values)}."
        )

    try:
        numeric_values = [
            float(value)
            for value in values
        ]

    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Feature extractor returned a non-numeric value."
        ) from exc

    if not np.all(np.isfinite(numeric_values)):
        raise ValueError(
            "Feature extractor returned NaN or infinite values."
        )

    return pd.DataFrame(
        [numeric_values],
        columns=FEATURE_NAMES
    )


def features_to_dictionary(raw_features):
    """Expose all named feature values in the API response."""

    if isinstance(raw_features, dict):

        missing = [
            name for name in FEATURE_NAMES
            if name not in raw_features
        ]

        if missing:
            raise ValueError(
                "Missing extracted features: "
                + ", ".join(missing)
            )

        values = [
            raw_features[name]
            for name in FEATURE_NAMES
        ]

    else:
        values = list(raw_features)

    if len(values) != len(FEATURE_NAMES):
        raise ValueError(
            f"Expected {len(FEATURE_NAMES)} extracted features, "
            f"received {len(values)}."
        )

    result = {}

    for name, value in zip(FEATURE_NAMES, values):

        if isinstance(value, np.generic):
            value = value.item()

        result[name] = value

    return result


# ---------------------------------------------------------------------
# URL indicators
# ---------------------------------------------------------------------

def get_url_indicators(url):

    parsed = urlparse(normalized_url(url))
    hostname = (parsed.hostname or "").lower()
    path = parsed.path.lower()

    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"

    # File extensions that may indicate an executable download.
    # These are warnings, not proof of malicious activity.
    executable_extensions = (
        ".exe", ".scr", ".bat", ".cmd",
        ".msi", ".apk", ".dll", ".jar",
        ".bin", ".vbs"
    )

    domain_parts = [
        part for part in hostname.split(".") if part
    ]

    query_items = [
        item for item in parsed.query.split("&") if item
    ]

    return {
        "https": parsed.scheme.lower() == "https",

        "has_ip_address": bool(
            re.match(ip_pattern, hostname)
        ),

        "has_hyphen": "-" in hostname,

        "suspicious_extension": path.endswith(
            executable_extensions
        ),

        "long_url": len(parsed.geturl()) > 100,

        "many_subdomains": len(domain_parts) > 3,

        "many_parameters": len(query_items) >= 4,
    }


# ---------------------------------------------------------------------
# URL trust score
# ---------------------------------------------------------------------

def calculate_trust_score(prediction, confidence, url, features):
    """
    Calculate a URL-level score from the model prediction.

    This score is not an overall seller or transaction trust score.
    """

    if prediction == "PHISHING":
        score = (1.0 - confidence) * 100
    else:
        score = confidence * 100

    return max(0, min(100, round(score)))


# ---------------------------------------------------------------------
# Combined security assessment
# ---------------------------------------------------------------------


def assess_security(prediction, phishing_probability, domain_info):

    probability = round(float(phishing_probability), 2)

    domain_recognized = domain_info["domain_recognized"]
    suspected_brand = domain_info.get("suspected_brand")

    # 1. Possible brand impersonation
    if suspected_brand:

        if prediction == "PHISHING":
            model_sentence = (
                "The URL model also flagged this URL "
                f"(estimated phishing probability {probability}%)."
            )
        else:
            model_sentence = (
                "The URL model did not flag this URL "
                f"(estimated phishing probability {probability}%), "
                "but that does not establish that it is safe."
            )

        return {
            "security_assessment": "POSSIBLE_BRAND_IMPERSONATION",
            "security_message": (
                "This hostname is not a configured official domain, "
                f"but it contains the name '{suspected_brand}'. "
                "This may indicate a brand impersonation attempt. "
                f"{model_sentence} Do not enter passwords or payment "
                "details until the address is independently verified."
            ),
        }

    # 2. Recognized domain, model flags URL
    if domain_recognized and prediction == "PHISHING":

        return {
            "security_assessment": "REQUIRES_REVIEW",
            "security_message": (
                "The hostname matches a domain in TrustBridge's "
                "configured official-domain list, but the model "
                f"estimated a {probability}% phishing probability "
                "for this URL. This is a model warning, not a "
                "confirmed phishing verdict. Independently verify "
                "the exact page before proceeding."
            ),
        }

    # 3. Recognized domain, model does not flag URL
    if domain_recognized and prediction == "LEGITIMATE":

        return {
            "security_assessment": "NO_MODEL_WARNING",
            "security_message": (
                "The hostname matches a domain in TrustBridge's "
                "configured official-domain list and the model "
                "did not flag the URL. This does not establish "
                "seller, product, or transaction trust."
            ),
        }

    # 4. Unrecognized domain, model flags URL
    if not domain_recognized and prediction == "PHISHING":

        return {
            "security_assessment": "UNRECOGNIZED_DOMAIN_REVIEW",
            "security_message": (
                "The hostname is not in TrustBridge's configured "
                "official-domain list and the URL model flagged it. "
                f"The estimated phishing probability is {probability}%. "
                "This is a warning requiring independent verification, "
                "not proof that the website is malicious. Do not enter "
                "sensitive information until its legitimacy is checked."
            ),
        }

    # 5. Unrecognized domain, model does not flag URL
    return {
        "security_assessment": "UNRECOGNIZED_DOMAIN_REVIEW",
        "security_message": (
            "The hostname is not in TrustBridge's configured "
            "official-domain list. The model did not flag this URL, "
            "but this does not prove that the website is legitimate. "
            "Verify the website independently."
        ),
    }



# ---------------------------------------------------------------------
# Risk-level calculation
# ---------------------------------------------------------------------

def calculate_risk_level(
    phishing_probability,
    domain_recognized,
    possible_brand_impersonation=False
):

    # Brand impersonation requires immediate review.
    if possible_brand_impersonation:
        return "Requires Review"

    # Official-domain match does not prove page safety.
    if domain_recognized:
        if phishing_probability >= 50:
            return "Requires Review"

        if phishing_probability >= 40:
            return "Medium Risk"

        return "Low Risk"

    # An unrecognized domain with strong model suspicion
    # requires review, not an automatic confirmed-risk verdict.
    return "Requires Review"


# ---------------------------------------------------------------------

# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


def analyze_url(url):
    """Run the existing URL security model and return its full result."""
    start_time = time.time()

    url_error = validate_url_input(url)
    if url_error:
        raise ValueError(url_error)

    domain_info = get_domain_assessment(url)

    model_url = canonicalize_url_for_model(url)
    raw_features = extract_features(model_url)
    feature_dict = features_to_dictionary(raw_features)
    X = prepare_features(raw_features)

    if hasattr(MODEL, "predict_proba"):
        probabilities = MODEL.predict_proba(X)[0]
        classes = list(MODEL.classes_)

        if 0 not in classes or 1 not in classes:
            raise RuntimeError(
                f"Expected model classes 0 and 1; received {classes}."
            )

        phishing_probability = float(
            probabilities[classes.index(0)]
        )

        if phishing_probability >= PHISHING_THRESHOLD:
            prediction = "PHISHING"
            confidence = phishing_probability
        else:
            prediction = "LEGITIMATE"
            confidence = 1.0 - phishing_probability

    else:
        raw_prediction = MODEL.predict(X)[0]
        prediction = (
            "PHISHING" if int(raw_prediction) == 0 else "LEGITIMATE"
        )
        confidence = 1.0
        phishing_probability = (
            1.0 if prediction == "PHISHING" else 0.0
        )

    trust_score = calculate_trust_score(
        prediction, confidence, url, feature_dict
    )

    if domain_info["possible_brand_impersonation"]:
        trust_score = min(trust_score, 40)

    risk_level = calculate_risk_level(
        phishing_probability * 100,
        domain_info["domain_recognized"],
        domain_info["possible_brand_impersonation"],
    )

    security_info = assess_security(
        prediction, phishing_probability * 100, domain_info
    )

    return {
        "url": url,
        "prediction": prediction,
        "label": prediction,
        "is_phishing": prediction == "PHISHING",
        "trust_score": trust_score,
        "confidence": round(confidence * 100, 2),
        "ai_confidence": round(confidence * 100, 2),
        "phishing_probability": round(
            phishing_probability * 100, 2
        ),
        "risk_level": risk_level,
        "analysis_time": round(time.time() - start_time, 2),
        "indicators": get_url_indicators(url),
        "features": feature_dict,
        **domain_info,
        "model_prediction": prediction,
        "model_phishing_probability": round(
            phishing_probability * 100, 2
        ),
        **security_info,
    }


@app.route("/predict", methods=["POST"])
@login_required
@csrf_protect
def predict():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "A JSON object containing a URL is required."
            }), 400

        url = data.get("url")

        if not isinstance(url, str) or not url.strip():
            return jsonify({
                "error": "No valid URL was provided."
            }), 400

        url = url.strip()

        # Preserve the original /predict error handling.
        url_error = validate_url_input(url)
        if url_error:
            return jsonify({"error": url_error}), 400

        result = analyze_url(url)
        return jsonify(result), 200

    except Exception:
        app.logger.exception("URL prediction failed")
        return jsonify({
            "error": (
                "The server could not analyze this URL. "
                "Please try again or check the URL."
            )
        }), 500


@app.route("/assess-product", methods=["POST"])
@login_required
@csrf_protect
def assess_product():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "A JSON object containing a product URL is required."
            }), 400

        url = data.get("url")

        if not isinstance(url, str) or not url.strip():
            return jsonify({
                "error": "No valid product URL was provided."
            }), 400

        url = url.strip()

        from marketplace_service import (
            validate_alibaba_product_url,
            assess_alibaba_product,
        )

        # Validate before making external API requests.
        validate_alibaba_product_url(url)

        # Reuse the same URL model as /predict.
        url_result = analyze_url(url)

        # Collect fresh evidence and build the buyer report.
        report = assess_alibaba_product(url, url_result)

        return jsonify(report), 200

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except Exception:
        app.logger.exception("Product assessment failed")
        return jsonify({
            "error": (
                "The product could not be assessed. "
                "Evidence collection or analysis failed. Please try again."
            )
        }), 502


# ---------------------------------------------------------------------
# Start application
# ---------------------------------------------------------------------

if __name__ == "__main__":

    print("TrustBridge API ready at http://127.0.0.1:5000")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
