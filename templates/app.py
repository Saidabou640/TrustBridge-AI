from flask import Flask, request, jsonify, render_template

from flask_cors import CORS

import joblib

import os

from feature_extractor import extract_features

# ==========================================

# CREATE FLASK APP

# ==========================================

app = Flask(

    "TrustBridgeAI",

    template_folder="templates"

)

CORS(app)

# ==========================================

# MODEL PATH

# ==========================================

BASE_DIR = os.path.dirname(

    os.path.abspath(__file__)

)

MODEL_PATH = os.path.join(

    BASE_DIR,

    "scam_detection_model.pkl"

)

# ==========================================

# LOAD MODEL

# ==========================================

print("Loading TrustBridge AI model...")

model = joblib.load(MODEL_PATH)

print("Model loaded successfully.")

# ==========================================

# FEATURE NAMES

# MUST MATCH TRAINING ORDER

# ==========================================

FEATURE_NAMES = [

    "url_length",

    "has_ip_address",

    "dot_count",

    "https_flag",

    "url_entropy",

    "token_count",

    "subdomain_count",

    "query_param_count",

    "tld_length",

    "suspicious_file_extension",

    "domain_name_length",

    "percentage_numeric_chars",

    "path_length",

    "has_hyphen_in_domain"

]

# ==========================================

# HOME PAGE

# ==========================================

@app.route("/")

def home():

    return render_template("index.html")

# ==========================================

# PREDICTION

# ==========================================

@app.route(

    "/predict",

    methods=["POST"]

)

def predict():

    try:

        # ==================================

        # GET REQUEST DATA

        # ==================================

        data = request.get_json()

        if not data:

            return jsonify({

                "error":

                    "No data was provided."

            }), 400

        # ==================================

        # GET URL

        # ==================================

        url = data.get("url")

        if not url:

            return jsonify({

                "error":

                    "No URL was provided."

            }), 400

        # Make sure URL is a string

        url = str(url).strip()

        if not url:

            return jsonify({

                "error":

                    "No URL was provided."

            }), 400

        print()

        print("==============================")

        print("ANALYZING URL")

        print("==============================")

        print(url)

        # ==================================

        # EXTRACT FEATURES

        # ==================================

        features = extract_features(url)

        print()

        print("Extracted features:")

        print(features)

        # ==================================

        # CHECK FEATURE COUNT

        # ==================================

        if len(features) != len(FEATURE_NAMES):

            return jsonify({

                "error":

                    f"Expected {len(FEATURE_NAMES)} features, "

                    f"but received {len(features)}."

            }), 400

        # ==================================

        # CREATE FEATURE DETAILS

        # ==================================

        feature_details = {}

        for i in range(

            len(FEATURE_NAMES)

        ):

            try:

                feature_details[

                    FEATURE_NAMES[i]

                ] = float(features[i])

            except (

                TypeError,

                ValueError

            ):

                feature_details[

                    FEATURE_NAMES[i]

                ] = 0.0

        # ==================================

        # MODEL PREDICTION

        # ==================================

        prediction = model.predict(

            [features]

        )[0]

        prediction = int(prediction)

        print()

        print("Prediction:")

        print(prediction)

        # ==================================

        # MODEL CONFIDENCE

        # ==================================

        if hasattr(

            model,

            "predict_proba"

        ):

            probabilities = model.predict_proba(

                [features]

            )[0]

            confidence = float(

                max(probabilities)

            )

        else:

            confidence = 0.0

        confidence_percentage = round(

            confidence * 100,

            2

        )

        print()

        print("Confidence:")

        print(

            confidence_percentage,

            "%"

        )

   # ==================================

        # TRUST SCORE

        # ==================================

        risk_count = 0

        if feature_details["has_ip_address"] == 1:

            risk_count += 1

        if feature_details["https_flag"] == 0:

            risk_count += 1

        if feature_details["suspicious_file_extension"] == 1:

            risk_count += 1

        if feature_details["has_hyphen_in_domain"] == 1:

            risk_count += 1

        if feature_details["subdomain_count"] > 2:

            risk_count += 1

        if feature_details["url_length"] > 75:

            risk_count += 1

        # Base trust score from detected URL risks

        trust_score = 100 - (risk_count * 10)

        # Adjust based on AI prediction

        if prediction == 1:

            # Legitimate prediction

            trust_score -= round((1 - confidence) * 10)

        else:

            # Phishing prediction

            trust_score = min(trust_score, 40)

            trust_score -= round(confidence * 10)

        # Keep between 0 and 100

        trust_score = max(0, min(100, trust_score))

        # ==================================

        # RISK LEVEL

        # ==================================

        if trust_score >= 80:

            risk_level = "Low Risk"

        elif trust_score >= 50:

            risk_level = "Medium Risk"

        else:

            risk_level = "High Risk"
        print("Trust Score:")

        print(trust_score)

        print()

        print("Risk Level:")

        print(risk_level)

        # ==================================

        # RETURN RESULT TO FRONTEND

        # ==================================

        response = {

            "prediction":

                prediction,

            "confidence":

                confidence_percentage,

            "trust_score":

                trust_score,

            "risk_level":

                risk_level,

            "features":

                feature_details

        }

        print()

        print("==============================")

        print("FINAL RESPONSE")

        print("==============================")

        print(response)

        print()

        return jsonify(response)

    # ======================================

    # ERROR HANDLING

    # ======================================

    except Exception as e:

        print()

        print("==============================")

        print("ERROR")

        print("==============================")

        print(str(e))

        print()

        return jsonify({

            "error":

                str(e)

        }), 400

# ==========================================

# RUN APPLICATION

# ==========================================

if __name__ == "__main__":

    app.run(

        debug=True

    )