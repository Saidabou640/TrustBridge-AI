import pandas as pd

import requests

from sklearn.metrics import (

    accuracy_score,

    precision_score,

    recall_score,

    f1_score,

    confusion_matrix

)

INPUT_FILE = "unseen_100_urls.csv"

OUTPUT_FILE = "unseen_100_results.csv"

API_URL = "http://127.0.0.1:5000/predict"

print("==============================")

print(" TRUSTBRIDGE - UNSEEN 100 TEST")

print("==============================")

df = pd.read_csv(INPUT_FILE)

results = []

print()

print("Testing 100 genuinely unseen URLs...")

print()

for i, row in df.iterrows():

    url = row["URL"]

    true_label = int(row["ClassLabel"])

    print(f"[{i + 1}/100] Testing: {url}")

    try:

        response = requests.post(

            API_URL,

            json={"url": url},

            timeout=30

        )

        if response.status_code != 200:

            print(

                f"   ERROR: HTTP {response.status_code}"

            )

            results.append({

                "TestID": i + 1,

                "URL": url,

                "TrueLabel": true_label,

                "PredictedLabel": None,

                "HTTPStatus": response.status_code,

                "Error": response.text

            })

            continue

        data = response.json()

        prediction = data.get("prediction")

        try:

            predicted_label = int(prediction)

            if predicted_label not in [0, 1]:

                predicted_label = None

        except (TypeError, ValueError):

            predicted_label = None

        results.append({

            "TestID": i + 1,

            "URL": url,

            "TrueLabel": true_label,

            "PredictedLabel": predicted_label,

            "Confidence": data.get("confidence"),

            "TrustScore": data.get("trust_score"),

            "RiskLevel": data.get("risk_level"),

            "HTTPStatus": response.status_code,

            "Error": ""

        })

    except Exception as e:

        print("   ERROR:", e)

        results.append({

            "TestID": i + 1,

            "URL": url,

            "TrueLabel": true_label,

            "PredictedLabel": None,

            "HTTPStatus": None,

            "Error": str(e)

        })

# ==========================================

# SAVE RESULTS

# ==========================================

results_df = pd.DataFrame(results)

results_df.to_csv(

    OUTPUT_FILE,

    index=False

)

# ==========================================

# METRICS

# ==========================================

valid = results_df.dropna(

    subset=["PredictedLabel"]

).copy()

print()

print("==============================")

print(" UNSEEN TEST COMPLETE")

print("==============================")

print(

    f"Successfully predicted: {len(valid)}/100"

)

if len(valid) > 0:

    y_true = valid["TrueLabel"].astype(int)

    y_pred = valid["PredictedLabel"].astype(int)

    accuracy = accuracy_score(

        y_true,

        y_pred

    )

    precision = precision_score(

        y_true,

        y_pred,

        zero_division=0

    )

    recall = recall_score(

        y_true,

        y_pred,

        zero_division=0

    )

    f1 = f1_score(

        y_true,

        y_pred,

        zero_division=0

    )

    cm = confusion_matrix(

        y_true,

        y_pred,

        labels=[1, 0]

    )

    print()

    print("==============================")

    print(" FINAL UNSEEN URL RESULTS")

    print("==============================")

    print(

        f"Accuracy : {accuracy * 100:.2f}%"

    )

    print(

        f"Precision: {precision * 100:.2f}%"

    )

    print(

        f"Recall   : {recall * 100:.2f}%"

    )

    print(

        f"F1 Score : {f1 * 100:.2f}%"

    )

    print()

    print("Confusion Matrix")

    print("                 Predicted")

    print("              Legit  Phishing")

    print(

        f"Actual Legit    {cm[0][0]:3d}      {cm[0][1]:3d}"

    )

    print(

        f"Actual Phish    {cm[1][0]:3d}      {cm[1][1]:3d}"

    )

print()

print("Results saved as:")

print(OUTPUT_FILE)