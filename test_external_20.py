import pandas as pd

import requests

from sklearn.metrics import (

    accuracy_score,

    precision_score,

    recall_score,

    f1_score,

    confusion_matrix

)

INPUT_FILE = "external_20_urls.csv"

API_URL = "http://127.0.0.1:5000/predict"

df = pd.read_csv(INPUT_FILE)

results = []

print("==============================")

print(" TRUSTBRIDGE - EXTERNAL TEST")

print("==============================")

for i, row in df.iterrows():

    url = row["URL"]

    true_label = int(row["TrueLabel"])

    print(f"[{i+1}/20] Testing: {url}")

    try:

        response = requests.post(

            API_URL,

            json={"url": url},

            timeout=30

        )

        if response.status_code != 200:

            print("   ERROR:", response.status_code)

            continue

        data = response.json()

        prediction = int(data["prediction"])

        results.append({

    "URL": url,

    "TrueLabel": true_label,

    "PredictedLabel": prediction,

    "Confidence": data.get("confidence"),

    "TrustScore": data.get("trust_score"),

    "RiskLevel": data.get("risk_level"),

    "Features": str(data.get("features"))

})

        print(

            f"   True: {true_label} | "

            f"Predicted: {prediction} | "

            f"Risk: {data.get('risk_level')}"

        )

    except Exception as e:

        print("   ERROR:", e)

results_df = pd.DataFrame(results)

results_df.to_csv(

    "external_20_results.csv",

    index=False

)

print()

print("==============================")

print(" EXTERNAL TEST RESULTS")

print("==============================")

if len(results_df) > 0:

    y_true = results_df["TrueLabel"]

    y_pred = results_df["PredictedLabel"]

    print(

        f"Tested successfully: "

        f"{len(results_df)}/20"

    )

    print(

        f"Accuracy : "

        f"{accuracy_score(y_true, y_pred) * 100:.2f}%"

    )

    print(

        f"Precision: "

        f"{precision_score(y_true, y_pred, zero_division=0) * 100:.2f}%"

    )

    print(

        f"Recall   : "

        f"{recall_score(y_true, y_pred, zero_division=0) * 100:.2f}%"

    )

    print(

        f"F1 Score : "

        f"{f1_score(y_true, y_pred, zero_division=0) * 100:.2f}%"

    )

    print()

    print("Confusion Matrix:")

    print(

        confusion_matrix(

            y_true,

            y_pred,

            labels=[1, 0]

        )

    )

else:

    print("No valid predictions.")

print()

print("Results saved to: external_20_results.csv")