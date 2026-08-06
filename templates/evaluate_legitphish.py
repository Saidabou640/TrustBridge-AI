import pandas as pd

import requests

from sklearn.metrics import (

    accuracy_score,

    precision_score,

    recall_score,

    f1_score,

    confusion_matrix

)

# =========================

# SETTINGS

# =========================

INPUT_FILE = "trustbridge_test_set.csv"

OUTPUT_FILE = "trustbridge_100_evaluation.csv"

API_URL = "http://127.0.0.1:5000/predict"

N_LEGIT = 50

N_PHISHING = 50

# =========================

# LOAD DATASET

# =========================

print("\n==============================")

print(" TRUSTBRIDGE AI - 100 URL TEST")

print("==============================\n")

print("Loading LegitPhish dataset...")

df = pd.read_csv(INPUT_FILE)

print("Columns:")

print(df.columns.tolist())

# =========================

# FIND URL COLUMN

# =========================

if "URL" not in df.columns:

    raise ValueError("Could not find URL column.")

# =========================

# FIND LABEL COLUMN

# =========================

possible_labels = [

    "ClassLabel",

    "label",

    "Label",

    "class",

    "Result"

]

label_col = None

for col in possible_labels:

    if col in df.columns:

        label_col = col

        break

if label_col is None:

    raise ValueError(

        "Could not find the true label column."

    )

print(f"\nURL column: URL")

print(f"Label column: {label_col}")

# =========================

# KEEP USABLE ROWS

# =========================

df["URL"] = df["URL"].astype(str).str.strip()

df = df[

    (df["URL"] != "") &

    (df["URL"] != "nan") &

    (df["URL"] != "-1")

].copy()

print(

    f"Usable URLs found: {len(df)}"

)

# =========================

# CHECK LABELS

# =========================

print("\nLabel distribution:")

print(

    df[label_col].value_counts()

)

# =========================

# SELECT 50 + 50

# =========================

test_df = df.copy().reset_index(drop=True)

print("\nTesting all unseen URLs...")

print(f"TOTAL: {len(test_df)}")

print("\nTesting unseen test set")

print(df["ClassLabel"].value_counts())

print(f"TOTAL URLs: {len(test_df)}")

# =========================

# TEST TRUSTBRIDGE

# =========================

results = []

print(

    "\nStarting TrustBridge testing...\n"

)

for i, row in test_df.iterrows():

    url = row["URL"]

    true_label = int(

        row[label_col]

    )

    print(

        f"[{i + 1}/100] Testing: {url}"

    )

    try:

        response = requests.post(

            API_URL,

            json={"url": url},

            timeout=30

        )

        # =========================

        # HTTP ERROR

        # =========================

        if response.status_code != 200:

            results.append({

                "TestID": i + 1,

                "URL": url,

                "TrueLabel": true_label,

                "PredictedLabel": None,

                "HTTPStatus":

                    response.status_code,

                "RawResponse":

                    response.text,

                "Error":

                    f"HTTP {response.status_code}"

            })

            continue

        # =========================

        # READ RESPONSE

        # =========================

        data = response.json()

        print(

            "   Response received"

        )

        # =========================

        # FIND PREDICTION

        # =========================

        prediction = None

        possible_prediction_keys = [

            "prediction",

            "PredictedLabel",

            "predicted_label",

            "label",

            "class"

        ]

        for key in possible_prediction_keys:

            if key in data:

                prediction = data[key]

                break

        # =========================

        # CONVERT TO 0 / 1

        # =========================

        predicted_label = None

        if prediction is not None:

            # Numeric prediction

            try:

                predicted_label = int(

                    prediction

                )

                if predicted_label not in [0, 1]:

                    predicted_label = None

            except (

                TypeError,

                ValueError

            ):

                # Text prediction

                if isinstance(

                    prediction,

                    str

                ):

                    p = prediction.lower()

                    if (

                        "phish" in p

                        or "scam" in p

                        or "malicious" in p

                    ):

                        predicted_label = 0

                    elif (

                        "legit" in p

                        or "safe" in p

                        or "trust" in p

                    ):

                        predicted_label = 1

        # =========================

        # SAVE RESULT

        # =========================

        results.append({

            "TestID": i + 1,

            "URL": url,

            "TrueLabel": true_label,

            "PredictedLabel":

                predicted_label,

            "HTTPStatus":

                response.status_code,

            "RawResponse":

                str(data),

            "Error": ""

        })

    except Exception as e:

        print(

            "   ERROR:",

            e

        )

        results.append({

            "TestID": i + 1,

            "URL": url,

            "TrueLabel": true_label,

            "PredictedLabel": None,

            "HTTPStatus": None,

            "RawResponse": "",

            "Error": str(e)

        })

# =========================

# SAVE RESULTS

# =========================

results_df = pd.DataFrame(

    results

)

results_df.to_csv(

    OUTPUT_FILE,

    index=False

)

print("\n==============================")

print(" TEST COMPLETE")

print("==============================")

print(

    "\nResults saved to:"

)

print(

    OUTPUT_FILE

)

# =========================

# CALCULATE METRICS

# =========================

valid = results_df.dropna(

    subset=["PredictedLabel"]

).copy()

if len(valid) > 0:

    y_true = valid[

        "TrueLabel"

    ].astype(int)

    y_pred = valid[

        "PredictedLabel"

    ].astype(int)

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

    print("\n==============================")

    print(" EVALUATION RESULTS")

    print("==============================")

    print(

        f"Tested successfully: "

        f"{len(valid)} URLs"

    )

    print(

        f"\nAccuracy : "

        f"{accuracy * 100:.2f}%"

    )

    print(

        f"Precision: "

        f"{precision * 100:.2f}%"

    )

    print(

        f"Recall   : "

        f"{recall * 100:.2f}%"

    )

    print(

        f"F1 Score : "

        f"{f1 * 100:.2f}%"

    )

    print(

        "\nConfusion Matrix"

    )

    print(

        "                 Predicted"

    )

    print(

        "              Legit  Phishing"

    )

    print(

        f"Actual Legit    "

        f"{cm[0][0]:3d}      "

        f"{cm[0][1]:3d}"

    )

    print(

        f"Actual Phish    "

        f"{cm[1][0]:3d}      "

        f"{cm[1][1]:3d}"

    )

else:

    print(

        "\nNo valid predictions were received."

    )