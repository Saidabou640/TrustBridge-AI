import pandas as pd

import requests

from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

# =========================

# SETTINGS

# =========================

INPUT_FILE = "data2-LegitPhish(1).csv"

OUTPUT_FILE = "trustbridge_100_evaluation.csv"

# Change this if your Flask endpoint uses another URL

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

# Find URL column

if "URL" not in df.columns:

    raise ValueError("Could not find URL column.")

# Find label column

possible_labels = ["ClassLabel", "label", "Label", "class", "Result"]

label_col = None

for col in possible_labels:

    if col in df.columns:

        label_col = col

        break

if label_col is None:

    raise ValueError("Could not find the true label column.")

print(f"\nURL column: URL")

print(f"Label column: {label_col}")

# Keep only usable rows

df["URL"] = df["URL"].astype(str).str.strip()

df = df[

    (df["URL"] != "") &

    (df["URL"] != "nan") &

    (df["URL"] != "-1")

].copy()

print(f"Usable URLs found: {len(df)}")

# =========================

# CHECK LABELS

# =========================

print("\nLabel distribution:")

print(df[label_col].value_counts())

# =========================

# SELECT 50 + 50

# =========================

# Based on your previous dataset:

# 1 = legitimate

# 0 = phishing

legit = df[df[label_col] == 1].sample(

    n=N_LEGIT,

    random_state=42

)

phishing = df[df[label_col] == 0].sample(

    n=N_PHISHING,

    random_state=42

)

test_df = pd.concat([legit, phishing])

# Shuffle them

test_df = test_df.sample(

    frac=1,

    random_state=42

).reset_index(drop=True)

print("\nSelected:")

print(f"Legitimate: {len(legit)}")

print(f"Phishing:   {len(phishing)}")

print(f"TOTAL:      {len(test_df)}")

# =========================

# TEST TRUSTBRIDGE

# =========================

results = []

print("\nStarting TrustBridge testing...\n")

for i, row in test_df.iterrows():

    url = row["URL"]

    true_label = int(row[label_col])

    print(f"[{i+1}/100] Testing: {url}")

    try:

        response = requests.post(

            API_URL,

            json={"url": url},

            timeout=30

        )

        if response.status_code != 200:

            results.append({

                "TestID": i + 1,

                "URL": url,

                "TrueLabel": true_label,

                "PredictedLabel": None,

                "HTTPStatus": response.status_code,

                "RawResponse": response.text,

                "Error": f"HTTP {response.status_code}"

            })

            continue

        data = response.json()

        # Print response so we can inspect it

        print("   Response:", data)

        # Try common prediction field names

        prediction = None

        for key in [

            "prediction",

            "PredictedLabel",

            "predicted_label",

            "label",

            "class"

        ]:

            if key in data:

                prediction = data[key]

                break

        # Convert prediction to 0/1 if possible

        predicted_label = None

        if prediction is not None:

            if isinstance(prediction, (int, float)):

                predicted_label = int(prediction)

            elif isinstance(prediction, str):

                p = prediction.lower()

                if "phish" in p or "scam" in p or "malicious" in p:

                    predicted_label = 0

                elif "legit" in p or "safe" in p or "trust" in p:

                    predicted_label = 1

        results.append({

            "TestID": i + 1,

            "URL": url,

            "TrueLabel": true_label,

            "PredictedLabel": predicted_label,

            "HTTPStatus": response.status_code,

            "RawResponse": str(data),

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

            "RawResponse": "",

            "Error": str(e)

        })

# =========================

# SAVE RESULTS

# =========================

results_df = pd.DataFrame(results)

results_df.to_csv(

    OUTPUT_FILE,

    index=False

)

print("\n==============================")

print(" TEST COMPLETE")

print("==============================")

print(f"\nResults saved to:")

print(OUTPUT_FILE)

# =========================

# CALCULATE METRICS

# =========================

valid = results_df.dropna(

    subset=["PredictedLabel"]

).copy()

if len(valid) > 0:

    y_true = valid["TrueLabel"].astype(int)

    y_pred = valid["PredictedLabel"].astype(int)

    accuracy = accuracy_score(y_true, y_pred)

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

    print(f"Tested successfully: {len(valid)}/100")

    print(f"\nAccuracy : {accuracy * 100:.2f}%")

    print(f"Precision: {precision * 100:.2f}%")

    print(f"Recall   : {recall * 100:.2f}%")

    print(f"F1 Score : {f1 * 100:.2f}%")

    print("\nConfusion Matrix")

    print("                 Predicted")

    print("              Legit  Phishing")

    print(f"Actual Legit    {cm[0][0]:3d}      {cm[0][1]:3d}")

    print(f"Actual Phish    {cm[1][0]:3d}      {cm[1][1]:3d}")

else:

    print("\nNo valid predictions were received.")