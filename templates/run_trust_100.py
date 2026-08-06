import csv

import random

import requests

from pathlib import Path

# =========================

# SETTINGS

# =========================

API_URL = "http://127.0.0.1:5000/predict"

DATASET_1 = Path("data1-UCI(1).csv")

DATASET_2 = Path("data2-LegitPhish(1).csv")

BLIND_FILE = Path("trustbridge_100_urls_blind.csv")

RESULT_FILE = Path("trustbridge_100_results.csv")

random.seed(42)

# =========================

# FIND URL COLUMN

# =========================

def find_url_column(fieldnames):

    for name in fieldnames:

        if name.strip().lower() in ["url", "website", "link"]:

            return name

    for name in fieldnames:

        if "url" in name.strip().lower():

            return name

    return None

# =========================

# LOAD 50 URLS

# =========================

def load_urls(filename, number):

    with open(filename, "r", encoding="utf-8-sig", errors="ignore") as f:

        reader = csv.DictReader(f)

        if not reader.fieldnames:

            raise ValueError(f"No columns found in {filename}")

        url_column = find_url_column(reader.fieldnames)

        if not url_column:

            raise ValueError(

                f"Could not find URL column in {filename}. "

                f"Columns found: {reader.fieldnames}"

            )

        urls = []

        for row in reader:

            url = row.get(url_column, "").strip()

            if url and url.startswith(("http://", "https://")):

                urls.append(url)

    if len(urls) < number:

        raise ValueError(

            f"{filename} contains only {len(urls)} usable URLs. "

            f"Need at least {number}."

        )

    return random.sample(urls, number)

# =========================

# CREATE 100-URL BLIND TEST

# =========================

def create_blind_dataset():

    urls1 = load_urls(DATASET_1, 50)

    urls2 = load_urls(DATASET_2, 50)

    all_urls = urls1 + urls2

    random.shuffle(all_urls)

    with open(BLIND_FILE, "w", newline="", encoding="utf-8") as f:

        writer = csv.writer(f)

        writer.writerow(["TestID", "URL"])

        for i, url in enumerate(all_urls, start=1):

            writer.writerow([i, url])

    print(f"\nCreated: {BLIND_FILE}")

    print(f"Total URLs: {len(all_urls)}")

    return all_urls

# =========================

# SEND URL TO TRUSTBRIDGE

# =========================

def predict_url(url):

    try:

        response = requests.post(

            API_URL,

            json={"url": url},

            timeout=15

        )

        response.raise_for_status()

        return response.json(), response.status_code

    except Exception as e:

        return {"error": str(e)}, None

# =========================

# RUN TEST

# =========================

def main():

    print("\n==============================")

    print(" TRUSTBRIDGE AI - 100 URL TEST")

    print("==============================\n")

    print("Creating blind test dataset...")

    urls = create_blind_dataset()

    print("\nStarting predictions...\n")

    results = []

    for i, url in enumerate(urls, start=1):

        print(f"[{i}/100] Testing: {url}")

        data, status = predict_url(url)

        results.append({

            "TestID": i,

            "URL": url,

            "HTTPStatus": status,

            "Prediction": data.get("prediction", ""),

            "PredictedLabel": data.get("label", ""),

            "TrustScore": data.get("trust_score", ""),

            "Confidence": data.get("confidence", ""),

            "Error": data.get("error", "")

        })

    # =========================

    # SAVE RESULTS

    # =========================

    with open(RESULT_FILE, "w", newline="", encoding="utf-8") as f:

        fieldnames = [

            "TestID",

            "URL",

            "HTTPStatus",

            "Prediction",

            "PredictedLabel",

            "TrustScore",

            "Confidence",

            "Error"

        ]

        writer = csv.DictWriter(

            f,

            fieldnames=fieldnames

        )

        writer.writeheader()

        writer.writerows(results)

    print("\n==============================")

    print("TEST COMPLETE")

    print("==============================")

    print(f"\nResults saved to:")

    print(RESULT_FILE.resolve())

if __name__ == "__main__":

    main()