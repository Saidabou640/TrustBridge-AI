import pandas as pd

from feature_extractor import extract_features

# ==============================

# SETTINGS

# ==============================

INPUT_FILE = "data2-LegitPhish(1).csv"

FEATURES = [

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

# ==============================

# LOAD DATASET

# ==============================

print("\n==============================")

print(" TRUSTBRIDGE FEATURE CHECK")

print("==============================\n")

df = pd.read_csv(INPUT_FILE)

# Take 10 URLs from the dataset

sample = df.dropna(subset=["URL"]).sample(

    n=10,

    random_state=42

)

# ==============================

# COMPARE FEATURES

# ==============================

all_match = True

for index, row in sample.iterrows():

    url = str(row["URL"]).strip()

    print("\n------------------------------")

    print("URL:")

    print(url)

    print("------------------------------")

    try:

        extracted = extract_features(url)

        dataset_values = [

            row[feature]

            for feature in FEATURES

        ]

        print("\nFeature comparison:")

        for feature, dataset_value, extracted_value in zip(

            FEATURES,

            dataset_values,

            extracted

        ):

            try:

                dataset_value = float(dataset_value)

                extracted_value = float(extracted_value)

                match = abs(

                    dataset_value - extracted_value

                ) < 0.000001

            except (TypeError, ValueError):

                match = str(dataset_value) == str(

                    extracted_value

                )

            status = "✓ MATCH" if match else "✗ DIFFERENT"

            print(

                f"{feature:30} "

                f"Dataset={dataset_value} | "

                f"Extractor={extracted_value} | "

                f"{status}"

            )

            if not match:

                all_match = False

    except Exception as e:

        print("ERROR:", e)

        all_match = False

# ==============================

# FINAL RESULT

# ==============================

print("\n==============================")

print(" FINAL RESULT")

print("==============================")

if all_match:

    print("✓ ALL FEATURES MATCH")

    print("The dataset and TrustBridge feature extractor")

    print("appear to be consistent.")

else:

    print("✗ FEATURE DIFFERENCES FOUND")

    print("We need to investigate the differences before")

    print("doing the final model evaluation.")

print("==============================\n")