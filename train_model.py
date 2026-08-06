import pandas as pd

import joblib

from sklearn.model_selection import train_test_split

from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (

    accuracy_score,

    precision_score,

    recall_score,

    f1_score,

    classification_report,

    confusion_matrix

)

# ==============================

# 1. Load dataset

# ==============================

print("Loading dataset...")

df = pd.read_csv("data2-LegitPhish(1).csv")

print("Dataset shape:", df.shape)

# ==============================

# 2. Remove completely empty rows

# ==============================

df = df.dropna(how="all")

print(

    "Dataset shape after removing completely empty rows:",

    df.shape

)

# ==============================

# 3. Define target and features

# ==============================

TARGET = "ClassLabel"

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

# 4. Check target

# ==============================

if TARGET not in df.columns:

    print()

    print("ERROR: Target column is missing:")

    print(TARGET)

    print()

    print("Available columns:")

    print(df.columns.tolist())

    raise SystemExit

# ==============================

# 5. Check features

# ==============================

missing_features = [

    feature

    for feature in FEATURES

    if feature not in df.columns

]

if missing_features:

    print()

    print("ERROR: Missing features:")

    print(missing_features)

    print()

    print("Available columns:")

    print(df.columns.tolist())

    raise SystemExit

# ==============================

# 6. Prepare X and y

# ==============================

X = df[FEATURES].copy()

y = df[TARGET].copy()

# Convert features to numbers

X = X.apply(

    pd.to_numeric,

    errors="coerce"

)

# Convert target to numbers

y = pd.to_numeric(

    y,

    errors="coerce"

)

# ==============================

# 7. Remove invalid rows

# ==============================

valid_rows = (

    X.notna().all(axis=1)

    & y.notna()

)

X = X.loc[valid_rows].copy()

y = y.loc[valid_rows].copy()

# ==============================

# 8. LABEL CHECK

# ==============================

print()

print("LABEL CHECK")

print("==============================")

print("Class distribution:")

print(

    y.value_counts().sort_index()

)

print()

# Show example URLs for each label

if "URL" in df.columns:

    check_df = df.loc[

        valid_rows,

        ["URL", "ClassLabel"]

    ]

    for label in sorted(

        check_df["ClassLabel"].unique()

    ):

        print(

            f"\nExamples for ClassLabel {label}:"

        )

        examples = check_df[

            check_df["ClassLabel"] == label

        ]["URL"].head(5)

        for url in examples:

            print(

                " -",

                url

            )

print()

print("==============================")

# ==============================

# 9. Train / test split

# ==============================

X_train, X_test, y_train, y_test = train_test_split(

    X,

    y,

    test_size=0.20,

    random_state=42,

    stratify=y

)

# ==============================

# Save unseen test set

# ==============================

if "URL" in df.columns:

    test_urls = df.loc[X_test.index, "URL"]

    test_set = pd.DataFrame({

        "URL": test_urls,

        "ClassLabel": y_test

    })

    test_set.to_csv(

        "trustbridge_test_set.csv",

        index=False

    )

    print("Unseen test set saved as trustbridge_test_set.csv")

print()

print(

    "Training data:",

    X_train.shape

)

print(

    "Testing data:",

    X_test.shape

)

# ==============================

# 10. Train model

# ==============================

print()

print(

    "Training Random Forest model..."

)

model = RandomForestClassifier(

    n_estimators=200,

    random_state=42,

    n_jobs=-1,

    class_weight="balanced"

)

model.fit(

    X_train,

    y_train

)

print(

    "Model training complete."

)

# ==============================

# 11. FEATURE IMPORTANCE

# ==============================

print()

print("==============================")

print("FEATURE IMPORTANCE")

print("==============================")

importance_df = pd.DataFrame({

    "Feature": FEATURES,

    "Importance": model.feature_importances_

})

importance_df = importance_df.sort_values(

    by="Importance",

    ascending=False

)

print(

    importance_df.to_string(

        index=False

    )

)

# ==============================

# 12. Predictions

# ==============================

y_pred = model.predict(

    X_test

)

# ==============================

# 13. Evaluation

# ==============================

accuracy = accuracy_score(

    y_test,

    y_pred

)

precision = precision_score(

    y_test,

    y_pred,

    average="weighted",

    zero_division=0

)

recall = recall_score(

    y_test,

    y_pred,

    average="weighted",

    zero_division=0

)

f1 = f1_score(

    y_test,

    y_pred,

    average="weighted",

    zero_division=0

)

print()

print("==============================")

print("MODEL PERFORMANCE")

print("==============================")

print(

    f"Accuracy:  {accuracy * 100:.2f}%"

)

print(

    f"Precision: {precision * 100:.2f}%"

)

print(

    f"Recall:    {recall * 100:.2f}%"

)

print(

    f"F1 Score:  {f1 * 100:.2f}%"

)

print()

print("Classification Report:")

print(

    classification_report(

        y_test,

        y_pred,

        zero_division=0

    )

)

print("Confusion Matrix:")

print(

    confusion_matrix(

        y_test,

        y_pred

    )

)

# ==============================

# 14. Save model

# ==============================

MODEL_PATH = "scam_detection_model.pkl"

joblib.dump(

    model,

    MODEL_PATH

)

print()

print("==============================")

print("MODEL SAVED")

print("==============================")

print(

    f"Saved as: {MODEL_PATH}"

)

print()

print(

    "Training finished successfully."

)