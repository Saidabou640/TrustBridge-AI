import pandas as pd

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

print("Loading dataset...")

df = pd.read_csv("data2-LegitPhish(1).csv")

# Remove completely empty rows

df = df.dropna(how="all")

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

# Keep only required columns

df = df[["URL", TARGET] + FEATURES].copy()

# Convert features to numbers

X = df[FEATURES].apply(

    pd.to_numeric,

    errors="coerce"

)

# Convert target

y = pd.to_numeric(

    df[TARGET],

    errors="coerce"

)

# Remove invalid rows

valid = (

    X.notna().all(axis=1)

    & y.notna()

    & df["URL"].notna()

)

X = X.loc[valid].copy()

y = y.loc[valid].copy()

urls = df.loc[valid, "URL"].copy()

# ==========================================

# REMOVE DUPLICATE URLs

# ==========================================

keep = ~urls.duplicated(keep="first")

X = X.loc[keep].copy()

y = y.loc[keep].copy()

urls = urls.loc[keep].copy()

print()

print("CLEAN DATASET")

print("==============================")

print("Unique URLs:", len(urls))

print("Phishing:", (y == 0).sum())

print("Legitimate:", (y == 1).sum())

# ==========================================

# TRAIN / TEST SPLIT

# ==========================================

X_train, X_test, y_train, y_test = train_test_split(

    X,

    y,

    test_size=0.20,

    random_state=42,

    stratify=y

)

print()

print("Training data:", X_train.shape)

print("Testing data:", X_test.shape)

# ==========================================

# TRAIN MODEL

# ==========================================

print()

print("Training clean Random Forest model...")

model = RandomForestClassifier(

    n_estimators=200,

    random_state=42,

    n_jobs=-1,

    class_weight="balanced"

)

model.fit(X_train, y_train)

print("Training complete.")

# ==========================================

# PREDICTIONS

# ==========================================

y_pred = model.predict(X_test)

# ==========================================

# EVALUATION

# ==========================================

accuracy = accuracy_score(y_test, y_pred)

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

print("CLEAN MODEL PERFORMANCE")

print("==============================")

print(f"Accuracy:  {accuracy * 100:.2f}%")

print(f"Precision: {precision * 100:.2f}%")

print(f"Recall:    {recall * 100:.2f}%")

print(f"F1 Score:  {f1 * 100:.2f}%")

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

print()

print("==============================")

print("CLEAN EVALUATION COMPLETE")

print("==============================")
print()

print("==============================")

print("FEATURE IMPORTANCE")

print("==============================")

importance = pd.Series(

    model.feature_importances_,

    index=FEATURES

).sort_values(ascending=False)

for feature, value in importance.items():

    print(f"{feature}: {value:.4f}")