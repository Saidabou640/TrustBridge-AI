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

print("Loading UCI dataset...")

df = pd.read_csv("data1-UCI(1).csv")

print("Dataset shape:", df.shape)

# ==========================================

# 1. Define target

# ==========================================

TARGET = "Result"

# ==========================================

# 2. Prepare features

# ==========================================

X = df.drop(columns=[TARGET]).copy()

y = df[TARGET].copy()

# Convert everything to numeric

X = X.apply(

    pd.to_numeric,

    errors="coerce"

)

y = pd.to_numeric(

    y,

    errors="coerce"

)

# ==========================================

# 3. Remove invalid rows

# ==========================================

valid = (

    X.notna().all(axis=1)

    & y.notna()

)

X = X.loc[valid].copy()

y = y.loc[valid].copy()

print()

print("Valid rows:", len(X))

print("Features:", X.shape[1])

print()

print("Class distribution:")

print(y.value_counts())

# ==========================================

# 4. Train/test split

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

# 5. Train Random Forest

# ==========================================

print()

print("Training UCI Random Forest...")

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

print("Training complete.")

# ==========================================

# 6. Predictions

# ==========================================

y_pred = model.predict(X_test)

# ==========================================

# 7. Evaluation

# ==========================================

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

print("UCI MODEL PERFORMANCE")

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

# ==========================================

# 8. Feature importance

# ==========================================

print()

print("==============================")

print("UCI FEATURE IMPORTANCE")

print("==============================")

importance = pd.Series(

    model.feature_importances_,

    index=X.columns

).sort_values(

    ascending=False

)

for feature, value in importance.items():

    print(

        f"{feature}: {value:.4f}"

    )

print()

print("==============================")

print("UCI EVALUATION COMPLETE")

print("==============================")