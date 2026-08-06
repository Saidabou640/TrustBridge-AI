import pandas as pd

from sklearn.model_selection import train_test_split

INPUT_FILE = "data2-LegitPhish(1).csv"

N_LEGIT = 50

N_PHISHING = 50

print("==============================")

print(" TRUSTBRIDGE - UNSEEN URL TEST")

print("==============================")

# Load dataset

df = pd.read_csv(INPUT_FILE)

# Remove completely empty rows

df = df.dropna(how="all").copy()

# Clean URLs

df["URL"] = df["URL"].astype(str).str.strip()

df = df[

    (df["URL"] != "") &

    (df["URL"] != "nan") &

    (df["URL"] != "-1")

].copy()

# Remove duplicate URLs

df = df.drop_duplicates(

    subset="URL",

    keep="first"

).copy()

# Same 14 features used by train_model.py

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

# Prepare features

X = df[FEATURES].apply(

    pd.to_numeric,

    errors="coerce"

)

y = pd.to_numeric(

    df["ClassLabel"],

    errors="coerce"

)

valid = (

    X.notna().all(axis=1) &

    y.notna()

)

df = df.loc[valid].copy()

X = X.loc[valid].copy()

y = y.loc[valid].copy()

# ==========================================

# RECREATE THE ORIGINAL TRAINING SPLIT

# ==========================================

train_idx, test_idx = train_test_split(

    range(len(X)),

    test_size=0.20,

    random_state=42,

    stratify=y

)

training_urls = set(

    df.iloc[train_idx]["URL"]

)

print()

print("URLs used during model training:", len(training_urls))

# ==========================================

# KEEP ONLY URLs NOT USED FOR TRAINING

# ==========================================

unseen = df[

    ~df["URL"].isin(training_urls)

].copy()

print(

    "URLs not used during model training:",

    len(unseen)

)

# ==========================================

# SELECT 50 LEGIT + 50 PHISHING

# ==========================================

legit = unseen[

    unseen["ClassLabel"] == 1

].sample(

    n=N_LEGIT,

    random_state=123

)

phishing = unseen[

    unseen["ClassLabel"] == 0

].sample(

    n=N_PHISHING,

    random_state=123

)

test_df = pd.concat(

    [legit, phishing]

).sample(

    frac=1,

    random_state=123

).reset_index(drop=True)

# ==========================================

# SAVE TEST SET

# ==========================================

test_df[

    ["URL", "ClassLabel"]

].to_csv(

    "unseen_100_urls.csv",

    index=False

)

print()

print("==============================")

print("UNSEEN TEST SET CREATED")

print("==============================")

print("Legitimate:", len(legit))

print("Phishing:  ", len(phishing))

print("Total:     ", len(test_df))

print()

print("Saved as:")

print("unseen_100_urls.csv")