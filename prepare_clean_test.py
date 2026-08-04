import csv

import random

from pathlib import Path

from urllib.parse import urlparse

DATASET_1 = Path("data1-UCI(1).csv")

DATASET_2 = Path("data2-LegitPhish(1).csv")

OUTPUT_FILE = Path("trustbridge_100_urls_with_labels.csv")

random.seed(42)

def find_url_column(fieldnames):

    for name in fieldnames:

        if name.strip().lower() in ["url", "website", "link"]:

            return name

    for name in fieldnames:

        if "url" in name.strip().lower():

            return name

    return None

def find_label_column(fieldnames):

    for name in fieldnames:

        clean = name.strip().lower()

        if clean in [

            "classlabel",

            "label",

            "class",

            "target",

            "status"

        ]:

            return name

    return None

def is_valid_url(url):

    if not url:

        return False

    url = url.strip()

    if url in ["-1", "1", "0"]:

        return False

    if not url.startswith(("http://", "https://")):

        return False

    try:

        parsed = urlparse(url)

        if not parsed.netloc:

            return False

        if parsed.netloc in ["-1", "1", "0"]:

            return False

        return True

    except Exception:

        return False

def load_dataset(filename, source_name):

    print(f"\nReading {filename}...")

    with open(

        filename,

        "r",

        encoding="utf-8-sig",

        errors="ignore"

    ) as f:

        reader = csv.DictReader(f)

        print("Columns:")

        print(reader.fieldnames)

        url_column = find_url_column(reader.fieldnames)

        if not url_column:

            raise ValueError(

                f"No URL column found in {filename}"

            )

        label_column = find_label_column(reader.fieldnames)

        rows = []

        for row in reader:

            url = row.get(url_column, "").strip()

            if not is_valid_url(url):

                continue

            label = ""

            if label_column:

                label = row.get(label_column, "").strip()

            rows.append({

                "URL": url,

                "Source": source_name,

                "OriginalLabel": label

            })

    print(f"Valid URLs found: {len(rows)}")

    return rows

def main():

    print("\n==============================")

    print(" CLEAN TRUSTBRIDGE TEST SET")

    print("==============================")

    dataset1 = load_dataset(

        DATASET_1,

        "UCI"

    )

    dataset2 = load_dataset(

        DATASET_2,

        "LegitPhish"

    )

    print("\nSelecting 50 URLs from each dataset...")

    if len(dataset1) < 50:

        raise ValueError(

            f"UCI only has {len(dataset1)} valid URLs."

        )

    if len(dataset2) < 50:

        raise ValueError(

            f"LegitPhish only has {len(dataset2)} valid URLs."

        )

    selected1 = random.sample(

        dataset1,

        50

    )

    selected2 = random.sample(

        dataset2,

        50

    )

    selected = selected1 + selected2

    random.shuffle(selected)

    with open(

        OUTPUT_FILE,

        "w",

        newline="",

        encoding="utf-8"

    ) as f:

        writer = csv.DictWriter(

            f,

            fieldnames=[

                "TestID",

                "URL",

                "Source",

                "OriginalLabel"

            ]

        )

        writer.writeheader()

        for i, row in enumerate(

            selected,

            start=1

        ):

            writer.writerow({

                "TestID": i,

                "URL": row["URL"],

                "Source": row["Source"],

                "OriginalLabel": row["OriginalLabel"]

            })

    print("\n==============================")

    print("DONE")

    print("==============================")

    print(f"Total URLs: {len(selected)}")

    print(f"Saved to: {OUTPUT_FILE.resolve()}")

    print("\nThe test set contains:")

    print("50 URLs from UCI")

    print("50 URLs from LegitPhish")

if __name__ == "__main__":

    main()