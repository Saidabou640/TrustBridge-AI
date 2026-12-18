
import json
import os
from urllib.parse import urlparse

from apish_client import get_alibaba_product, get_alibaba_supplier
from evidence_normalizer import build_evidence_bundle


RAW_DIR = "data/raw"
OUTPUT_DIR = "data/processed"


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)


def extract_supplier_identifier(product_data):
    """
    Extract the supplier's Alibaba store identifier from product data.
    Example: sxtr1126.en.alibaba.com -> sxtr1126
    """
    supplier = product_data.get("supplier") or {}

    store = supplier.get("store")

    if not store:
        raise ValueError(
            "The product response did not include a supplier store identifier. "
            "Supplier evidence cannot be collected."
        )

    store = str(store).strip()

    if "://" in store:
        hostname = urlparse(store).hostname
    else:
        hostname = store.split("/")[0].split(":")[0]

    if not hostname:
        raise ValueError("The supplier store identifier is invalid.")

    hostname = hostname.lower()

    suffix = ".en.alibaba.com"

    if hostname.endswith(suffix):
        identifier = hostname[:-len(suffix)]
    elif hostname.endswith(".alibaba.com"):
        identifier = hostname.split(".")[0]
    else:
        # Some API responses may provide the short store name directly.
        identifier = hostname

    if not identifier or "." in identifier:
        raise ValueError(
            "Could not safely extract the Alibaba supplier identifier."
        )

    return identifier



def collect_product_evidence(product_url, save_files=True):
    print("\n1. Collecting product information...")
    product_data = get_alibaba_product(product_url)

    if not isinstance(product_data, dict):
        raise ValueError("The product API returned an unexpected response.")

    returned_url = product_data.get("url")
    if not product_data.get("id") or not returned_url:
        raise ValueError(
            "The product API response is missing its product ID or URL."
        )

    print("Product:", product_data.get("title"))
    print("Product ID:", product_data.get("id"))

    supplier_identifier = extract_supplier_identifier(product_data)

    print("\n2. Identifying the product's supplier...")
    print("Supplier identifier:", supplier_identifier)

    print("\n3. Collecting supplier profile...")
    supplier_data = get_alibaba_supplier(supplier_identifier)

    if not isinstance(supplier_data, dict):
        raise ValueError("The supplier API returned an unexpected response.")

    if not supplier_data.get("name"):
        raise ValueError("The supplier response did not contain a company name.")

    product_supplier = product_data.get("supplier") or {}
    product_supplier_id = product_supplier.get("id")
    profile_supplier_id = supplier_data.get("company_id")

    if (
        product_supplier_id is not None
        and profile_supplier_id is not None
        and str(product_supplier_id) != str(profile_supplier_id)
    ):
        raise ValueError(
            "Supplier identity mismatch: the product listing and supplier "
            "profile returned different company IDs. Assessment stopped."
        )

    print("Supplier:", supplier_data.get("name"))
    print("Supplier ID:", profile_supplier_id)

    print("\n4. Building normalized evidence...")

    bundle = build_evidence_bundle(
        product_data=product_data,
        supplier_data=supplier_data,
        certificate_data=None,
    )

    if save_files:
        save_json(
            os.path.join(RAW_DIR, "alibaba_product.json"),
            product_data,
        )
        save_json(
            os.path.join(RAW_DIR, "alibaba_supplier.json"),
            supplier_data,
        )
        save_json(
            os.path.join(OUTPUT_DIR, "alibaba_evidence_bundle.json"),
            bundle,
        )

    print("\nEvidence collection successful.")
    print("Verification status:", bundle["verification_status"])

    if save_files:
        print("Saved normalized evidence bundle.")

    return bundle



def main():
    print("TRUSTBRIDGE AI - ALIBABA EVIDENCE COLLECTOR")
    print("-------------------------------------------")

    product_url = input(
        "\nEnter an Alibaba product URL: "
    ).strip()

    parsed = urlparse(product_url)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or not (
            parsed.hostname.lower() == "alibaba.com"
            or parsed.hostname.lower().endswith(".alibaba.com")
        )
    ):
        print("\nERROR: Please enter a valid Alibaba product URL.")
        return

    try:
        collect_product_evidence(product_url)

    except Exception as error:
        print("\nEVIDENCE COLLECTION FAILED:")
        print(error)


if __name__ == "__main__":
    main()
