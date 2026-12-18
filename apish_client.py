
import os
import json
import requests
from dotenv import load_dotenv

# Load the API key from .env
load_dotenv()

API_KEY = os.getenv("APISH_API_KEY")
BASE_URL = "https://api.api.sh/alibaba/v1"


def make_request(endpoint, params):
    """Send a secure request to API.SH."""

    if not API_KEY:
        raise ValueError(
            "API key not found. Check your .env file."
        )

    headers = {
        "x-api-key": API_KEY
    }

    response = requests.get(
        f"{BASE_URL}/{endpoint}",
        headers=headers,
        params=params,
        timeout=30
    )

    if response.status_code != 200:
        raise Exception(
            f"API error {response.status_code}: "
            f"{response.text[:500]}"
        )

    return response.json()


def get_alibaba_product(product_url):
    """Collect Alibaba product information."""

    return make_request(
        "product",
        {"url": product_url}
    )


def get_alibaba_supplier(supplier_name):
    """Collect Alibaba supplier information."""

    return make_request(
        "supplier",
        {"supplier": supplier_name}
    )


if __name__ == "__main__":

    print("TRUSTBRIDGE - API.SH CONNECTION TEST")
    print("------------------------------------")

    product_url = input(
        "Enter an Alibaba product URL: "
    ).strip()

    try:
        result = get_alibaba_product(product_url)

        print("\nAPI CONNECTION SUCCESSFUL!")
        print("\nPRODUCT DATA:")
        print(json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        ))

    except Exception as error:
        print("\nCONNECTION FAILED:")
        print(error)
