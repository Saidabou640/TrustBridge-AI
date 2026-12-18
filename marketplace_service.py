
import re
from urllib.parse import urlparse

from collect_alibaba_evidence import collect_product_evidence
from marketplace_analyzer import analyze_marketplace_data


def first_available(data, *keys):
    """Return the first non-empty value among alternative source field names."""
    for key in keys:
        value = data.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def normalize_probability(value):
    """Normalize phishing probability to a percentage between 0 and 100."""
    if value is None or isinstance(value, bool):
        return None

    try:
        probability = float(str(value).strip().replace("%", ""))

        if 0 <= probability <= 1:
            probability *= 100

        if 0 <= probability <= 100:
            return round(probability, 2)

    except (ValueError, TypeError):
        pass

    return None


def safe_listing_trade_assurance(product):
    """
    Return only the listing-level Trade Assurance indicator.

    This does not establish that a specific buyer order is eligible.
    """
    value = product.get("trade_assurance")

    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        normalized = value.strip().lower()

        if normalized in ("true", "yes", "1"):
            return True

        if normalized in ("false", "no", "0"):
            return False

    return None


def validate_alibaba_product_url(product_url):
    """Accept only valid Alibaba product-detail URLs."""
    if not isinstance(product_url, str) or not product_url.strip():
        raise ValueError("Please provide an Alibaba product URL.")

    parsed = urlparse(product_url.strip())
    hostname = (parsed.hostname or "").lower()

    if parsed.scheme not in ("http", "https"):
        raise ValueError("The product URL must use HTTP or HTTPS.")

    if not (
        hostname == "alibaba.com"
        or hostname.endswith(".alibaba.com")
    ):
        raise ValueError("Only Alibaba product URLs are supported.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    if not parsed.path.startswith("/product-detail/"):
        raise ValueError("Please provide an Alibaba product-detail URL.")

    product_id_match = re.search(r"_(\d+)\.html$", parsed.path)

    if not product_id_match:
        raise ValueError("Could not identify the Alibaba product ID in this URL.")

    return product_id_match.group(1)


def prepare_assessment_data(bundle):
    """Map normalized evidence into the marketplace analyzer's input format."""
    product_evidence = bundle["product_evidence"]
    supplier_evidence = bundle["supplier_evidence"]

    product = product_evidence["product"]
    supplier = supplier_evidence["company"]
    performance = supplier_evidence["performance"]

    product_supplier = product_evidence.get("supplier", {})

    seller_data = {
        "name": supplier.get("name"),
        "years_on_platform": supplier.get("years_on_platform"),
        "rating": performance.get("rating"),
        "review_count": performance.get("review_count"),
        "response_rate": performance.get("response_rate"),
        "response_time": performance.get("response_time"),
        "on_time_dispatch_rate": performance.get("on_time_dispatch_rate"),
        "unresolved_complaints": performance.get("unresolved_complaints"),
        "performance_source": supplier_evidence.get(
            "source", "Unknown provider"
        ),
        "on_time_delivery": product_supplier.get("on_time_delivery"),
        "delivery_source": product_evidence.get(
            "source", "Unknown provider"
        ),
        "verification_conflict": bundle.get(
            "verification_conflict", False
        ),
        "verification_status": bundle.get("verification_status"),
    }

    product_data = {
        "url": product.get("url"),
        "title": product.get("title"),
        "rating": first_available(product, "rating", "product_rating"),
        "review_count": first_available(
            product, "review_count", "reviews_count"
        ),
        "independent_test_report": None,
        "price_vs_market": None,
        "warranty": first_available(
            product, "warranty", "warranty_period"
        ),
        "minimum_order_quantity": first_available(
            product,
            "minimum_order_quantity",
            "min_order_quantity",
            "minimum_order",
            "min_order",
        ),
        "lead_time": first_available(
            product,
            "lead_time",
            "delivery_lead_time",
            "processing_time",
        ),
        "product_specifications": first_available(
            product,
            "product_specifications",
            "specifications",
            "attributes",
        ),
    }

    protection_data = {
        "trade_assurance": safe_listing_trade_assurance(product),
        "order_eligible": None,
        "payment_on_platform": None,
        "shipping_terms_provided": None,
        "return_policy_provided": None,
    }

    return product_data, seller_data, protection_data


def build_buyer_recommendation(result, url_analysis):
    """Create a cautious recommendation using both purchase and URL evidence."""
    prediction = str(
        url_analysis.get("prediction", "UNKNOWN")
    ).upper()

    probability = normalize_probability(
        url_analysis.get("phishing_probability")
    )

    domain_recognized = bool(
        url_analysis.get("domain_recognized", False)
    )

    possible_impersonation = bool(
        url_analysis.get("possible_brand_impersonation", False)
    )

    if possible_impersonation:
        priority = "HIGH"
        recommendation = (
            "The URL may be impersonating a known platform. Do not enter "
            "credentials or payment details. Verify the destination using "
            "the platform's official website."
        )
        website_action = (
            "Do not proceed until the domain and destination are independently verified."
        )

    elif domain_recognized and prediction == "PHISHING":
        priority = "REVIEW"
        recommendation = (
            "The hostname matches a configured official platform domain, "
            "but the URL model raised a warning for this particular address. "
            "This is not a confirmed phishing verdict. Check the exact "
            "destination and independently verify the seller, product "
            "evidence, and order-specific buyer protection before purchasing."
        )
        website_action = (
            "Review the exact URL. Domain recognition does not establish "
            "page or transaction safety."
        )

    elif prediction == "PHISHING" and probability is not None and probability >= 80:
        priority = "HIGH"
        recommendation = (
            "The URL security model raised a strong warning for this address. "
            "Do not enter credentials or payment details until the URL has "
            "been independently verified. This model result is a warning, "
            "not definitive proof of phishing."
        )
        website_action = "Verify the exact URL before proceeding."

    elif prediction == "PHISHING":
        priority = "REVIEW"
        recommendation = (
            "The URL security model raised a warning. Verify the exact "
            "destination before proceeding, and independently check the "
            "seller, product evidence, and order-specific buyer protection."
        )
        website_action = "Review the URL and verify the destination."

    else:
        priority = "REVIEW"
        recommendation = (
            "The URL analysis did not establish that this purchase is safe. "
            "Independently verify the seller, product details, and "
            "order-specific buyer protection before purchasing."
        )
        website_action = (
            "A low URL risk result does not prove that the seller, product, "
            "or transaction is trustworthy."
        )

    return {
        "priority": priority,
        "recommendation": recommendation,
        "website_security_action": website_action,
    }




def assess_alibaba_product(product_url, url_analysis):
    """
    Collect evidence and create a complete buyer assessment.

    Evidence is collected dynamically and is not saved to shared report files.
    """
    requested_product_id = validate_alibaba_product_url(product_url)

    if not isinstance(url_analysis, dict):
        raise ValueError("A valid URL security analysis is required.")

    bundle = collect_product_evidence(
        product_url.strip(),
        save_files=False,
    )

    product = bundle["product_evidence"]["product"]
    collected_product_id = str(product.get("id") or "")

    if collected_product_id != requested_product_id:
        raise ValueError(
            "The product ID returned by the evidence provider does not "
            "match the product URL. Assessment stopped."
        )

    product_data, seller_data, protection_data = prepare_assessment_data(
        bundle
    )

    # Ensure seller data is a dictionary.
    if not isinstance(seller_data, dict):
        seller_data = {}

    # Preserve the original provider verification claims.
    verification_comparison = (
        bundle.get("verification_comparison") or {}
    )

    supplier_info = {
        "name": seller_data.get("name"),
        "years_on_platform": seller_data.get("years_on_platform"),

        "product_endpoint_reported_verified":
            verification_comparison.get("product_endpoint_claim"),

        "supplier_profile_reported_verified":
            verification_comparison.get(
                "supplier_profile_endpoint_claim"
            ),

        # Do not select either claim when they conflict.
        "reported_verified": (
            None
            if verification_comparison.get("conflict")
            else verification_comparison.get(
                "supplier_profile_endpoint_claim"
            )
        ),

        "gold_supplier": seller_data.get("gold_supplier"),
        "badge": seller_data.get("badge"),
        "verification_status": bundle.get("verification_status"),
    }

    url_result = {
        "url": product_url.strip(),
        "prediction": url_analysis.get("prediction"),
        "confidence": url_analysis.get("confidence"),
        "phishing_probability": url_analysis.get(
            "phishing_probability"
        ),
        "indicators": url_analysis.get("indicators") or {},
        "features": url_analysis.get("features") or {},
        "domain_recognized": url_analysis.get(
            "domain_recognized", False
        ),
        "possible_brand_impersonation": url_analysis.get(
            "possible_brand_impersonation", False
        ),
    }

    marketplace_result = analyze_marketplace_data(
        product_data=product_data,
        seller_data=seller_data,
        protection_data=protection_data,
        url_analysis=url_result,
        certificate_data=bundle.get("certificate_evidence"),
    )

    buyer_recommendation = build_buyer_recommendation(
        marketplace_result,
        url_result,
    )

    return {
        "url": product_url.strip(),
        "product_id": collected_product_id,
        "product_title": product.get("title"),
        "supplier": supplier_info,
        "url_analysis": url_result,
        "marketplace_assessment": marketplace_result,
        "buyer_recommendation": buyer_recommendation,
        "verification_status": bundle.get("verification_status"),
        "verification_comparison": verification_comparison,
        "evidence_note": bundle.get("evidence_note"),
        "certificate_evidence": bundle.get("certificate_evidence"),
    }
