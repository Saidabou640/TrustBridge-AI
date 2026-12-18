
from datetime import datetime, timezone


def normalize_bool(value):
    """Normalize provider boolean values without guessing."""
    if isinstance(value, bool):
        return value

    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)

    if isinstance(value, str):
        value = value.strip().lower()
        if value in ("true", "yes", "1"):
            return True
        if value in ("false", "no", "0"):
            return False

    return None


def normalize_product(data):
    """Convert raw marketplace product data into TrustBridge evidence."""

    supplier = data.get("supplier") or {}
    attributes = data.get("attributes", [])

    return {
        "product": {
            "id": data.get("id"),
            "title": data.get("title"),
            "url": data.get("url"),
            "price": data.get("price"),
            "minimum_order": data.get("min_order"),
            "rating": data.get("store_rating"),
            "reviews": data.get("reviews"),
            "sold": data.get("sold"),
            "attributes": attributes,
            "warranty": next(
                (
                    item.get("value")
                    for item in attributes
                    if item.get("name", "").lower() == "warranty"
                ),
                None
            ),
            "ships_from": data.get("ships_from", []),
            "lead_time": data.get("lead_time", []),
            "trade_assurance": data.get("trade_assurance"),
        },
        "supplier": {
            "name": supplier.get("name"),
            "id": supplier.get("id"),
            "verified": supplier.get("verified"),
            "gold_supplier": supplier.get("gold_supplier"),
            "years_on_platform": supplier.get("years"),
            "response_time": supplier.get("response_time"),
            "on_time_delivery": supplier.get("on_time_delivery"),
            "rating": supplier.get("rating"),
            "review_count": supplier.get("rated_orders"),
        },
        "source": "API.SH",
        "source_status": "PROVIDER_REPORTED",
        "collected_at": data.get("fetched_at"),
    }


def normalize_supplier(data):
    """Convert raw supplier profile data into TrustBridge evidence."""

    capability = data.get("capability") or {}

    return {
        "company": {
            "name": data.get("name"),
            "company_id": data.get("company_id"),
            "country": data.get("country"),
            "location": data.get("location"),
            "address": data.get("address"),
            "business_type": data.get("business_type"),
            "year_established": data.get("year_established"),
            "years_on_platform": data.get("years_on_platform"),
            "employees_range": data.get("employees_range"),
        },
        "verification": {
            "verified": data.get("verified"),
            "gold_supplier": data.get("gold_supplier"),
            "paid_member": data.get("paid_member"),
            "source": "API.SH supplier endpoint",
        },
        "performance": {
            "response_rate": data.get("response_rate_percent"),
            "response_time": data.get("response_time"),
            "on_time_dispatch_rate": data.get(
                "on_time_dispatch_rate_percent"
            ),
            "rating": data.get("rating"),
            "review_count": data.get("review_count"),
            "unresolved_complaints": data.get("complaints_unresolved"),
        },
        "capabilities": {
            "basic": capability.get("basicCapacity", []),
            "production": capability.get(
                "productionServiceCapacity", []
            ),
            "quality_control": capability.get(
                "qualityAssuranceCapability", []
            ),
            "overview": capability.get("overview", []),
        },
        "certifications": data.get("certifications"),
        "source": "API.SH",
        "source_status": "PROVIDER_REPORTED",
        "collected_at": data.get("fetched_at"),
    }


def normalize_certificate(data=None):
    """
    Normalize certificate evidence separately from supplier verification.

    Certificate details supplied from marketplace screenshots or documents
    must not be represented as API.SH evidence or independent verification.
    """

    if not data:
        return {
            "available": False,
            "certificate_number": None,
            "issuer": None,
            "independently_verified": False,
            "status": "NO_CERTIFICATE_EVIDENCE",
            "warnings": ["No certificate evidence was provided."],
        }

    certificate_number = data.get("certificate_number")
    issuer = data.get("issuer")

    image_expiry = data.get("image_expiry_date")
    panel_expiry = data.get("panel_expiry_date")

    date_conflict = bool(
        image_expiry
        and panel_expiry
        and image_expiry != panel_expiry
    )

    warnings = []

    if date_conflict:
        warnings.append(
            "The certificate image and marketplace panel show "
            "different expiry dates. This discrepancy requires "
            "independent confirmation."
        )

    if not certificate_number:
        warnings.append("Certificate number is missing.")

    if not issuer:
        warnings.append("Certificate issuer is missing.")

    warnings.append(
        "The certificate has not been independently verified. "
        "Issuer authenticity, company identity, and product scope "
        "remain unconfirmed."
    )

    return {
        "available": bool(certificate_number or issuer),
        "certificate_number": certificate_number,
        "issuer": issuer,
        "issue_date": data.get("issue_date"),
        "image_expiry_date": image_expiry,
        "panel_expiry_date": panel_expiry,
        "date_conflict": date_conflict,
        "company_match": None,
        "product_scope_match": None,
        "issuer_verification": "PENDING",
        "independently_verified": False,
        "source": data.get("source", "Alibaba certificate panel and image"),
        "source_status": "MARKETPLACE_REPORTED_DOCUMENT_EVIDENCE",
        "status": (
            "DATE_DISCREPANCY_REQUIRES_REVIEW"
            if date_conflict
            else "PENDING_INDEPENDENT_VERIFICATION"
        ),
        "warnings": warnings,
    }


def build_evidence_bundle(
    product_data,
    supplier_data,
    certificate_data=None
):
    """Combine evidence without conflating different verification claims."""

    product = normalize_product(product_data)
    supplier = normalize_supplier(supplier_data)
    certificate = normalize_certificate(certificate_data)

    # Both fields describe supplier verification, but come from
    # different API endpoints.
    product_endpoint_claim = normalize_bool(
        product["supplier"]["verified"]
    )

    supplier_endpoint_claim = normalize_bool(
        supplier["verification"]["verified"]
    )

    both_available = (
        product_endpoint_claim is not None
        and supplier_endpoint_claim is not None
    )

    verification_conflict = (
        both_available
        and product_endpoint_claim != supplier_endpoint_claim
    )

    if verification_conflict:
        verification_status = "CONFLICTING_PROVIDER_DATA"
    elif both_available:
        verification_status = "CONSISTENT_PROVIDER_REPORTS"
    else:
        verification_status = "INCOMPLETE_PROVIDER_DATA"

    verification_comparison = {
        "claim_type": "SUPPLIER_VERIFICATION",
        "product_endpoint_claim": product_endpoint_claim,
        "supplier_profile_endpoint_claim": supplier_endpoint_claim,
        "conflict": verification_conflict,
        "status": verification_status,
        "independently_verified": False,
        "note": (
            "Both values concern supplier verification, not product "
            "certification. They are provider-reported API results."
        ),
    }

    return {
        "platform": "Alibaba",
        "product_evidence": product,
        "supplier_evidence": supplier,

        # Certificate evidence is separate from supplier verification.
        "certificate_evidence": certificate,

        # Preserve existing fields for integration compatibility.
        "verification_conflict": verification_conflict,
        "verification_status": verification_status,
        "verification_comparison": verification_comparison,

        "evidence_note": (
            "API.SH data is provider-reported and is not independently "
            "verified by TrustBridge. Certificate evidence is assessed "
            "separately and is not treated as independently verified."
        ),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
