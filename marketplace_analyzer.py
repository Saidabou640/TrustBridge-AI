
# ============================================================
# TRUSTBRIDGE - MARKETPLACE ANALYZER
# Version 5.3 + conservative seller performance scoring
# Evidence-aware scoring; model predictions are signals, not proof
# ============================================================

from urllib.parse import urlparse
from platform_registry import identify_platform, get_platform_evidence

UNKNOWN_SCORE = 50

WEIGHTS = {
    # Platform authenticity is counted in evidence coverage, but NOT used
    # to inflate the purchase-specific trust score.
    "platform_authenticity": 15,
    "website_security": 15,
    "seller_credibility": 25,
    "product_reliability": 20,
    "transaction_protection": 25,
}


def clamp(value, minimum=0, maximum=100):
    return max(minimum, min(maximum, value))


def safe_number(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def safe_bool(value):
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


def determine_assessment_status(coverage):
    if coverage < 40:
        return "INSUFFICIENT EVIDENCE"
    if coverage < 70:
        return "LIMITED EVIDENCE"
    return "SUFFICIENT EVIDENCE"


def calculate_risk_level(score, security_score, coverage):
    # Missing evidence must not be presented as proof of danger.
    if score is None or coverage < 70:
        return "INSUFFICIENT EVIDENCE"
    if security_score <= 20:
        return "HIGH RISK"
    if score < 40:
        return "HIGH RISK"
    if score < 60:
        return "MODERATE RISK"
    if score < 80:
        return "LOWER RISK"
    return "LOW RISK"


def analyze_platform(url):
    if not url:
        return ({
            "recognized": False,
            "platform_name": None,
            "message": "No platform URL was provided.",
        }, None)

    return identify_platform(url), get_platform_evidence(url)


def analyze_seller(seller_data):
    data = seller_data or {}
    scores, evidence, warnings = [], [], []

    # 1. Platform tenure
    years = safe_number(data.get("years_on_platform"))

    if years is not None and years >= 0:
        if years >= 5:
            scores.append(85)
        elif years >= 3:
            scores.append(75)
        elif years >= 1:
            scores.append(65)
        else:
            scores.append(50)

        evidence.append(
            f"Platform tenure of {years:g} year(s) was reported; "
            "the source has not been independently audited."
        )

    # 2. Seller rating and reviews
    rating = safe_number(data.get("rating"))
    reviews = safe_number(data.get("review_count"))

    if (
        rating is not None
        and reviews is not None
        and 0 <= rating <= 5
        and reviews > 0
    ):
        factor = (
            1.0 if reviews >= 100
            else 0.9 if reviews >= 20
            else 0.8 if reviews >= 5
            else 0.6
        )

        scores.append((rating / 5) * 100 * factor)

        evidence.append(
            f"Seller rating of {rating:g}/5 was reported "
            f"across {int(reviews)} reviews."
        )

    elif rating is not None and reviews == 0:
        warnings.append(
            "Seller rating has zero reviews and was not used as evidence."
        )

    elif rating is not None and reviews is None:
        warnings.append(
            "Seller review count is missing; the rating was not used."
        )

    # 3. Operational performance
    # Multiple provider-reported metrics count as ONE combined signal.
    performance_scores = []

    def parse_percentage(value):
        if value is None:
            return None

        try:
            number = float(str(value).strip().replace("%", ""))

            if 0 <= number <= 100:
                return number

        except (ValueError, TypeError):
            pass

        return None

    performance_fields = [
        ("response_rate", "response rate", data.get("performance_source")),
        (
            "on_time_dispatch_rate",
            "on-time dispatch rate",
            data.get("performance_source")
        ),
        (
            "on_time_delivery",
            "on-time delivery rate",
            data.get("delivery_source")
        ),
    ]

    for field, label, source in performance_fields:
        value = parse_percentage(data.get(field))

        if value is not None:
            performance_scores.append(value)

            source_label = source or "data provider"

            evidence.append(
                f"{label.capitalize()} of {value:g}% was reported by "
                f"{source_label}; it has not been independently verified."
            )

    if performance_scores:
        raw_performance_score = (
            sum(performance_scores) / len(performance_scores)
        )

        # Conservative cap: provider-reported performance is not independently audited.
        combined_performance_score = min(raw_performance_score, 70)
        scores.append(combined_performance_score)

        evidence.append(
            f"Combined operational performance signal: "
            f"{combined_performance_score:.1f}/100 "
            "(one combined provider-reported signal, capped at 70)."
        )

        warnings.append(
            "Operational performance figures are provider-reported and "
            "may not represent independently audited transaction outcomes."
        )

    # 4. Response time: supporting information only
    response_time = data.get("response_time")

    if response_time not in (None, "", [], {}):
        evidence.append(
            f"Reported supplier response time: {response_time}."
        )

    # 5. Complaint information: supporting information only
    complaints = safe_number(data.get("unresolved_complaints"))

    if complaints is not None and complaints >= 0:
        evidence.append(
            f"The provider reported {complaints:g} unresolved complaints "
            "in its available records; this does not establish a complete "
            "complaint history."
        )

    # 6. Supplier verification
    # Do not reward or penalize a verification result when sources conflict.
    if data.get("verification_conflict"):
        warnings.append(
            "Supplier verification data conflicts between provider endpoints; "
            "verification status remains unresolved."
        )

    else:
        verified = safe_bool(data.get("verified_supplier"))

        if verified is True:
            scores.append(60)

            warnings.append(
                "Supplier verification is reported by a data provider/platform; "
                "independent confirmation is still required."
            )

        elif verified is False:
            scores.append(35)

            warnings.append(
                "The data source reports that the supplier is not verified; "
                "confirm this with the marketplace."
            )

    # 7. Final score
    if not scores:
        return {
            "score": UNKNOWN_SCORE,
            "evidence_available": False,
            "evidence": evidence,
            "warnings": warnings or [
                "Insufficient seller information."
            ],
        }

    return {
        "score": round(sum(scores) / len(scores)),
        "evidence_available": True,
        "evidence": evidence,
        "warnings": warnings,
    }


def analyze_product(product_data):
    """
    Assess product evidence without confusing listing completeness with proof
    of product quality. Warranty/specifications/order details are useful
    buyer information, but remain seller/platform-reported unless verified.
    """

    data = product_data or {}
    quality_scores, listing_signals, evidence, warnings = [], [], [], []

    rating = safe_number(data.get("rating"))
    reviews = safe_number(data.get("review_count"))

    if (
        rating is not None
        and reviews is not None
        and 0 <= rating <= 5
        and reviews > 0
    ):
        factor = (
            1.0 if reviews >= 100
            else 0.9 if reviews >= 20
            else 0.8 if reviews >= 5
            else 0.6
        )

        quality_scores.append((rating / 5) * 100 * factor)

        evidence.append(
            f"Product rating of {rating:g}/5 was reported "
            f"across {int(reviews)} reviews."
        )

    elif rating is not None and reviews == 0:
        warnings.append(
            "Product rating has zero reviews and was not used as quality evidence."
        )

    elif rating is not None and reviews is None:
        warnings.append(
            "Product review count is missing; the rating was not used as quality evidence."
        )

    test_report = safe_bool(data.get("independent_test_report"))

    if test_report is True:
        quality_scores.append(60)

        warnings.append(
            "A product test report is reported, but its issuer, authenticity, "
            "scope, and product match have not been independently confirmed."
        )

    elif test_report is False:
        warnings.append(
            "No independent product test report was reported."
        )

    price_check = data.get("price_vs_market")

    if isinstance(price_check, str):
        price_check = price_check.strip().lower()

        if price_check == "normal":
            quality_scores.append(65)

            evidence.append(
                "Price was reported as within the market range; "
                "the comparison source is not independently verified."
            )

        elif price_check == "too_low":
            quality_scores.append(25)

            warnings.append(
                "The product price was reported as unusually low "
                "compared with the market."
            )

        elif price_check == "high":
            quality_scores.append(55)

    # These details describe the listing and purchase terms; they do not prove
    # manufacturing quality, durability, certification, or actual warranty coverage.
    warranty = data.get("warranty")

    if warranty not in (None, "", [], {}):
        evidence.append(f"Listing states a warranty: {warranty}.")
        listing_signals.append("warranty")

    minimum_order = data.get(
        "minimum_order_quantity",
        data.get("min_order_quantity")
    )

    if minimum_order not in (None, "", [], {}):
        evidence.append(
            f"Listing states a minimum order quantity of {minimum_order}."
        )
        listing_signals.append("minimum_order_quantity")

    lead_time = data.get(
        "lead_time",
        data.get("delivery_lead_time")
    )

    if lead_time not in (None, "", [], {}):
        evidence.append(f"Listing states a lead time of {lead_time}.")
        listing_signals.append("lead_time")

    specifications = data.get(
        "product_specifications",
        data.get("specifications")
    )

    if specifications not in (None, "", [], {}):
        evidence.append(
            "Product specifications are provided in the listing; "
            "their accuracy has not been independently checked."
        )
        listing_signals.append("specifications")

    title = data.get("title") or data.get("product_title")

    if title and str(title).strip():
        evidence.append("A product title/description is available.")
        listing_signals.append("product_description")

    if quality_scores:
        score = round(sum(quality_scores) / len(quality_scores))
        evidence_available = True
        assessment_basis = "quality_signals"

        if listing_signals:
            warnings.append(
                "Listing details are available, but they are not "
                "independent proof of product quality."
            )

    elif listing_signals:
        # A conservative completeness score, explicitly not a quality verdict.
        score = 55
        evidence_available = True
        assessment_basis = "listing_completeness_only"

        warnings.append(
            "Product information is present, but independent quality evidence "
            "(such as credible reviews or applicable test results) is still missing."
        )

    else:
        score = UNKNOWN_SCORE
        evidence_available = False
        assessment_basis = "no_product_evidence"

        warnings.append("Insufficient product information.")

    return {
        "score": score,
        "evidence_available": evidence_available,
        "evidence": evidence,
        "warnings": warnings,
        "assessment_basis": assessment_basis,
        "quality_evidence_available": bool(quality_scores),
        "listing_details": listing_signals,
        "coverage_fraction": (
            1.0 if quality_scores
            else (0.5 if listing_signals else 0.0)
        ),
    }


def analyze_protection(protection_data):
    data = protection_data or {}
    scores, evidence, warnings = [], [], []

    trade_assurance = safe_bool(data.get("trade_assurance"))
    order_eligible = safe_bool(data.get("order_eligible"))
    payment_on_platform = safe_bool(data.get("payment_on_platform"))
    shipping_terms = safe_bool(data.get("shipping_terms_provided"))
    return_policy = safe_bool(data.get("return_policy_provided"))

    if trade_assurance is True and order_eligible is True:
        scores.append(85)

        evidence.append(
            "Trade Assurance eligibility for this specific order was reported "
            "as confirmed; verify it in the final order and payment flow."
        )

    elif trade_assurance is True:
        warnings.append(
            "A Trade Assurance listing/platform indicator was reported, "
            "but eligibility for this specific order has not been confirmed."
        )

    elif trade_assurance is False:
        scores.append(20)

        warnings.append(
            "Trade Assurance was reported as unavailable for this listing/order."
        )

    if payment_on_platform is True:
        scores.append(75)

        evidence.append(
            "Payment through the platform was reported; confirm the final "
            "payment recipient and order terms."
        )

    elif payment_on_platform is False:
        scores.append(10)

        warnings.append(
            "Payment outside the platform may reduce buyer protection."
        )

    if shipping_terms is True:
        scores.append(70)

        evidence.append(
            "Shipping terms were provided; the carrier, delivery commitment, "
            "and liability should be checked."
        )

    elif shipping_terms is False:
        warnings.append("Shipping terms have not been provided.")

    if return_policy is True:
        scores.append(70)

        evidence.append(
            "Return or refund terms were provided; applicability to this order "
            "should be checked."
        )

    elif return_policy is False:
        warnings.append(
            "Return or refund terms have not been provided."
        )

    if not scores:
        return {
            "score": UNKNOWN_SCORE,
            "evidence_available": False,
            "evidence": [],
            "warnings": warnings or [
                "Transaction protection is not yet confirmed."
            ],
        }

    return {
        "score": round(sum(scores) / len(scores)),
        "evidence_available": True,
        "evidence": evidence,
        "warnings": warnings,
    }


def _has_strong_url_warning(url_analysis):
    indicators = (url_analysis or {}).get("indicators") or {}
    features = (url_analysis or {}).get("features") or {}

    return any((
        safe_bool(indicators.get("has_ip_address")) is True,
        safe_bool(indicators.get("suspicious_extension")) is True,
        safe_bool(features.get("has_ip_address")) == 1,
        safe_bool(features.get("suspicious_file_extension")) == 1,
    ))


def analyze_website_security(url_analysis, platform=None):
    data = url_analysis or {}

    prediction = str(
        data.get("prediction", data.get("label", ""))
    ).strip().upper()

    recognized = bool((platform or {}).get("recognized"))
    strong_warning = _has_strong_url_warning(data)

    if strong_warning:
        return {
            "score": 20,
            "evidence_available": True,
            "warnings": [
                "The URL contains a strong suspicious indicator "
                "(such as an IP-address host or risky file extension). "
                "Do not enter payment details until the address is independently checked."
            ],
        }

    if prediction in ("PHISHING", "MALICIOUS"):
        if recognized:
            warning = (
                "The URL model flagged this address, but its domain matches "
                "a registered platform domain. The model can produce false "
                "positives on long marketplace URLs; this prediction alone "
                "is not proof of phishing."
            )
            score = 55

        else:
            warning = (
                "The URL model flagged this address. This is a risk signal, "
                "not proof of phishing; check the exact domain and independent "
                "reputation before proceeding."
            )
            score = 40

        return {
            "score": score,
            "evidence_available": True,
            "warnings": [warning],
        }

    if prediction in ("LEGITIMATE", "SAFE"):
        return {
            "score": 75,
            "evidence_available": True,
            "warnings": [
                "The URL model classified the address as legitimate. "
                "This does not prove that the seller, product, or transaction is safe."
            ],
        }

    return {
        "score": UNKNOWN_SCORE,
        "evidence_available": False,
        "warnings": [
            "Website URL security analysis is unavailable."
        ],
    }


def analyze_certificate(certificate_data=None):
    """Assess certificate evidence without awarding unverified trust points."""

    data = certificate_data or {}
    warnings = list(data.get("warnings") or [])

    if not data.get("available"):
        return {
            "available": False,
            "status": "NO_CERTIFICATE_EVIDENCE",
            "certificate_number": None,
            "issuer": None,
            "independently_verified": False,
            "warnings": warnings or [
                "No certificate evidence is available."
            ],
        }

    date_conflict = bool(data.get("date_conflict"))

    if date_conflict:
        status = "DATE_DISCREPANCY_REQUIRES_REVIEW"

    elif data.get("independently_verified") is True:
        status = "INDEPENDENTLY_VERIFIED"

    else:
        status = "PENDING_INDEPENDENT_VERIFICATION"

    if not warnings and status != "INDEPENDENTLY_VERIFIED":
        warnings.append(
            "Certificate authenticity, company identity, and product scope "
            "have not been independently confirmed."
        )

    return {
        "available": True,
        "certificate_number": data.get("certificate_number"),
        "issuer": data.get("issuer"),
        "issue_date": data.get("issue_date"),
        "image_expiry_date": data.get("image_expiry_date"),
        "panel_expiry_date": data.get("panel_expiry_date"),
        "date_conflict": date_conflict,
        "company_match": data.get("company_match"),
        "product_scope_match": data.get("product_scope_match"),
        "issuer_verification": data.get(
            "issuer_verification", "PENDING"
        ),
        "independently_verified": data.get(
            "independently_verified", False
        ),
        "source": data.get("source"),
        "status": status,
        "warnings": warnings,
        "affects_trust_score": False,
    }


def analyze_marketplace_data(
    product_data=None,
    seller_data=None,
    protection_data=None,
    url_analysis=None,
    certificate_data=None
):
    product_data = product_data or {}
    seller_data = seller_data or {}
    protection_data = protection_data or {}
    url_analysis = url_analysis or {}

    url = (
        product_data.get("url")
        or seller_data.get("url")
        or url_analysis.get("url")
    )

    platform, protection_policy = analyze_platform(url)

    platform_authenticity = {
        "recognized": bool(platform.get("recognized")),
        "platform_name": platform.get("platform_name"),
        "score": 100 if platform.get("recognized") else UNKNOWN_SCORE,
        "evidence_available": bool(platform.get("recognized")),
        "score_meaning": "DOMAIN_MATCH_ONLY",
        "display_value": (
            "Official domain recognized"
            if platform.get("recognized")
            else "Not recognized"
        ),
        "note": (
            "The URL hostname matches a domain in the platform registry. "
            "This confirms domain recognition only; it does not verify "
            "the seller, product, listing, or transaction."
            if platform.get("recognized")
            else
            "The URL hostname does not match a platform domain "
            "in the current registry."
        ),
    }

    # Keep this legacy field for frontend compatibility.
    # Domain recognition must not be presented as a platform reputation score.
    platform_reputation = {
        "score": UNKNOWN_SCORE,
        "evidence_available": False,
        "note": (
            "Platform reputation is not independently assessed "
            "by domain recognition."
        ),
    }

    seller = analyze_seller(seller_data)
    product = analyze_product(product_data)
    protection = analyze_protection(protection_data)
    website = analyze_website_security(url_analysis, platform)
    certificate = analyze_certificate(certificate_data)

    dimensions = {
        "platform_authenticity": {
            "score": platform_authenticity["score"],
            "weight": WEIGHTS["platform_authenticity"],
            "available": platform_authenticity["evidence_available"],
        },

        "website_security": {
            "score": website["score"],
            "weight": WEIGHTS["website_security"],
            "available": website["evidence_available"],
        },

        "seller_credibility": {
            "score": seller["score"],
            "weight": WEIGHTS["seller_credibility"],
            "available": seller["evidence_available"],
        },

        "product_reliability": {
            "score": product["score"],
            "weight": WEIGHTS["product_reliability"],
            "available": product["evidence_available"],
            "scoring_available": product["quality_evidence_available"],
            "coverage_weight": round(
                WEIGHTS["product_reliability"]
                * product["coverage_fraction"]
            ),
        },

        "transaction_protection": {
            "score": protection["score"],
            "weight": WEIGHTS["transaction_protection"],
            "available": protection["evidence_available"],
        },
    }

    # The purchase trust score deliberately excludes platform authenticity:
    # a genuine Alibaba domain does not make an individual seller/product safe.
    purchase_dimensions = {
        name: item
        for name, item in dimensions.items()
        if name != "platform_authenticity"
    }

    available_purchase_dimensions = {
        name: item
        for name, item in purchase_dimensions.items()
        if item.get("scoring_available", item["available"])
    }

    purchase_available_weight = sum(
        item["weight"]
        for item in available_purchase_dimensions.values()
    )

    if purchase_available_weight:
        overall_score = round(
            clamp(
                sum(
                    item["score"] * item["weight"]
                    for item in available_purchase_dimensions.values()
                ) / purchase_available_weight
            )
        )
    else:
        overall_score = None

    # Purchase evidence coverage excludes platform identity.
    # A recognized marketplace domain does not mean the purchase
    # itself has been adequately assessed.
    available_purchase_dimensions = {
        name: item
        for name, item in purchase_dimensions.items()
        if item.get("scoring_available", item["available"])
    }

    available_weight = sum(
        item.get("coverage_weight", item["weight"])
        for item in available_purchase_dimensions.values()
    )

    total_purchase_weight = sum(
        item["weight"]
        for item in purchase_dimensions.values()
    )

    evidence_coverage = (
        round(available_weight / total_purchase_weight * 100)
        if total_purchase_weight
        else 0
    )

    assessment_status = determine_assessment_status(evidence_coverage)

    risk_level = calculate_risk_level(
        overall_score,
        website["score"],
        evidence_coverage
    )

    # Collect warnings from every assessment dimension.
    all_warnings = (
        certificate["warnings"]
        + seller["warnings"]
        + product["warnings"]
        + protection["warnings"]
        + website["warnings"]
    )

    if not platform.get("recognized"):
        all_warnings.append(
            "The domain is not recognized in the current platform registry. "
            "This does not by itself prove fraud."
        )
    else:
        all_warnings.append(
            "The domain matches a registered platform domain; "
            "this does not guarantee seller, product, or transaction safety."
        )

    # Prioritize actionable warnings so important issues are not hidden.
    priority_warning_terms = (
        "impersonation",
        "phishing",
        "date discrepancy",
        "conflicts",
        "eligibility",
        "outside the platform",
        "independently verified",
    )

    def warning_priority(warning):
        warning_text = warning.lower()

        if any(
            term in warning_text
            for term in priority_warning_terms
        ):
            return 0

        return 1

    prioritized_warnings = sorted(
        enumerate(all_warnings),
        key=lambda item: (
            warning_priority(item[1]),
            item[0]
        )
    )

    key_warnings = [
        warning
        for _, warning in prioritized_warnings[:3]
    ]

    # Buyer recommendation
    if risk_level == "HIGH RISK":
        recommendation = (
            "Do not pay until the high-risk indicators are resolved "
            "and the seller and transaction are independently checked."
        )

    elif evidence_coverage < 70:
        recommendation = (
            "Verify the seller, product details, and order-specific "
            "buyer protection before making a purchase."
        )

    elif protection["score"] < 50:
        recommendation = (
            "Confirm buyer protection and use the platform's "
            "official payment method before ordering."
        )

    elif seller["score"] < 50:
        recommendation = (
            "Check the seller's history, independent reviews, "
            "and business details before ordering."
        )

    elif product["score"] < 50:
        recommendation = (
            "Request product evidence, specifications, "
            "and independent reviews before purchasing."
        )

    else:
        recommendation = (
            "Review the available evidence and confirm all "
            "order-protection conditions before paying."
        )

    # Overall assessment summary
    if evidence_coverage < 40:
        summary = (
            "There is not enough information to assess this purchase."
        )

    elif evidence_coverage < 70:
        summary = (
            "Some important purchase details remain unverified."
        )

    elif risk_level == "HIGH RISK":
        summary = (
            "Important risk indicators require attention before payment."
        )

    elif risk_level == "MODERATE RISK":
        summary = (
            "Some purchase details require further verification."
        )

    else:
        summary = (
            "The available evidence indicates comparatively lower risk; "
            "this is not a guarantee of safety."
        )

    # Distinguish partial listing information from actual quality evidence.
    # A warranty, MOQ, lead time, title, or specifications make the listing
    # more complete, but do not establish that the product is reliable.
    missing_information = [
        name.replace("_", " ")
        for name, item in purchase_dimensions.items()
        if not item["available"]
    ]

    if not product["quality_evidence_available"]:
        missing_information.append(
            "independent product quality evidence"
        )

    if not platform_authenticity["evidence_available"]:
        missing_information.insert(
            0,
            "platform authenticity"
        )

    return {
        "overall_trust_score": overall_score,
        "risk_level": risk_level,
        "assessment_status": assessment_status,
        "evidence_coverage": evidence_coverage,
        "platform": platform,
        "platform_authenticity": platform_authenticity,
        "platform_reputation": platform_reputation,
        "platform_protection_policy": protection_policy,

        "dimension_scores": {
            name: item["score"]
            for name, item in dimensions.items()
        },

        "dimension_details": {
            "seller": seller,
            "product": product,
            "protection": protection,
            "website": website,
        },

        "short_summary": summary,
        "recommendation": recommendation,
        "key_warnings": key_warnings,
        "missing_information": missing_information,

        "evidence": {
            "seller": seller["evidence"],
            "product": product["evidence"],
            "protection": protection["evidence"],
            "certificate": certificate,
        },

        "verification_note": (
            "This is a preliminary evidence-based assessment. "
            "Model predictions and platform-reported claims are not proof. "
            "Platform recognition does not establish seller reputation, "
            "product quality, certificate validity, or order-specific "
            "protection eligibility."
        ),

        "certificate_assessment": certificate,
    }
