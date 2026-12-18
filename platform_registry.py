
"""
TrustBridge AI - Platform Recognition Registry
Version 1.0

Purpose:
- Recognize known official platform domains.
- Distinguish marketplaces from official brand stores.
- Store official buyer-protection information.
- Keep source information and checking dates.
- Never assume that platform recognition guarantees a safe purchase.

This module does NOT calculate a trust score.
"""

from urllib.parse import urlparse


LAST_CHECKED = "2026-12-05"


# =========================================================
# 1. PLATFORM DATABASE
# =========================================================

PLATFORMS = {
    "Alibaba": {
        "type": "B2B marketplace",
        "domains": [
            "alibaba.com",
        ],
        "protection": {
            "name": "Trade Assurance",
            "description": (
                "Protection may apply to eligible orders placed "
                "and paid through Alibaba.com."
            ),
            "conditions": [
                "The supplier must support Trade Assurance.",
                "The order must qualify for protection.",
                "Payment must be completed through Alibaba.com.",
            ],
            "source": (
                "https://helpcenter.alibaba.com/s/buyer/knowledge"
                "?categoryId=275875291"
                "&questionId=92572963d7b2496680fabbb2038ac60asgvpc278077001"
            ),
        },
        "sources": [
            {
                "name": "Alibaba Group FY2026 Annual Report announcement",
                "url": (
                    "https://www.alibabagroup.com/en-US/"
                    "document-2003564382071554048"
                ),
                "type": "official corporate information",
            },
            {
                "name": "Alibaba Trade Assurance Help Center",
                "url": (
                    "https://helpcenter.alibaba.com/s/buyer/knowledge"
                    "?categoryId=275875291"
                    "&questionId=92572963d7b2496680fabbb2038ac60asgvpc278077001"
                ),
                "type": "official buyer protection policy",
            },
        ],
    },

    "Amazon": {
        "type": "B2C marketplace and retailer",
        "domains": [
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazon.fr",
            "amazon.es",
            "amazon.it",
            "amazon.ca",
            "amazon.com.au",
            "amazon.co.jp",
            "amazon.in",
            "amazon.ae",
            "amazon.sa",
            "amazon.com.br",
            "amazon.com.mx",
            "amazon.nl",
            "amazon.se",
            "amazon.pl",
            "amazon.com.tr",
            "amazon.eg",
        ],
        "protection": {
            "name": "A-to-z Guarantee",
            "description": (
                "Eligible third-party marketplace orders may "
                "receive protection for delivery and item-condition issues."
            ),
            "conditions": [
                "The order must meet the applicable eligibility requirements.",
                "The buyer may need to contact the seller first.",
                "Exclusions and claim deadlines apply.",
            ],
            "source": (
                "https://digprjsurvey.amazon.com/csad/help/"
                "node/GQ37ZCNECJKTFYQV"
            ),
        },
        "sources": [
            {
                "name": "Amazon A-to-z Guarantee",
                "url": (
                    "https://digprjsurvey.amazon.com/csad/help/"
                    "node/GQ37ZCNECJKTFYQV"
                ),
                "type": "official buyer protection policy",
            },
            {
                "name": "Amazon third-party seller information",
                "url": (
                    "https://digprjsurvey.amazon.com/csad/help/"
                    "node/GEF528GN65XSJ7V8"
                ),
                "type": "official marketplace information",
            },
        ],
    },

    "AliExpress": {
        "type": "B2C marketplace",
        "domains": [
            "aliexpress.com",
        ],
        "protection": {
            "name": "AliExpress Buyer Protection",
            "description": (
                "Protection may apply to eligible transactions "
                "under the applicable regional terms."
            ),
            "conditions": [
                "The transaction must fall within the protection plan.",
                "The seller must participate where required.",
                "Regional terms and exclusions apply.",
            ],
            "source": (
                "https://cdn.contract.alibaba.com/terms/"
                "EU_EE_UK_platform_service_agreement/"
                "20250514112355975/20250514112355975.html"
            ),
        },
        "sources": [
            {
                "name": "AliExpress EU/EEA/UK platform terms",
                "url": (
                    "https://cdn.contract.alibaba.com/terms/"
                    "EU_EE_UK_platform_service_agreement/"
                    "20250514112355975/20250514112355975.html"
                ),
                "type": "official regional platform terms",
            },
        ],
    },

    "Apple": {
        "type": "Official brand store",
        "domains": [
            "apple.com",
        ],
        "protection": {
            "name": "Apple Store purchase and return policies",
            "description": (
                "Apple provides purchase, shipping, and return "
                "policies for eligible direct Apple Store orders."
            ),
            "conditions": [
                "Policies depend on the country or region.",
                "Products purchased from other retailers follow "
                "those retailers' return policies.",
            ],
            "source": (
                "https://www.apple.com/shop/help/returns_refund"
            ),
        },
        "sources": [
            {
                "name": "Apple Store purchase policies",
                "url": (
                    "https://www.apple.com/legal/"
                    "sales-support/sales-policies/retail/"
                ),
                "type": "official store policy",
            },
            {
                "name": "Apple returns and refunds",
                "url": (
                    "https://www.apple.com/shop/help/returns_refund"
                ),
                "type": "official return policy",
            },
        ],
    },
}


# =========================================================
# 2. DOMAIN NORMALIZATION
# =========================================================

def normalize_domain(url):
    if not url:
        return None

    try:
        url = str(url).strip()

        if not url:
            return None

        if "://" not in url:
            url = "https://" + url

        parsed = urlparse(url)

        domain = parsed.hostname

        if not domain:
            return None

        # Normalize internationalized domain names.
        domain = domain.encode("idna").decode("ascii")

        return domain.lower().strip(".")

    except (ValueError, UnicodeError, AttributeError):
        return None


# =========================================================
# 3. OFFICIAL DOMAIN MATCHING
# =========================================================

def match_platform(domain):

    if not domain:
        return None

    matches = []

    for platform_name, information in PLATFORMS.items():

        for official_domain in information["domains"]:

            if (
                domain == official_domain
                or domain.endswith("." + official_domain)
            ):
                matches.append({
                    "platform_name": platform_name,
                    "matched_domain": official_domain,
                    "information": information,
                })

    if not matches:
        return None

    # Prefer the most specific domain match.
    return max(
        matches,
        key=lambda item: len(item["matched_domain"])
    )


# =========================================================
# 4. PLATFORM IDENTIFICATION
# =========================================================

def identify_platform(url):

    domain = normalize_domain(url)

    match = match_platform(domain)

    if not match:

        return {
            "recognized": False,
            "platform_name": "Unknown platform",
            "domain": domain,
            "platform_type": "unknown",
            "recognition_status": "NOT_RECOGNIZED",
            "message": (
                "This domain is not in the current TrustBridge "
                "platform registry. It may still be legitimate."
            ),
            "last_checked": LAST_CHECKED,
        }

    information = match["information"]

    return {
        "recognized": True,
        "platform_name": match["platform_name"],
        "domain": domain,
        "matched_official_domain": match["matched_domain"],
        "platform_type": information["type"],
        "recognition_status": "REGISTERED_DOMAIN_MATCH",
        "message": (
            "The domain matches a registered platform domain. "
            "This does not verify the seller, product, or transaction."
        ),
        "last_checked": LAST_CHECKED,
    }


# =========================================================
# 5. PLATFORM EVIDENCE
# =========================================================

def get_platform_evidence(url):

    identification = identify_platform(url)

    if not identification["recognized"]:

        return {
            "platform": identification,
            "protection_information": None,
            "sources": [],
        }

    information = PLATFORMS[
        identification["platform_name"]
    ]

    return {
        "platform": identification,

        "protection_information": information["protection"],

        "sources": information["sources"],

        "evidence_note": (
            "Sources describe official platform policies and "
            "corporate information. They do not establish that "
            "an individual seller or product is trustworthy."
        ),

        "last_checked": LAST_CHECKED,
    }
