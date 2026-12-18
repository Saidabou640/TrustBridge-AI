from urllib.parse import urlparse, parse_qs

import math

import re

# ============================================================

# FEATURE ORDER

# MUST MATCH THE TRAINED MODEL EXACTLY

# ============================================================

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

    "has_hyphen_in_domain",

    "hostname_length",

    "domain_digit_count",

    "domain_letter_count",

    "domain_special_char_count",

    "domain_hyphen_count",

    "domain_label_count",

    "longest_domain_label",

    "domain_digit_ratio",

    "domain_letter_digit_mixing",

    "suspicious_domain_word"

]

# ============================================================

# URL ENTROPY

# ============================================================

def calculate_entropy(text):

    if not text:

        return 0.0

    frequency = {}

    for char in text:

        frequency[char] = frequency.get(char, 0) + 1

    entropy = 0.0

    for count in frequency.values():

        probability = count / len(text)

        entropy -= (

            probability *

            math.log2(probability)

        )

    return entropy

# ============================================================

# EXTRACT FEATURES

# ============================================================

def extract_features(url):

    # ========================================================

    # CLEAN URL

    # ========================================================

    url = str(url).strip()

    if not url:

        raise ValueError("URL cannot be empty.")

    if not url.startswith(("http://", "https://")):

        url = "https://" + url

    # ========================================================

    # PARSE URL

    # ========================================================

    parsed_url = urlparse(url)

    hostname = parsed_url.hostname

    if not hostname:

        raise ValueError(

            "Invalid URL: hostname could not be detected."

        )

    hostname = hostname.lower()

    # ========================================================

    # BASIC DOMAIN INFORMATION

    # ========================================================

    hostname_parts = [

        part for part in hostname.split(".")

        if part

    ]

    domain_parts = hostname.split(".")

    # ========================================================

    # FEATURE 1

    # URL LENGTH

    # ========================================================

    url_length = len(url)

    # ========================================================

    # FEATURE 2

    # IP ADDRESS

    # ========================================================

    has_ip_address = (

        1

        if re.match(

            r"^(\d{1,3}\.){3}\d{1,3}$",

            hostname

        )

        else 0

    )

    # ========================================================

    # FEATURE 3

    # DOT COUNT

    # ========================================================

    dot_count = url.count(".")

    # ========================================================

    # FEATURE 4

    # HTTPS

    # ========================================================

    https_flag = (

        1

        if parsed_url.scheme == "https"

        else 0

    )

    # ========================================================

    # FEATURE 5

    # URL ENTROPY

    # ========================================================

    url_entropy = calculate_entropy(url)

    # ========================================================

    # FEATURE 6

    # TOKEN COUNT

    # ========================================================

    token_count = (

        url.count(".")

        + url.count("/")

        + url.count("?")

        + url.count("=")

        + 1

    )

    # ========================================================

    # FEATURE 7

    # SUBDOMAIN COUNT

    # ========================================================

    subdomain_count = max(

        len(hostname_parts) - 2,

        0

    )

    # ========================================================

    # FEATURE 8

    # QUERY PARAMETER COUNT

    # ========================================================

    query_parameters = parse_qs(

        parsed_url.query

    )

    query_parameters = parse_qs(parsed_url.query)

    query_param_count = len(query_parameters)

    # ========================================================

    # FEATURE 9

    # TLD LENGTH

    # ========================================================

    if hostname_parts:

        tld = hostname_parts[-1]

    else:

        tld = ""

    tld_length = len(tld)

    # ========================================================
    # FEATURE 10
    # SUSPICIOUS FILE EXTENSION
    # ========================================================

    suspicious_extensions = [
        ".exe",
        ".scr",
        ".zip",
        ".rar",
        ".bat",
        ".cmd",
        ".msi",
        ".apk",
        ".dll",
        ".js"
    ]

    path_lower = parsed_url.path.lower()

    suspicious_file_extension = (
        1
        if any(
            path_lower.endswith(ext)
            for ext in suspicious_extensions
        )
        else 0
    )

    # ========================================================

    # FEATURE 11

    # DOMAIN NAME LENGTH

    # ========================================================

    if has_ip_address:

        if len(domain_parts) >= 2:

            domain_name_length = len(

                domain_parts[-2]

            )

        else:

            domain_name_length = len(hostname)

    else:

        if len(domain_parts) > 2:

            domain_name_length = len(

                domain_parts[-2]

            )

        elif len(domain_parts) == 2:

            domain_name_length = len(

                domain_parts[0]

            )

        else:

            domain_name_length = len(hostname)

    # ========================================================

    # FEATURE 12

    # NUMERIC CHARACTER PERCENTAGE

    # ========================================================

    numeric_characters = len(

        re.findall(

            r"[0-9]",

            url

        )

    )

    if len(url) > 0:

        percentage_numeric_chars = (

            numeric_characters /

            len(url)

        ) * 100

    else:

        percentage_numeric_chars = 0.0

    # ========================================================

    # FEATURE 13

    # PATH LENGTH

    # ========================================================

    path_length = len(

        parsed_url.path

    )

    # ========================================================

    # FEATURE 14

    # HYPHEN IN DOMAIN

    # ========================================================

    has_hyphen_in_domain = (

        1

        if "-" in hostname

        else 0

    )

    # ========================================================

    # FEATURE 15

    # HOSTNAME LENGTH

    # ========================================================

    hostname_length = len(hostname)

    # ========================================================

    # FEATURE 16

    # DOMAIN DIGIT COUNT

    # ========================================================

    domain_digit_count = len(

        re.findall(

            r"[0-9]",

            hostname

        )

    )

    # ========================================================

    # FEATURE 17

    # DOMAIN LETTER COUNT

    # ========================================================

    domain_letter_count = len(

        re.findall(

            r"[a-zA-Z]",

            hostname

        )

    )

    # ========================================================

    # FEATURE 18

    # DOMAIN SPECIAL CHARACTER COUNT

    # ========================================================

    domain_special_char_count = len(

        re.findall(

            r"[^a-zA-Z0-9]",

            hostname

        )

    )

    # ========================================================

    # FEATURE 19

    # DOMAIN HYPHEN COUNT

    # ========================================================

    domain_hyphen_count = hostname.count("-")

    # ========================================================

    # FEATURE 20

    # DOMAIN LABEL COUNT

    # ========================================================

    domain_label_count = len(

        hostname_parts

    )

    # ========================================================

    # FEATURE 21

    # LONGEST DOMAIN LABEL

    # ========================================================

    if hostname_parts:

        longest_domain_label = max(

            len(part)

            for part in hostname_parts

        )

    else:

        longest_domain_label = 0

    # ========================================================

    # FEATURE 22

    # DOMAIN DIGIT RATIO

    # ========================================================

    if hostname_length > 0:

        domain_digit_ratio = (

            domain_digit_count /

            hostname_length

        )

    else:

        domain_digit_ratio = 0.0

    # ========================================================

    # FEATURE 23

    # DOMAIN LETTER-DIGIT MIXING

    # ========================================================

    domain_letter_digit_mixing = (

        1

        if (

            domain_digit_count > 0

            and domain_letter_count > 0

        )

        else 0

    )

    # ========================================================

    # FEATURE 24

    # SUSPICIOUS DOMAIN WORD

    # ========================================================

    suspicious_domain_words = [

        "secure",

        "login",

        "verify",

        "verification",

        "account",

        "update",

        "signin",

        "confirm",

        "password",

        "wallet",

        "banking",

        "payment",

        "support",

        "security",

        "authenticate",

        "authorization"

    ]

    suspicious_domain_word = (

        1

        if any(

            word in hostname

            for word in suspicious_domain_words

        )

        else 0

    )

    # ========================================================

    # RETURN ALL 24 FEATURES

    # EXACT MODEL ORDER

    # ========================================================

    features = [

        url_length,

        has_ip_address,

        dot_count,

        https_flag,

        url_entropy,

        token_count,

        subdomain_count,

        query_param_count,

        tld_length,

        suspicious_file_extension,

        domain_name_length,

        percentage_numeric_chars,

        path_length,

        has_hyphen_in_domain,

        hostname_length,

        domain_digit_count,

        domain_letter_count,

        domain_special_char_count,

        domain_hyphen_count,

        domain_label_count,

        longest_domain_label,

        domain_digit_ratio,

        domain_letter_digit_mixing,

        suspicious_domain_word

    ]

    return features

# ============================================================

# DEBUG INFORMATION

# ============================================================

print("==========================================")

print("LOADED FEATURE EXTRACTOR")

print("FILE:", __file__)

print("FEATURE COUNT:", len(FEATURES))

print("FEATURES:", FEATURES)

print("==========================================")