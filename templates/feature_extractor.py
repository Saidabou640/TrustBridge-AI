from urllib.parse import urlparse, parse_qs

import math

import re

# ==========================================

# FEATURE ORDER

# MUST MATCH train_model.py

# ==========================================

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

# ==========================================

# URL ENTROPY

# ==========================================

def calculate_entropy(text):

    if not text:

        return 0.0

    frequency = {}

    for char in text:

        frequency[char] = (

            frequency.get(char, 0) + 1

        )

    entropy = 0.0

    for count in frequency.values():

        probability = count / len(text)

        entropy -= (

            probability *

            math.log2(probability)

        )

    return entropy

# ==========================================

# EXTRACT FEATURES

# ==========================================

def extract_features(url):

    # --------------------------------------

    # Clean URL

    # --------------------------------------

    url = url.strip()

    if not url:

        raise ValueError(

            "URL cannot be empty."

        )

    # Add protocol if missing

    if not url.startswith(

        ("http://", "https://")

    ):

        url = "https://" + url

    # --------------------------------------

    # Parse URL

    # --------------------------------------

    parsed_url = urlparse(url)

    hostname = parsed_url.hostname

    if not hostname:

        raise ValueError(

            "Invalid URL: hostname could not be detected."

        )

    hostname = hostname.lower()

    # ======================================

    # FEATURE 1

    # URL LENGTH

    # ======================================

    url_length = len(url)

    # ======================================

    # FEATURE 2

    # IP ADDRESS

    # ======================================

    has_ip_address = (

        1

        if re.match(

            r"^(\d{1,3}\.){3}\d{1,3}$",

            hostname

        )

        else 0

    )

    # ======================================

    # FEATURE 3

    # DOT COUNT

    # ======================================

    dot_count = url.count(".")

    # ======================================

    # FEATURE 4

    # HTTPS

    # ======================================

    https_flag = (

        1

        if parsed_url.scheme == "https"

        else 0

    )

    # ======================================

    # FEATURE 5

    # URL ENTROPY

    # ======================================

    url_entropy = calculate_entropy(url)

    # ======================================

    # FEATURE 6

    # TOKEN COUNT

    # ======================================

    tokens = [

        token

        for token in re.split(

            r"[^a-zA-Z0-9]+",

            url

        )

        if token

    ]

    token_count = len(tokens)

    # ======================================

    # FEATURE 7

    # SUBDOMAIN COUNT

    # ======================================

    hostname_parts = hostname.split(".")

    subdomain_count = max(

        len(hostname_parts) - 2,

        0

    )

    # ======================================

    # FEATURE 8

    # QUERY PARAMETER COUNT

    # ======================================

    query_parameters = parse_qs(

        parsed_url.query

    )

    query_param_count = len(

        query_parameters

    )

    # ======================================

    # FEATURE 9

    # TLD LENGTH

    # ======================================

    tld = (

        hostname_parts[-1]

        if hostname_parts

        else ""

    )

    tld_length = len(tld)

    # ======================================

    # FEATURE 10

    # SUSPICIOUS FILE EXTENSION

    # ======================================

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

    lower_url = url.lower()

    suspicious_file_extension = (

        1

        if any(

            ext in lower_url

            for ext in suspicious_extensions

        )

        else 0

    )

    # ======================================

    # FEATURE 11

    # DOMAIN NAME LENGTH

    # ======================================

    domain_name_length = len(hostname)

    # ======================================

    # FEATURE 12

    # NUMERIC CHARACTER PERCENTAGE

    # ======================================

    alphanumeric_characters = re.sub(

        r"[^a-zA-Z0-9]",

        "",

        url

    )

    numeric_characters = len(

        re.findall(

            r"[0-9]",

            url

        )

    )

    if len(alphanumeric_characters) > 0:

        percentage_numeric_chars = (

            numeric_characters /

            len(alphanumeric_characters)

        )

    else:

        percentage_numeric_chars = 0.0

    # ======================================

    # FEATURE 13

    # PATH LENGTH

    # ======================================

    path_length = len(

        parsed_url.path

    )

    # ======================================

    # FEATURE 14

    # HYPHEN IN DOMAIN

    # ======================================

    has_hyphen_in_domain = (

        1

        if "-" in hostname

        else 0

    )

    # ======================================

    # RETURN NUMERIC LIST

    #

    # IMPORTANT:

    # This MUST be a list, NOT a dictionary.

    # ======================================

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

        has_hyphen_in_domain

    ]

    return features