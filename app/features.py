"""
PhishGuard - URL Feature Extractor
Uses only Python stdlib.
"""

import re
import math
import socket
import urllib.parse
from datetime import datetime, timezone

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq",
    "xyz", "top", "icu", "buzz", "click",
    "pw", "date", "download", "racing",
    "win", "loan", "party", "stream",
    "review", "country", "science",
    "work", "trade", "link", "online",
    "site", "website", "live", "shop",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "bank", "paypal", "apple", "amazon", "google",
    "microsoft", "ebay", "netflix", "password", "credential",
    "billing", "invoice", "suspended", "urgent", "alert",
    "webscr", "validate", "auth", "recover",
]

BRAND_DOMAINS = {
    "paypal": "paypal", "apple": "apple", "google": "google",
    "microsoft": "microsoft", "amazon": "amazon", "ebay": "ebay",
    "netflix": "netflix", "facebook": "facebook", "instagram": "instagram",
    "twitter": "twitter", "chase": "chase", "wellsfargo": "wellsfargo",
    "bankofamerica": "bankofamerica",
}

# Leet-speak normalization: g00gle -> google, paypa1 -> paypal
LEET_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "8": "b",
})

def _normalize_leet(s: str) -> str:
    return s.translate(LEET_MAP)

MULTI_TLDS = {"co.uk", "co.nz", "co.jp", "com.au", "com.br", "org.uk", "net.au"}


def _parse_domain_parts(hostname: str):
    parts = hostname.lower().split(".")
    if len(parts) == 1:
        return "", hostname, ""
    if len(parts) == 2:
        return "", parts[0], parts[1]
    possible_multi = f"{parts[-2]}.{parts[-1]}"
    if possible_multi in MULTI_TLDS:
        tld = possible_multi
        domain = parts[-3] if len(parts) >= 3 else ""
        subdomain = ".".join(parts[:-3]) if len(parts) > 3 else ""
    else:
        tld = parts[-1]
        domain = parts[-2]
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    return subdomain, domain, tld


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    prob = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


def get_registered_domain(url: str) -> str:
    """Return normalized registered domain for domain-grouped dataset splitting."""
    url = str(url).strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    hostname = urllib.parse.urlparse(url).hostname or ""
    _, domain, tld = _parse_domain_parts(hostname)
    if domain and tld:
        return f"{domain}.{tld}"
    return hostname.lower()


def extract_features(url: str, include_network: bool = True) -> tuple:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    subdomain, domain, tld = _parse_domain_parts(hostname)
    url_lower = url.lower()

    # Leet-normalized versions for typosquatting detection
    domain_normalized = _normalize_leet(domain)
    url_normalized = _normalize_leet(url_lower)

    has_https = scheme == "https"
    url_length = len(url)
    path_length = len(path)
    num_dots = url.count(".")
    num_hyphens = domain.count("-") + subdomain.count("-")
    num_digits_in_domain = sum(c.isdigit() for c in domain)
    num_slashes = path.count("/")
    num_query_params = len(urllib.parse.parse_qs(query))
    has_ip_address = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))
    has_at_symbol = "@" in url
    has_double_slash = "//" in path
    has_hex_encoding = bool(re.search(r"%[0-9a-fA-F]{2}", url))
    subdomain_parts = [s for s in subdomain.split(".") if s] if subdomain else []
    num_subdomains = len(subdomain_parts)
    domain_length = len(domain)
    url_entropy = round(shannon_entropy(url), 4)
    tld_is_high_risk = tld in HIGH_RISK_TLDS

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    # Also check normalized URL for leet-speak keywords
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in url_normalized and kw not in matched_keywords:
            matched_keywords.append(kw)
    suspicious_keyword_count = len(matched_keywords)

    # Brand impersonation — check both real and leet-normalized domain
    brand_impersonation = False
    for brand, brand_domain in BRAND_DOMAINS.items():
        # Check 1: brand word appears in URL but domain is not the brand
        if brand in url_lower and domain != brand_domain:
            brand_impersonation = True
            break
        # Check 2: domain is a leet-speak version of the brand (g00gle, paypa1)
        if domain_normalized == brand_domain and domain != brand_domain:
            brand_impersonation = True
            break
        # Check 3: brand appears in normalized URL
        if brand in url_normalized and domain != brand_domain and domain_normalized != brand_domain:
            brand_impersonation = True
            break

    # WHOIS & DNS (live runtime checks; skipped during offline batch feature extraction)
    domain_age_days = -1
    domain_created_str = "Unknown"
    dns_resolves = False
    registered_domain = f"{domain}.{tld}" if domain and tld else hostname
    if include_network:
        try:
            import whois
            w = whois.whois(registered_domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                domain_age_days = (datetime.now(timezone.utc) - creation_date).days
                domain_created_str = creation_date.strftime("%Y-%m-%d")
        except Exception:
            pass

        try:
            socket.setdefaulttimeout(3)
            socket.gethostbyname(hostname)
            dns_resolves = True
        except Exception:
            pass

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_non_standard_port = bool(port and port not in (80, 443))

    features = {
        "url_length": url_length,
        "path_length": path_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_digits_in_domain": num_digits_in_domain,
        "num_slashes": num_slashes,
        "num_query_params": num_query_params,
        "num_subdomains": num_subdomains,
        "domain_length": domain_length,
        "url_entropy": url_entropy,
        "suspicious_keyword_count": suspicious_keyword_count,
        "domain_age_days": domain_age_days,
        "has_https": int(has_https),
        "has_ip_address": int(has_ip_address),
        "has_at_symbol": int(has_at_symbol),
        "has_double_slash": int(has_double_slash),
        "has_hex_encoding": int(has_hex_encoding),
        "tld_is_high_risk": int(tld_is_high_risk),
        "brand_impersonation": int(brand_impersonation),
        "dns_resolves": int(dns_resolves),
        "has_non_standard_port": int(has_non_standard_port),
    }

    meta = {
        "protocol": scheme,
        "hostname": hostname,
        "tld": tld,
        "domain": domain,
        "subdomain": subdomain,
        "suspicious_keywords": matched_keywords,
        "domain_created": domain_created_str,
    }

    return features, meta


# Static lexical features used by the ML model (no live WHOIS/DNS leakage, no duplicate column)
ML_FEATURE_COLUMNS = [
    "url_length", "path_length", "num_dots", "num_hyphens",
    "num_digits_in_domain", "num_slashes", "num_query_params",
    "num_subdomains", "domain_length", "url_entropy",
    "suspicious_keyword_count",
    "has_https", "has_ip_address", "has_at_symbol",
    "has_double_slash", "has_hex_encoding", "tld_is_high_risk",
    "brand_impersonation", "has_non_standard_port",
]

FEATURE_COLUMNS = [
    "url_length", "path_length", "num_dots", "num_hyphens",
    "num_digits_in_domain", "num_slashes", "num_query_params",
    "num_subdomains", "domain_length", "url_entropy",
    "suspicious_keyword_count", "domain_age_days",
    "has_https", "has_ip_address", "has_at_symbol",
    "has_double_slash", "has_hex_encoding", "tld_is_high_risk",
    "brand_impersonation", "dns_resolves", "has_non_standard_port",
]
