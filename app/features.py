"""
PhishGuard - URL Feature Extractor
Uses tldextract (offline Public Suffix List), stdlib ipaddress, and IDNA/confusable normalization.
"""

import asyncio
import ipaddress
import math
import re
import socket
import unicodedata
import urllib.parse
from datetime import datetime, timezone

import tldextract

# Offline Public Suffix List extractor (no runtime HTTP fetches)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq",
    "xyz", "top", "icu", "buzz", "click",
    "pw", "date", "download", "racing",
    "win", "loan", "party", "stream",
    "review", "country", "science",
    "work", "trade", "link", "online",
    "site", "website", "live", "shop",
}

# Credential-themed terms (non-brand)
GENERAL_SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "bank", "password", "credential", "billing",
    "invoice", "suspended", "urgent", "alert", "webscr",
    "validate", "auth", "recover",
]

# Official registered domains for each monitored brand
BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "google": {
        "google.com", "google.co.in", "google.co.uk", "google.de",
        "google.fr", "google.ca", "google.com.au", "google.co.jp",
        "googleapis.com", "youtube.com", "youtu.be", "gmail.com",
    },
    "microsoft": {
        "microsoft.com", "live.com", "outlook.com", "office.com",
        "microsoftonline.com", "azure.com",
    },
    "amazon": {
        "amazon.com", "amazon.co.uk", "amazon.in", "amazon.de",
        "amazon.ca", "amazon.co.jp",
    },
    "ebay": {"ebay.com", "ebay.co.uk", "ebay.de"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"},
    "instagram": {"instagram.com"},
    "twitter": {"twitter.com", "x.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
}

# Longer distinctive brand names where embedded substrings inside a domain token
# (e.g. "securepaypallogin") are still suspicious; short/ambiguous brand names
# like "apple" ("pineapple"), "chase" ("purchase"), "ebay" require token boundaries.
_EMBEDDED_SAFE_BRANDS = {
    "paypal", "google", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "twitter", "wellsfargo", "bankofamerica",
}

SUSPICIOUS_KEYWORDS = GENERAL_SUSPICIOUS_KEYWORDS + list(BRAND_OFFICIAL_DOMAINS.keys())

# Leet-speak normalization: g00gle -> google, paypa1 -> paypal
LEET_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "8": "b",
})

# Common Unicode IDN homoglyph -> ASCII Latin mapping (Cyrillic, Greek, Latin lookalikes)
CONFUSABLE_MAP = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0455": "s",  # ѕ
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u04cf": "l",  # ӏ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Latin lookalikes
    "\u0131": "i",  # ı (dotless i)
    "\u0261": "g",  # ɡ
    "\u2113": "l",  # ℓ
})

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def normalize_url_scheme(url: str, default_scheme: str = "http") -> str:
    """Ensure URL has a scheme without breaking uppercase schemes like HTTPS://."""
    url = str(url).strip()
    if not _SCHEME_RE.match(url):
        return f"{default_scheme}://{url}"
    return url


def _normalize_confusables(s: str) -> str:
    """Normalize NFKD accents and common Cyrillic/Greek homoglyphs to ASCII."""
    nfkd = unicodedata.normalize("NFKD", s)
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return stripped.lower().translate(CONFUSABLE_MAP)


def _normalize_leet(s: str) -> str:
    return _normalize_confusables(s).translate(LEET_MAP)


def _is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _decode_idna(hostname: str) -> tuple[str, str, bool]:
    """Return (ascii_punycode_host, unicode_decoded_host, has_punycode)."""
    host = hostname.lower()
    if not host:
        return "", "", False

    has_non_ascii = any(ord(c) > 127 for c in host)
    ascii_host = host
    if has_non_ascii:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_host = host

    has_punycode = has_non_ascii or any(lbl.startswith("xn--") for lbl in ascii_host.split("."))

    unicode_host = host
    if "xn--" in ascii_host:
        try:
            unicode_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = host

    return ascii_host, unicode_host, has_punycode


def _parse_domain_parts(hostname: str) -> tuple[str, str, str, str, bool]:
    """
    Parse hostname into (subdomain, domain, tld, registered_domain, has_ip).
    Uses tldextract (PSL-aware) so google.co.in -> domain='google', tld='co.in'.
    """
    host = (hostname or "").lower().strip("[]")
    if not host:
        return "", "", "", "", False

    if _is_ip_address(host):
        return "", host, "", host, True

    ext = _TLD_EXTRACTOR(host)
    subdomain = ext.subdomain.lower()
    domain = ext.domain.lower()
    tld = ext.suffix.lower()
    registered_domain = ext.registered_domain.lower() if ext.registered_domain else (
        f"{domain}.{tld}" if domain and tld else host
    )
    return subdomain, domain, tld, registered_domain, False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    prob = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


def get_registered_domain(url: str) -> str:
    """Return normalized registered domain (e.g. 'google.co.in') for domain-grouped splitting."""
    normalized = normalize_url_scheme(url, default_scheme="http")
    hostname = urllib.parse.urlparse(normalized).hostname or ""
    ascii_host, _, _ = _decode_idna(hostname)
    _, _, _, registered_domain, _ = _parse_domain_parts(ascii_host)
    return registered_domain or hostname.lower()


def _brand_matches_host(brand: str, host_raw: str, host_confusable: str, host_leet: str, domain_confusable: str, domain_leet: str) -> bool:
    """Return True if a brand name (or homoglyph/leet variant) appears in the hostname."""
    token_re = re.compile(rf"(?<![a-z]){re.escape(brand)}(?![a-z])")
    if token_re.search(host_raw) or token_re.search(host_confusable) or token_re.search(host_leet):
        return True
    if domain_confusable == brand or domain_leet == brand:
        return True
    if brand in _EMBEDDED_SAFE_BRANDS:
        if brand in host_confusable or brand in host_leet:
            return True
    return False


def _lookup_whois_sync(registered_domain: str) -> tuple[int, str]:
    """Blocking WHOIS lookup helper intended to run inside a worker thread."""
    try:
        import whois
        w = whois.whois(registered_domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            days = (datetime.now(timezone.utc) - creation_date).days
            return days, creation_date.strftime("%Y-%m-%d")
    except Exception:
        pass
    return -1, "Unknown"


def _lookup_dns_sync(hostname: str) -> bool:
    """Blocking DNS lookup helper intended to run inside a worker thread."""
    try:
        prev_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(3.0)
        try:
            socket.getaddrinfo(hostname, None)
            return True
        finally:
            socket.setdefaulttimeout(prev_timeout)
    except Exception:
        return False


async def lookup_whois_async(registered_domain: str, timeout: float = 4.0) -> tuple[int, str]:
    """Run WHOIS lookup off the event loop with a hard asyncio timeout."""
    if not registered_domain:
        return -1, "Unknown"
    try:
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(
            loop.run_in_executor(None, _lookup_whois_sync, registered_domain),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, Exception):
        return -1, "Unknown"


async def lookup_dns_async(hostname: str, timeout: float = 3.0) -> bool:
    """Run DNS lookup off the event loop with a hard asyncio timeout."""
    if not hostname:
        return False
    try:
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(
            loop.run_in_executor(None, _lookup_dns_sync, hostname),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, Exception):
        return False


def _extract_lexical_features(url: str) -> tuple[dict, dict, str, str, bool]:
    """Extract all static lexical features synchronously (zero network I/O)."""
    url = normalize_url_scheme(url, default_scheme="http")

    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    raw_hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    ascii_host, unicode_host, has_punycode = _decode_idna(raw_hostname)
    subdomain, domain, tld, registered_domain, has_ip_address = _parse_domain_parts(ascii_host)

    # Unicode/confusable/leet-normalized forms for brand & keyword inspection
    _, domain_unicode, _, _, _ = _parse_domain_parts(unicode_host)
    host_confusable = _normalize_confusables(unicode_host)
    host_leet = _normalize_leet(unicode_host)
    domain_confusable = _normalize_confusables(domain_unicode or domain)
    domain_leet = _normalize_leet(domain_unicode or domain)

    url_lower = url.lower()
    path_lower = path.lower()
    # Canonical URL (case-insensitive scheme & host) so HTTPS://EXAMPLE.COM matches https://example.com
    canonical_url = f"{scheme}://{ascii_host}{path}" + (f"?{query}" if query else "")
    url_no_scheme = url_lower.split("://", 1)[-1]
    url_leet = _normalize_leet(url_no_scheme)

    has_https = scheme == "https"
    url_length = len(url)
    path_length = len(path)
    num_dots = url.count(".")
    num_hyphens = 0 if has_ip_address else (domain.count("-") + subdomain.count("-"))
    num_digits_in_domain = sum(c.isdigit() for c in domain)
    num_slashes = path.count("/")
    num_query_params = len(urllib.parse.parse_qs(query))
    has_at_symbol = "@" in url
    has_double_slash = "//" in path
    has_hex_encoding = bool(re.search(r"%[0-9a-fA-F]{2}", url))
    subdomain_parts = [s for s in subdomain.split(".") if s] if (subdomain and not has_ip_address) else []
    num_subdomains = len(subdomain_parts)
    domain_length = len(domain)
    url_entropy = round(shannon_entropy(canonical_url), 4)
    tld_is_high_risk = tld in HIGH_RISK_TLDS

    # Suspicious keywords:
    # - General keywords checked across URL
    # - Brand keywords only matched as whole tokens AND never on that brand's official domain
    matched_keywords: list[str] = []
    for kw in GENERAL_SUSPICIOUS_KEYWORDS:
        if kw in url_lower or kw in url_leet:
            matched_keywords.append(kw)

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if registered_domain in official_domains:
            continue
        kw_re = re.compile(rf"(?<![a-z]){re.escape(brand)}(?![a-z])")
        if (
            kw_re.search(host_confusable)
            or kw_re.search(host_leet)
            or kw_re.search(path_lower)
            or domain_confusable == brand
            or domain_leet == brand
        ):
            matched_keywords.append(brand)

    suspicious_keyword_count = len(matched_keywords)

    # Brand impersonation: brand (or homoglyph/leet variant) in hostname,
    # while registered_domain is NOT an official domain for that brand.
    brand_impersonation = False
    impersonated_brand = None
    if not has_ip_address:
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if registered_domain in official_domains:
                continue
            if _brand_matches_host(
                brand,
                unicode_host,
                host_confusable,
                host_leet,
                domain_confusable,
                domain_leet,
            ):
                brand_impersonation = True
                impersonated_brand = brand
                break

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
        "domain_age_days": -1,
        "has_https": int(has_https),
        "has_ip_address": int(has_ip_address),
        "has_at_symbol": int(has_at_symbol),
        "has_double_slash": int(has_double_slash),
        "has_hex_encoding": int(has_hex_encoding),
        "tld_is_high_risk": int(tld_is_high_risk),
        "brand_impersonation": int(brand_impersonation),
        "dns_resolves": 0,
        "has_non_standard_port": int(has_non_standard_port),
    }

    meta = {
        "protocol": scheme,
        "hostname": raw_hostname,
        "tld": tld,
        "domain": domain,
        "subdomain": subdomain,
        "registered_domain": registered_domain,
        "has_punycode": has_punycode,
        "unicode_hostname": unicode_host,
        "impersonated_brand": impersonated_brand,
        "suspicious_keywords": matched_keywords,
        "domain_created": "Unknown",
    }

    return features, meta, ascii_host, registered_domain, has_ip_address


def extract_features(url: str, include_network: bool = True) -> tuple:
    """Synchronous feature extraction (used by training pipeline and sync callers)."""
    features, meta, ascii_host, registered_domain, has_ip_address = _extract_lexical_features(url)
    if include_network and ascii_host:
        if not has_ip_address and registered_domain:
            age_days, created_str = _lookup_whois_sync(registered_domain)
            features["domain_age_days"] = age_days
            meta["domain_created"] = created_str
        features["dns_resolves"] = int(_lookup_dns_sync(ascii_host))
    return features, meta


async def extract_features_async(
    url: str,
    include_network: bool = True,
    whois_timeout: float = 4.0,
    dns_timeout: float = 3.0,
) -> tuple:
    """Async feature extraction running WHOIS and DNS concurrently off the event loop."""
    features, meta, ascii_host, registered_domain, has_ip_address = _extract_lexical_features(url)
    if include_network and ascii_host:
        loop = asyncio.get_running_loop()
        whois_fut = (
            loop.run_in_executor(None, _lookup_whois_sync, registered_domain)
            if (not has_ip_address and registered_domain)
            else None
        )
        dns_fut = loop.run_in_executor(None, _lookup_dns_sync, ascii_host)

        async def _with_timeout(awaitable, timeout, default):
            if awaitable is None:
                return default
            try:
                return await asyncio.wait_for(awaitable, timeout=timeout)
            except (asyncio.TimeoutError, Exception):
                return default

        (age_days, created_str), dns_ok = await asyncio.gather(
            _with_timeout(whois_fut, whois_timeout, (-1, "Unknown")),
            _with_timeout(dns_fut, dns_timeout, False),
        )
        features["domain_age_days"] = age_days
        meta["domain_created"] = created_str
        features["dns_resolves"] = int(dns_ok)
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
