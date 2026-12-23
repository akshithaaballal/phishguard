from app.features import ML_FEATURE_COLUMNS, extract_features, get_registered_domain


def test_ml_feature_columns_present_and_offline():
    features, meta = extract_features("https://www.google.com/search?q=test", include_network=False)
    for col in ML_FEATURE_COLUMNS:
        assert col in features
    assert "subdomain_count" not in features
    assert len(ML_FEATURE_COLUMNS) == 19
    assert features["has_https"] == 1
    assert features["has_ip_address"] == 0
    assert features["brand_impersonation"] == 0
    assert features["suspicious_keyword_count"] == 0
    assert features["domain_age_days"] == -1
    assert features["dns_resolves"] == 0
    assert meta["domain"] == "google"
    assert meta["tld"] == "com"


def test_tldextract_multi_part_tld_google_co_in():
    features, meta = extract_features("https://google.co.in", include_network=False)
    assert meta["domain"] == "google"
    assert meta["tld"] == "co.in"
    assert meta["registered_domain"] == "google.co.in"
    assert features["brand_impersonation"] == 0
    assert features["suspicious_keyword_count"] == 0
    assert get_registered_domain("https://google.co.in") == "google.co.in"


def test_official_domains_vs_brand_impersonation():
    # Official brand domains must not trigger brand_impersonation or count the brand name as suspicious
    for url in ["https://google.co.in", "https://accounts.google.com", "https://pineapple.com"]:
        features, meta = extract_features(url, include_network=False)
        assert features["brand_impersonation"] == 0, url
        assert "google" not in meta["suspicious_keywords"], url
        assert "apple" not in meta["suspicious_keywords"], url

    # accounts.google.com has 'account' as a general keyword, but never 'google'
    _, acc_meta = extract_features("https://accounts.google.com", include_network=False)
    assert acc_meta["suspicious_keywords"] == ["account"]

    # Spoofed TLDs, leet-speak, and IDN punycode must trigger brand_impersonation
    for phish_url in [
        "https://paypal.tk",
        "https://paypa1.com",
        "https://xn--pypal-4ve.com",
        "http://paypa1-secure.login-verify.tk/account",
    ]:
        features, _ = extract_features(phish_url, include_network=False)
        assert features["brand_impersonation"] == 1, phish_url


def test_uppercase_scheme_and_ip_address():
    upper_f, upper_meta = extract_features("HTTPS://GOOGLE.CO.IN", include_network=False)
    lower_f, lower_meta = extract_features("https://google.co.in", include_network=False)
    assert upper_meta["protocol"] == "https"
    assert upper_f["has_https"] == 1
    assert upper_f["url_entropy"] == lower_f["url_entropy"]
    assert upper_meta["registered_domain"] == lower_meta["registered_domain"]

    ip_f, ip_meta = extract_features("http://192.168.4.7/login", include_network=False)
    assert ip_f["has_ip_address"] == 1
    assert ip_f["num_subdomains"] == 0
    assert ip_f["num_hyphens"] == 0
    assert ip_f["tld_is_high_risk"] == 0
    assert ip_meta["tld"] == ""
    assert ip_meta["domain"] == "192.168.4.7"


def test_ip_port_at_double_slash_and_hex():
    features, _ = extract_features(
        "http://192.168.1.10:8080/login@evil.com//redirect%20path", include_network=False
    )
    assert features["has_ip_address"] == 1
    assert features["has_non_standard_port"] == 1
    assert features["has_at_symbol"] == 1
    assert features["has_double_slash"] == 1
    assert features["has_hex_encoding"] == 1
