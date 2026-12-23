import time

import pytest
from fastapi.testclient import TestClient

import app.features as features_module
import app.main as main_module
from app.features import extract_features as real_extract_features


def _mocked_2005_extract(url: str):
    """Simulate a domain registered in 2005 that resolves via DNS."""
    feats, meta = real_extract_features(url, include_network=False)
    feats["dns_resolves"] = 1
    feats["domain_age_days"] = 7800
    meta["domain_created"] = "2005-01-01"
    return feats, meta


@pytest.fixture(autouse=True)
def _reset_limiter():
    main_module.reset_rate_limiter()
    yield
    main_module.reset_rate_limiter()


def test_health_endpoint():
    client = TestClient(main_module.app)
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["engine"] == "xgboost"


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal.tk",
        "https://paypa1.com",
        "http://192.168.4.7/login",
        "https://xn--pypal-4ve.com",
        "HTTPS://PAYPAL.TK",
    ],
)
def test_suspicious_urls_flagged_even_with_old_whois_and_dns(monkeypatch, url):
    monkeypatch.setattr(main_module, "extract_features", _mocked_2005_extract)
    client = TestClient(main_module.app)
    resp = client.post("/api/v1/analyze", json={"url": url})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "PHISHING", f"Expected PHISHING for {url}, got {body}"
    assert body["risk_score"] >= 50
    assert body["confidence"] >= 0.5
    # Verify verdict, confidence, and risk_score are mutually consistent
    assert round(body["confidence"] * 100) >= 50
    assert set(body.keys()) >= {
        "scan_id", "url", "verdict", "confidence", "risk_score",
        "engine", "features", "feature_details", "breakdown",
        "flags", "shap_values", "extraction_time_ms", "scanned_at",
    }


@pytest.mark.parametrize(
    "url",
    [
        "https://google.co.in",
        "https://pineapple.com",
        "https://accounts.google.com",
        "HTTPS://WWW.GOOGLE.COM",
    ],
)
def test_legitimate_urls_remain_legitimate(monkeypatch, url):
    monkeypatch.setattr(main_module, "extract_features", _mocked_2005_extract)
    client = TestClient(main_module.app)
    resp = client.post("/api/v1/analyze", json={"url": url})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "LEGITIMATE", f"Expected LEGITIMATE for {url}, got {body}"
    assert body["risk_score"] < 50
    assert body["confidence"] >= 0.5


def test_url_validation_empty_and_length_limit():
    client = TestClient(main_module.app)
    assert client.post("/api/v1/analyze", json={"url": "   "}).status_code == 422
    too_long = "https://example.com/" + ("a" * main_module.MAX_URL_LENGTH)
    assert client.post("/api/v1/analyze", json={"url": too_long}).status_code == 422


def test_cors_restricted_to_allowed_origins():
    client = TestClient(main_module.app)
    allowed = client.options(
        "/api/v1/analyze",
        headers={
            "Origin": "https://phishgaurd-pi.vercel.app",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://phishgaurd-pi.vercel.app"

    disallowed = client.options(
        "/api/v1/analyze",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in disallowed.headers


def test_rate_limiter_enforces_limit(monkeypatch):
    monkeypatch.setattr(main_module, "extract_features", _mocked_2005_extract)
    monkeypatch.setattr(main_module, "RATE_LIMIT_MAX_REQUESTS", 3)
    client = TestClient(main_module.app)
    for _ in range(3):
        assert client.post("/api/v1/analyze", json={"url": "https://google.co.in"}).status_code == 200
    blocked = client.post("/api/v1/analyze", json={"url": "https://google.co.in"})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_async_whois_dns_timeouts_do_not_hang_event_loop(monkeypatch):
    def slow_whois(_domain):
        time.sleep(0.6)
        return (1000, "2020-01-01")

    def slow_dns(_host):
        time.sleep(0.6)
        return True

    monkeypatch.setattr(features_module, "_lookup_whois_sync", slow_whois)
    monkeypatch.setattr(features_module, "_lookup_dns_sync", slow_dns)

    import asyncio

    async def _run_check():
        ticks = 0

        async def _ticker():
            nonlocal ticks
            for _ in range(4):
                await asyncio.sleep(0.01)
                ticks += 1

        t0 = time.perf_counter()
        (feats, meta), _ = await asyncio.gather(
            features_module.extract_features_async(
                "https://google.co.in", include_network=True, whois_timeout=0.05, dns_timeout=0.05
            ),
            _ticker(),
        )
        elapsed = time.perf_counter() - t0
        return feats, meta, elapsed, ticks

    feats, meta, elapsed, ticks = asyncio.run(_run_check())
    assert elapsed < 0.35
    assert ticks == 4
    assert feats["domain_age_days"] == -1
    assert meta["domain_created"] == "Unknown"
    assert feats["dns_resolves"] == 0
