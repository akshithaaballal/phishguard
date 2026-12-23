"""
PhishGuard — FastAPI Backend
==============================
Endpoint: POST /api/v1/analyze
Response shape matches what PHISHGAURD.html renderResults() expects.

Start with:
    uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
"""

import asyncio
import json
import os
import pathlib
import threading
import time
import urllib.parse
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Optional

import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator

from app.features import (
    ML_FEATURE_COLUMNS,
    extract_features,
    extract_features_async,
    normalize_url_scheme,
)
from app.scorer import compute_risk_breakdown

_DEFAULT_EXTRACT_FEATURES = extract_features
MAX_URL_LENGTH = 2048

DEFAULT_ALLOWED_ORIGINS = [
    "https://phishgaurd-pi.vercel.app",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
]

def _get_allowed_origins() -> list[str]:
    env_val = os.getenv("PHISHGUARD_ALLOWED_ORIGINS", "").strip()
    if env_val:
        return [o.strip() for o in env_val.split(",") if o.strip()]
    return list(DEFAULT_ALLOWED_ORIGINS)

# ─── In-memory sliding-window rate limiter ────────────────────────────────────
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("PHISHGUARD_RATE_LIMIT_MAX", "30"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("PHISHGUARD_RATE_LIMIT_WINDOW", "60"))
_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limiter() -> None:
    """Clear rate-limiter buckets (used by tests)."""
    with _rate_lock:
        _rate_buckets.clear()


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def enforce_rate_limit(request: Request) -> None:
    """Limit requests per client IP within a sliding window."""
    if RATE_LIMIT_MAX_REQUESTS <= 0:
        return
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    client_ip = _get_client_ip(request)
    with _rate_lock:
        bucket = _rate_buckets[client_ip]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = max(1, int(bucket[0] + RATE_LIMIT_WINDOW_SECONDS - now) + 1)
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again shortly.",
                headers={"Retry-After": str(retry_after)},
            )
        bucket.append(now)

# ─── Load model & scaler ──────────────────────────────────────────────────────
MODEL_DIR = pathlib.Path(__file__).parent / "model"
MODEL_PATH = MODEL_DIR / "phishguard_model.joblib"
SCALER_PATH = MODEL_DIR / "scaler.joblib"
META_PATH = MODEL_DIR / "meta.json"

_model = None
_scaler = None
_explainer = None
_engine_name = "rule-based"
_model_feature_columns = list(ML_FEATURE_COLUMNS)

def _load_model():
    global _model, _scaler, _explainer, _engine_name, _model_feature_columns
    if MODEL_PATH.exists() and SCALER_PATH.exists():
        try:
            import joblib
            _model = joblib.load(MODEL_PATH)
            _scaler = joblib.load(SCALER_PATH)
            if META_PATH.exists():
                meta = json.loads(META_PATH.read_text())
                _engine_name = meta.get("engine", "ml-model")
                _model_feature_columns = meta.get("feature_columns", list(ML_FEATURE_COLUMNS))
            else:
                _engine_name = "ml-model"
            try:
                import shap
                _explainer = shap.TreeExplainer(_model)
            except Exception:
                _explainer = None
            print(f"✅ Loaded ML model ({_engine_name})")
        except Exception as e:
            print(f"⚠️  Could not load ML model: {e}. Falling back to rule-based scoring.")
    else:
        print("⚠️  No trained model found. Run: python3 -m app.train_model")
        print("     Falling back to rule-based scoring.")

_load_model()

# ─── FastAPI app ──────────────────────────────────────────────────────────────
app = FastAPI(
    title="PhishGuard API",
    description="AI-powered phishing URL detection — FastAPI + XGBoost + SHAP",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


# ─── Request / Response schemas ───────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    url: str
    include_content: Optional[bool] = True

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("url must not be empty")
        if len(v) > MAX_URL_LENGTH:
            raise ValueError(f"url exceeds maximum length of {MAX_URL_LENGTH} characters")
        normalized = normalize_url_scheme(v, default_scheme="https")
        parsed = urllib.parse.urlparse(normalized)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("url must be a valid http or https URL")
        return v


# ─── Main analysis endpoint ───────────────────────────────────────────────────
@app.post("/api/v1/analyze", dependencies=[Depends(enforce_rate_limit)])
async def analyze_url(req: AnalyzeRequest) -> dict[str, Any]:
    t0 = time.perf_counter()
    url = normalize_url_scheme(req.url, default_scheme="https")

    # 1. Feature extraction (off the event loop with timeouts)
    try:
        if extract_features is not _DEFAULT_EXTRACT_FEATURES:
            features, meta = await asyncio.to_thread(extract_features, url)
        else:
            features, meta = await extract_features_async(url)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Feature extraction failed: {e}")

    # 2. Rule-based risk breakdown
    breakdown_result = compute_risk_breakdown(features, meta)
    rule_score = breakdown_result["total"]          # 0–100

    # 3. ML model inference (if available)
    ml_prob = None
    shap_values: dict[str, float] = {}

    if _model is not None and _scaler is not None:
        try:
            feat_vec = np.array([[features[col] for col in _model_feature_columns]], dtype=float)
            feat_scaled = _scaler.transform(feat_vec)
            ml_prob = float(_model.predict_proba(feat_scaled)[0, 1])

            # SHAP explanations (reuse cached explainer)
            if _explainer is not None:
                try:
                    shap_raw = _explainer.shap_values(feat_scaled)
                    # For binary classifiers shap_values may be list[array] or array
                    if isinstance(shap_raw, list):
                        sv = shap_raw[1][0]  # class 1 (phishing)
                    else:
                        sv = shap_raw[0]
                    shap_values = {
                        _model_feature_columns[i]: round(float(sv[i]), 4)
                        for i in range(len(_model_feature_columns))
                    }
                    # Sort by absolute value, keep top 8
                    shap_values = dict(
                        sorted(shap_values.items(), key=lambda kv: abs(kv[1]), reverse=True)[:8]
                    )
                except Exception:
                    pass  # SHAP optional

        except Exception as e:
            print(f"ML inference error: {e}")

    # 4. Unified score combination so verdict, confidence, and risk_score never contradict
    rule_prob = rule_score / 100.0
    danger_flags = sum(
        1 for f in breakdown_result["flags"] if f.get("severity") == "red"
    )
    if ml_prob is not None:
        # Rule score is sparse (0..15 when no red flags fire); give it higher weight
        # when rule signals are elevated, and apply a modest trust adjustment when
        # live WHOIS+DNS confirm an established (>1yr) HTTPS domain with zero red flags.
        if rule_score >= 25:
            combined_prob = 0.65 * ml_prob + 0.35 * max(ml_prob, rule_prob)
        else:
            combined_prob = 0.85 * ml_prob + 0.15 * rule_prob
            if (
                danger_flags == 0
                and features.get("has_https")
                and features.get("dns_resolves")
                and features.get("domain_age_days", -1) >= 365
                and rule_score <= 10
            ):
                combined_prob = max(0.0, combined_prob - 0.18)
        engine = _engine_name
    else:
        combined_prob = rule_prob
        engine = "rule-based"

    high_risk_trigger = (
        bool(features.get("brand_impersonation"))
        or bool(features.get("has_ip_address"))
        or bool(features.get("has_at_symbol"))
        or danger_flags >= 3
    )
    if high_risk_trigger:
        floor_prob = 0.85 if (danger_flags >= 2 or (features.get("brand_impersonation") and features.get("tld_is_high_risk"))) else 0.78
        if ml_prob is not None and combined_prob < floor_prob:
            engine = f"{_engine_name}+override"
        combined_prob = max(combined_prob, floor_prob)

    combined_prob = max(0.0, min(1.0, combined_prob))
    risk_score = round(combined_prob * 100)
    verdict = "PHISHING" if risk_score >= 50 else "LEGITIMATE"
    confidence = combined_prob if verdict == "PHISHING" else (1.0 - combined_prob)
    confidence = max(0.5, min(1.0, confidence))

    elapsed_ms = round((time.perf_counter() - t0) * 1000)

    return {
        "scan_id": str(uuid.uuid4())[:8],
        "url": url,
        "verdict": verdict,
        "confidence": round(confidence, 4),
        "risk_score": risk_score,
        "engine": engine,
        "features": features,
        "feature_details": {
            "protocol": meta["protocol"],
            "hostname": meta["hostname"],
            "tld": meta["tld"],
            "domain": meta["domain"],
            "suspicious_keywords": meta["suspicious_keywords"],
            "domain_created": meta["domain_created"],
        },
        "breakdown": {
            "url_score": breakdown_result["url_score"],
            "domain_score": breakdown_result["domain_score"],
            "content_score": breakdown_result["content_score"],
            "behavioral_score": breakdown_result["behavioral_score"],
        },
        "flags": breakdown_result["flags"],
        "shap_values": shap_values,
        "extraction_time_ms": elapsed_ms,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/v1/health")
async def health():
    return {
        "status": "ok",
        "model_loaded": _model is not None,
        "engine": _engine_name,
    }


@app.get("/")
async def root():
    return {"message": "PhishGuard API is running. POST to /api/v1/analyze"}
