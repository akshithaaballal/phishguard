# 🛡️ PhishGuard | AI-Powered Phishing Detection

An explainable phishing URL detection system combining an **XGBoost** classifier (trained on 11,429 real labelled URLs), **SHAP** feature attribution, and a rule-based risk scorer exposed through a **FastAPI** backend and single-page frontend (`PHISHGAURD.html`).

<p align="center">
  <strong>48-Hour Online Hackathon Project — Hardened &amp; Production-Refined</strong><br>
  Sai Vidya Institute of Technology · Information Science &amp; Engineering
</p>

<p align="center">
  <a href="https://phishgaurd-pi.vercel.app">
    <img src="https://img.shields.io/badge/Live%20Demo-Visit%20Site-00C7B7?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Demo">
  </a>
  <a href="https://phishguardd.onrender.com/docs">
    <img src="https://img.shields.io/badge/API-Swagger%20Docs-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="API Documentation">
  </a>
  <a href="https://phishguardd.onrender.com/api/v1/health">
    <img src="https://img.shields.io/badge/Backend-Health%20Check-blue?style=for-the-badge" alt="Backend Health Check">
  </a>
</p>

---

## 🎯 Overview

PhishGuard evaluates URLs without fetching or rendering the target webpage. It extracts **19 static lexical features** for the XGBoost model and combines them with **2 live network signals** (async WHOIS domain age and DNS resolution) and rule-based heuristics (Public Suffix List domain parsing via `tldextract`, official brand allowlists, IDN punycode/homograph detection, and IP/leet-speak checks).

---

## 🔄 System Workflow

```mermaid
flowchart TD
    A[User submits URL in PHISHGAURD.html] --> B[POST /api/v1/analyze]
    B --> C[URL Validation + Rate Limit]
    C --> D[Lexical Feature Extraction via tldextract]
    C --> E[Async WHOIS & DNS Lookups with Timeouts]
    D --> F[XGBoost Classifier + SHAP]
    D --> G[Rule-Based Scorer]
    E --> G
    F --> H[Unified Risk Score, Verdict & Confidence]
    G --> H
    H --> I[Safe DOM Rendering]
```

---

## 🧠 Machine Learning Model & Evaluation

The classifier is trained in `app/train_model.py` using the exact same `extract_features(..., include_network=False)` pipeline used at inference time.

| Property | Details |
|---|---|
| Algorithm | XGBoost (`XGBClassifier`, 400 trees, max_depth=6, lr=0.05) |
| Dataset | [Web Page Phishing Detection Dataset](https://data.mendeley.com/datasets/c2gw7fy2j4/3) (Hannousse & Yahiouche, 2021) — `data/phishing_urls.csv` |
| Samples | 11,429 unique URLs (5,715 legitimate / 5,714 phishing across 6,634 registered domains) |
| Split & Scaling | 80/20 `GroupShuffleSplit` by registered domain (`StandardScaler` fit on train split only) |
| Model Features | 19 static lexical features (no WHOIS/DNS leakage, no duplicate columns) |
| Explainability | Top-8 SHAP `TreeExplainer` feature attributions |

### Held-out Real-URL Metrics (Domain-Grouped 2,120-URL Test Split)

| Pipeline | Accuracy | Precision | Recall | F1 | AUC-ROC |
|---|---:|---:|---:|---:|---:|
| Baseline synthetic model (`main`) | 0.5663 | 0.5887 | 0.2415 | 0.3425 | 0.6750 (ML) |
| Retrained XGBoost only | 0.8476 | 0.8188 | 0.8373 | 0.8279 | 0.9268 |
| Combined XGBoost + Rule Scorer | 0.8613 | 0.8875 | 0.7823 | 0.8316 | 0.9283 |

5-fold domain-grouped cross-validation (`StratifiedGroupKFold`): **AUC-ROC = 0.9239 ± 0.0210**.

---

## 📊 Risk Scoring

The rule-based scorer (`app/scorer.py`) produces a 0–100 breakdown across four categories:

| Category | Max Score | Signals Checked |
|---|---:|---|
| URL Structure | 40 | HTTPS absence, URL length, IPv4/IPv6 host, hyphens, `@`, `//` in path, `%xx` encoding, subdomains, non-standard ports |
| Domain Intel | 35 | High-abuse TLD, brand impersonation vs official domains, IDN punycode/homographs, WHOIS domain age |
| Keyword & Entropy | 15 | Credential-themed keywords (excluding a brand's own name on its official domain), canonical URL Shannon entropy |
| Network Signals | 10 | Non-blocking DNS resolution status, HTTPS status flag |

### Score Combination

- When `rule_score >= 25`: `combined_prob = 0.65 * ml_prob + 0.35 * max(ml_prob, rule_score / 100)`
- Otherwise: `combined_prob = 0.85 * ml_prob + 0.15 * (rule_score / 100)` (with a `-0.18` adjustment when live WHOIS + DNS confirm an HTTPS domain ≥ 365 days old with zero red flags and `rule_score <= 10`)
- Deterministic safety-net floors apply for explicit high-risk indicators (brand impersonation, IP-literal host, `@` redirect trick, or `>= 3` red flags).
- `risk_score = round(combined_prob * 100)`, `verdict = "PHISHING"` iff `risk_score >= 50`, and `confidence = combined_prob` (phishing) or `1 - combined_prob` (legitimate), guaranteeing verdict, confidence, and risk score never contradict each other.

---

## 📁 Project Structure

```text
phishguard/
├── PHISHGAURD.html           # Single-page frontend (safe DOM construction, no innerHTML XSS)
├── Procfile
├── render.yaml
├── vercel.json
├── requirements.txt          # Pinned runtime dependencies
├── requirements-dev.txt      # Pinned test/dev dependencies
├── build.sh
├── setup.sh
├── data/
│   └── phishing_urls.csv     # 11,430 labelled real phishing & legitimate URLs
├── app/
│   ├── __init__.py
│   ├── main.py               # FastAPI server, async endpoint, CORS, rate limit, URL validation
│   ├── features.py           # tldextract domain parser, IDN/IP/brand/keyword extractors, async WHOIS/DNS
│   ├── scorer.py             # 0–100 category risk breakdown & flags
│   ├── train_model.py        # Domain-grouped XGBoost training & evaluation
│   └── model/
│       ├── phishguard_model.joblib
│       ├── scaler.joblib
│       └── meta.json
├── tests/
│   ├── test_features.py
│   └── test_api.py
└── screenshots/
    ├── homepage.png
    ├── phishing-result.png
    └── safe-result.png
```

---

## 🚀 Getting Started

### 1. Install dependencies

```bash
pip install -r requirements.txt
# Optional for tests:
pip install -r requirements-dev.txt
```

### 2. Train the model (optional — pre-trained artifacts are included)

```bash
python -m app.train_model
```

### 3. Start the backend

```bash
uvicorn app.main:app --reload --port 8000
```

### 4. Run tests

```bash
pytest -v
```

### 5. Open the frontend

Serve `PHISHGAURD.html` locally (e.g., `python -m http.server 5500` and open `http://localhost:5500/PHISHGAURD.html`). When served from `localhost` or `127.0.0.1`, the frontend automatically points to `http://localhost:8000/api/v1`.

---

## 🔌 API Reference

### `POST /api/v1/analyze`

- Enforces a **2,048-character URL limit**, valid `http`/`https` URL structure, and an in-memory per-IP sliding-window rate limit (default 30 requests / 60s via `PHISHGUARD_RATE_LIMIT_MAX` and `PHISHGUARD_RATE_LIMIT_WINDOW`).
- CORS is restricted to the deployed Vercel frontend and local development origins (overridable via `PHISHGUARD_ALLOWED_ORIGINS`).

**Request**

```json
{
  "url": "https://example.com"
}
```

**Response**

```json
{
  "scan_id": "a1b2c3d4",
  "url": "https://example.com",
  "verdict": "LEGITIMATE",
  "confidence": 0.9412,
  "risk_score": 6,
  "engine": "xgboost",
  "features": {},
  "feature_details": {},
  "breakdown": {
    "url_score": 0,
    "domain_score": 0,
    "content_score": 0,
    "behavioral_score": 0
  },
  "flags": [],
  "shap_values": {},
  "extraction_time_ms": 42,
  "scanned_at": "2026-12-23T09:30:00+00:00"
}
```

### `GET /api/v1/health`

Returns service health, model-loaded status, and active engine name.

---

## ⚠️ Known Limitations

- **Lexical scope:** PhishGuard analyzes the URL string, WHOIS domain age, and DNS resolution without fetching page HTML/DOM or external threat feeds (Google Safe Browsing / VirusTotal).
- **WHOIS availability:** Many ccTLDs and privacy-protected registrars redact or rate-limit WHOIS creation dates (`domain_age_days = -1`).
- **Compromised legitimate hosts:** Phishing pages hosted on legitimate platforms (e.g., `sites.google.com`, compromised blogs) look structurally benign at the URL level.
- **Rate limiter scope:** The built-in rate limiter is in-memory per worker process; multi-worker deployments should place rate limiting in a shared store or reverse proxy.
- **UI verification:** Browser-level rendering of `PHISHGAURD.html` was not executed in a live browser during automated backend tests.

---

## 👥 Team

Built during the 48-hour online hackathon at Sai Vidya Institute of Technology.

| Team member | Student ID |
|---|---|
| Akshithaa Ballal | 1VA23IS006 |
| Akarsh Sujay Kumar | 1VA23IS004 |
| Ananya R | 1VA23IS009 |
| Devraj M P | 1VA23IS022 |
