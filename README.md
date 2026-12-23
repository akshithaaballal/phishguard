# 🛡️ PhishGuard | AI-Powered Phishing Detection

An explainable phishing URL detection system combining an **XGBoost** classifier (trained on 11,429 real labelled URLs), **SHAP** feature attribution, and a rule-based risk scorer exposed through a **FastAPI** backend and single-page frontend (`PHISHGAURD.html`).

<p align="center">
  <strong>48-Hour Online Hackathon Project — Hardened &amp; Re-engineered</strong><br>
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

## 🚨 The Problem

The initial hackathon build suffered from severe false negatives — returning `LEGITIMATE` with **>99% confidence** on obvious phishing URLs whenever WHOIS/DNS reported an older resolving domain (`paypal.tk`, `paypa1.com`, `http://192.168.4.7/login`, `https://xn--pypal-4ve.com`). Root causes included:

1. **Synthetic, trivially separable training data** (`AUC 1.0`) with training-vs-inference feature mismatches (`url_entropy`, `num_slashes`), a duplicated `subdomain_count` column, and scaling before train/test splitting.
2. **Naive domain and brand parsing** (splitting `google.co.in` into `domain="co"`, flagging `pineapple.com` for containing `"apple"`, missing IDN punycode homoglyphs, and breaking on uppercase schemes like `HTTPS://`).
3. **Disconnected ML and rule scoring** (`verdict` came purely from `ml_prob >= 0.5` while `risk_score` blended ML and rules, allowing contradictions).
4. **Blocking I/O and security gaps** (synchronous WHOIS/DNS calls on the FastAPI event loop without timeouts, unescaped `innerHTML` in `PHISHGAURD.html`, wildcard CORS, and no URL length cap or rate limiting).

---

## 🏗️ Architecture

```mermaid
flowchart TD
    A[User submits URL in PHISHGAURD.html] --> B[POST /api/v1/analyze]
    B --> C[URL Length & Scheme Validation + Per-IP Rate Limit]
    C --> D[Lexical Feature Extraction via tldextract + IDNA]
    C --> E[Async WHOIS & DNS Lookups via run_in_executor + Timeouts]
    D --> F[XGBoost Classifier + SHAP TreeExplainer]
    D --> G[Rule-Based Scorer 0-100]
    E --> G
    F --> H[Unified Score Combination & Safety-Net Overrides]
    G --> H
    H --> I[Safe DOM Rendering without innerHTML Interpolation]
```

- **ML Pipeline (`app/train_model.py`):** Extracts **19 static lexical features** using the exact same `extract_features(..., include_network=False)` function used at runtime, splits 80/20 by registered domain (`GroupShuffleSplit`), and fits `StandardScaler` on training data only.
- **Detection Logic (`app/features.py`, `app/scorer.py`):** Uses offline Public Suffix List `tldextract`, `BRAND_OFFICIAL_DOMAINS` allowlists with token-boundary checks, `ipaddress` validation, and Unicode NFKD/confusable/leet normalization.
- **Backend & Frontend (`app/main.py`, `PHISHGAURD.html`):** Runs WHOIS/DNS concurrently off the event loop with timeouts, enforces a 2,048-character URL cap, per-IP sliding-window rate limiting, restricted CORS, and safe DOM rendering (`textContent` / `replaceChildren`).

---

## 📊 Results (Same 2,120 Held-Out Real URLs)

Evaluated on the exact same domain-grouped 20% held-out test split (**2,120 URLs across 1,327 unseen domains**: 1,192 legitimate, 928 phishing) from `data/phishing_urls.csv` (Web Page Phishing Detection Dataset, Hannousse & Yahiouche 2021):

| Pipeline | Precision | Recall | False Positive Rate | Accuracy | F1 | AUC-ROC |
|---|---:|---:|---:|---:|---:|---:|
| **Before (`main`)** ML-only *(mocked WHOIS=2005, DNS=True)* | 0.4889 | 0.1659 | 0.1351 | 0.5590 | 0.2478 | 0.6616 |
| **Before (`main`)** Combined *(mocked WHOIS=2005, DNS=True)* | 0.5613 | 0.2220 | 0.1351 | 0.5835 | 0.3181 | 0.7413 |
| **After** XGBoost-only *(19 static lexical features)* | 0.8188 | 0.8373 | 0.1443 | 0.8476 | 0.8279 | 0.9268 |
| **After** Combined *(offline WHOIS=-1, DNS=False)* | 0.8432 | 0.8168 | 0.1183 | 0.8533 | 0.8298 | 0.9277 |
| **After** Combined *(mocked WHOIS=2005, DNS=True)* | **0.8875** | **0.7823** | **0.0772** | **0.8613** | **0.8316** | **0.9283** |

- **5-fold `StratifiedGroupKFold` CV AUC-ROC:** `0.9239 ± 0.0210` (scaler fit strictly inside each fold).
- **Trade-off on old domains:** Applying the trust adjustment when live WHOIS + DNS confirm an HTTPS domain ≥ 365 days old with zero red flags cuts the false positive rate nearly in half (`14.43%` → `7.72%`) and boosts precision (`81.88%` → `88.75%`), at the cost of lower recall (`83.73%` → `78.23%`) on phishing URLs hosted on older/compromised domains.

### Targeted Regression Cases (WHOIS mocked to 2005, DNS mocked to resolve)

| URL | Before (`main`) | After (`fix/phishguard`) |
|---|---|---|
| `https://paypal.tk` | LEGITIMATE (99.76% conf, risk 6) | **PHISHING** (85.0% conf, risk 85) |
| `https://paypa1.com` | LEGITIMATE (99.38% conf, risk 8) | **PHISHING** (78.0% conf, risk 78) |
| `http://192.168.4.7/login` | LEGITIMATE (99.76% conf, risk 10) | **PHISHING** (98.5% conf, risk 98) |
| `https://xn--pypal-4ve.com` | LEGITIMATE (99.98% conf, risk 2) | **PHISHING** (98.8% conf, risk 99) |
| `https://google.co.in` | LEGITIMATE (99.38% conf, `domain="co"`) | **LEGITIMATE** (97.5% conf, risk 2, `domain="google"`) |
| `https://pineapple.com` | LEGITIMATE (99.38% conf, `brand_impersonation=1`) | **LEGITIMATE** (98.8% conf, risk 1, `brand_impersonation=0`) |
| `https://accounts.google.com` | LEGITIMATE (99.76% conf) | **LEGITIMATE** (69.3% conf, risk 31) |

---

## 📊 Risk Scoring Breakdown

The rule-based scorer (`app/scorer.py`) scores 0–100 across four categories:

| Category | Max Score | Signals Checked |
|---|---:|---|
| URL Structure | 40 | Missing HTTPS, length, IPv4/IPv6 host, hyphens, `@`, `//` in path, `%xx` encoding, subdomains, non-standard ports |
| Domain Intel | 35 | High-abuse TLD, brand impersonation vs official domains, IDN punycode/homographs, WHOIS domain age |
| Keyword & Entropy | 15 | Credential-themed keywords (excluding a brand's own name on its official domain), canonical URL entropy |
| Network Signals | 10 | Non-blocking DNS resolution status, HTTPS status flag |

`risk_score = round(combined_prob * 100)`, `verdict = "PHISHING"` iff `risk_score >= 50`, and `confidence = combined_prob` (phishing) or `1 - combined_prob` (legitimate).

---

## 🚀 How to Reproduce

### 1. Install pinned dependencies

```bash
pip install -r requirements.txt
# Include test dependencies:
pip install -r requirements-dev.txt
```

### 2. Retrain and print held-out metrics

```bash
python -m app.train_model
```

This reads `data/phishing_urls.csv`, runs the domain-grouped 80/20 split + 5-fold `StratifiedGroupKFold` CV, and writes `app/model/phishguard_model.joblib`, `app/model/scaler.joblib`, and `app/model/meta.json`.

### 3. Run the test suite (also automated via GitHub Actions in `.github/workflows/ci.yml`)

```bash
pytest -v
```

### 4. Start the backend and open the frontend

```bash
uvicorn app.main:app --reload --port 8000
# In another terminal, serve PHISHGAURD.html locally:
python -m http.server 5500
```

Open `http://localhost:5500/PHISHGAURD.html` (when served from `localhost` or `127.0.0.1`, the UI automatically targets `http://localhost:8000/api/v1`).

---

## 📁 Project Structure

```text
phishguard/
├── .github/workflows/ci.yml  # GitHub Actions CI running pytest
├── PHISHGAURD.html           # Single-page frontend (safe DOM construction)
├── requirements.txt          # Pinned runtime dependencies
├── requirements-dev.txt      # Pinned test dependencies
├── data/phishing_urls.csv    # 11,430 labelled real phishing & legitimate URLs
├── app/
│   ├── main.py               # FastAPI app, async endpoint, rate limit, URL cap, CORS
│   ├── features.py           # tldextract parser, IDN/IP/brand/keyword extractors, async WHOIS/DNS
│   ├── scorer.py             # 0–100 category risk breakdown & flags
│   ├── train_model.py        # Domain-grouped XGBoost training & evaluation
│   └── model/                # Saved model, scaler, and meta.json
├── tests/
│   ├── test_features.py
│   └── test_api.py
└── screenshots/
```

---

## ⚠️ Known Limitations

- **URL-only lexical + WHOIS/DNS scope:** PhishGuard does not fetch target page HTML/DOM or external threat feeds (Google Safe Browsing / VirusTotal), so phishing pages hosted on legitimate domains (e.g. `sites.google.com`, `drive.google.com`) or compromised blogs remain harder to detect (~78–84% recall on held-out URLs).
- **Dataset age & domain coverage:** `data/phishing_urls.csv` is from 2021 (~11.4k URLs), and `BRAND_OFFICIAL_DOMAINS` covers 13 high-target brands; brand-new phishing campaigns targeting unlisted brands rely on generic lexical/WHOIS signals.
- **WHOIS redaction & rate limits:** Many ccTLDs and privacy-protected registrars omit creation dates (`domain_age_days = -1`).
- **In-memory rate limiter:** The built-in sliding-window rate limiter is per worker process; multi-worker production deployments should enforce rate limiting at a reverse proxy or shared store.
- **UI verification:** Automated CI tests the FastAPI backend and feature extractor via `TestClient`; `PHISHGAURD.html` DOM escaping was verified by code inspection rather than a headless browser test.

---

## 👥 Team

Built during the 48-hour online hackathon at Sai Vidya Institute of Technology.

| Team member | Student ID |
|---|---|
| Akshithaa Ballal | 1VA23IS006 |
| Akarsh Sujay Kumar | 1VA23IS004 |
| Ananya R | 1VA23IS009 |
| Devraj M P | 1VA23IS022 |
