# LinkGuard - AI-Powered Phishing URL Detector

LinkGuard is a defensive URL phishing detector with a **Streamlit dashboard**, a **FastAPI backend**, a trained **scikit-learn Random Forest** model, explainable risk scoring, optional threat intelligence, and SQLite/MySQL scan history.

> Submitted URLs are never fetched, opened, or executed. The detector analyzes URL structure only. Optional reputation providers are contacted only when explicitly configured.

## Project status

This is a fresh implementation in `D:\project`. No existing PUPDfSL project was found in the workspace, so the application was rebuilt from scratch and this README documents the new project.

## What it does

- Classifies a URL as `legitimate`, `suspicious`, or `phishing`.
- Produces a 0-100 risk score with four levels: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- Explains every finding with human-readable reasons and recommendations.
- Trains on the **PhiUSIIL Phishing URL Dataset** from UCI.
- Optionally checks Google Safe Browsing and/or URLhaus.
- Stores scan history with redacted URLs only.
- Supports SQLite by default and MySQL through SQLAlchemy.
- Works without an API key in local development; supports optional `X-API-Key` auth.
- Allows the Streamlit UI to use an in-process fallback when the API is offline (development only).

## Architecture

```text
Streamlit UI
    |
    | HTTP (optional X-API-Key)
    v
FastAPI backend
    |
    +--> URL validation and normalization
    +--> Lexical feature extraction
    +--> Random Forest probability
    +--> Heuristic risk rules
    +--> Optional threat intelligence
    +--> Hybrid risk score and explanations
    |
    +--> SQLite / MySQL scan history
```

The same analysis service is used by the API and the Streamlit local fallback, so behavior stays consistent.

## Quickstart (Windows PowerShell)

```powershell
cd D:\project
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
copy .env.example .env
```

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\.venv\Scripts\Activate.ps1
```

Prepare data, train, evaluate, and initialize the database:

```powershell
python scripts\prepare_dataset.py --max-per-class 60000
python scripts\train_model.py --trees 300 --max-features 25000 --split group
python scripts\evaluate_model.py
python scripts\init_db.py
```

Run the API and UI in two terminals:

```powershell
python -m uvicorn app.api.main:create_app --factory --reload --port 8000
```

```powershell
streamlit run app\ui\streamlit_app.py
```

- API docs: <http://127.0.0.1:8000/docs>
- Dashboard: <http://localhost:8501>

The model artifact is generated at `models/linkguard_url_rf.joblib`; metrics are written to `models/metrics.json`, and full evaluation results to `models/evaluation.json`.

## Dataset and honest evaluation

Source: **PhiUSIIL Phishing URL Dataset**, UCI Machine Learning Repository, dataset ID 967.

- Original CSV: 235,795 rows, 235,370 unique URLs.
- Original labels: `1 = legitimate`, `0 = phishing`; training converts to `1 = phishing`, `0 = legitimate`.
- Prepared dataset: 120,000 rows (60,000 per class after cleaning, deduplication, conflict removal, and balancing).
- Domain grouping uses the bundled Public Suffix List snapshot (`2026-11-06_09-01-47_UTC`, commit `94ec5df7273926560d91e77c002000ba1a53fec4`). Rebuilding with PSL changed 18,388 domain values and reduced label-conflicting domains from 154 (1,907 rows) to 33 (268 rows).
- Split in the original artifact: 99,471 train / 20,529 test, **domain-disjoint** (`GroupShuffleSplit`), seed 42. The artifact predates the PSL regrouping; retrain before comparing metrics on the rebuilt dataset.
- Model: Random Forest, 300 trees, character TF-IDF `(2,5)` up to 25,000 features plus 37 numeric URL features.
- The TF-IDF text strips the URL scheme and leading `www` prefix, and `has_https` is excluded from the model. This avoids a dataset shortcut where all legitimate examples are HTTPS. HTTPS presence is still extracted and shown in the heuristic explanations.
- Plain HTTP adds a meaningful heuristic penalty, but HTTP alone cannot force a phishing classification.

### Actual measured results

These numbers come from the included training and evaluation scripts; they are not hand-written estimates.

**Model only (domain-disjoint holdout):**

| Metric | Value |
|---|---:|
| Accuracy | 0.8661 |
| Precision (phishing) | 0.9538 |
| Recall (phishing) | 0.7165 |
| F1 (phishing) | 0.8183 |
| ROC AUC | 0.9452 |

**Full hybrid pipeline, `phishing` classification:**

| Metric | Value |
|---|---:|
| Accuracy | 0.8748 |
| Precision | 0.9839 |
| Recall | 0.7141 |
| F1 | 0.8276 |

**Full hybrid pipeline, `suspicious` or `phishing`:**

| Metric | Value |
|---|---:|
| Accuracy | 0.9236 |
| Precision | 0.8698 |
| Recall | 0.9624 |
| F1 | 0.9137 |

Important caveat: the PhiUSIIL dataset has a strong scheme/`www` collection bias. In the full dataset, every legitimate URL is HTTPS, while 51.65% of phishing URLs are HTTP. A model that uses HTTPS presence as a feature can report inflated accuracy near 99%. LinkGuard deliberately removes that shortcut and reports the harder, more defensible evaluation. These results are **not** a guarantee of real-world accuracy.

The end-to-end `suspicious or worse` view is the useful safety metric: it catches 96.2% of phishing URLs while flagging many legitimate URLs as requiring caution. The stricter `phishing` view is intentionally conservative.

## Risk model

- Model contribution: `phishing_probability * 75`.
- Heuristic contribution: capped at `25`.
- Heuristic-only score: capped at `49`, so heuristics alone cannot produce `phishing`.
- Confirmed malicious threat-intelligence match: score is raised to at least `92`.
- Plain HTTP: `+12` heuristic points (not proof by itself).
- Risk levels: `LOW 0-24`, `MEDIUM 25-49`, `HIGH 50-74`, `CRITICAL 75-100`.
- Classification: `phishing` at score `>=50` or a malicious threat-intel match; `suspicious` at score `>=25`; otherwise `legitimate`.

## API reference

### `GET /health`

No authentication by default. Returns database, model, and threat-intelligence availability.

### `POST /analyze`

Requires `X-API-Key` only when `LINKGUARD_API_KEY` is set.

```powershell
$body = @{ url = "https://example.com/login" } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/analyze `
  -Method Post -Body $body -ContentType "application/json"
```

With an API key:

```powershell
$headers = @{ "X-API-Key" = "your-key" }
Invoke-RestMethod -Uri http://127.0.0.1:8000/analyze `
  -Method Post -Body $body -ContentType "application/json" -Headers $headers
```

Request body:

```json
{
  "url": "https://example.com/login",
  "use_threat_intel": true
}
```

### `GET /history`

Query parameters: `limit` (1-200), `offset`, `classification`, `search`.

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/history?limit=20&classification=phishing"
```

### `GET /stats`

Returns scan totals, classification/risk distributions, recent scans, model metrics, and database backend.

## Configuration

Copy `.env.example` to `.env`. Never commit `.env`.

| Variable | Default | Purpose |
|---|---|---|
| `LINKGUARD_ENV` | `development` | `production` enables stricter defaults. |
| `LINKGUARD_DATABASE_URL` | `sqlite:///data/linkguard.db` | SQLAlchemy database URL. |
| `LINKGUARD_DATABASE_ECHO` | `false` | Log SQL statements. |
| `LINKGUARD_MODEL_PATH` | `models/linkguard_url_rf.joblib` | Model artifact path. |
| `LINKGUARD_METRICS_PATH` | `models/metrics.json` | Metrics fallback path. |
| `LINKGUARD_MODEL_THRESHOLD` | `0.5` | Model prediction threshold for the explanation label. |
| `LINKGUARD_API_KEY` | empty | Optional API key for `/analyze`, `/history`, `/stats`. |
| `LINKGUARD_CORS_ORIGINS` | localhost Streamlit origins in development | Comma-separated CORS allowlist. |
| `LINKGUARD_API_URL` | `http://127.0.0.1:8000` | API URL used by Streamlit. |
| `LINKGUARD_THREAT_INTEL_ENABLED` | `true` | Master switch for optional providers. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | empty | Enables Google Safe Browsing when set. |
| `LINKGUARD_ENABLE_URLHAUS` | `false` | Enables URLhaus when `true`. |
| `LINKGUARD_TI_SEND_QUERY` | `false` | Send query strings to providers; default strips them. |
| `LINKGUARD_TI_TIMEOUT_SECONDS` | `8` | Reputation lookup timeout. |
| `LINKGUARD_MAX_URL_LENGTH` | `2048` | Maximum accepted URL length. |
| `LINKGUARD_LOG_LEVEL` | `INFO` | Logging level. |
| `LINKGUARD_LOG_FILE` | `logs/linkguard.log` | Log file path. |
| `LINKGUARD_UI_ALLOW_LOCAL_FALLBACK` | `true` in development | Allow in-process Streamlit analysis when the API is offline. |

Production checklist:

```dotenv
LINKGUARD_ENV=production
LINKGUARD_API_KEY=replace-with-a-long-random-secret
LINKGUARD_CORS_ORIGINS=https://your-dashboard.example
LINKGUARD_UI_ALLOW_LOCAL_FALLBACK=false
```

## MySQL setup

```sql
CREATE DATABASE linkguard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'linkguard'@'localhost' IDENTIFIED BY 'change-me';
GRANT ALL PRIVILEGES ON linkguard.* TO 'linkguard'@'localhost';
FLUSH PRIVILEGES;
```

```dotenv
LINKGUARD_DATABASE_URL=mysql+pymysql://linkguard:change-me@127.0.0.1:3306/linkguard?charset=utf8mb4
```

Then initialize tables:

```powershell
python scripts\init_db.py
```

SQLite is the tested default. MySQL support is implemented through SQLAlchemy and PyMySQL; validate it against your own MySQL server before production use.

## Threat intelligence and privacy

- No provider is configured by default. Without a key or explicit URLhaus opt-in, LinkGuard reports `not_configured` and does not claim a lookup happened.
- Google Safe Browsing requires `GOOGLE_SAFE_BROWSING_API_KEY`.
- URLhaus requires `LINKGUARD_ENABLE_URLHAUS=true`.
- By default, query strings are removed before sending a URL to a provider. Set `LINKGUARD_TI_SEND_QUERY=true` only if you accept that data-sharing tradeoff.
- A clean reputation lookup does **not** prove a URL is safe.
- Errors and rate limits are reported honestly; LinkGuard never invents a clean or malicious result.

## Security model

- No submitted URL is fetched, opened, executed, or followed.
- No DNS or redirect inspection is performed by the analyzer.
- SSRF/private-IP helpers exist for validation and future safe-fetch work; the current product intentionally does not fetch URLs.
- Stored URLs have credentials and fragments removed. Query values are replaced with `***`; sensitive query keys are dropped.
- API keys are compared in constant time.
- CORS uses an explicit allowlist; production defaults to no origins unless configured.
- There is no built-in rate limiter. Put the API behind a reverse proxy or gateway with rate limits and TLS in production.
- Only load model artifacts that you trained yourself. Joblib/pickle artifacts must be treated as trusted code.

## Testing

```powershell
python -m pytest
```

The test suite covers URL validation, feature extraction, risk boundaries, threat-intelligence aggregation, database persistence/redaction, API auth and endpoints, the training pipeline, and the real model artifact.

## Project structure

```text
app/
  api/          FastAPI app factory, schemas, endpoints
  core/         validation, features, risk rules, threat intel, detector
  db/           SQLAlchemy models and repository
  ml/           training, model loading, sklearn transformers, dataset prep
  ui/           Streamlit dashboard, API client, components
  config.py     environment-driven settings
  services.py   shared analysis/history/stats service
scripts/
  prepare_dataset.py
  train_model.py
  evaluate_model.py
  init_db.py
tests/
data/
  raw/          downloaded dataset (ignored by git)
  processed/    prepared CSV (ignored by git)
models/         generated model and metrics (ignored by git)
logs/           runtime logs (ignored by git)
```

## Limitations

- URL-only analysis cannot inspect page content, screenshots, JavaScript, or live redirects.
- Attackers can craft URLs that evade lexical models.
- The PhiUSIIL dataset is not a complete picture of the modern web; retrain on fresher, representative data before relying on it.
- `suspicious` means "needs caution", not "confirmed phishing".
- Threat-intelligence providers were not live-tested without real API keys.
- MySQL support should be validated against your server and driver versions.
- The model artifact is generated locally and is not committed.

## Troubleshooting

**Model unavailable**

Run:

```powershell
python scripts\train_model.py
```

Check that `models/linkguard_url_rf.joblib` exists and `LINKGUARD_MODEL_PATH` is correct.

**Dashboard says API is offline**

Start the API first:

```powershell
python -m uvicorn app.api.main:create_app --factory --reload --port 8000
```

In development, the UI can fall back to in-process analysis. In production, set `LINKGUARD_UI_ALLOW_LOCAL_FALLBACK=false` and fix the API connection.

**MySQL connection fails**

Confirm the database exists, the user has privileges, PyMySQL is installed, and the URL uses `mysql+pymysql://`.

**Port already in use**

Use another port:

```powershell
python -m uvicorn app.api.main:create_app --factory --port 8001
streamlit run app\ui\streamlit_app.py --server.port 8502
```

Then set `LINKGUARD_API_URL=http://127.0.0.1:8001` for the UI.

## Attribution

- Dataset: PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository, ID 967: <https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset>
- Built with FastAPI, Streamlit, scikit-learn, pandas, SQLAlchemy, and Plotly.

Add a project license before redistributing the code or trained artifacts.
