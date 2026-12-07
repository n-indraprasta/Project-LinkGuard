# LinkGuard: Phishing URL Detection with Machine Learning

LinkGuard estimates how likely a URL is to be phishing **before you open it**. It combines a Random Forest model, transparent rule-based checks and (optionally) external threat intelligence, and explains every verdict in plain language.

It has three parts:

- a **FastAPI backend** that holds all detection logic,
- a **Chrome extension** (Manifest V3) that checks the current page or any link you right-click,
- a **Streamlit dashboard** for manual scans, scan history and statistics.

> Submitted URLs are never fetched, opened or executed. LinkGuard analyses the URL text only. Reputation providers are contacted only when you configure them.

LinkGuard is decision support, not a guarantee. Read [Limitations](#limitations) before relying on it.

## Features

- Three-way verdict: `legitimate`, `suspicious` or `phishing`, with a risk level from `LOW` to `CRITICAL`.
- Human-readable reasons and recommended actions for every result.
- Chrome extension: popup scan of the active tab, a box to paste and check any link without opening it, colored badge (OK / WARN / BAD), right-click "Scan link with LinkGuard" on a link or on any highlighted link text, optional automatic scanning (off by default).
- Scan history with redacted URLs, in SQLite (default) or MySQL.
- Optional Google Safe Browsing lookup. Optional API key and per-IP rate limiting.

## How it works

1. **Validation.** The backend checks the URL format and length and rejects unsafe input.
2. **Features.** 37 numeric features (URL length, digit ratio, subdomains, entropy, suspicious TLD, path depth, ...) plus TF-IDF character n-grams (up to 25,000 terms).
3. **Model.** A Random Forest returns a phishing probability.
4. **Rules.** Heuristics (IP host, suspicious keywords, unusual length, plain HTTP, ...) add up to 25 points. Rules alone can never reach the phishing threshold.
5. **Threat intelligence (optional).** A confirmed listing raises the score to at least 92.
6. **Risk score.** 0 to 100, built from the model (weight 75) and the rules (up to 25). A score of 50 or more is labelled `phishing`; a band below it is labelled `suspicious`. The score is a weighted score, **not** a calibrated probability.
7. **Storage.** User-initiated scans are saved to history in redacted form. Automatic scans from the extension are never saved.

```text
Chrome extension / Streamlit dashboard
              |  HTTP (optional X-API-Key)
              v
        FastAPI backend
   validation -> features -> Random Forest -> rules -> (threat intel) -> risk score
              |
              v
        SQLite / MySQL (redacted history)
```

## Repository layout

```text
app/            backend, detection logic, ML code, dashboard
extension/      Chrome extension (load this folder in Chrome)
scripts/        dataset preparation, training, evaluation, database setup
tests/          automated tests
models/         model files (not in git, see Quick start)
data/           datasets and the local database (not in git)
```

## Quick start

Requirements: Python 3.13 and Git. Training the model also needs an internet connection and several GB of free memory.

### 1. Get the code and install

macOS / Linux:

```bash
git clone https://github.com/n-indraprasta/project-linkguard.git
cd linkguard
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

Windows (PowerShell):

```powershell
git clone https://github.com/n-indraprasta/project-linkguard.git
cd linkguard
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
copy .env.example .env
```

### 2. Get a model (choose one)

**Option A: download a trained model (fast).** Download `linkguard_url_rf.joblib` and `metrics.json` from the [latest release](https://github.com/n-indraprasta/project-linkguard/releases) and put them in the `models/` folder. Use the pinned package versions from `requirements.txt`; a model file only loads reliably with the same scikit-learn version it was trained with.

**Option B: train it yourself (slow).**

```bash
python scripts/prepare_dataset.py --max-per-class 60000
python scripts/train_model.py --trees 150 --max-features 25000 --split group
python scripts/evaluate_model.py
```

The first command downloads the PhiUSIIL dataset from UCI. Do not interrupt it: a half-downloaded `data/raw/phiusiil.zip` makes the next run fail with "File is not a zip file". If that happens, delete the file and run it again. The released model was trained with `--trees 150`. More trees (for example 300) give a larger file (about 229 MB) and can change the metrics slightly.

### 3. Create the database and start the backend

```bash
python scripts/init_db.py
python -m uvicorn app.api.main:create_app --factory --port 8000
```

Open <http://127.0.0.1:8000/health>. `model.available` must be `true`. Interactive API docs are at <http://127.0.0.1:8000/docs>.

### 4. Install the Chrome extension

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder (the one that contains `manifest.json`).
3. Open the extension's **Options**, enter `http://127.0.0.1:8000`, click **Test connection**, then **Save settings**.
4. Click the LinkGuard icon on any page, paste a link from a chat or email into the box at the top of the popup and press **Check**, or right-click a link and choose **Scan link with LinkGuard**. You can also highlight a link in a chat or email (it does not have to be clickable), right-click it and choose **Scan selected link with LinkGuard**. Links are checked as text and are never opened.

Automatic scanning of every page is off by default. When you turn it on, the address of each page you open is sent to your backend (never saved to history, cached for 10 minutes).

### 5. Dashboard (optional)

Keep the backend running, then in a second terminal from the project folder:

```bash
PYTHONPATH=. streamlit run app/ui/streamlit_app.py
```

Windows (PowerShell):

```powershell
$env:PYTHONPATH="."; streamlit run app\ui\streamlit_app.py
```

Open <http://localhost:8501>. The `PYTHONPATH` setting is needed so the dashboard can import the `app` package.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service and model status |
| POST | `/analyze` | Analyse one URL |
| GET | `/history` | Saved scans |
| GET | `/stats` | Aggregate statistics |

```bash
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/login", "use_threat_intel": false, "save_history": false}'
```

The response contains `classification`, `risk_score`, `risk_level`, `reasons` and `recommendations`. If an API key is configured, send it in the `X-API-Key` header.

## Configuration

Settings are read from environment variables or a local `.env` file (see `.env.example`).

| Variable | Meaning |
|---|---|
| `LINKGUARD_API_KEY` | If set, `/analyze`, `/history` and `/stats` require this key |
| `LINKGUARD_RATE_LIMIT_PER_MINUTE` | Requests per client IP per minute (default 60, `0` disables) |
| `LINKGUARD_MODEL_PATH`, `LINKGUARD_METRICS_PATH` | Where the model and its metrics are loaded from |
| `LINKGUARD_MODEL_THRESHOLD` | Model probability threshold (default 0.5) |
| `LINKGUARD_DATABASE_URL` | SQLite (default) or MySQL connection string |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Enables Google Safe Browsing lookups |
| `LINKGUARD_ENABLE_URLHAUS` | Enables URLhaus lookups (see note below) |
| `LINKGUARD_TI_SEND_QUERY` | Send the URL query string to reputation providers (default `false`) |
| `LINKGUARD_CORS_ORIGINS` | Allowed browser origins for the API |

URLhaus now requires a free abuse.ch Auth-Key for its API, and this project has no setting for that key yet. Use Google Safe Browsing for threat intelligence for now.

## Evaluation

Model `rf-url-20261206T140054Z` (150 trees), trained on 96,839 URLs and tested on 23,161 URLs from the PhiUSIIL dataset. The split keeps domains separate (no domain appears in both sets) and has no duplicate URLs between train and test.

| Setup | Precision | Recall | Notes |
|---|---|---|---|
| Random Forest alone | 96.67% | 80.04% | accuracy 89.15%, F1 87.57%, ROC AUC 95.87% |
| Full pipeline, only `phishing` counts | 98.72% | 79.90% | 115 of 12,099 legitimate URLs flagged |
| Full pipeline, `suspicious` or worse counts | 89.28% | 97.08% | 1,289 of 12,099 legitimate URLs flagged (about 10.7%) |

The two pipeline rows show the trade-off: the strict `phishing` label is rarely wrong but misses about one in five phishing URLs, while including the `suspicious` band catches almost all of them at the cost of more false warnings. Full metrics are written to `models/metrics.json` and `models/evaluation.json`.

These numbers describe this dataset only. In particular, every `http://` URL in the dataset is phishing and every legitimate URL is `https://`, so per-scheme results are unreliable.

## Tests

```bash
python -m pytest -q
```

At the time of writing: 193 passed, 10 failed, 1 skipped. The failures are all in the dataset tooling tests (`test_url_list_importer.py` and `test_supplementation.py`). Two of them need the optional file produced by `python scripts/balance_dataset.py`; the others are out of sync with recent code changes. Tests for the API, URL validation, features, risk scoring, database and threat intelligence pass.

## Privacy and security

- URLs are analysed as text and never opened by the backend.
- History stores a redacted version of each URL. History and statistics are shared by everyone who uses the same backend; there are no per-user accounts.
- With threat intelligence on, the scheme, host and path (not the query string, by default) are sent to the provider.
- An API key stored in a browser extension can be read by anyone with access to that browser, so it is not a real secret. Rate limiting is kept in process memory and suits a single instance.
- Run your own backend. Do not point the extension at a server you do not trust, because it receives the addresses you scan.

## Limitations

- Only the URL text is analysed: no DNS, TLS certificate, domain age, redirect or page-content checks, so a phishing page with a clean-looking URL can pass.
- The model can misjudge well-known sites that use long, random-looking URLs (for example document links on large platforms).
- The training data is biased toward `http://` phishing, and modern phishing mostly uses `https://`.
- LinkGuard only warns. It does not block navigation.
- The released model file is about 109 MB (150 trees); a 300-tree model is about 229 MB. Either may be too large for small free hosting plans.

## Credits and licenses

- Code: [MIT License](LICENSE).
- Dataset: *PhiUSIIL Phishing URL Dataset* by Arvind Prasad and Shalini Chandra (2024), UCI Machine Learning Repository, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Prasad, A. & Chandra, S. (2024), *Computers & Security*, doi:10.1016/j.cose.2023.103545.
- `app/core/data/public_suffix_list.dat` is the [Public Suffix List](https://publicsuffix.org/), licensed under the Mozilla Public License 2.0.

## Authors

Ida Bagus Jendra Pramadana, M Fattah Fadli Roman P, Muhammad Nabil Indraprasta.
