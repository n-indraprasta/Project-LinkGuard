"""LinkGuard Streamlit dashboard.

Run with:
    streamlit run app/ui/streamlit_app.py
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app.core.constants import CLASSIFICATION_LABELS
from app.core.url_validator import URLValidationError, sanitize_text
from app.ui.api_client import APIError, APIClient, get_api_client
from app.ui.components import (
    CLASSIFICATION_COLORS,
    RISK_COLORS,
    inject_css,
    page_header,
    render_classification_badge,
    render_feature_table,
    render_footer,
    render_model_details,
    render_reasons,
    render_recommendations,
    render_risk_gauge,
    render_threat_intel_details,
    risk_color,
    section_title,
)

RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
PAGES = ["Scanner", "Scan History", "Threat Intelligence", "About"]


@st.cache_data(ttl=10, show_spinner=False)
def _health_snapshot() -> tuple[dict[str, Any] | None, str, str | None]:
    client = get_api_client()
    try:
        return client.health(), client.last_transport, None
    except Exception as exc:
        return None, client.last_transport, str(exc)


def _fmt_time(value: Any) -> str:
    try:
        text = str(value).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return sanitize_text(str(value), max_length=80)


def _fmt_percent(value: Any) -> str:
    try:
        return f"{float(value) * 100:.2f}%"
    except (TypeError, ValueError):
        return "n/a"


def _status_dot(ok: bool, label: str) -> None:
    css = "lg-status-ok" if ok else "lg-status-warn"
    color = "#22c55e" if ok else "#f59e0b"
    st.markdown(
        f'<div class="lg-status {css}"><span class="lg-dot" '
        f'style="background:{color}"></span>{sanitize_text(label)}</div>',
        unsafe_allow_html=True,
    )


def _render_sidebar(
    health: dict[str, Any] | None,
    transport: str,
    health_error: str | None,
) -> str:
    with st.sidebar:
        st.markdown(
            '<div class="lg-kicker">LINKGUARD</div>'
            '<h2 style="margin:0;font-size:1.45rem;">URL Threat Console</h2>'
            '<p style="color:#8b9bb4;font-size:0.82rem;line-height:1.5;margin-top:0.4rem;">'
            "AI-assisted phishing URL analysis</p>",
            unsafe_allow_html=True,
        )
        st.divider()
        page = st.radio(
            "Navigation",
            PAGES,
            label_visibility="collapsed",
            key="navigation",
        )
        st.divider()

        if health_error:
            _status_dot(False, "Backend unavailable")
            st.caption(sanitize_text(health_error, max_length=300))
        else:
            if transport == "local":
                _status_dot(False, "API offline â€” local fallback")
            else:
                _status_dot(True, "API connected")

            model = (health or {}).get("model", {})
            threat_intel = (health or {}).get("threat_intel", {})
            _status_dot(
                bool(model.get("available")),
                "ML model loaded" if model.get("available") else "ML model missing",
            )
            _status_dot(
                bool(threat_intel.get("connected")),
                "Threat intel connected"
                if threat_intel.get("connected")
                else "Threat intel not configured",
            )

        st.divider()
        if st.button("Refresh status", width="stretch"):
            _health_snapshot.clear()
            st.rerun()
        if st.button("Clear last result", width="stretch"):
            st.session_state.pop("last_result", None)
            st.rerun()

        st.divider()
        st.caption(
            "Defensive analysis only. Submitted URLs are never fetched, opened, "
            "or executed. External reputation lookups are optional."
        )
    return page


def _render_result(result: dict[str, Any]) -> None:
    st.divider()
    classification = str(result.get("classification", "suspicious"))
    risk_level = str(result.get("risk_level", "MEDIUM"))
    risk_score = int(result.get("risk_score", 0))

    left, right = st.columns([0.95, 1.05], gap="large")
    with left:
        render_risk_gauge(risk_score, risk_level)
    with right:
        render_classification_badge(classification, risk_level)
        st.write("")
        metric_left, metric_right = st.columns(2)
        with metric_left:
            st.metric("Risk score", f"{risk_score}/100", risk_level.title())
        with metric_right:
            probability = (result.get("model") or {}).get("phishing_probability")
            st.metric(
                "Model probability",
                f"{float(probability) * 100:.1f}%" if probability is not None else "n/a",
            )
        st.progress(min(1.0, max(0.0, risk_score / 100)))
        st.caption(
            f"Scanned {_fmt_time(result.get('scanned_at'))} Â· "
            f"Scan ID {sanitize_text(str(result.get('scan_id', '')), max_length=32)}"
        )

    if result.get("degraded"):
        st.warning(
            "The ML model is unavailable for this scan. The result uses heuristic-only "
            "scoring and is capped below the phishing threshold. Train the model with "
            "`python scripts/train_model.py`."
        )
    if not result.get("history_saved", True):
        st.warning("The result was analyzed but could not be saved to scan history.")

    st.markdown("**Analyzed URL**")
    st.code(sanitize_text(str(result.get("normalized_url", "")), max_length=2048))

    indicators = result.get("indicators") or {}
    chip_parts: list[str] = []
    if indicators.get("keyword_hits"):
        chip_parts.append(
            "keywords: " + ", ".join(str(item) for item in indicators["keyword_hits"][:6])
        )
    if indicators.get("brand_hits"):
        chip_parts.append(
            "brand mentions: " + ", ".join(str(item) for item in indicators["brand_hits"][:4])
        )
    if indicators.get("suspicious_tld"):
        chip_parts.append(f"suspicious TLD: .{indicators['suspicious_tld']}")
    if indicators.get("shortener"):
        chip_parts.append(f"shortener: {indicators['shortener']}")
    if indicators.get("executable_extension"):
        chip_parts.append(f"executable: .{indicators['executable_extension']}")
    if indicators.get("sensitive_query_keys"):
        chip_parts.append(
            "sensitive query keys: "
            + ", ".join(str(item) for item in indicators["sensitive_query_keys"][:5])
        )
    if chip_parts:
        st.caption(" | ".join(chip_parts))

    tabs = st.tabs(
        ["Why this result", "Recommendations", "Model & threat intel", "Technical features"]
    )
    with tabs[0]:
        render_reasons(list(result.get("reasons") or []))
    with tabs[1]:
        render_recommendations(list(result.get("recommendations") or []))
    with tabs[2]:
        model_col, ti_col = st.columns(2, gap="large")
        with model_col:
            st.markdown("**Machine learning**")
            render_model_details(dict(result.get("model") or {}))
        with ti_col:
            st.markdown("**Threat intelligence**")
            render_threat_intel_details(dict(result.get("threat_intel") or {}))
        st.divider()
        st.markdown("**Indicator snapshot**")
        st.json(indicators)
    with tabs[3]:
        render_feature_table(dict(result.get("features") or {}))

    st.info(
        sanitize_text(
            str(result.get("disclaimer") or "No detector is 100% accurate."),
            max_length=500,
        )
    )


def _render_scanner_empty() -> None:
    st.divider()
    columns = st.columns(3, gap="large")
    steps = [
        (
            "01 Â· Paste",
            "Enter an http or https URL. LinkGuard validates and normalizes it but never opens it.",
        ),
        (
            "02 Â· Analyze",
            "A Random Forest model, URL heuristics, and optional threat intelligence produce a risk score.",
        ),
        (
            "03 Â· Decide",
            "Read the reasons and recommendations. Verify important links through official channels.",
        ),
    ]
    for column, (title, body) in zip(columns, steps):
        with column:
            st.markdown(
                f'<div class="lg-card"><div class="lg-kicker">{title}</div>'
                f'<p style="color:#8b9bb4;line-height:1.6;margin:0;">{body}</p></div>',
                unsafe_allow_html=True,
            )
    st.caption(
        "Example: https://www.example.com/login â€” paste it above to see how the scanner "
        "explains a result. No external site is contacted."
    )


def page_scanner(health: dict[str, Any] | None) -> None:
    page_header(
        "Analyze a URL",
        "Paste a link to estimate whether it is legitimate, suspicious, or phishing. "
        "LinkGuard explains its score and never opens the submitted URL.",
        "URL SCANNER",
    )

    threat_intel = (health or {}).get("threat_intel", {})
    with st.form("scan_form", clear_on_submit=False):
        url = st.text_input(
            "URL to analyze",
            placeholder="https://example.com/login",
            max_chars=2048,
            help="Only http and https URLs are accepted.",
        )
        use_ti = st.checkbox(
            "Query configured threat intelligence",
            value=True,
            help=(
                "Only has an effect when a provider is configured. "
                "No URL is sent anywhere when no provider is configured."
            ),
        )
        submitted = st.form_submit_button("Analyze URL", width="stretch")

    if not threat_intel.get("connected"):
        st.caption(
            "No external threat-intelligence provider is configured. The checkbox has no "
            "effect and no URL leaves this machine."
        )

    if submitted:
        if not url.strip():
            st.error("Enter a URL to analyze.")
        else:
            with st.spinner("Validating URL and running detection pipeline..."):
                try:
                    result = get_api_client().analyze(
                        url.strip(), use_threat_intel=use_ti
                    )
                    st.session_state["last_result"] = result
                except URLValidationError as exc:
                    st.error(f"Invalid URL: {exc}")
                except APIError as exc:
                    st.error(f"Analysis failed: {exc}")
                except Exception as exc:
                    st.error(
                        "Analysis failed unexpectedly. Check the backend logs and try again."
                    )
                    st.caption(sanitize_text(str(exc), max_length=300))

    result = st.session_state.get("last_result")
    if result:
        _render_result(result)
    else:
        _render_scanner_empty()


def page_history() -> None:
    page_header(
        "Scan history",
        "Browse previously analyzed URLs. History stores redacted URLs: query values are "
        "replaced with *** and sensitive parameter names are dropped.",
        "HISTORY",
    )

    filter_col, class_col, size_col = st.columns([2.0, 1.0, 0.8], gap="medium")
    with filter_col:
        search = st.text_input(
            "Search redacted URL", placeholder="example.com", max_chars=200
        )
    with class_col:
        classification = st.selectbox(
            "Classification", ["All", *CLASSIFICATION_LABELS], index=0
        )
    with size_col:
        page_size = st.selectbox("Rows per page", [25, 50, 100], index=1)

    page = st.number_input("Page", min_value=1, value=1, step=1)
    offset = (int(page) - 1) * int(page_size)

    try:
        data = get_api_client().history(
            limit=int(page_size),
            offset=offset,
            classification=None if classification == "All" else classification,
            search=search.strip() or None,
        )
    except APIError as exc:
        st.error(f"Could not load history: {exc}")
        return
    except Exception as exc:
        st.error("Could not load history.")
        st.caption(sanitize_text(str(exc), max_length=300))
        return

    items = data.get("items") or []
    total = int(data.get("total", 0))
    shown_from = offset + 1 if items else 0
    shown_to = offset + len(items)
    st.caption(f"{total} matching scans Â· showing {shown_from}â€“{shown_to}")

    if not items:
        st.info("No scans match the current filters.")
        return

    frame = pd.DataFrame(
        [
            {
                "Time (UTC)": _fmt_time(item.get("created_at")),
                "Redacted URL": item.get("url"),
                "Classification": str(item.get("classification", "")).title(),
                "Risk score": item.get("risk_score"),
                "Risk level": item.get("risk_level"),
                "Model probability": (
                    f"{float(item['model_probability']) * 100:.1f}%"
                    if item.get("model_probability") is not None
                    else "n/a"
                ),
                "Threat intel": str(
                    (item.get("threat_intel_status") or {}).get("status", "unknown")
                ).replace("_", " ").title(),
            }
            for item in items
        ]
    )
    st.dataframe(frame, hide_index=True, width="stretch")
    st.download_button(
        "Download this page as CSV",
        data=frame.to_csv(index=False).encode("utf-8"),
        file_name="linkguard_history.csv",
        mime="text/csv",
    )

    with st.expander("Inspect a scan from this page"):
        options = {
            f"{str(item.get('classification', '')).title()} Â· "
            f"{item.get('risk_score')}/100 Â· {item.get('url')}": item
            for item in items
        }
        selected = st.selectbox("Select scan", list(options.keys()))
        if selected:
            item = options[selected]
            st.write(f"**Scan ID:** {item.get('scan_id')}")
            st.write(f"**Time:** {_fmt_time(item.get('created_at'))}")
            st.code(sanitize_text(str(item.get("url", "")), max_length=2048))
            render_reasons(list(item.get("reasons") or []))
            st.markdown("**Recommendations**")
            render_recommendations(list(item.get("recommendations") or []))
            st.json(item.get("threat_intel_status") or {})


def _render_model_metrics(model: dict[str, Any]) -> None:
    metrics = model.get("metrics") or {}
    available = bool(model.get("available"))

    if not available:
        st.warning(
            "The trained model artifact is missing. Train it with "
            "`python scripts/train_model.py` to enable ML scoring."
        )
        error = model.get("error")
        if error:
            st.caption(sanitize_text(str(error), max_length=500))

    if not metrics:
        st.caption("No evaluation metrics are available yet.")
        return

    if not available:
        st.caption("Showing metrics from the last saved metrics file.")

    st.caption(
        "Offline holdout evaluation. These numbers describe this dataset and are not "
        "a guarantee of real-world accuracy."
    )
    metric_columns = st.columns(5)
    metric_columns[0].metric("Accuracy", _fmt_percent(metrics.get("accuracy")))
    metric_columns[1].metric("Precision", _fmt_percent(metrics.get("precision")))
    metric_columns[2].metric("Recall", _fmt_percent(metrics.get("recall")))
    metric_columns[3].metric("F1-score", _fmt_percent(metrics.get("f1")))
    roc_auc = metrics.get("roc_auc")
    metric_columns[4].metric(
        "ROC AUC", f"{float(roc_auc):.4f}" if roc_auc is not None else "n/a"
    )

    matrix = metrics.get("confusion_matrix")
    if matrix and len(matrix) == 2:
        st.markdown("**Confusion matrix**")
        matrix_frame = pd.DataFrame(
            matrix,
            index=["Actual legitimate", "Actual phishing"],
            columns=["Predicted legitimate", "Predicted phishing"],
        )
        st.dataframe(matrix_frame, width="stretch")

    with st.expander("Classification report"):
        st.json(metrics.get("classification_report") or {})

    top_features = model.get("top_features") or []
    if top_features:
        st.markdown("**Top model features**")
        feature_frame = pd.DataFrame(top_features)
        if "importance" in feature_frame.columns:
            feature_frame["importance"] = feature_frame["importance"].map(
                lambda value: f"{float(value):.5f}"
            )
        st.dataframe(feature_frame, hide_index=True, width="stretch")

    dataset = model.get("dataset") or {}
    if dataset:
        st.markdown("**Training data**")
        details = {
            "Train rows": dataset.get("train_rows"),
            "Test rows": dataset.get("test_rows"),
            "Split strategy": dataset.get("split_strategy"),
            "Domain-disjoint evaluation": dataset.get("domain_disjoint"),
            "Seed": dataset.get("seed"),
            "Duplicate URLs between splits": dataset.get(
                "duplicate_urls_between_splits"
            ),
            "Overlapping domains between splits": dataset.get(
                "domains_overlapping_between_splits"
            ),
        }
        st.dataframe(
            pd.DataFrame(
                [{"Property": key, "Value": value} for key, value in details.items()]
            ),
            hide_index=True,
            width="stretch",
        )


def page_dashboard() -> None:
    page_header(
        "Threat intelligence dashboard",
        "Aggregate scan activity, risk distribution, and the real evaluation metrics of "
        "the current URL model.",
        "OVERVIEW",
    )

    try:
        stats = get_api_client().stats()
    except APIError as exc:
        st.error(f"Could not load dashboard: {exc}")
        return
    except Exception as exc:
        st.error("Could not load dashboard.")
        st.caption(sanitize_text(str(exc), max_length=300))
        return

    by_classification = stats.get("by_classification") or {}
    total = int(stats.get("total_scans", 0))
    metric_columns = st.columns(4)
    metric_columns[0].metric("Total URLs scanned", total)
    metric_columns[1].metric(
        "Legitimate", int(by_classification.get("legitimate", 0))
    )
    metric_columns[2].metric(
        "Suspicious", int(by_classification.get("suspicious", 0))
    )
    metric_columns[3].metric("Phishing", int(by_classification.get("phishing", 0)))

    average_risk = stats.get("average_risk_score")
    st.caption(
        f"Average risk score: {average_risk if average_risk is not None else 'n/a'} / 100"
    )

    chart_left, chart_right = st.columns([1.15, 0.85], gap="large")
    with chart_left:
        section_title("Risk distribution")
        risk_distribution = stats.get("risk_distribution") or {}
        figure = go.Figure(
            go.Bar(
                x=RISK_ORDER,
                y=[int(risk_distribution.get(level, 0)) for level in RISK_ORDER],
                marker_color=[RISK_COLORS[level] for level in RISK_ORDER],
                text=[int(risk_distribution.get(level, 0)) for level in RISK_ORDER],
                textposition="outside",
            )
        )
        figure.update_layout(
            height=300,
            margin={"l": 10, "r": 10, "t": 20, "b": 10},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"color": "#e5e7eb"},
            yaxis={"gridcolor": "#1f2d47", "title": "Scans"},
            xaxis={"title": "Risk level"},
            showlegend=False,
        )
        st.plotly_chart(
            figure,
            width="stretch",
            config={"displayModeBar": False},
        )
    with chart_right:
        section_title("Classification mix")
        labels = list(CLASSIFICATION_LABELS)
        values = [int(by_classification.get(label, 0)) for label in labels]
        figure = go.Figure(
            go.Pie(
                labels=[label.title() for label in labels],
                values=values,
                hole=0.58,
                marker={
                    "colors": [CLASSIFICATION_COLORS[label] for label in labels]
                },
                textinfo="percent",
            )
        )
        figure.update_layout(
            height=300,
            margin={"l": 10, "r": 10, "t": 20, "b": 10},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"color": "#e5e7eb"},
            showlegend=True,
            legend={"orientation": "h", "y": -0.1},
        )
        st.plotly_chart(
            figure,
            width="stretch",
            config={"displayModeBar": False},
        )

    section_title("Recent detection activity")
    recent = stats.get("recent") or []
    if recent:
        recent_frame = pd.DataFrame(
            [
                {
                    "Time (UTC)": _fmt_time(item.get("created_at")),
                    "Redacted URL": item.get("url"),
                    "Classification": str(item.get("classification", "")).title(),
                    "Risk": item.get("risk_score"),
                    "Level": item.get("risk_level"),
                }
                for item in recent
            ]
        )
        st.dataframe(recent_frame, hide_index=True, width="stretch")
    else:
        st.info("No scans yet. Analyze a URL from the Scanner page.")

    st.divider()
    section_title(
        "Model evaluation",
        "Metrics are produced by the training pipeline and loaded from the model artifact.",
    )
    _render_model_metrics(dict(stats.get("model") or {}))

    st.divider()
    section_title("System status")
    threat_intel = stats.get("threat_intel") or {}
    database = stats.get("database") or {}
    model = stats.get("model") or {}
    status_left, status_mid, status_right = st.columns(3)
    with status_left:
        st.markdown("**Machine learning**")
        st.write(f"Available: {'yes' if model.get('available') else 'no'}")
        st.write(f"Version: {sanitize_text(str(model.get('version') or 'n/a'))}")
        st.write(f"Trained: {_fmt_time(model.get('trained_at')) if model.get('trained_at') else 'n/a'}")
    with status_mid:
        st.markdown("**Threat intelligence**")
        st.write(f"Connected: {'yes' if threat_intel.get('connected') else 'no'}")
        st.write(f"Enabled: {'yes' if threat_intel.get('enabled', True) else 'no'}")
        st.write(
            "Providers: "
            + sanitize_text(
                ", ".join(threat_intel.get("providers") or []) or "none", max_length=200
            )
        )
        st.write(
            "Query strings sent: "
            + ("yes" if threat_intel.get("send_query") else "no (redacted)")
        )
    with status_right:
        st.markdown("**Storage**")
        st.write(f"Backend: {sanitize_text(str(database.get('backend') or 'unknown'))}")
        st.caption(
            "History stores redacted URLs only. Sensitive query parameter values are "
            "never persisted."
        )


def page_about() -> None:
    page_header(
        "About LinkGuard",
        "A defensive URL phishing detector built with a Random Forest model, URL "
        "heuristics, and optional reputation intelligence.",
        "SYSTEM INFORMATION",
    )

    st.markdown("### How LinkGuard works")
    st.markdown(
        "1. **Validate and normalize** the URL. Only `http` and `https` are accepted; "
        "credentials and fragments are removed, and the URL is never fetched or opened.\n"
        "2. **Extract features** such as length, subdomains, IP literals, suspicious "
        "keywords, punycode, suspicious TLDs, encoding, path depth, and query parameters.\n"
        "3. **Score with a Random Forest** trained on URL strings, character TF-IDF "
        "n-grams, and numeric URL features.\n"
        "4. **Combine signals** into a 0â€“100 risk score with four levels and a three-way "
        "classification, plus human-readable reasons.\n"
        "5. **Optionally query threat intelligence** when a provider is configured. "
        "Results are clearly separated from model predictions."
    )

    st.markdown("### Machine learning")
    st.markdown(
        "The model is a scikit-learn `RandomForestClassifier` inside a pipeline with "
        "`TfidfVectorizer` character n-grams (2â€“5) and a custom numeric URL feature "
        "transformer. Training uses a URL phishing dataset with duplicate URLs removed "
        "and, when possible, a domain-disjoint train/test split so the same registrable "
        "domain does not appear on both sides."
    )

    try:
        stats = get_api_client().stats()
        model = stats.get("model") or {}
        _render_model_metrics(model)
        threat_intel = stats.get("threat_intel") or {}
    except Exception:
        model = {}
        threat_intel = {}

    st.markdown("### Threat intelligence")
    if threat_intel:
        st.write(
            f"**Connected:** {'yes' if threat_intel.get('connected') else 'no'} Â· "
            f"**Providers:** {', '.join(threat_intel.get('providers') or []) or 'none'}"
        )
    else:
        st.write("Threat-intelligence status is unavailable.")
    st.markdown(
        "Supported optional providers:\n\n"
        "- **Google Safe Browsing** when `GOOGLE_SAFE_BROWSING_API_KEY` is set.\n"
        "- **URLhaus** when `LINKGUARD_ENABLE_URLHAUS=true`.\n\n"
        "Data sharing: when a provider is enabled, LinkGuard sends the URL to that "
        "provider. By default the query string is removed first "
        "(`LINKGUARD_TI_SEND_QUERY=false`). No key means no external lookup; the app "
        "never pretends a provider was queried."
    )

    st.markdown("### Security design")
    st.markdown(
        "- Submitted URLs are **never fetched, opened, or executed**. Redirect/DNS "
        "inspection is intentionally disabled because it cannot be made SSRF-safe enough "
        "for this project; the URL parser still blocks private, loopback, link-local, "
        "reserved, and cloud-metadata targets for any future fetch feature.\n"
        "- API keys and secrets come only from environment variables; they are never "
        "hardcoded or returned by the API.\n"
        "- History stores redacted URLs: credentials, fragments, sensitive query keys, "
        "and all query values are removed.\n"
        "- Database access uses SQLAlchemy parameterized queries; displayed text is "
        "sanitized and Streamlit does not render user-supplied HTML.\n"
        "- Optional API-key authentication and a CORS allowlist are available for "
        "non-local deployments. Rate limiting and TLS termination must be added by the "
        "deployment environment."
    )

    st.markdown("### Known limitations")
    st.markdown(
        "- A machine-learning model reflects its training data; it is not a guarantee. "
        "Phishing tactics change and legitimate sites can use suspicious-looking URLs.\n"
        "- LinkGuard analyzes URL strings only. It does not inspect page content, "
        "certificates, DNS, redirects, or JavaScript.\n"
        "- Keyword, TLD, and brand heuristics can produce false positives; they never "
        "classify a URL as phishing on their own.\n"
        "- HTTPS is **not** treated as proof of safety.\n"
        "- External reputation results depend on third-party coverage and availability.\n"
        "- This tool is decision support, not a replacement for browser protections, "
        "email filtering, or security awareness."
    )

    st.markdown("### Run it locally")
    st.code(
        "python scripts/train_model.py\n"
        "uvicorn app.api.main:create_app --factory --reload --port 8000\n"
        "streamlit run app/ui/streamlit_app.py",
        language="powershell",
    )
    st.caption(
        "See README.md for dataset preparation, environment variables, MySQL setup, "
        "API documentation, and testing instructions."
    )


def main() -> None:
    st.set_page_config(
        page_title="LinkGuard â€” AI-Powered Phishing URL Detector",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_css()

    health, transport, health_error = _health_snapshot()
    page = _render_sidebar(health, transport, health_error)

    if page == "Scanner":
        page_scanner(health)
    elif page == "Scan History":
        page_history()
    elif page == "Threat Intelligence":
        page_dashboard()
    else:
        page_about()

    render_footer()


if __name__ == "__main__":
    main()

