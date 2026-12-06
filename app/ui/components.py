"""Reusable Streamlit components and the dark cybersecurity theme."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app.core.url_validator import sanitize_text

RISK_COLORS = {
    "LOW": "#22c55e",
    "MEDIUM": "#f59e0b",
    "HIGH": "#f97316",
    "CRITICAL": "#ef4444",
}

CLASSIFICATION_COLORS = {
    "legitimate": "#22c55e",
    "suspicious": "#f59e0b",
    "phishing": "#ef4444",
}

CSS = """
<style>
:root {
  --lg-bg: #070b14;
  --lg-panel: #0d1526;
  --lg-panel-2: #111c31;
  --lg-border: #1f2d47;
  --lg-text: #e5e7eb;
  --lg-muted: #8b9bb4;
  --lg-cyan: #22d3ee;
  --lg-green: #22c55e;
  --lg-amber: #f59e0b;
  --lg-orange: #f97316;
  --lg-red: #ef4444;
}
.stApp {
  background:
    radial-gradient(900px 500px at 12% -10%, rgba(34, 211, 238, 0.10), transparent 60%),
    radial-gradient(800px 500px at 95% 0%, rgba(59, 130, 246, 0.10), transparent 55%),
    var(--lg-bg);
  color: var(--lg-text);
  font-family: "Segoe UI", "Inter", system-ui, -apple-system, sans-serif;
}
#MainMenu, footer { visibility: hidden; }
header { visibility: hidden; }
.block-container { padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1180px; }
h1, h2, h3, h4 { letter-spacing: -0.02em; }
h2 { margin-top: 0.2rem; }
p, li, label, span { color: var(--lg-text); }
.lg-kicker {
  color: var(--lg-cyan);
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.18em;
  text-transform: uppercase;
  margin-bottom: 0.35rem;
}
.lg-title {
  font-size: clamp(2rem, 4vw, 3rem);
  line-height: 1.05;
  font-weight: 800;
  margin: 0;
  background: linear-gradient(100deg, #f8fafc 10%, #67e8f9 55%, #38bdf8 100%);
  -webkit-background-clip: text;
  background-clip: text;
  -webkit-text-fill-color: transparent;
}
.lg-subtitle {
  color: var(--lg-muted);
  font-size: 1rem;
  line-height: 1.6;
  max-width: 780px;
  margin-top: 0.65rem;
}
.lg-card {
  background: linear-gradient(180deg, rgba(17, 28, 49, 0.92), rgba(13, 21, 38, 0.92));
  border: 1px solid var(--lg-border);
  border-radius: 16px;
  padding: 1.15rem 1.25rem;
  box-shadow: 0 18px 40px rgba(0, 0, 0, 0.22);
  margin-bottom: 1rem;
}
.lg-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  border-radius: 999px;
  padding: 0.32rem 0.85rem;
  font-size: 0.82rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  border: 1px solid transparent;
}
.lg-badge-legitimate { color: #86efac; background: rgba(34, 197, 94, 0.12); border-color: rgba(34, 197, 94, 0.35); }
.lg-badge-suspicious { color: #fcd34d; background: rgba(245, 158, 11, 0.12); border-color: rgba(245, 158, 11, 0.35); }
.lg-badge-phishing { color: #fca5a5; background: rgba(239, 68, 68, 0.12); border-color: rgba(239, 68, 68, 0.35); }
.lg-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.lg-status {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.82rem;
  color: var(--lg-muted);
  margin: 0.15rem 0;
}
.lg-status-ok { color: #86efac; }
.lg-status-warn { color: #fcd34d; }
.lg-status-bad { color: #fca5a5; }
.lg-footer {
  color: var(--lg-muted);
  font-size: 0.78rem;
  line-height: 1.6;
  border-top: 1px solid var(--lg-border);
  margin-top: 2rem;
  padding-top: 1rem;
}
div[data-testid="stMetric"] {
  background: linear-gradient(180deg, rgba(17, 28, 49, 0.95), rgba(13, 21, 38, 0.95));
  border: 1px solid var(--lg-border);
  border-radius: 14px;
  padding: 0.8rem 0.95rem;
}
div[data-testid="stMetricLabel"] { color: var(--lg-muted); }
div[data-testid="stMetricValue"] { color: var(--lg-text); }
.stTextInput input, .stTextArea textarea {
  background: #0b1424 !important;
  color: var(--lg-text) !important;
  border: 1px solid var(--lg-border) !important;
  border-radius: 10px !important;
}
.stTextInput input:focus, .stTextArea textarea:focus {
  border-color: var(--lg-cyan) !important;
  box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.35) !important;
}
.stButton > button, .stFormSubmitButton > button {
  background: linear-gradient(100deg, #0891b2, #2563eb);
  color: white;
  border: 1px solid rgba(103, 232, 249, 0.35);
  border-radius: 10px;
  font-weight: 700;
  padding: 0.55rem 1.1rem;
}
.stButton > button:hover, .stFormSubmitButton > button:hover {
  border-color: var(--lg-cyan);
  color: white;
}
[data-testid="stSidebar"] {
  background: #0a101d;
  border-right: 1px solid var(--lg-border);
}
[data-testid="stSidebar"] .block-container { padding-top: 1.6rem; }
div[data-testid="stDataFrame"] {
  border: 1px solid var(--lg-border);
  border-radius: 12px;
  overflow: hidden;
}
.stTabs [data-baseweb="tab-list"] { gap: 0.35rem; }
.stTabs [data-baseweb="tab"] {
  background: #0b1424;
  border: 1px solid var(--lg-border);
  border-radius: 9px;
  color: var(--lg-muted);
  padding: 0.4rem 0.85rem;
}
.stTabs [aria-selected="true"] {
  color: var(--lg-text) !important;
  border-color: rgba(34, 211, 238, 0.45) !important;
}
div[data-testid="stExpander"] {
  border: 1px solid var(--lg-border);
  border-radius: 12px;
  background: rgba(13, 21, 38, 0.7);
}
.stAlert { border-radius: 12px; }
hr { border-color: var(--lg-border); }
@media (max-width: 768px) {
  .block-container { padding-top: 1.2rem; }
  .lg-title { font-size: 2rem; }
}
</style>
"""


def inject_css() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def page_header(title: str, subtitle: str, kicker: str = "LINKGUARD") -> None:
    st.markdown(
        f'<div class="lg-kicker">{kicker}</div>'
        f'<h1 class="lg-title">{title}</h1>'
        f'<p class="lg-subtitle">{subtitle}</p>',
        unsafe_allow_html=True,
    )


def section_title(title: str, subtitle: str | None = None) -> None:
    st.subheader(title)
    if subtitle:
        st.caption(subtitle)


def risk_color(level: str) -> str:
    return RISK_COLORS.get(level.upper(), "#8b9bb4")


def render_classification_badge(classification: str, risk_level: str) -> None:
    label = classification.strip().lower()
    if label not in CLASSIFICATION_COLORS:
        label = "suspicious"
    st.markdown(
        f'<span class="lg-badge lg-badge-{label}">'
        f'<span class="lg-dot" style="background:{risk_color(risk_level)}"></span>'
        f"{label.title()}</span>",
        unsafe_allow_html=True,
    )


def render_risk_gauge(score: int, level: str) -> None:
    score = max(0, min(100, int(score)))
    bar_color = risk_color(level)
    figure = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={
                "suffix": "/100",
                "font": {"size": 34, "color": "#e5e7eb"},
            },
            gauge={
                "axis": {
                    "range": [0, 100],
                    "tickwidth": 1,
                    "tickcolor": "#334155",
                    "tickfont": {"color": "#8b9bb4", "size": 10},
                },
                "bar": {"color": bar_color, "thickness": 0.28},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 24], "color": "rgba(34,197,94,0.16)"},
                    {"range": [25, 49], "color": "rgba(245,158,11,0.16)"},
                    {"range": [50, 74], "color": "rgba(249,115,22,0.16)"},
                    {"range": [75, 100], "color": "rgba(239,68,68,0.16)"},
                ],
                "threshold": {
                    "line": {"color": "#f8fafc", "width": 2},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        )
    )
    figure.update_layout(
        height=250,
        margin={"l": 18, "r": 18, "t": 18, "b": 8},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#e5e7eb"},
    )
    st.plotly_chart(
        figure,
        use_container_width=True,
        config={"displayModeBar": False, "staticPlot": True},
    )


def render_reasons(reasons: list[dict[str, Any]]) -> None:
    groups = {
        "threat_intel": "Threat intelligence (confirmed findings)",
        "model": "Machine learning",
        "heuristic": "URL indicators",
        "info": "Context",
    }
    rendered = False
    for category, title in groups.items():
        items = [reason for reason in reasons if reason.get("category") == category]
        if not items:
            continue
        rendered = True
        st.markdown(f"**{title}**")
        for reason in items:
            severity = str(reason.get("severity", "info")).upper()
            points = int(reason.get("points", 0) or 0)
            message = sanitize_text(str(reason.get("message", "")), max_length=1000)
            st.markdown(f"- **{severity}** · {points} pts — {message}")
        st.write("")
    if not rendered:
        st.caption("No explanation details were returned.")


def render_recommendations(recommendations: list[str]) -> None:
    if not recommendations:
        st.caption("No recommendations were returned.")
        return
    for item in recommendations:
        st.markdown(f"- {sanitize_text(str(item), max_length=500)}")


def render_feature_table(features: dict[str, Any]) -> None:
    if not features:
        st.caption("No feature data available.")
        return
    frame = pd.DataFrame(
        [{"Feature": key, "Value": value} for key, value in features.items()]
    )
    st.dataframe(
        frame,
        hide_index=True,
        use_container_width=True,
        height=min(520, 42 + 28 * len(frame)),
    )


def render_model_details(model: dict[str, Any]) -> None:
    available = bool(model.get("available"))
    if available:
        st.markdown(
            f'<div class="lg-status lg-status-ok"><span class="lg-dot" '
            f'style="background:#22c55e"></span>Random Forest model loaded</div>',
            unsafe_allow_html=True,
        )
        st.write(f"**Version:** {sanitize_text(str(model.get('version') or 'unknown'))}")
        probability = model.get("phishing_probability")
        if probability is not None:
            st.write(f"**Phishing probability:** {float(probability) * 100:.1f}%")
        st.write(f"**Decision threshold:** {float(model.get('threshold', 0.5)) * 100:.0f}%")
        st.write(f"**Model prediction:** {model.get('prediction') or 'n/a'}")
    else:
        st.markdown(
            '<div class="lg-status lg-status-warn"><span class="lg-dot" '
            'style="background:#f59e0b"></span>ML model unavailable — heuristic-only mode</div>',
            unsafe_allow_html=True,
        )
        error = model.get("error")
        if error:
            st.caption(sanitize_text(str(error), max_length=500))


def render_threat_intel_details(threat_intel: dict[str, Any]) -> None:
    connected = bool(threat_intel.get("connected"))
    queried = bool(threat_intel.get("queried"))
    malicious = threat_intel.get("malicious")
    status = str(threat_intel.get("status") or "unknown")
    providers = ", ".join(threat_intel.get("providers") or []) or "none"

    css_class = "lg-status-ok" if malicious else "lg-status-warn"
    color = "#ef4444" if malicious else ("#22c55e" if queried else "#f59e0b")
    st.markdown(
        f'<div class="lg-status {css_class}"><span class="lg-dot" '
        f'style="background:{color}"></span>{sanitize_text(status.replace("_", " ").title())}</div>',
        unsafe_allow_html=True,
    )
    st.write(f"**Connected:** {'yes' if connected else 'no'}")
    st.write(f"**Lookup performed:** {'yes' if queried else 'no'}")
    st.write(f"**Providers:** {sanitize_text(providers)}")
    if malicious is True:
        st.error("A threat-intelligence provider confirmed this URL as malicious.")
    elif queried and malicious is False:
        st.caption("No provider match. A clean lookup does not prove the URL is safe.")
    elif not connected:
        st.caption(
            "No provider is configured. LinkGuard works without API keys; "
            "external reputation is simply not checked."
        )
    elif not queried:
        st.caption("Threat intelligence was disabled for this scan.")
    matches = threat_intel.get("matches") or []
    if matches:
        st.json(matches)
    errors = threat_intel.get("errors") or []
    if errors:
        st.warning(sanitize_text("; ".join(str(error) for error in errors), max_length=800))


def render_footer() -> None:
    st.markdown(
        '<div class="lg-footer">'
        "LinkGuard is a defensive decision-support tool. It never opens, fetches, or "
        "executes submitted URLs. No detector is 100% accurate; verify important links "
        "through official channels. External reputation lookups are optional and only "
        "occur when configured."
        "</div>",
        unsafe_allow_html=True,
    )
