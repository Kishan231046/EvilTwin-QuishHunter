"""
app.py
------
EvilTwin & QuishHunter — Streamlit SOC Dashboard
=================================================

Tabs
----
1. URL & Homograph Forensics  — manual URL input
2. Quishing (QR Payload) Inspector — upload QR image
3. Threat Logs & Report Export     — history + CSV download

Run
---
    streamlit run app.py
"""

from __future__ import annotations

import io
import json
import warnings

import pandas as pd
import requests
import streamlit as st

warnings.filterwarnings("ignore")  # suppress urllib3 InsecureRequestWarning in UI

from core.homograph_engine import analyze_url
from core.redirect_tracer import trace_redirects
from core.quish_extractor import decode_qr_payloads
from core.forensic_db import save_scan, fetch_all_scans, clear_all_scans, db_path

# ══════════════════════════════════════════════════════════════════════════════
#  Page config & global dark-mode CSS
# ══════════════════════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="EvilTwin & QuishHunter",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

DARK_CSS = """
<style>
/* ── Global ── */
html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"],
[data-testid="block-container"] {
    background-color: #0d1117 !important;
    color: #c9d1d9 !important;
}

/* ── Sidebar ── */
[data-testid="stSidebar"] { background-color: #161b22 !important; }

/* ── Metric cards ── */
[data-testid="metric-container"] {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 12px 16px;
}
[data-testid="metric-container"] label { color: #8b949e !important; font-size: 11px !important; }
[data-testid="metric-container"] [data-testid="stMetricValue"] { color: #58a6ff !important; font-size: 2rem !important; }

/* ── Tabs ── */
[data-testid="stTabs"] [role="tab"] {
    color: #8b949e;
    font-weight: 600;
    font-size: 14px;
    padding: 8px 20px;
    border-radius: 6px 6px 0 0;
}
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
    background: #161b22;
    color: #58a6ff !important;
    border-bottom: 2px solid #58a6ff;
}

/* ── Input boxes ── */
input[type="text"], textarea, .stTextInput > div > div > input {
    background-color: #161b22 !important;
    color: #c9d1d9 !important;
    border: 1px solid #30363d !important;
    border-radius: 6px !important;
}

/* ── Buttons ── */
.stButton > button {
    background: #21262d;
    color: #c9d1d9;
    border: 1px solid #30363d;
    border-radius: 6px;
    font-weight: 600;
    padding: 8px 20px;
    transition: background 0.2s;
}
.stButton > button:hover {
    background: #30363d;
    border-color: #58a6ff;
    color: #58a6ff;
}

/* ── Dataframe / tables ── */
[data-testid="stDataFrame"] { border: 1px solid #30363d; border-radius: 8px; }
.dataframe thead th {
    background-color: #161b22 !important;
    color: #58a6ff !important;
    border-bottom: 1px solid #30363d !important;
}
.dataframe tbody tr:nth-child(odd)  { background-color: #0d1117 !important; }
.dataframe tbody tr:nth-child(even) { background-color: #161b22 !important; }
.dataframe tbody td { color: #c9d1d9 !important; }

/* ── Code blocks / expanders ── */
[data-testid="stExpander"] {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 6px;
}
code { color: #79c0ff !important; }

/* ── File uploader ── */
[data-testid="stFileUploader"] {
    background: #161b22;
    border: 1px dashed #30363d;
    border-radius: 8px;
    padding: 12px;
}

/* ── Dividers ── */
hr { border-color: #21262d; }
</style>
"""

st.markdown(DARK_CSS, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
#  Header
# ══════════════════════════════════════════════════════════════════════════════

st.markdown(
    """
    <div style='text-align:center; padding: 24px 0 8px 0;'>
        <h1 style='color:#58a6ff; font-size:2.4rem; letter-spacing:1px; margin:0;'>
            🛡️ EvilTwin &amp; QuishHunter
        </h1>
        <p style='color:#8b949e; font-size:1rem; margin:4px 0 0 0;'>
            Malicious QR &amp; Homograph Payload Inspector — Forensic SOC Dashboard
        </p>
    </div>
    <hr style='border-color:#21262d; margin:12px 0 20px 0;'/>
    """,
    unsafe_allow_html=True,
)

# ══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ══════════════════════════════════════════════════════════════════════════════

VERDICT_COLOR: dict[str, str] = {
    "SAFE":             "#3fb950",   # green
    "SUSPICIOUS":       "#d29922",   # yellow
    "CRITICAL PHISHING": "#f85149",  # red
}
VERDICT_ICON: dict[str, str] = {
    "SAFE":             "✅",
    "SUSPICIOUS":       "⚠️",
    "CRITICAL PHISHING": "🚨",
}


def _verdict_badge(verdict: str) -> str:
    color = VERDICT_COLOR.get(verdict, "#8b949e")
    icon  = VERDICT_ICON.get(verdict, "❓")
    return (
        f"<span style='background:{color}22; color:{color}; "
        f"border:1px solid {color}; border-radius:20px; "
        f"padding:3px 14px; font-weight:700; font-size:1rem;'>"
        f"{icon} {verdict}</span>"
    )


def _score_color(score: int) -> str:
    if score >= 60:
        return "#f85149"
    if score >= 25:
        return "#d29922"
    return "#3fb950"


def _render_findings(findings: list[str]) -> None:
    for f in findings:
        # Choose icon per finding tag
        if "[OK]" in f:
            icon, color = "✅", "#3fb950"
        elif any(tag in f for tag in ["[PUNYCODE]", "[HOMOGRAPH]"]):
            icon, color = "🔡", "#f85149"
        elif "[TYPOSQUAT]" in f:
            icon, color = "🕵️", "#f85149"
        elif "[WHOIS]" in f:
            icon, color = "📋", "#d29922"
        elif "[SSL]" in f:
            icon, color = "🔒", "#58a6ff"
        elif "[IP-URL]" in f:
            icon, color = "🌐", "#f85149"
        elif "[AT-TRICK]" in f:
            icon, color = "🎭", "#f85149"
        elif "[KEYWORDS]" in f:
            icon, color = "🔑", "#d29922"
        elif "[TLD]" in f:
            icon, color = "⚡", "#d29922"
        elif "[SUBDOMAINS]" in f:
            icon, color = "🔗", "#d29922"
        else:
            icon, color = "ℹ️", "#8b949e"

        st.markdown(
            f"<div style='background:#161b22; border-left:3px solid {color}; "
            f"border-radius:4px; padding:8px 14px; margin-bottom:6px; "
            f"font-size:0.88rem; color:#c9d1d9;'>"
            f"{icon}&nbsp; {f}</div>",
            unsafe_allow_html=True,
        )


def _render_hop_chain(hops: list[dict]) -> None:
    if not hops:
        st.info("No redirect hops recorded.")
        return

    for hop in hops:
        status   = hop.get("status")
        url      = hop.get("url", "")
        error    = hop.get("error")
        hop_num  = hop.get("hop", "?")

        if error:
            st.markdown(
                f"<div style='background:#161b22; border-left:3px solid #f85149; "
                f"border-radius:4px; padding:8px 14px; margin-bottom:6px; font-size:0.85rem;'>"
                f"<b style='color:#f85149'>Hop {hop_num}</b> &nbsp;|&nbsp; "
                f"<span style='color:#8b949e'>ERROR:</span> "
                f"<span style='color:#f85149'>{error}</span><br/>"
                f"<span style='color:#58a6ff; word-break:break-all;'>{url}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )
        else:
            if status in (301, 302, 303, 307, 308):
                badge_color = "#d29922"
                label = f"HTTP {status} ↪ REDIRECT"
            elif status and status < 400:
                badge_color = "#3fb950"
                label = f"HTTP {status} ✓ FINAL"
            else:
                badge_color = "#f85149"
                label = f"HTTP {status or '???'}"

            st.markdown(
                f"<div style='background:#161b22; border-left:3px solid {badge_color}; "
                f"border-radius:4px; padding:8px 14px; margin-bottom:6px; font-size:0.85rem;'>"
                f"<b style='color:{badge_color}'>Hop {hop_num}</b> &nbsp;|&nbsp; "
                f"<span style='color:{badge_color}'>{label}</span><br/>"
                f"<span style='color:#58a6ff; word-break:break-all;'>{url}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )


def _run_full_analysis(url: str, source: str = "manual") -> dict:
    """Run threat analysis + redirect trace and persist the result."""
    analysis = analyze_url(url)
    hops     = trace_redirects(url)
    save_scan(
        url=url,
        threat_score=analysis["threat_score"],
        verdict=analysis["verdict"],
        findings=analysis["findings"],
        hops=hops,
        source=source,
    )
    analysis["hops"] = hops
    return analysis


# ══════════════════════════════════════════════════════════════════════════════
#  Tabs
# ══════════════════════════════════════════════════════════════════════════════

tab1, tab2, tab3 = st.tabs([
    "🔍  URL & Homograph Forensics",
    "📷  Quishing (QR Payload) Inspector",
    "📊  Threat Logs & Report Export",
])

# ─────────────────────────────────────────────────────────────────────────────
#  TAB 1 — URL & Homograph Forensics
# ─────────────────────────────────────────────────────────────────────────────
with tab1:
    st.markdown(
        "<h3 style='color:#58a6ff; margin-bottom:4px;'>URL & Homograph Forensics</h3>"
        "<p style='color:#8b949e; font-size:0.9rem;'>Enter any URL to unroll its redirect chain, "
        "detect Punycode/Unicode spoofing, audit WHOIS age, and compute a forensic threat score.</p>",
        unsafe_allow_html=True,
    )

    url_input = st.text_input(
        label="Target URL",
        placeholder="e.g. http://xn--pple-43d.com/login  or  https://sbi-kyc-verify.xyz/auth",
        label_visibility="collapsed",
    )

    col_scan, col_clear = st.columns([1, 5])
    with col_scan:
        scan_clicked = st.button("🔎 Scan URL", use_container_width=True)

    if scan_clicked:
        if not url_input.strip():
            st.warning("Please enter a URL first.")
        else:
            with st.spinner("Running forensic analysis…"):
                result = _run_full_analysis(url_input.strip(), source="manual")

            verdict  = result["verdict"]
            score    = result["threat_score"]
            findings = result["findings"]
            hops     = result["hops"]

            # ── Metric row ────────────────────────────────────────────────
            st.markdown("---")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Threat Score", f"{score} / 100")
            m2.metric("Verdict",      verdict)
            m3.metric("Redirect Hops", len(hops))
            m4.metric("Findings",      len([f for f in findings if "[OK]" not in f]))

            # ── Verdict badge ─────────────────────────────────────────────
            st.markdown(
                f"<div style='margin:12px 0 8px 0;'>{_verdict_badge(verdict)}</div>",
                unsafe_allow_html=True,
            )

            # ── Score bar ─────────────────────────────────────────────────
            bar_color = _score_color(score)
            st.markdown(
                f"<div style='margin:4px 0 16px 0;'>"
                f"<div style='background:#21262d; border-radius:8px; height:12px;'>"
                f"<div style='background:{bar_color}; width:{score}%; height:12px; "
                f"border-radius:8px; transition:width 0.4s;'></div></div>"
                f"<small style='color:#8b949e;'>Threat Score: {score}/100</small>"
                f"</div>",
                unsafe_allow_html=True,
            )

            # ── Sections ──────────────────────────────────────────────────
            with st.expander("📋 Forensic Findings", expanded=True):
                _render_findings(findings)

            with st.expander("🔗 HTTP Redirect Chain", expanded=True):
                _render_hop_chain(hops)

# ─────────────────────────────────────────────────────────────────────────────
#  TAB 2 — Quishing (QR Payload) Inspector
# ─────────────────────────────────────────────────────────────────────────────
with tab2:
    st.markdown(
        "<h3 style='color:#58a6ff; margin-bottom:4px;'>Quishing — QR Code Payload Inspector</h3>"
        "<p style='color:#8b949e; font-size:0.9rem;'>Upload a PNG/JPG QR code image. "
        "The tool decodes its payload and immediately runs the full forensic pipeline on it.</p>",
        unsafe_allow_html=True,
    )

    uploaded_file = st.file_uploader(
        label="Upload QR Code Image",
        type=["png", "jpg", "jpeg", "bmp", "webp"],
        label_visibility="visible",
    )

    if uploaded_file is not None:
        col_img, col_meta = st.columns([1, 2])

        with col_img:
            st.image(uploaded_file, caption="Uploaded QR Image", use_container_width=True)

        with col_meta:
            with st.spinner("Decoding QR payload(s)…"):
                image_bytes = uploaded_file.getvalue()
                payloads = decode_qr_payloads(image_bytes)

            if not payloads:
                st.error("❌ No QR code detected in this image. Try a clearer or higher-resolution image.")
            else:
                st.success(f"✅ Decoded {len(payloads)} QR payload(s)")
                for idx, payload in enumerate(payloads, 1):
                    st.markdown(
                        f"<div style='background:#161b22; border:1px solid #30363d; "
                        f"border-radius:6px; padding:10px 14px; margin-bottom:8px; "
                        f"font-family:monospace; font-size:0.9rem; color:#79c0ff; "
                        f"word-break:break-all;'>QR {idx}: {payload}</div>",
                        unsafe_allow_html=True,
                    )

        # ── Run forensic analysis on each decoded payload ──────────────────
        if payloads:
            st.markdown("---")
            st.markdown(
                "<h4 style='color:#58a6ff;'>Forensic Analysis of Decoded Payload(s)</h4>",
                unsafe_allow_html=True,
            )
            for payload in payloads:
                st.markdown(
                    f"<p style='color:#8b949e; font-size:0.85rem;'>Analysing: "
                    f"<code style='color:#79c0ff;'>{payload}</code></p>",
                    unsafe_allow_html=True,
                )
                with st.spinner(f"Analysing {payload[:60]}…"):
                    result = _run_full_analysis(payload, source="qr_upload")

                verdict  = result["verdict"]
                score    = result["threat_score"]
                findings = result["findings"]
                hops     = result["hops"]

                # Metric row
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Threat Score", f"{score} / 100")
                m2.metric("Verdict",      verdict)
                m3.metric("Redirect Hops", len(hops))
                m4.metric("Findings",      len([f for f in findings if "[OK]" not in f]))

                st.markdown(
                    f"<div style='margin:10px 0 8px 0;'>{_verdict_badge(verdict)}</div>",
                    unsafe_allow_html=True,
                )

                bar_color = _score_color(score)
                st.markdown(
                    f"<div style='margin:4px 0 16px 0;'>"
                    f"<div style='background:#21262d; border-radius:8px; height:12px;'>"
                    f"<div style='background:{bar_color}; width:{score}%; height:12px; "
                    f"border-radius:8px;'></div></div>"
                    f"<small style='color:#8b949e;'>Threat Score: {score}/100</small>"
                    f"</div>",
                    unsafe_allow_html=True,
                )

                with st.expander("📋 Forensic Findings", expanded=True):
                    _render_findings(findings)

                with st.expander("🔗 HTTP Redirect Chain", expanded=False):
                    _render_hop_chain(hops)

                st.markdown("<hr style='border-color:#21262d;'/>", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
#  TAB 3 — Threat Logs & Report Export
# ─────────────────────────────────────────────────────────────────────────────
with tab3:
    st.markdown(
        "<h3 style='color:#58a6ff; margin-bottom:4px;'>Threat Logs & Report Export</h3>"
        "<p style='color:#8b949e; font-size:0.9rem;'>All scans persisted in "
        f"<code style='color:#79c0ff;'>{db_path()}</code></p>",
        unsafe_allow_html=True,
    )

    col_refresh, col_clear_btn, _ = st.columns([1, 1, 4])
    with col_refresh:
        refresh_clicked = st.button("🔄 Refresh Logs", use_container_width=True)
    with col_clear_btn:
        clear_clicked = st.button("🗑️ Clear All Logs", use_container_width=True)

    if clear_clicked:
        deleted = clear_all_scans()
        st.success(f"Deleted {deleted} record(s).")

    scans = fetch_all_scans()

    if not scans:
        st.info("No scan records yet. Run a scan in Tab 1 or Tab 2 first.")
    else:
        # Build a display DataFrame
        rows = []
        for s in scans:
            rows.append({
                "ID":           s["id"],
                "Scanned At":   s["scanned_at"],
                "Source":       s["source"],
                "URL":          s["url"],
                "Score":        s["threat_score"],
                "Verdict":      s["verdict"],
                "Hops":         len(s.get("hops_list", [])),
                "Top Finding":  s["findings_list"][0] if s["findings_list"] else "",
            })
        df = pd.DataFrame(rows)

        # Colour verdict column via pandas Styler
        def _style_verdict(val: str) -> str:
            color = VERDICT_COLOR.get(val, "#8b949e")
            return f"color: {color}; font-weight: bold"

        def _style_score(val: int) -> str:
            return f"color: {_score_color(int(val))}"

        styled = (
            df.style
            .applymap(_style_verdict, subset=["Verdict"])
            .applymap(_style_score,   subset=["Score"])
            .set_properties(**{"text-align": "left"})
        )

        st.dataframe(styled, use_container_width=True, height=380)

        # ── Summary stats ─────────────────────────────────────────────────
        st.markdown("---")
        st.markdown(
            "<h4 style='color:#58a6ff;'>Summary Statistics</h4>",
            unsafe_allow_html=True,
        )
        sc1, sc2, sc3, sc4 = st.columns(4)
        sc1.metric("Total Scans",      len(df))
        sc2.metric("Critical",         int((df["Verdict"] == "CRITICAL PHISHING").sum()))
        sc3.metric("Suspicious",       int((df["Verdict"] == "SUSPICIOUS").sum()))
        sc4.metric("Safe",             int((df["Verdict"] == "SAFE").sum()))

        # ── CSV export ────────────────────────────────────────────────────
        st.markdown("---")
        full_rows = []
        for s in scans:
            full_rows.append({
                "id":           s["id"],
                "scanned_at":   s["scanned_at"],
                "source":       s["source"],
                "url":          s["url"],
                "threat_score": s["threat_score"],
                "verdict":      s["verdict"],
                "findings":     s["findings"],
                "hops_json":    json.dumps(s.get("hops_list", [])),
            })
        export_df = pd.DataFrame(full_rows)
        csv_bytes = export_df.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="⬇️  Download Full Report as CSV",
            data=csv_bytes,
            file_name="eviltwin_quish_report.csv",
            mime="text/csv",
            use_container_width=False,
        )

        st.caption(
            f"ℹ️  Database file: `{db_path()}` — "
            "contains the complete scan history including redirect chains."
        )
