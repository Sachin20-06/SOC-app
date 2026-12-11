import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import html
import math
import altair as alt
import os
import tempfile
import json
import hashlib
from datetime import datetime
from detector import detect_threats
from collections import Counter


# ==========================================
# INCIDENT MANAGEMENT STORAGE
# ==========================================

INCIDENT_STORE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "incident_management.json")


def load_incident_store():
    """Load locally persisted incident statuses, notes and audit history."""
    try:
        if os.path.exists(INCIDENT_STORE_PATH):
            with open(INCIDENT_STORE_PATH, "r", encoding="utf-8") as incident_file:
                payload = json.load(incident_file)
                return payload if isinstance(payload, dict) else {}
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def save_incident_store(store):
    """Write incident data atomically so a partial write does not corrupt the store."""
    temporary_path = INCIDENT_STORE_PATH + ".tmp"
    with open(temporary_path, "w", encoding="utf-8") as incident_file:
        json.dump(store, incident_file, ensure_ascii=False, indent=2)
    os.replace(temporary_path, INCIDENT_STORE_PATH)


def make_incident_key(incident):
    """Build a stable key from detector fields (the detector currently has no event ID)."""
    identity_fields = [
        str(incident.get("alert", "")),
        str(incident.get("ip", "")),
        str(incident.get("username", "")),
        str(incident.get("request", "")),
        str(incident.get("category", "")),
    ]
    identity = "|".join(value.strip().lower() for value in identity_fields)
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SIN260 | AI SOC Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="auto"
)



# ==========================================
# USER-SELECTABLE DASHBOARD COLOR PALETTES
# ==========================================

SOC_PALETTES = {
    "original": {
        "name": "Original Purple", "logo": "🟣",
        "colors": ["#10091D", "#1D122B", "#7C3AED", "#C084FC", "#D8B4FE", "#F4EDFF"],
        "bg": "#10091D", "surface": "#1D122B", "accent": "#C084FC",
        "accent2": "#A78BFA", "highlight": "#D8B4FE",
        "rgb": "192,132,252", "rgb2": "167,139,250",
        "line": "192,132,252"
    },
    "orange": {
        "name": "Black & Orange", "logo": "🟠",
        "colors": ["#171717", "#2A1A14", "#7B321B", "#F25623", "#FF7848", "#FFD0BC"],
        "bg": "#101010", "surface": "#211713", "accent": "#F25623",
        "accent2": "#A83A1A", "highlight": "#FF7848",
        "rgb": "242,86,35", "rgb2": "168,58,26",
        "line": "242,86,35"
    },
    "neon": {
        "name": "Neon Green", "logo": "🟢",
        "colors": ["#111411", "#202820", "#00FF2A", "#00E51F", "#72FF78", "#D8FFD9"],
        "bg": "#080D09", "surface": "#151D16", "accent": "#00E51F",
        "accent2": "#00FF2A", "highlight": "#72FF78",
        "rgb": "0,229,31", "rgb2": "0,255,42",
        "line": "0,229,31"
    },
    "deep_purple": {
        "name": "Black & Purple", "logo": "🟣",
        "colors": ["#000000", "#171017", "#2B092F", "#53085A", "#7B1683", "#C77AD0"],
        "bg": "#080509", "surface": "#171017", "accent": "#53085A",
        "accent2": "#7B1683", "highlight": "#C77AD0",
        "rgb": "83,8,90", "rgb2": "123,22,131",
        "line": "123,22,131"
    },
    "lime": {
        "name": "Black & Lime", "logo": "🟢",
        "colors": ["#000000", "#11180A", "#32420E", "#79A51A", "#C6FF33", "#E5FF9A"],
        "bg": "#050705", "surface": "#11180A", "accent": "#C6FF33",
        "accent2": "#79A51A", "highlight": "#E5FF9A",
        "rgb": "198,255,51", "rgb2": "121,165,26",
        "line": "198,255,51"
    },
}

def hex_rgb(value):
    value = value.lstrip("#")
    return ",".join(str(int(value[index:index + 2], 16)) for index in (0, 2, 4))


if st.session_state.get("soc_color_palette") not in SOC_PALETTES:
    st.session_state["soc_color_palette"] = "original"

ACTIVE_PALETTE = SOC_PALETTES[st.session_state["soc_color_palette"]]

# ==========================================
# SIN260 PREMIUM PURPLE THEME
# ==========================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #10091D; --bg2: #1D122B;
    --glass: rgba(255,255,255,0.045); --glass-hi: rgba(255,255,255,0.075);
    --line: rgba(255,255,255,0.10); --line-hi: rgba(192,132,252,0.45);
    --blue: #C084FC; --violet: #A78BFA; --ok: #34D399; --warn: #FBBF24; --crit: #F87171;
    --text: #F8FAFC; --muted: #BBA9D5;
    --r-lg: 20px; --r: 14px; --r-sm: 10px;
    --shadow: inset 0 1px 0 rgba(255,255,255,0.06), 0 10px 30px rgba(0,0,0,0.28);
    --ease: cubic-bezier(.2,.7,.2,1);
}

/* ---------- Base ---------- */
html { scroll-behavior: smooth; }
.stApp { background: linear-gradient(180deg, var(--bg) 0%, var(--bg2) 55%, var(--bg) 100%); color: var(--text); font-family: 'Inter', 'Geist', 'Manrope', system-ui, sans-serif; }
.stApp p, .stApp label, .stApp input, .stApp textarea, .stApp button, .stApp h1, .stApp h2, .stApp h3, .stApp h4 { font-family: 'Inter', 'Geist', 'Manrope', system-ui, sans-serif; }
[data-testid="stAppViewContainer"], [data-testid="stMain"], [data-testid="stMainBlockContainer"] { background: transparent !important; }
[data-testid="stMainBlockContainer"] { padding-top: 2rem; padding-bottom: 3rem; max-width: 1440px; position: relative; z-index: 1; }
[data-testid="stHeader"] { background: rgba(7,11,20,0.72); backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px); }
h1, h2, h3, h4 { color: var(--text) !important; letter-spacing: -0.02em; }
p, label { color: #BBA9D5; }
[data-testid="stCaptionContainer"] p { color: var(--muted) !important; }
hr { border-color: rgba(255,255,255,0.07) !important; }

/* ---------- Ambient background (pure CSS, no reruns) ---------- */
.stApp::before, .stApp::after { content: ""; position: fixed; inset: -25%; pointer-events: none; z-index: 0; will-change: transform; }
.stApp::before {
    background:
        radial-gradient(circle at 22% 26%, rgba(192,132,252,0.17), transparent 30%),
        radial-gradient(circle at 78% 68%, rgba(167,139,250,0.17), transparent 32%),
        radial-gradient(circle at 55% 48%, rgba(30,64,175,0.10), transparent 45%);
    animation: drift-a 38s ease-in-out infinite alternate;
}
.stApp::after {
    background:
        radial-gradient(circle at 80% 18%, rgba(216,180,254,0.12), transparent 26%),
        radial-gradient(circle at 18% 80%, rgba(124,58,237,0.13), transparent 28%);
    animation: drift-b 52s ease-in-out infinite alternate;
}
@keyframes drift-a { 0% { transform: translate3d(-5%,-3%,0) scale(1); } 50% { transform: translate3d(5%,4%,0) scale(1.08); } 100% { transform: translate3d(-2%,6%,0) scale(1.03); } }
@keyframes drift-b { 0% { transform: translate3d(5%,3%,0) scale(1.04); } 50% { transform: translate3d(-6%,-4%,0) scale(1.1); } 100% { transform: translate3d(3%,-6%,0) scale(1); } }
@keyframes rise { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
@keyframes pulse { 0% { box-shadow: 0 0 0 0 rgba(52,211,153,0.55); } 70% { box-shadow: 0 0 0 8px rgba(52,211,153,0); } 100% { box-shadow: 0 0 0 0 rgba(52,211,153,0); } }

/* ---------- Floating glass navigation inspired by the supplied reference ---------- */
[data-testid="stSidebar"] {
    background: transparent !important;
    border-right: 0 !important;
}
[data-testid="stSidebar"] > div:first-child {
    background: transparent !important;
    padding: 1.15rem 0.65rem 1.5rem 0.8rem;
}
[data-testid="stSidebar"] [data-testid="stSidebarContent"] {
    overflow: visible !important;
}
.nav-shell {
    display: grid;
    grid-template-columns: 62px minmax(0, 1fr);
    gap: 16px;
    align-items: stretch;
    width: 100%;
    min-height: 510px;
}
.nav-rail, .nav-panel {
    background: linear-gradient(155deg, rgba(34,27,43,0.90), rgba(17,13,24,0.88));
    border: 1px solid rgba(255,255,255,0.105);
    box-shadow: inset 0 1px 0 rgba(255,255,255,0.075), 0 18px 45px rgba(0,0,0,0.42), 0 0 28px rgba(192,132,252,0.045);
    backdrop-filter: blur(24px);
    -webkit-backdrop-filter: blur(24px);
    border-radius: 32px;
}
.nav-rail {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 17px 7px 15px;
    gap: 11px;
}
.nav-rail-brand {
    height: 40px;
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #FFFFFF;
    font-size: 23px;
    font-weight: 800;
    border-bottom: 1px solid rgba(255,255,255,0.08);
    margin-bottom: 3px;
    padding-bottom: 12px;
}
.nav-rail a {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 43px;
    height: 43px;
    border-radius: 15px;
    color: #F7F2FC !important;
    font-size: 19px;
    text-decoration: none !important;
    filter: grayscale(1) brightness(1.8);
    transition: transform .25s var(--ease), background .25s, box-shadow .25s, filter .25s;
}
.nav-rail a:hover {
    transform: translateY(-2px);
    background: rgba(255,255,255,0.075);
    filter: grayscale(0) brightness(1.15);
}
.nav-rail a.active {
    background: linear-gradient(110deg, rgba(192,132,252,0.22), rgba(167,139,250,0.10));
    box-shadow: inset 0 0 0 1px rgba(216,180,254,0.26), -8px 0 22px -13px #D8B4FE, 0 0 22px rgba(192,132,252,0.22);
    filter: grayscale(0) brightness(1.15);
}
.nav-panel {
    padding: 22px 15px 17px;
    min-width: 0;
    animation: nav-open .42s var(--ease) both;
}
@keyframes nav-open {
    from { opacity: .65; transform: translateX(-7px) scale(.985); }
    to { opacity: 1; transform: translateX(0) scale(1); }
}
.nav-panel-brand {
    display: flex;
    align-items: center;
    gap: 8px;
    color: #F8F4FC;
    font-size: 13px;
    font-weight: 750;
    letter-spacing: .15px;
    padding: 1px 5px 21px;
    margin-bottom: 10px;
    border-bottom: 1px solid rgba(255,255,255,0.075);
}
.nav-panel-brand-mark { font-size: 20px; line-height: 1; }
.nav-list { display: flex; flex-direction: column; gap: 7px; }
.nav-list a {
    position: relative;
    display: flex;
    align-items: center;
    gap: 11px;
    min-height: 43px;
    padding: 9px 11px;
    border: 1px solid transparent;
    border-radius: 17px;
    color: #E9E2F0 !important;
    text-decoration: none !important;
    font-size: 12px;
    font-weight: 550;
    line-height: 1.25;
    transition: background .25s var(--ease), border-color .25s, box-shadow .25s, transform .25s;
}
.nav-list a .nav-label-icon { display: none; }
.nav-list a:hover, .nav-list a:focus-visible {
    background: rgba(255,255,255,0.055);
    border-color: rgba(255,255,255,0.09);
    transform: translateX(2px);
}
.nav-list a.active {
    background: linear-gradient(100deg, rgba(192,132,252,0.23), rgba(167,139,250,0.075));
    border-color: rgba(216,180,254,0.28);
    box-shadow: inset 0 1px 0 rgba(255,255,255,0.12), 0 0 24px rgba(192,132,252,0.17), -9px 0 20px -15px #D8B4FE;
    color: #FFFFFF !important;
}
.nav-list a.active::before {
    content: "";
    position: absolute;
    left: -15px;
    top: 10px;
    bottom: 10px;
    width: 3px;
    border-radius: 0 4px 4px 0;
    background: #D8B4FE;
    box-shadow: 0 0 13px 3px rgba(192,132,252,0.75);
}
.nav-separator { height: 1px; background: rgba(255,255,255,0.075); margin: 13px 5px 10px; }
.nav-footer { color: rgba(233,226,240,0.42); font-size: 10px; letter-spacing: 1.4px; padding: 15px 5px 0; }
/* ---------- Appearance settings panel ---------- */
.appearance-section { scroll-margin-top: 42px; margin-top: 34px; }
.appearance-card {
    position: relative; overflow: hidden; padding: 25px;
    border: 1px solid rgba(192,132,252,0.22); border-radius: 22px;
    background: linear-gradient(145deg, rgba(36,22,51,0.82), rgba(16,9,29,0.88));
    box-shadow: 0 18px 48px rgba(0,0,0,0.24), inset 0 1px 0 rgba(255,255,255,0.055);
    backdrop-filter: blur(22px); -webkit-backdrop-filter: blur(22px);
}
.appearance-card::before { content: ""; position: absolute; width: 230px; height: 230px; right: -100px; top: -135px; border-radius: 50%; background: radial-gradient(circle, rgba(192,132,252,0.20), transparent 68%); pointer-events: none; }
.appearance-kicker { color: #C084FC; font-size: 10px; font-weight: 800; letter-spacing: 1.8px; margin-bottom: 8px; }
.appearance-title { color: #F8FAFC; font-size: 22px; font-weight: 800; letter-spacing: -.5px; margin-bottom: 6px; }
.appearance-description { color: #BBA9D5; font-size: 13px; line-height: 1.65; margin-bottom: 22px; }
.palette-current { display: flex; align-items: center; gap: 15px; padding: 16px 18px; border-radius: 16px; border: 1px solid rgba(216,180,254,0.32); background: rgba(192,132,252,0.075); box-shadow: 0 0 24px rgba(192,132,252,0.09), inset 0 1px 0 rgba(255,255,255,0.045); }
.palette-orb { width: 39px; height: 39px; flex: 0 0 39px; border-radius: 50%; background: #C084FC; border: 3px solid rgba(255,255,255,0.82); box-shadow: 0 0 0 4px rgba(192,132,252,0.18), 0 0 23px rgba(192,132,252,0.50); }
.palette-name { color: #F8FAFC; font-size: 13px; font-weight: 750; }
.palette-meta { color: #BBA9D5; font-size: 11px; margin-top: 3px; }
.palette-selected { margin-left: auto; color: #D8B4FE; font-size: 10px; font-weight: 800; letter-spacing: .8px; }
.palette-coming-soon { display: flex; align-items: center; gap: 10px; margin-top: 12px; padding: 13px 15px; border: 1px dashed rgba(255,255,255,0.13); border-radius: 14px; color: rgba(233,226,240,0.56); font-size: 11px; }
.palette-coming-soon span { color: #C4B5FD; font-size: 16px; }
@media (max-width: 700px) { .appearance-card { padding: 19px; } .appearance-title { font-size: 19px; } }

@media (max-width: 700px) {
    .nav-shell { grid-template-columns: 52px minmax(0,1fr); gap: 9px; }
    .nav-rail { border-radius: 25px; }
    .nav-panel { border-radius: 25px; padding: 18px 11px 14px; }
    .nav-list a { font-size: 11px; padding-left: 8px; padding-right: 7px; }
}

/* ---------- Header and hero ---------- */
.top-bar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; padding: 12px 18px; border: 1px solid var(--line); border-radius: var(--r); background: var(--glass); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); box-shadow: var(--shadow); }
.top-title { color: var(--text); font-weight: 700; font-size: 14px; }
.top-brand { color: var(--blue); font-weight: 800; letter-spacing: 3px; margin-right: 12px; }
.top-status { display: flex; align-items: center; gap: 9px; color: var(--muted); font-size: 12px; }
.soc-hero { position: relative; overflow: hidden; margin-bottom: 20px; padding: 40px 44px; min-height: 270px; border: 1px solid var(--line); border-radius: 24px; background: radial-gradient(circle at 82% 45%, rgba(192,132,252,0.18), transparent 36%), linear-gradient(120deg, rgba(255,255,255,0.065), rgba(255,255,255,0.02)); backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px); box-shadow: var(--shadow); animation: rise .7s var(--ease); }
.soc-hero::before { content: ""; position: absolute; inset: 0; background-image: linear-gradient(rgba(255,255,255,0.035) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.035) 1px, transparent 1px); background-size: 34px 34px; -webkit-mask-image: linear-gradient(90deg, transparent 30%, #000); mask-image: linear-gradient(90deg, transparent 30%, #000); }
.hero-content { position: relative; z-index: 2; max-width: 640px; }
.hero-brand { color: var(--blue); font-size: 11px; font-weight: 700; letter-spacing: 3.5px; margin-bottom: 18px; }
.hero-title { color: var(--text); font-size: clamp(34px,4.6vw,54px); font-weight: 800; line-height: 1.07; letter-spacing: -0.035em; margin-bottom: 14px; }
.hero-title span { background: linear-gradient(90deg, var(--blue), var(--violet)); -webkit-background-clip: text; background-clip: text; color: transparent; }
.hero-description { color: var(--muted); font-size: 15px; line-height: 1.75; max-width: 510px; }
.hero-bottom { display: flex; align-items: center; flex-wrap: wrap; gap: 14px; margin-top: 24px; }
.hero-status { display: inline-flex; align-items: center; gap: 10px; padding: 8px 15px; border-radius: 30px; border: 1px solid rgba(52,211,153,0.3); background: rgba(52,211,153,0.08); color: var(--ok); font-size: 11px; font-weight: 700; letter-spacing: 1px; }
.hero-tag { color: var(--muted); font-size: 11px; letter-spacing: 1px; }
.live-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--ok); animation: pulse 2s infinite; }
.hero-visual { position: absolute; right: 8%; top: 50%; width: 220px; height: 220px; transform: translateY(-50%); display: flex; align-items: center; justify-content: center; }
.hero-orbit { position: absolute; inset: 0; border-radius: 50%; border: 1px solid rgba(192,132,252,0.28); box-shadow: 0 0 0 28px rgba(167,139,250,0.04), 0 0 70px rgba(192,132,252,0.16); animation: orbit 20s linear infinite; }
.hero-orbit::before { content: ""; position: absolute; top: 22px; left: 34px; width: 8px; height: 8px; border-radius: 50%; background: var(--blue); box-shadow: 0 0 16px var(--blue); }
.hero-shield { font-size: 92px; filter: drop-shadow(0 0 28px rgba(192,132,252,0.55)); animation: float 6s ease-in-out infinite; }
@keyframes orbit { to { transform: rotate(360deg); } }
@keyframes float { 50% { transform: translateY(-8px); } }
.scan-row { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; color: var(--muted); font-size: 11px; letter-spacing: .8px; }
.scan-row .live-dot { margin-right: 8px; }

/* ---------- Section headings ---------- */
.section-heading { display: flex; align-items: center; gap: 13px; margin: 24px 0 14px; scroll-margin-top: 70px; animation: rise .5s var(--ease); }
.section-icon { width: 40px; height: 40px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; font-size: 18px; border-radius: 12px; border: 1px solid var(--line); background: linear-gradient(135deg, rgba(192,132,252,0.16), rgba(167,139,250,0.14)); box-shadow: 0 0 22px rgba(192,132,252,0.12); }
.section-title { color: var(--text); font-size: 18px; font-weight: 700; letter-spacing: -0.015em; }
.section-subtitle { color: var(--muted); font-size: 12px; margin-top: 3px; }

/* ---------- Glass cards ---------- */
.kpi-card, .login-summary, .health-card, .activity-feed, [data-testid="stMetric"] { border: 1px solid var(--line); border-radius: var(--r); background: var(--glass); box-shadow: var(--shadow); transition: transform .25s var(--ease), border-color .25s, box-shadow .25s, background .25s; }
.kpi-card:hover, .login-summary:hover, .health-card:hover, [data-testid="stMetric"]:hover { transform: translateY(-3px); border-color: var(--line-hi); background: var(--glass-hi); box-shadow: 0 0 24px rgba(192,132,252,0.14), 0 14px 34px rgba(0,0,0,0.32); }
.kpi-card { --accent: #C084FC; position: relative; overflow: hidden; padding: 18px 20px; margin-bottom: 6px; min-height: 142px; animation: rise .55s var(--ease); }
.kpi-card::after { content: ""; position: absolute; right: -45px; top: -55px; width: 140px; height: 140px; border-radius: 50%; background: radial-gradient(circle, var(--accent), transparent 68%); opacity: .2; pointer-events: none; }
.kpi-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.kpi-label { color: var(--muted); font-size: 12px; font-weight: 600; letter-spacing: .3px; }
.kpi-icon { font-size: 16px; width: 32px; height: 32px; display: flex; align-items: center; justify-content: center; border-radius: 9px; border: 1px solid var(--line); background: var(--glass); }
.kpi-value { color: var(--text); font-size: 36px; font-weight: 800; letter-spacing: -0.03em; font-variant-numeric: tabular-nums; line-height: 1.2; margin-top: 6px; animation: rise .8s var(--ease); }
.kpi-note { color: var(--muted); font-size: 11px; }
[data-testid="stMetric"] { padding: 18px 20px; }
[data-testid="stMetricLabel"] p { color: var(--muted) !important; font-size: 12px; font-weight: 600; }
[data-testid="stMetricValue"] { color: var(--text) !important; font-weight: 800; font-variant-numeric: tabular-nums; }

/* ---------- Containers and charts ---------- */
[data-testid="stVerticalBlockBorderWrapper"] { border-radius: var(--r-lg); }
.chart-heading-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 15px; }
.chart-heading { color: var(--text); font-size: 16px; font-weight: 700; }
.chart-pill, .severity-overview-tag { padding: 5px 11px; border-radius: 20px; border: 1px solid rgba(192,132,252,0.25); background: rgba(192,132,252,0.09); color: #D8B4FE; font-size: 10px; font-weight: 700; letter-spacing: .7px; white-space: nowrap; }
.login-summary-row { display: flex; gap: 12px; margin-bottom: 16px; }
.login-summary { flex: 1; min-width: 0; padding: 14px 16px; }
.summary-label { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 12px; margin-bottom: 8px; }
.summary-dot { display: inline-block; flex-shrink: 0; width: 8px; height: 8px; border-radius: 50%; }
.summary-value { font-size: 27px; font-weight: 750; font-variant-numeric: tabular-nums; }
[data-testid="stVegaLiteChart"], [data-testid="stArrowVegaLiteChart"] { border-radius: var(--r); }
#vg-tooltip-element { background: #1D122B !important; color: var(--text) !important; border: 1px solid var(--line) !important; border-radius: var(--r-sm) !important; box-shadow: 0 12px 30px rgba(0,0,0,.45) !important; }
#vg-tooltip-element td.key { color: var(--muted) !important; }

/* ---------- Severity distribution ---------- */
.severity-panel { padding: 6px 4px; }
.severity-overview { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 15px 18px; margin-bottom: 22px; border-radius: var(--r); border: 1px solid var(--line); background: linear-gradient(110deg, rgba(192,132,252,0.10), rgba(167,139,250,0.07)); }
.severity-overview-label { color: var(--muted); font-size: 12px; font-weight: 600; }
.severity-overview-value { color: var(--text); font-size: 28px; font-weight: 800; margin-top: 3px; }
.severity-row { margin-bottom: 20px; }
.severity-row-header { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 9px; }
.severity-row-left { display: flex; align-items: center; gap: 11px; }
.severity-icon { width: 34px; height: 34px; display: flex; align-items: center; justify-content: center; border-radius: 10px; font-size: 13px; }
.severity-row-name { color: var(--text); font-size: 12px; font-weight: 700; letter-spacing: .6px; }
.severity-row-description, .severity-row-percent { color: var(--muted); font-size: 11px; margin-top: 2px; }
.severity-row-right { text-align: right; }
.severity-row-count { font-size: 18px; font-weight: 800; }
.severity-progress-track { width: 100%; height: 8px; overflow: hidden; border-radius: 20px; background: rgba(255,255,255,0.06); }
.severity-progress-fill { height: 100%; border-radius: 20px; box-shadow: 0 0 12px currentColor; animation: grow .9s var(--ease); transform-origin: left; }
@keyframes grow { from { transform: scaleX(0); } }
.severity-bottom-note { display: flex; justify-content: space-between; gap: 10px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 11px; }
.severity-bottom-note strong { color: #D8B4FE; }

/* ---------- Threat feed and alerts ---------- */
.activity-feed { padding: 14px 16px; margin-bottom: 9px; animation: rise .45s var(--ease); }
.activity-feed:hover { transform: translateX(4px); border-color: var(--line-hi); background: var(--glass-hi); }
.feed-alert { color: var(--text); font-size: 14px; font-weight: 600; margin-bottom: 6px; }
.feed-ip { color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.feed-severity, .sev-badge { display: inline-block; padding: 4px 10px; border-radius: 20px; border: 1px solid currentColor; font-size: 10px; font-weight: 800; letter-spacing: .6px; }
.feed-high { color: var(--crit); background: rgba(248,113,113,0.12); }
.feed-medium { color: var(--warn); background: rgba(251,191,36,0.11); }
.feed-low { color: var(--ok); background: rgba(52,211,153,0.11); }
.feed-empty { padding: 22px; text-align: center; color: var(--ok); border-radius: var(--r); border: 1px solid rgba(52,211,153,0.22); background: rgba(52,211,153,0.07); }
.high-threat-alert { padding: 15px 18px; border-radius: var(--r); border: 1px solid rgba(248,113,113,0.38); border-left: 3px solid var(--crit); background: linear-gradient(90deg, rgba(248,113,113,0.14), rgba(248,113,113,0.04)); color: #FCA5A5; font-weight: 700; box-shadow: 0 0 28px rgba(248,113,113,0.10); }

/* ---------- Premium glass SOC tables ---------- */
.soc-table-container {
    width: 100%;
    max-height: 420px;
    overflow: auto;
    position: relative;
    border: 1px solid rgba(192,132,252,0.19);
    border-radius: 17px;
    background: linear-gradient(145deg, rgba(36,22,51,0.88), rgba(16,9,29,0.94));
    box-shadow: 0 14px 38px rgba(0,0,0,0.22), inset 0 1px 0 rgba(255,255,255,0.035);
    scrollbar-width: thin;
    scrollbar-color: rgba(192,132,252,0.38) rgba(255,255,255,0.025);
}
.soc-table-container::-webkit-scrollbar { width: 8px; height: 8px; }
.soc-table-container::-webkit-scrollbar-track { background: rgba(255,255,255,0.025); border-radius: 20px; }
.soc-table-container::-webkit-scrollbar-thumb { background: rgba(192,132,252,0.32); border-radius: 20px; }
.soc-table-container::-webkit-scrollbar-thumb:hover { background: rgba(192,132,252,0.55); }
.soc-table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    color: var(--text);
    font-size: 13px;
    min-width: 560px;
}
.soc-table thead th {
    position: sticky;
    top: 0;
    z-index: 3;
    padding: 15px 17px;
    text-align: left;
    white-space: nowrap;
    background: linear-gradient(180deg, rgba(48,33,63,0.98), rgba(36,22,51,0.98));
    color: #D8B4FE;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1px;
    text-transform: uppercase;
    border-bottom: 1px solid rgba(192,132,252,0.22);
    box-shadow: 0 5px 12px rgba(0,0,0,0.12);
}
.soc-table thead th:first-child { border-top-left-radius: 15px; }
.soc-table thead th:last-child { border-top-right-radius: 15px; }
.soc-table tbody td {
    padding: 13px 17px;
    white-space: nowrap;
    color: #F4EDFF;
    font-variant-numeric: tabular-nums;
    border-bottom: 1px solid rgba(255,255,255,0.045);
    transition: background .18s ease, color .18s ease;
}
.soc-table tbody tr:nth-child(even) td { background: rgba(255,255,255,0.018); }
.soc-table tbody tr:last-child td { border-bottom: 0; }
.soc-table tbody tr:hover td {
    background: linear-gradient(90deg, rgba(192,132,252,0.105), rgba(167,139,250,0.045));
    color: #FFFFFF;
}
.soc-table tbody tr:hover td:first-child { box-shadow: inset 3px 0 0 #C084FC; }
.soc-table .severity-high {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 999px;
    color: #FCA5A5 !important;
    background: rgba(248,113,113,0.11);
    border: 1px solid rgba(248,113,113,0.28);
    font-size: 10px;
    font-weight: 800;
    letter-spacing: .55px;
}
.soc-table .severity-medium {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 999px;
    color: #FCD34D !important;
    background: rgba(251,191,36,0.10);
    border: 1px solid rgba(251,191,36,0.25);
    font-size: 10px;
    font-weight: 800;
    letter-spacing: .55px;
}
.soc-table .severity-low {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 999px;
    color: #6EE7B7 !important;
    background: rgba(52,211,153,0.10);
    border: 1px solid rgba(52,211,153,0.25);
    font-size: 10px;
    font-weight: 800;
    letter-spacing: .55px;
}
/* Streamlit-native tables used in a few incident/evidence views */
[data-testid="stDataFrame"] {
    border: 1px solid rgba(192,132,252,0.20) !important;
    border-radius: 16px !important;
    overflow: hidden !important;
    background: rgba(29,18,43,0.76) !important;
    box-shadow: 0 12px 30px rgba(0,0,0,0.18);
}
[data-testid="stDataFrame"] [role="grid"] {
    background: rgba(29,18,43,0.76) !important;
}
[data-testid="stDataFrame"] [role="columnheader"] {
    background: #241633 !important;
    color: #D8B4FE !important;
    font-weight: 800 !important;
    border-bottom: 1px solid rgba(192,132,252,0.22) !important;
}
[data-testid="stDataFrame"] [role="gridcell"] {
    color: #F4EDFF !important;
    border-bottom: 1px solid rgba(255,255,255,0.045) !important;
}
[data-testid="stDataFrame"] [role="row"]:hover [role="gridcell"] {
    background: rgba(192,132,252,0.09) !important;
}

/* ---------- Data source panel and uploader ---------- */
.st-key-data_source_panel { border: 1px solid var(--line) !important; border-radius: var(--r-lg); padding: 22px !important; background: radial-gradient(circle at 100% 0%, rgba(167,139,250,0.15), transparent 45%), var(--glass); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px); box-shadow: var(--shadow); }
.st-key-data_source_panel [role="radiogroup"] { gap: 10px; }
.st-key-data_source_panel [role="radiogroup"] > label { margin: 0; padding: 10px 16px; border-radius: var(--r-sm); border: 1px solid var(--line); background: var(--glass); transition: border-color .2s, background .2s; }
.st-key-data_source_panel [role="radiogroup"] > label:hover { border-color: var(--line-hi); }
.st-key-data_source_panel [role="radiogroup"] > label:has(input:checked) { border-color: var(--blue); background: rgba(192,132,252,0.11); box-shadow: 0 0 18px rgba(192,132,252,0.14); }
[data-testid="stFileUploaderDropzone"] { padding: 22px; border-radius: var(--r) !important; border: 1.5px dashed rgba(192,132,252,0.35) !important; background: linear-gradient(135deg, rgba(192,132,252,0.07), rgba(167,139,250,0.05)) !important; transition: border-color .25s, box-shadow .25s, transform .25s var(--ease); }
[data-testid="stFileUploaderDropzone"]:hover, [data-testid="stFileUploaderDropzone"]:focus-within { border-color: var(--blue) !important; box-shadow: 0 0 26px rgba(192,132,252,0.18); transform: translateY(-2px); }
[data-testid="stFileUploaderFile"] { padding: 8px 12px; border-radius: var(--r-sm); border: 1px solid rgba(52,211,153,0.28); background: rgba(52,211,153,0.07); animation: rise .35s var(--ease); }
[data-testid="stAlert"] > div { border-radius: var(--r) !important; border: 1px solid var(--line); }

/* ---------- Inputs, buttons, expanders, forms ---------- */
div[data-baseweb="select"] > div, div[data-baseweb="input"], div[data-baseweb="textarea"] { background: rgba(15,23,42,0.85) !important; border-color: var(--line) !important; border-radius: var(--r-sm) !important; color: var(--text) !important; transition: border-color .2s, box-shadow .2s; }
div[data-baseweb="select"] > div:hover, div[data-baseweb="input"]:hover, div[data-baseweb="textarea"]:hover { border-color: var(--line-hi) !important; }
div[data-baseweb="input"]:focus-within, div[data-baseweb="textarea"]:focus-within, div[data-baseweb="select"] > div:focus-within { border-color: var(--blue) !important; box-shadow: 0 0 0 3px rgba(192,132,252,0.15); }
div[data-baseweb="popover"] > div { border-radius: var(--r-sm); animation: rise .18s var(--ease); }
div[data-baseweb="popover"] ul, li[role="option"] { background: #211432 !important; color: var(--text) !important; }
li[role="option"]:hover, li[role="option"][aria-selected="true"] { background: #30213F !important; }
.stButton button, .stDownloadButton button, .stFormSubmitButton button { border-radius: var(--r-sm); border: 1px solid var(--line); background: var(--glass-hi); color: var(--text); font-weight: 600; transition: transform .2s var(--ease), box-shadow .2s, border-color .2s, background .2s; }
.stButton button:hover, .stDownloadButton button:hover, .stFormSubmitButton button:hover { transform: translateY(-1px); border-color: var(--blue); color: #fff; box-shadow: 0 0 20px rgba(192,132,252,0.22); }
.stButton button:active, .stDownloadButton button:active, .stFormSubmitButton button:active { transform: translateY(0) scale(.99); }
.stDownloadButton button, .stFormSubmitButton button, .stButton button[kind="primary"] { background: linear-gradient(135deg, #7C3AED, #6D28D9); border-color: rgba(167,139,250,0.5); }
.stButton button:disabled { opacity: .9; transform: none; box-shadow: none; }
.stButton button:disabled:not([kind="primary"]) { opacity: .45; }
.st-key-refresh_dashboard button { width: 46px; min-width: 46px; height: 46px; padding: 0; border-radius: 50%; font-size: 24px; }
.st-key-refresh_dashboard button:hover { transform: rotate(35deg); }
[data-testid="stExpander"] details { border-radius: var(--r); border: 1px solid var(--line); background: var(--glass); transition: border-color .25s; }
[data-testid="stExpander"] details:hover { border-color: var(--line-hi); }
[data-testid="stExpander"] details[open] > div { animation: rise .3s var(--ease); }
[data-testid="stForm"] { padding: 20px; border-radius: var(--r-lg); border: 1px solid var(--line); background: var(--glass); box-shadow: var(--shadow); }
[data-testid="stCheckbox"] > label { width: 100%; padding: 9px 12px; border-radius: var(--r-sm); border: 1px solid transparent; transition: background .2s, border-color .2s; }
[data-testid="stCheckbox"] > label:hover { background: var(--glass); border-color: var(--line); }
[data-testid="stSpinner"] { padding: 12px 16px; border-radius: var(--r); border: 1px solid var(--line); background: var(--glass); }

/* ---------- System health and footer ---------- */
.health-grid { display: grid; grid-template-columns: repeat(4,1fr); gap: 13px; margin-top: 12px; }
.health-card { padding: 18px; }
.health-label { color: var(--muted); font-size: 12px; margin-bottom: 11px; }
.health-value { color: var(--text); font-size: 17px; font-weight: 700; }
.health-green { color: var(--ok); }
.health-red { color: var(--crit); }
.health-dot { display: inline-block; width: 8px; height: 8px; margin-right: 4px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 10px var(--ok); }
.health-dot-red { background: var(--crit); box-shadow: 0 0 10px var(--crit); }
.soc-footer { text-align: center; padding: 20px 10px; color: var(--muted); font-size: 11px; letter-spacing: 1.5px; }
.soc-footer span { color: var(--blue); font-weight: 800; }

/* ---------- Responsive and accessibility ---------- */
@media (max-width: 850px) { .hero-visual { opacity: .22; right: -30px; } .health-grid { grid-template-columns: repeat(2,1fr); } }
@media (max-width: 600px) {
    .soc-hero { padding: 26px 20px; } .hero-visual { display: none; } .hero-title { font-size: 34px; }
    .login-summary-row { gap: 8px; } .chart-pill { display: none; } .kpi-card { min-height: 120px; } .kpi-value { font-size: 30px; }
    .soc-hero, [data-testid="stSidebar"], .st-key-data_source_panel { backdrop-filter: none; -webkit-backdrop-filter: none; }
}
@media (prefers-reduced-motion: reduce) {
    html { scroll-behavior: auto; }
    *, *::before, *::after { animation: none !important; transition: none !important; }
}
</style>

<style>
/* ---------- Live palette theme: applied across the entire SOC ---------- */
:root {
    --bg: #10091D !important;
    --bg2: #1D122B !important;
    --blue: #C084FC !important;
    --violet: #A78BFA !important;
    --line-hi: rgba(192,132,252,0.48) !important;
    --theme-accent: #C084FC;
    --theme-accent2: #A78BFA;
    --theme-highlight: #D8B4FE;
    --theme-rgb: 192,132,252;
    --theme-rgb2: 167,139,250;
}
.stApp {
    background:
      radial-gradient(circle at 12% 18%, rgba(192,132,252,0.17), transparent 31%),
      radial-gradient(circle at 86% 76%, rgba(167,139,250,0.16), transparent 34%),
      linear-gradient(145deg, var(--bg), var(--bg2) 58%, var(--bg)) !important;
}
.stApp::before {
    background:
      radial-gradient(circle at 22% 26%, rgba(192,132,252,0.22), transparent 30%),
      radial-gradient(circle at 78% 68%, rgba(167,139,250,0.20), transparent 32%),
      radial-gradient(circle at 55% 48%, rgba(192,132,252,0.08), transparent 45%) !important;
}
.stApp::after {
    background:
      radial-gradient(circle at 80% 18%, rgba(216,180,254,0.13), transparent 26%),
      radial-gradient(circle at 18% 80%, rgba(167,139,250,0.16), transparent 28%) !important;
}
.top-bar, .soc-hero, .kpi-card, .login-summary, .health-card,
.activity-feed, [data-testid="stMetric"], .glass-panel,
.appearance-card, .soc-table-container,
[data-testid="stDataFrame"] {
    border-color: rgba(192,132,252,0.28) !important;
    box-shadow:
      0 0 22px rgba(192,132,252,0.10),
      0 12px 34px rgba(0,0,0,0.25),
      inset 0 1px 0 rgba(255,255,255,0.055) !important;
}
.kpi-card:hover, .login-summary:hover, .health-card:hover,
[data-testid="stMetric"]:hover, .soc-table-container:hover {
    border-color: rgba(192,132,252,0.62) !important;
    box-shadow: 0 0 28px rgba(192,132,252,0.23), 0 16px 38px rgba(0,0,0,0.32) !important;
}
.top-brand, .hero-brand, .hero-title span, .section-title,
.appearance-kicker, .palette-selected {
    color: var(--theme-highlight) !important;
}
.section-icon, .kpi-icon {
    border-color: rgba(192,132,252,0.35) !important;
    background: linear-gradient(135deg, rgba(192,132,252,0.22), rgba(167,139,250,0.13)) !important;
    box-shadow: 0 0 22px rgba(192,132,252,0.18) !important;
}
.nav-rail, .nav-panel {
    border-color: rgba(192,132,252,0.25) !important;
    box-shadow: inset 0 1px 0 rgba(255,255,255,0.075),
      0 18px 45px rgba(0,0,0,0.42), 0 0 30px rgba(192,132,252,0.12) !important;
}
.nav-list a.active, .nav-rail a.active {
    background: linear-gradient(100deg, rgba(192,132,252,0.29), rgba(167,139,250,0.12)) !important;
    border-color: rgba(216,180,254,0.42) !important;
    box-shadow: inset 0 1px 0 rgba(255,255,255,0.12),
      0 0 25px rgba(192,132,252,0.26), -9px 0 20px -15px var(--theme-highlight) !important;
}
.nav-list a.active::before {
    background: var(--theme-highlight) !important;
    box-shadow: 0 0 13px 3px rgba(192,132,252,0.8) !important;
}
.soc-table-container {
    background: linear-gradient(145deg, rgba(29,18,43,0.92), rgba(16,9,29,0.96)) !important;
}
.soc-table thead th {
    background: linear-gradient(180deg, rgba(29,18,43,0.99), rgba(16,9,29,0.99)) !important;
    color: var(--theme-highlight) !important;
    border-bottom-color: rgba(192,132,252,0.32) !important;
}
.soc-table tbody tr:hover td {
    background: linear-gradient(90deg, rgba(192,132,252,0.16), rgba(167,139,250,0.07)) !important;
}
.soc-table tbody tr:hover td:first-child {
    box-shadow: inset 3px 0 0 var(--theme-accent) !important;
}
.appearance-card {
    background: linear-gradient(145deg, rgba(29,18,43,0.90), rgba(16,9,29,0.94)) !important;
}
.palette-current {
    border-color: rgba(192,132,252,0.48) !important;
    background: rgba(192,132,252,0.10) !important;
    box-shadow: 0 0 25px rgba(192,132,252,0.15) !important;
}
.palette-orb {
    background: var(--theme-accent) !important;
    box-shadow: 0 0 0 4px rgba(192,132,252,0.20), 0 0 25px rgba(192,132,252,0.62) !important;
}
[data-testid="stButton"] button[kind="primary"] {
    background: linear-gradient(110deg, var(--theme-accent2), var(--theme-accent)) !important;
    border-color: rgba(192,132,252,0.65) !important;
    box-shadow: 0 0 20px rgba(192,132,252,0.24) !important;
}
[data-testid="stButton"] button[kind="secondary"]:hover {
    border-color: rgba(192,132,252,0.58) !important;
    box-shadow: 0 0 18px rgba(192,132,252,0.18) !important;
}
</style>

""", unsafe_allow_html=True)

# Re-apply theme tokens at runtime so changing a palette updates the whole app.
_runtime_theme_css = r"""
<style>
:root {
 --bg: __BG__ !important; --bg2: __SURFACE__ !important;
 --blue: __ACCENT__ !important; --violet: __ACCENT2__ !important;
 --line-hi: rgba(__RGB__,.52) !important;
 --theme-accent: __ACCENT__; --theme-accent2: __ACCENT2__;
 --theme-highlight: __HIGHLIGHT__; --theme-rgb: __RGB__; --theme-rgb2: __RGB2__;
}
.stApp {
 background:
  radial-gradient(circle at 14% 18%,rgba(var(--theme-rgb),.18),transparent 32%),
  radial-gradient(circle at 84% 76%,rgba(var(--theme-rgb2),.17),transparent 34%),
  linear-gradient(145deg,var(--bg),var(--bg2) 58%,var(--bg)) !important;
}
.stApp::before {
 background: radial-gradient(circle at 22% 26%,rgba(var(--theme-rgb),.23),transparent 30%),
 radial-gradient(circle at 78% 68%,rgba(var(--theme-rgb2),.20),transparent 32%) !important;
}
.stApp::after {
 background: radial-gradient(circle at 80% 18%,rgba(var(--theme-rgb),.14),transparent 26%),
 radial-gradient(circle at 18% 80%,rgba(var(--theme-rgb2),.16),transparent 28%) !important;
}
.top-bar,.soc-hero,.kpi-card,.login-summary,.health-card,.activity-feed,
[data-testid="stMetric"],.glass-panel,.appearance-card,.soc-table-container,
.st-key-data_source_panel,.st-key-live_monitoring_panel,
[data-testid="stDataFrame"],.nav-rail,.nav-panel {
 border-color:rgba(var(--theme-rgb),.30) !important;
 box-shadow:0 0 24px rgba(var(--theme-rgb),.12),0 14px 36px rgba(0,0,0,.28),
 inset 0 1px 0 rgba(255,255,255,.055) !important;
}
.kpi-card:hover,.login-summary:hover,.health-card:hover,[data-testid="stMetric"]:hover {
 border-color:rgba(var(--theme-rgb),.65) !important;
 box-shadow:0 0 30px rgba(var(--theme-rgb),.24),0 16px 38px rgba(0,0,0,.34) !important;
}
.top-brand,.hero-brand,.hero-title span,.appearance-kicker,.palette-selected {
 color:var(--theme-highlight) !important;
}
.section-icon,.kpi-icon {
 border-color:rgba(var(--theme-rgb),.38) !important;
 background:linear-gradient(135deg,rgba(var(--theme-rgb),.23),rgba(var(--theme-rgb2),.13)) !important;
 box-shadow:0 0 22px rgba(var(--theme-rgb),.20) !important;
}
.nav-list a.active,.nav-rail a.active {
 background:linear-gradient(100deg,rgba(var(--theme-rgb),.30),rgba(var(--theme-rgb2),.13)) !important;
 border-color:rgba(var(--theme-rgb),.45) !important;
 box-shadow:0 0 25px rgba(var(--theme-rgb),.26) !important;
}
.nav-list a.active::before { background:var(--theme-highlight) !important; box-shadow:0 0 14px 3px rgba(var(--theme-rgb),.8) !important; }
.soc-table-container,.appearance-card {
 background:linear-gradient(145deg,__SURFACE_RGBA__,__BG_RGBA__) !important;
}
.soc-table thead th {
 background:linear-gradient(180deg,__SURFACE_RGBA__,__BG_RGBA__) !important;
 color:var(--theme-highlight) !important;
 border-bottom-color:rgba(var(--theme-rgb),.34) !important;
}
.soc-table tbody tr:hover td { background:linear-gradient(90deg,rgba(var(--theme-rgb),.17),rgba(var(--theme-rgb2),.08)) !important; }
.soc-table tbody tr:hover td:first-child { box-shadow:inset 3px 0 0 var(--theme-accent) !important; }
.palette-current { border-color:rgba(var(--theme-rgb),.5) !important; background:rgba(var(--theme-rgb),.11) !important; box-shadow:0 0 25px rgba(var(--theme-rgb),.16) !important; }
.palette-orb { background:var(--theme-accent) !important; box-shadow:0 0 0 4px rgba(var(--theme-rgb),.2),0 0 25px rgba(var(--theme-rgb),.65) !important; }
.stButton button[kind="primary"] {
 background:linear-gradient(120deg,var(--theme-accent2),var(--theme-accent)) !important;
 border-color:rgba(var(--theme-rgb),.65) !important;
 box-shadow:0 0 20px rgba(var(--theme-rgb),.25) !important;
}
.stButton button:hover,.stDownloadButton button:hover,.stFormSubmitButton button:hover {
 border-color:rgba(var(--theme-rgb),.65) !important;
 box-shadow:0 0 20px rgba(var(--theme-rgb),.22) !important;
}
</style>
"""
_runtime_theme_css = (_runtime_theme_css
 .replace("__BG__", ACTIVE_PALETTE["bg"])
 .replace("__SURFACE__", ACTIVE_PALETTE["surface"])
 .replace("__ACCENT__", ACTIVE_PALETTE["accent"])
 .replace("__ACCENT2__", ACTIVE_PALETTE["accent2"])
 .replace("__HIGHLIGHT__", ACTIVE_PALETTE["highlight"])
 .replace("__RGB__", ACTIVE_PALETTE["rgb"])
 .replace("__RGB2__", ACTIVE_PALETTE["rgb2"])
 .replace("__SURFACE_RGBA__", f'rgba({hex_rgb(ACTIVE_PALETTE["surface"])},.93)')
 .replace("__BG_RGBA__", f'rgba({hex_rgb(ACTIVE_PALETTE["bg"])},.97)'))
st.markdown(_runtime_theme_css, unsafe_allow_html=True)

# Normalize every button state to the active palette, including tertiary/default buttons.
st.markdown("""
<style>
[data-testid="stButton"] button, [data-testid="stDownloadButton"] button,
[data-testid="stFormSubmitButton"] button {
    color: var(--text) !important;
    border-color: rgba(var(--theme-rgb), .34) !important;
    background: linear-gradient(135deg, rgba(var(--theme-rgb), .13), rgba(var(--theme-rgb2), .075)) !important;
}
[data-testid="stButton"] button[kind="primary"],
[data-testid="stDownloadButton"] button,
[data-testid="stFormSubmitButton"] button {
    background: linear-gradient(120deg, rgba(var(--theme-rgb2), .92), rgba(var(--theme-rgb), .92)) !important;
    border-color: rgba(var(--theme-rgb), .62) !important;
}
[data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover,
[data-testid="stFormSubmitButton"] button:hover {
    color: #fff !important;
    border-color: rgba(var(--theme-rgb), .78) !important;
    background: linear-gradient(120deg, rgba(var(--theme-rgb2), .30), rgba(var(--theme-rgb), .28)) !important;
    box-shadow: 0 0 18px rgba(var(--theme-rgb), .20) !important;
}
</style>
""", unsafe_allow_html=True)


# Top-bar palette circles: styling (one colour per palette) and click callback.
def _select_soc_palette_top(palette_key):
    st.session_state["soc_color_palette"] = palette_key


_active_palette_key = st.session_state.get("soc_color_palette", "original")
_topbar_circle_css = ""
for _pk, _pal in SOC_PALETTES.items():
    _is_active = _pk == _active_palette_key
    _ring = (
        f'0 0 0 2px #FFFFFF, 0 0 16px rgba({_pal["rgb"]},.9)'
        if _is_active else
        f'0 0 0 1px rgba(255,255,255,.38), 0 0 8px rgba({_pal["rgb"]},.35)'
    )
    _topbar_circle_css += (
        f'.stApp .st-key-top_bar .st-key-soc_topbar_palette_{_pk} button,'
        f'.stApp .st-key-top_bar .st-key-soc_topbar_palette_{_pk} button:hover,'
        f'.stApp .st-key-top_bar .st-key-soc_topbar_palette_{_pk} button:focus {{'
        f'background: linear-gradient(135deg, {_pal["highlight"]}, {_pal["accent"]} 55%, {_pal["accent2"]}) !important;'
        f'box-shadow: {_ring} !important; border: none !important; color: transparent !important;}}'
    )

if "soc_topbar_palettes_open" not in st.session_state:
    st.session_state["soc_topbar_palettes_open"] = False


def _toggle_topbar_palettes():
    st.session_state["soc_topbar_palettes_open"] = not st.session_state["soc_topbar_palettes_open"]


_palettes_open = bool(st.session_state.get("soc_topbar_palettes_open", False))
_rainbow_ring = (
    "0 0 0 2px rgba(255,255,255,.85), 0 0 16px rgba(255,79,216,.7), 0 0 26px rgba(34,211,238,.6), 0 0 38px rgba(255,159,28,.45)"
    if _palettes_open else
    "0 0 10px rgba(255,79,216,.5), 0 0 18px rgba(34,211,238,.4), 0 0 28px rgba(255,159,28,.3)"
)

st.markdown(
    """
<style>
.st-key-top_bar {
    padding: 8px 18px !important;
    border: 1px solid rgba(var(--theme-rgb),.30) !important;
    border-radius: var(--r) !important;
    background: var(--glass) !important;
    backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
    box-shadow: var(--shadow) !important;
}
.st-key-top_bar [data-testid="stHorizontalBlock"] { flex-wrap: nowrap !important; align-items: center; gap: 8px; }
.st-key-top_bar [data-testid="stColumn"] { min-width: 0 !important; }
.st-key-top_bar [data-testid="stElementContainer"] { margin: 0; }
.st-key-top_bar [data-testid="stButton"] { display: flex; justify-content: center; }
.st-key-top_bar [data-testid="stButton"] button {
    width: 24px; min-width: 24px; height: 24px; min-height: 24px; padding: 0;
    border-radius: 50% !important; font-size: 0; line-height: 0;
    transition: transform .25s var(--ease), box-shadow .25s;
}
.st-key-top_bar [data-testid="stButton"] button p { display: none; }
.st-key-top_bar [data-testid="stButton"] button:hover { transform: scale(1.2) !important; }

/* Sliding palette tray: opens to the left of the rainbow button. */
.st-key-top_bar_palettes {
    margin-left: auto; flex: none; overflow: hidden;
    transition: width .75s cubic-bezier(.22,1,.36,1), opacity .55s ease, transform .75s cubic-bezier(.22,1,.36,1);
    will-change: width, transform;
}
.st-key-top_bar_palettes [data-testid="stHorizontalBlock"] { width: 300px; flex: none; padding: 6px 8px; box-sizing: content-box; }

.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button,
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button:hover,
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button:focus {
    width: 28px; min-width: 28px; height: 28px; min-height: 28px;
    background: conic-gradient(from 0deg, #FF3B3B, #FF9F1C, #FFE94D, #3DDC84, #22D3EE, #4F7CFF, #B24BF3, #FF3B3B) !important;
    border: none !important; color: transparent !important;
    transition: transform .6s cubic-bezier(.22,1,.36,1), box-shadow .3s;
}
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button:hover { transform: rotate(60deg) scale(1.12) !important; }
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button {
    position: relative; filter: blur(1.1px) saturate(1.4); cursor: pointer;
}
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button::after {
    content: ""; position: absolute; inset: -8px; border-radius: 50%; z-index: -1; pointer-events: none;
    background: conic-gradient(from 0deg, #FF3B6B, #FF9F1C, #FFE94D, #46F08A, #22D3EE, #4F7CFF, #B266FF, #FF4FD8, #FF3B6B);
    filter: blur(11px); opacity: .6; animation: rainbow-spin 9s linear infinite;
}
@keyframes rainbow-spin { to { transform: rotate(360deg); } }
/* Desktop only: move the complete palette row toward the rainbow control,
   and tighten the row so the last colour sits close to the rainbow circle. */
@media (min-width: 701px) {
    .st-key-top_bar_palettes {
        position: relative !important;
        left: 12px !important;
    }
    .st-key-top_bar_palettes [data-testid="stHorizontalBlock"] {
        width: 250px !important;
        gap: 4px !important;
        padding-left: 2px !important;
        padding-right: 2px !important;
    }
    .st-key-top_bar_palettes [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
        min-width: 0 !important;
        padding-left: 0 !important;
        padding-right: 0 !important;
    }
}
/* Mobile-only refresh control. Keep the original desktop top bar untouched. */
.st-key-refresh_dashboard_mobile { display: none !important; }
@media (max-width: 700px) {
    .st-key-top_bar {
        padding: 8px 10px !important;
        position: relative !important;
        overflow: visible !important;
        z-index: 30 !important;
        margin-bottom: 12px !important;
    }

    /* Keep the mobile controls in a fixed, non-overlapping pair:
       rainbow on the left, refresh on the right. */
    .stApp .st-key-top_bar .st-key-soc_topbar_rainbow {
        position: absolute !important;
        top: 50% !important;
        right: 54px !important;
        width: 28px !important;
        z-index: 42 !important;
        transform: translateY(-50%) !important;
    }
    .st-key-refresh_dashboard_mobile {
        display: flex !important;
        position: absolute !important;
        top: 50% !important;
        right: 10px !important;
        width: 28px !important;
        z-index: 43 !important;
        justify-content: center !important;
        align-items: center !important;
        transform: translateY(-50%) !important;
    }
    .st-key-refresh_dashboard_mobile button {
        width: 28px !important;
        min-width: 28px !important;
        height: 28px !important;
        min-height: 28px !important;
        border-radius: 50% !important;
        padding: 0 !important;
        font-size: 20px !important;
        line-height: 1 !important;
    }
    .st-key-refresh_dashboard_mobile button p {
        display: block !important;
        font-size: 20px !important;
        line-height: 1 !important;
        margin: 0 !important;
    }

    /* Hide only the duplicate desktop refresh button on mobile. */
    .st-key-refresh_dashboard { display: none !important; }
}
</style>
<style>.st-key-top_bar { --palettes-open: """ + ("1" if _palettes_open else "0") + """; }
""" + _topbar_circle_css + """
.stApp .st-key-top_bar .st-key-soc_topbar_rainbow button { box-shadow: """ + _rainbow_ring + """ !important; transform: rotate(""" + ("180deg" if _palettes_open else "0deg") + """); }
.st-key-top_bar_palettes { width: """ + ("280px" if _palettes_open else "0px") + """; opacity: """ + ("1" if _palettes_open else "0") + """; transform: translateX(""" + ("0" if _palettes_open else "28px") + """); pointer-events: """ + ("auto" if _palettes_open else "none") + """; }
</style>
""",
    unsafe_allow_html=True
)

# Mobile palette options replace the rainbow/refresh controls inside the same bar.
# Desktop palette positioning and controls remain unchanged.
_mobile_palette_open_css = """
@keyframes mobile-controls-slide-out-right {
    0%   { transform: translate(0, -50%); opacity: 1; }
    100% { transform: translate(92px, -50%); opacity: 0; }
}
@keyframes mobile-palette-slide-in-left {
    0%   { transform: translate(64px, -50%); opacity: 0; }
    70%  { transform: translate(-3px, -50%); opacity: 1; }
    100% { transform: translate(0, -50%); opacity: 1; }
}
@keyframes mobile-color-pop-in {
    0%   { transform: translateX(16px) scale(.82); opacity: 0; }
    100% { transform: translateX(0) scale(1); opacity: 1; }
}
@media (max-width: 700px) {
    /* Let both controls glide out to the right instead of disappearing abruptly. */
    .st-key-top_bar .st-key-soc_topbar_rainbow,
    .st-key-top_bar .st-key-refresh_dashboard_mobile {
        animation: mobile-controls-slide-out-right .72s cubic-bezier(.22,1,.36,1) both !important;
        pointer-events: none !important;
    }
    .st-key-top_bar_palettes {
        position: absolute !important;
        top: 50% !important;
        right: 8px !important;
        left: auto !important;
        width: min(150px, calc(100% - 170px)) !important;
        max-width: min(150px, calc(100% - 170px)) !important;
        height: auto !important;
        margin: 0 !important;
        padding: 2px 0 !important;
        overflow: visible !important;
        box-sizing: border-box !important;
        z-index: 1000 !important;
        opacity: 1 !important;
        pointer-events: auto !important;
        transform: translateY(-50%) !important;
        animation: mobile-palette-slide-in-left .82s cubic-bezier(.22,1,.36,1) both !important;
        background: transparent !important;
        border: 0 !important;
        box-shadow: none !important;
        -webkit-backdrop-filter: none !important;
        backdrop-filter: none !important;
    }
    .st-key-top_bar_palettes [data-testid="stHorizontalBlock"] {
        width: 100% !important;
        min-width: 0 !important;
        display: flex !important;
        flex-wrap: nowrap !important;
        justify-content: space-between !important;
        align-items: center !important;
        gap: 2px !important;
        padding: 0 !important;
        box-sizing: border-box !important;
    }
    .st-key-top_bar_palettes [data-testid="stColumn"] {
        min-width: 0 !important;
        flex: 1 1 0 !important;
        padding: 0 !important;
    }
    .st-key-top_bar_palettes [data-testid="stButton"] { justify-content: center !important; }
    .st-key-top_bar_palettes [data-testid="stButton"] button {
        width: 21px !important;
        min-width: 21px !important;
        height: 21px !important;
        min-height: 21px !important;
        animation: mobile-color-pop-in .48s cubic-bezier(.22,1,.36,1) both !important;
    }
    /* Stagger from the rightmost circle toward the left for a flowing reveal. */
    .st-key-top_bar_palettes [data-testid="stColumn"]:nth-child(1) button { animation-delay: .24s !important; }
    .st-key-top_bar_palettes [data-testid="stColumn"]:nth-child(2) button { animation-delay: .18s !important; }
    .st-key-top_bar_palettes [data-testid="stColumn"]:nth-child(3) button { animation-delay: .12s !important; }
    .st-key-top_bar_palettes [data-testid="stColumn"]:nth-child(4) button { animation-delay: .06s !important; }
    .st-key-top_bar_palettes [data-testid="stColumn"]:nth-child(5) button { animation-delay: 0s !important; }
}
</style>
"""

_mobile_palette_close_css = """
@keyframes mobile-controls-slide-in-right {
    0%   { transform: translate(92px, -50%); opacity: 0; }
    72%  { transform: translate(-3px, -50%); opacity: 1; }
    100% { transform: translate(0, -50%); opacity: 1; }
}
@keyframes mobile-palette-slide-out-left {
    0%   { width: min(150px, calc(100% - 170px)); opacity: 1; transform: translateY(-50%) translateX(0); }
    100% { width: 0; opacity: 0; transform: translateY(-50%) translateX(-64px); }
}
@media (max-width: 700px) {
    /* Reverse the opening motion: palette glides left and controls return from right. */
    .st-key-top_bar .st-key-soc_topbar_rainbow,
    .st-key-top_bar .st-key-refresh_dashboard_mobile {
        animation: mobile-controls-slide-in-right .72s cubic-bezier(.22,1,.36,1) both !important;
    }
    .st-key-top_bar_palettes {
        position: absolute !important;
        top: 50% !important;
        right: 8px !important;
        left: auto !important;
        width: min(150px, calc(100% - 170px)) !important;
        max-width: min(150px, calc(100% - 170px)) !important;
        height: auto !important;
        margin: 0 !important;
        padding: 2px 0 !important;
        overflow: visible !important;
        box-sizing: border-box !important;
        z-index: 1000 !important;
        pointer-events: none !important;
        transform: translateY(-50%) !important;
        animation: mobile-palette-slide-out-left .72s cubic-bezier(.22,1,.36,1) both !important;
    }
    .st-key-top_bar_palettes [data-testid="stHorizontalBlock"] {
        width: 100% !important;
        min-width: 0 !important;
        display: flex !important;
        flex-wrap: nowrap !important;
        justify-content: space-between !important;
        align-items: center !important;
        gap: 2px !important;
        padding: 0 !important;
    }
    .st-key-top_bar_palettes [data-testid="stButton"] button {
        width: 21px !important; min-width: 21px !important;
        height: 21px !important; min-height: 21px !important;
        animation: mobile-color-pop-in .35s ease reverse both !important;
    }
}
</style>
"""

if _palettes_open:
    st.markdown("<style>" + _mobile_palette_open_css + "</style>", unsafe_allow_html=True)
else:
    st.markdown("<style>" + _mobile_palette_close_css + "</style>", unsafe_allow_html=True)


# ==========================================
# REUSABLE SECTION HEADING
# ==========================================

def section_heading(icon, title, subtitle=""):

    safe_icon = html.escape(str(icon))
    safe_title = html.escape(str(title))
    safe_subtitle = html.escape(str(subtitle))
    anchor = "-".join("".join(c if c.isalnum() else " " for c in str(title).lower()).split())

    st.html(f"""
    <div class="section-heading" id="{anchor}">
        <div class="section-icon">{safe_icon}</div>
        <div>
            <div class="section-title">{safe_title}</div>
            <div class="section-subtitle">{safe_subtitle}</div>
        </div>
    </div>
    """)


# ==========================================
# PRESENTATION HELPERS
# ==========================================

def kpi_card(column, icon, label, value, note, accent):

    column.html(f"""
    <div class="kpi-card" style="--accent:{accent};">
        <div class="kpi-top">
            <span class="kpi-label">{html.escape(label)}</span>
            <span class="kpi-icon">{icon}</span>
        </div>
        <div class="kpi-value">{html.escape(str(value))}</div>
        <div class="kpi-note">{html.escape(note)}</div>
    </div>
    """)


def glass_panel(key):
    """Bordered container with a CSS hook; older Streamlit versions have no key argument."""
    try:
        return st.container(border=True, key=key)
    except TypeError:
        return st.container(border=True)


def shield_tint_filter(glow=True):
    """CSS filter that tints the original shield emoji with the active palette colour."""
    import colorsys
    red, green, blue = [int(part) / 255 for part in hex_rgb(ACTIVE_PALETTE["accent"]).split(",")]
    hue, lightness, saturation = colorsys.rgb_to_hls(red, green, blue)
    # The default palette keeps the untouched blue emoji; other palettes
    # rotate its blue hue (about 215 degrees) to the palette's accent hue.
    if st.session_state.get("soc_color_palette", "original") == "original":
        result = ""
    else:
        rotate = (hue * 360 - 215) % 360
        result = f"hue-rotate({rotate:.0f}deg) saturate(1.25)"
    if glow:
        result += f" drop-shadow(0 0 22px rgba({ACTIVE_PALETTE['rgb']},.6))"
    return result


# ==========================================
# REUSABLE TABLE FUNCTION
# ==========================================

def display_table(df, height=420):

    if df.empty:
        st.info("No records available.")
        return

    columns = df.columns.tolist()

    table_html = f"""
    <div class="soc-table-container" style="max-height:{height}px;">
    <table class="soc-table">
    <thead><tr>
    """

    for column in columns:

        if column == "ip":
            header = "IP"
        elif column == "IP Address":
            header = "IP Address"
        else:
            header = str(column).title()

        table_html += f"<th>{html.escape(header)}</th>"

    table_html += "</tr></thead><tbody>"

    for _, row in df.iterrows():

        table_html += "<tr>"

        for column in columns:

            value = row[column]

            if pd.isna(value):
                value = "—"

            value = html.escape(str(value))

            cell_class = ""

            if column == "Severity":

                if value == "HIGH":
                    cell_class = "severity-high"

                elif value == "MEDIUM":
                    cell_class = "severity-medium"

                elif value == "LOW":
                    cell_class = "severity-low"

            table_html += (
                f'<td><span class="sev-badge {cell_class}">{value}</span></td>'
                if cell_class else f"<td>{value}</td>"
            )

        table_html += "</tr>"

    table_html += "</tbody></table></div>"

    st.html(table_html)


# ==========================================
# RECENT THREAT ACTIVITY FEED
# ==========================================

def display_threat_feed(threats):

    if threats.empty:

        st.html("""
        <div class="feed-empty">
            ✓ No suspicious activity detected
        </div>
        """)

        return

    feed_html = ""

    recent = threats.tail(5).iloc[::-1]

    for _, row in recent.iterrows():

        alert = html.escape(
            str(row.get("Alert", "Security Alert"))
        )

        ip = html.escape(
            str(row.get("IP Address", "Unknown"))
        )

        severity = str(
            row.get("Severity", "UNKNOWN")
        ).upper()

        if severity == "HIGH":
            severity_class = "feed-high"

        elif severity == "MEDIUM":
            severity_class = "feed-medium"

        else:
            severity_class = "feed-low"

        severity = html.escape(severity)

        feed_html += f"""
        <div class="activity-feed">

            <div style="
                display:flex;
                justify-content:space-between;
                align-items:center;
                gap:10px;
            ">

                <div class="feed-alert">{alert}</div>

                <span class="feed-severity {severity_class}">
                    {severity}
                </span>

            </div>

            <div class="feed-ip">
                IP Address: {ip}
            </div>

        </div>
        """

    st.html(feed_html)


# ==========================================
# SYSTEM HEALTH PANEL
# ==========================================

def display_system_health(
    engine_status,
    login_status,
    website_status
):

    engine_text = "Operational" if engine_status else "Error"
    login_text = "Available" if login_status else "Missing"
    website_text = "Available" if website_status else "Unavailable"

    engine_class = "health-green" if engine_status else "health-red"
    login_class = "health-green" if login_status else "health-red"
    website_class = "health-green" if website_status else "health-red"

    engine_dot = "" if engine_status else "health-dot-red"
    login_dot = "" if login_status else "health-dot-red"
    website_dot = "" if website_status else "health-dot-red"

    st.html(f"""
    <div class="health-grid">

        <div class="health-card">
            <div class="health-label">Detection Engine</div>
            <div class="health-value {engine_class}">
                <span class="health-dot {engine_dot}"></span>
                {engine_text}
            </div>
        </div>

        <div class="health-card">
            <div class="health-label">Security Logs</div>
            <div class="health-value {login_class}">
                <span class="health-dot {login_dot}"></span>
                {login_text}
            </div>
        </div>

        <div class="health-card">
            <div class="health-label">Website Logs</div>
            <div class="health-value {website_class}">
                <span class="health-dot {website_dot}"></span>
                {website_text}
            </div>
        </div>

        <div class="health-card">
            <div class="health-label">Active Detection Rules</div>
            <div class="health-value">14 Rules</div>
        </div>

    </div>
    """)


# ==========================================
# PREMIUM LOGIN ACTIVITY CHART
# ==========================================

def display_login_activity(failed, successful):

    failed = int(failed)
    successful = int(successful)

    max_value = max(failed, successful, 5)

    axis_max = max(
        5,
        int(math.ceil(max_value * 1.25 / 5) * 5)
    )

    activity = pd.DataFrame({
        "Status": ["Failed Logins", "Successful Logins"],
        "Count": [failed, successful],
        "Track": [axis_max, axis_max],
        "Color": ["Failed", "Successful"]
    })

    # Background tracks
    tracks = alt.Chart(activity).mark_bar(
        cornerRadius=10,
        height=22,
        color="#30213F"
    ).encode(

        y=alt.Y(
            "Status:N",
            sort=["Failed Logins", "Successful Logins"],
            axis=alt.Axis(
                title=None,
                labelColor="#F4EDFF",
                labelFontSize=13,
                labelFontWeight=600,
                labelPadding=15,
                labelLimit=150,
                ticks=False,
                domain=False
            )
        ),

        x=alt.X(
            "Track:Q",
            scale=alt.Scale(
                domain=[0, axis_max],
                nice=False
            ),
            axis=alt.Axis(
                title=None,
                labelColor="#BBA9D5",
                labelFontSize=11,
                gridColor="#49365E",
                gridOpacity=0.45,
                tickCount=5,
                domain=False,
                ticks=False
            )
        )
    )

    # Main colored bars
    bars = alt.Chart(activity).mark_bar(
        cornerRadius=10,
        height=22
    ).encode(

        y=alt.Y(
            "Status:N",
            sort=["Failed Logins", "Successful Logins"]
        ),

        x=alt.X(
            "Count:Q",
            scale=alt.Scale(
                domain=[0, axis_max],
                nice=False
            )
        ),

        color=alt.Color(
            "Color:N",
            scale=alt.Scale(
                domain=["Failed", "Successful"],
                range=["#F87171", "#A78BFA"]
            ),
            legend=None
        ),

        tooltip=[
            alt.Tooltip("Status:N", title="Login Type"),
            alt.Tooltip("Count:Q", title="Total", format=",")
        ]
    )

    # Value labels
    labels = alt.Chart(activity).mark_text(
        align="left",
        baseline="middle",
        dx=10,
        fontSize=13,
        fontWeight="bold"
    ).encode(

        y=alt.Y(
            "Status:N",
            sort=["Failed Logins", "Successful Logins"]
        ),

        x=alt.X(
            "Count:Q",
            scale=alt.Scale(
                domain=[0, axis_max],
                nice=False
            )
        ),

        text=alt.Text("Count:Q", format=","),

        color=alt.Color(
            "Color:N",
            scale=alt.Scale(
                domain=["Failed", "Successful"],
                range=["#FCA5A5", "#C4B5FD"]
            ),
            legend=None
        )
    )

    chart = (
        alt.layer(tracks, bars, labels)
        .properties(
            height=190,
            padding={
                "left": 5,
                "right": 35,
                "top": 12,
                "bottom": 5
            }
        )
        .configure_view(
            stroke=None
        )
        .configure(
            background="transparent"
        )
    )

    with st.container(border=True):

        st.html("""
        <div class="chart-heading-row">
            <div class="chart-heading">
                📊 Login Activity
            </div>
            <div class="chart-pill">
                AUTHENTICATION ANALYTICS
            </div>
        </div>
        """)

        st.html(f"""
        <div class="login-summary-row">

            <div class="login-summary">
                <div class="summary-label">
                    <span class="summary-dot"
                          style="background:#F87171;"></span>
                    Failed Logins
                </div>

                <div class="summary-value"
                     style="color:#FCA5A5;">
                    {failed:,}
                </div>
            </div>

            <div class="login-summary">
                <div class="summary-label">
                    <span class="summary-dot"
                          style="background:#A78BFA;"></span>
                    Successful Logins
                </div>

                <div class="summary-value"
                     style="color:#C4B5FD;">
                    {successful:,}
                </div>
            </div>

        </div>
        """)

        st.altair_chart(
            chart,
            use_container_width=True
        )


# ==========================================
# PREMIUM THREAT SEVERITY DISTRIBUTION
# ==========================================

def display_severity_distribution(
    high_count,
    medium_count,
    low_count
):

    high_count = int(high_count)
    medium_count = int(medium_count)
    low_count = int(low_count)

    total = high_count + medium_count + low_count

    severity_items = [
        {
            "name": "HIGH",
            "description": "Critical security incidents",
            "count": high_count,
            "color": "#F87171",
            "background": "rgba(248, 113, 113, 0.12)",
            "icon": "🔴"
        },
        {
            "name": "MEDIUM",
            "description": "Potentially suspicious activity",
            "count": medium_count,
            "color": "#FBBF24",
            "background": "rgba(251, 191, 36, 0.12)",
            "icon": "🟡"
        },
        {
            "name": "LOW",
            "description": "Low-risk security events",
            "count": low_count,
            "color": "#34D399",
            "background": "rgba(52, 211, 153, 0.12)",
            "icon": "🟢"
        }
    ]

    severity_html = ""

    for item in severity_items:

        percentage = (
            item["count"] / total * 100
            if total > 0 else 0
        )

        safe_name = html.escape(item["name"])
        safe_description = html.escape(item["description"])
        safe_color = item["color"]
        safe_background = item["background"]
        safe_icon = item["icon"]

        count = item["count"]

        severity_html += f"""
        <div class="severity-row">

            <div class="severity-row-header">

                <div class="severity-row-left">

                    <div class="severity-icon"
                         style="
                            color:{safe_color};
                            background:{safe_background};
                         ">
                        {safe_icon}
                    </div>

                    <div>
                        <div class="severity-row-name">
                            {safe_name}
                        </div>

                        <div class="severity-row-description">
                            {safe_description}
                        </div>
                    </div>

                </div>

                <div class="severity-row-right">

                    <div class="severity-row-count"
                         style="color:{safe_color};">
                        {count:,}
                    </div>

                    <div class="severity-row-percent">
                        {percentage:.1f}% of total
                    </div>

                </div>

            </div>

            <div class="severity-progress-track">

                <div class="severity-progress-fill"
                     style="
                        width:{percentage:.2f}%;
                        background:linear-gradient(
                            90deg,
                            {safe_color}99,
                            {safe_color}
                        );
                        color:{safe_color};
                     ">
                </div>

            </div>

        </div>
        """

    if total == 0:
        overview_tag = "NO THREATS"
        overview_text = "No security incidents detected"
    else:
        overview_tag = "THREAT BREAKDOWN"
        overview_text = "Detected security incidents"

    with st.container(border=True):

        st.html("""
        <div class="chart-heading-row">
            <div class="chart-heading">
                🚨 Threat Severity Distribution
            </div>

            <div class="chart-pill">
                THREAT ANALYTICS
            </div>
        </div>
        """)

        st.html(f"""
        <div class="severity-panel">

            <div class="severity-overview">

                <div>
                    <div class="severity-overview-label">
                        {overview_text}
                    </div>

                    <div class="severity-overview-value">
                        {total:,}
                    </div>
                </div>

                <div class="severity-overview-tag">
                    {overview_tag}
                </div>

            </div>

            {severity_html}

            <div class="severity-bottom-note">

                <span>
                    SECURITY INCIDENTS
                </span>

                <strong>
                    {total:,} TOTAL
                </strong>

            </div>

        </div>
        """)


# ==========================================
# DASHBOARD HEADER
# ==========================================

header_col, refresh_col = st.columns([10, 1])

with header_col:

    with glass_panel("top_bar"):
        _top_title_col, _top_circles_col, _top_rainbow_col = st.columns([4, 5, 0.6])

        with _top_title_col:
            st.html("""
            <div class="top-title"><span class="top-brand">SIN260</span>AI SOC Assistant</div>
            """)

        with _top_circles_col:
            try:
                _palette_tray = st.container(key="top_bar_palettes")
            except TypeError:
                _palette_tray = st.container()
            with _palette_tray:
                _circle_columns = st.columns(len(SOC_PALETTES), gap="small")
                for _circle_column, (_pk, _pal) in zip(_circle_columns, SOC_PALETTES.items()):
                    with _circle_column:
                        st.button(
                            "●",
                            key=f"soc_topbar_palette_{_pk}",
                            help=_pal["name"],
                            on_click=_select_soc_palette_top,
                            args=(_pk,)
                        )

        with _top_rainbow_col:
            st.button(
                "●",
                key="soc_topbar_rainbow",
                help="Color palettes",
                on_click=_toggle_topbar_palettes
            )
            if st.button("↻", key="refresh_dashboard_mobile", help="Refresh Dashboard"):
                st.rerun()


with refresh_col:

    if st.button("↻", key="refresh_dashboard", help="Refresh Dashboard"):
        st.rerun()


# ==========================================
# LAST SCAN TIME
# ==========================================

last_updated = datetime.now().strftime(
    "%d %b %Y | %I:%M:%S %p"
)


# ==========================================
# PREMIUM HERO SECTION
# ==========================================

st.html(f"""
<div class="soc-hero">

    <div class="hero-content">

        <div class="hero-brand">
            SIN260 / SECURITY OPERATIONS CENTER
        </div>

        <div class="hero-title">
            Intelligent<br>
            <span>Threat Defense.</span>
        </div>

        <div class="hero-description">
            Advanced AI-powered security monitoring.
            Detect suspicious activities, investigate threats
            and maintain visibility across your security environment.
        </div>

        <div class="hero-bottom">

            <div class="hero-status">
                <span class="live-dot"></span>
                SYSTEM OPERATIONAL
            </div>

            <div class="hero-tag">
                AI THREAT MONITORING ACTIVE
            </div>

        </div>

    </div>

    <div class="hero-visual">
        <div class="hero-orbit"></div>
        <div class="hero-shield" style="filter:{shield_tint_filter()};">🛡️</div>
    </div>

</div>

<div class="scan-row">

    <span>
        <span class="live-dot"></span>
        SECURITY MONITORING ACTIVE
    </span>

    <span>
        LAST SCAN: {last_updated}
    </span>

</div>
""")




# ==========================================
# DATA SOURCE + LIVE MONITORING CONTROLS
# ==========================================

with st.sidebar:
    nav_items = [
        ("🛡️", "Security Overview"),
        ("📊", "Login Activity"),
        ("📡", "Recent Threat Activity"),
        ("📋", "Security Logs"),
        ("🚨", "Threat Detection Results"),
        ("🌐", "Website Security Monitoring"),
        ("🧠", "AI Security Intelligence"),
        ("⚙️", "System Health"),
        ("🎨", "Settings"),
    ]
    nav_icon_links = "".join(
        f'<a class="{"active" if index == 0 else ""}" href="#{"-".join("".join(c if c.isalnum() else " " for c in title.lower()).split())}" title="{title}" aria-label="{title}">{icon}</a>'
        for index, (icon, title) in enumerate(nav_items)
    )
    nav_text_links = "".join(
        f'<a class="{"active" if index == 0 else ""}" href="#{"-".join("".join(c if c.isalnum() else " " for c in title.lower()).split())}"><span>{title}</span></a>'
        for index, (icon, title) in enumerate(nav_items)
    )
    st.markdown(
        '<div class="nav-shell">'
        '<div class="nav-rail">'
        f'<div class="nav-rail-brand"><span style="filter:{shield_tint_filter(False)};">🛡️</span></div>'
        f'{nav_icon_links}'
        '</div>'
        '<div class="nav-panel">'
        f'<div class="nav-panel-brand"><span class="nav-panel-brand-mark" style="filter:{shield_tint_filter(False)};">🛡️</span><span>SIN260</span></div>'
        f'<nav class="nav-list">{nav_text_links}</nav>'
        '<div class="nav-separator"></div>'
        '<div class="nav-footer">SECURITY OPERATIONS CENTER</div>'
        '</div>'
        '</div>',
        unsafe_allow_html=True
    )

    # Navigation behaviour: highlight the section being viewed (scroll-spy),
    # highlight a link as soon as it is clicked, and make the SIN260 brand
    # scroll back to the home page (hero card).
    components.html(r"""
    <script>
    (function () {
        var win = window.parent, doc = win.document;
        // Desktop-only: clicking outside the native sidebar activates its
        // actual top-right double-chevron collapse control.
        if (win.__socOutsideSidebarClickHandler) {
            doc.removeEventListener(
                "click", win.__socOutsideSidebarClickHandler, true
            );
        }

        function findSidebarCollapseControl(sidebar) {
            var directSelectors = [
                '[data-testid="stSidebarCollapseButton"]',
                '[aria-label*="collapse sidebar" i]',
                '[aria-label*="close sidebar" i]',
                '[title*="collapse sidebar" i]',
                '[title*="close sidebar" i]'
            ];

            for (var i = 0; i < directSelectors.length; i++) {
                var direct = doc.querySelector(directSelectors[i]);
                if (direct && direct.tagName === "BUTTON" &&
                    !direct.disabled) return direct;
            }

            // The chevron's test id/accessible label differs across Streamlit
            // releases. Find the visible button physically positioned in the
            // sidebar's top header, preferring the rightmost one.
            var sidebarRect = sidebar.getBoundingClientRect();
            var candidates = Array.prototype.slice.call(
                sidebar.querySelectorAll("button")
            );

            // Some Streamlit versions render the collapse button in a sibling
            // header element, so include visible buttons in the header region.
            Array.prototype.slice.call(doc.querySelectorAll("button"))
                .forEach(function (button) {
                    if (candidates.indexOf(button) === -1) {
                        candidates.push(button);
                    }
                });

            var matches = candidates.map(function (button) {
                var rect = button.getBoundingClientRect();
                var style = win.getComputedStyle(button);
                var visible = style.display !== "none" &&
                              style.visibility !== "hidden" &&
                              rect.width > 0 && rect.height > 0;
                var inHeaderBand = rect.top >= sidebarRect.top - 8 &&
                                   rect.top < sidebarRect.top + 100;
                var overlapsSidebar = rect.right > sidebarRect.left &&
                                      rect.left < sidebarRect.right;
                return {
                    button: button,
                    rect: rect,
                    valid: visible && inHeaderBand && overlapsSidebar
                };
            }).filter(function (item) {
                return item.valid;
            });

            matches.sort(function (a, b) {
                return b.rect.right - a.rect.right;
            });

            return matches.length ? matches[0].button : null;
        }

        function closeExpandedSidebarFromOutside(event) {
            if (!win.matchMedia("(min-width: 701px)").matches) return;

            var sidebar = doc.querySelector('[data-testid="stSidebar"]');
            if (!sidebar) return;

            var sidebarRect = sidebar.getBoundingClientRect();
            var sidebarStyle = win.getComputedStyle(sidebar);
            var isExpanded = sidebarStyle.display !== "none" &&
                             sidebarStyle.visibility !== "hidden" &&
                             sidebarRect.width > 100 &&
                             sidebarRect.right > 0 &&
                             sidebarRect.left < win.innerWidth;
            if (!isExpanded) return;

            var path = typeof event.composedPath === "function"
                ? event.composedPath()
                : [];
            if (path.indexOf(sidebar) !== -1) return;

            var target = event.target;
            if (target && target.closest &&
                target.closest('[data-testid="stSidebar"]')) return;

            var collapseControl = findSidebarCollapseControl(sidebar);
            if (collapseControl) {
                // Do not prevent the outside target's own click: the page action
                // should still work while the sidebar closes.
                collapseControl.click();
            }
        }

        win.__socOutsideSidebarClickHandler = closeExpandedSidebarFromOutside;
        doc.addEventListener(
            "click", win.__socOutsideSidebarClickHandler, true
        );

        if (win.__socNavInstalled) {
            if (win.__socNavUpdate) win.__socNavUpdate();
            return;
        }
        win.__socNavInstalled = true;

        var style = doc.createElement("style");
        style.textContent = ".nav-panel-brand, .nav-rail-brand { cursor: pointer; }";
        doc.head.appendChild(style);

        function links() { return doc.querySelectorAll(".nav-list a, .nav-rail a"); }
        function scroller() { return doc.querySelector('[data-testid="stMain"]') || doc.scrollingElement; }
        function setActive(id) {
            links().forEach(function (a) {
                a.classList.toggle("active", a.getAttribute("href") === "#" + id);
            });
        }
        function update() {
            var ids = [];
            doc.querySelectorAll(".nav-list a").forEach(function (a) {
                ids.push(a.getAttribute("href").slice(1));
            });
            if (!ids.length) return;
            var main = scroller();
            var current = ids[0];
            if (main && main.scrollTop + main.clientHeight >= main.scrollHeight - 4) {
                current = ids[ids.length - 1];
            } else {
                ids.forEach(function (id) {
                    var el = doc.getElementById(id);
                    if (el && el.getBoundingClientRect().top <= 140) current = id;
                });
            }
            setActive(current);
        }
        win.__socNavUpdate = update;

        doc.addEventListener("scroll", update, true);
        win.addEventListener("resize", update);

        doc.addEventListener("click", function (event) {
            var brand = event.target.closest(".nav-panel-brand, .nav-rail-brand");
            if (brand) {
                event.preventDefault();
                var main = scroller();
                if (main) main.scrollTo({ top: 0, behavior: "smooth" });
                setActive("security-overview");
                return;
            }
            var link = event.target.closest(".nav-list a, .nav-rail a");
            if (link) {
                var id = link.getAttribute("href").slice(1);
                var target = doc.getElementById(id);
                setActive(id);
                if (target) {
                    event.preventDefault();
                    target.scrollIntoView({ behavior: "smooth", block: "start" });
                }
            }
        });
        setTimeout(update, 300);
    })();

    // Close the palette tray when clicking anywhere else; choosing a palette keeps it open.
    (function () {
        var win = window.parent, doc = win.document;
        if (win.__socPaletteCloseInstalled) return;
        win.__socPaletteCloseInstalled = true;
        doc.addEventListener("click", function (event) {
            var bar = doc.querySelector(".st-key-top_bar");
            if (!bar) return;
            var isOpen = win.getComputedStyle(bar).getPropertyValue("--palettes-open").trim() === "1";
            if (!isOpen) return;
            if (event.target.closest(".st-key-top_bar_palettes, .st-key-soc_topbar_rainbow")) return;
            var toggle = doc.querySelector(".st-key-soc_topbar_rainbow button");
            if (toggle) setTimeout(function () { toggle.click(); }, 0);
        }, true);
    })();
    </script>
    """, height=0)

# Glassmorphism styling for the two control panels only (data source + live monitoring).
st.markdown("""
<style>
.st-key-data_source_panel, .st-key-live_monitoring_panel {
    position: relative;
    min-height: 235px;
    padding: 24px 26px !important;
    border: 1px solid rgba(var(--theme-rgb), .30) !important;
    border-radius: 22px !important;
    background: linear-gradient(145deg,
        rgba(var(--theme-rgb), .105),
        rgba(255,255,255, .035)) !important;
    backdrop-filter: blur(22px) saturate(155%);
    -webkit-backdrop-filter: blur(22px) saturate(155%);
    box-shadow:
        0 0 24px rgba(var(--theme-rgb), .12),
        0 14px 36px rgba(0,0,0,.28),
        inset 0 1px 0 rgba(255,255,255,.055) !important;
    transition: transform .3s var(--ease), box-shadow .3s var(--ease), border-color .3s ease;
}
.st-key-data_source_panel:hover, .st-key-live_monitoring_panel:hover {
    transform: translateY(-3px);
    border-color: rgba(var(--theme-rgb), .58) !important;
    background: linear-gradient(145deg,
        rgba(var(--theme-rgb), .14),
        rgba(255,255,255, .045)) !important;
    box-shadow:
        0 0 28px rgba(var(--theme-rgb), .20),
        0 16px 38px rgba(0,0,0,.34),
        inset 0 1px 0 rgba(255,255,255,.075) !important;
}
.st-key-data_source_panel h3, .st-key-live_monitoring_panel h3 {
    font-size: 18px; font-weight: 700; letter-spacing: -0.015em; margin: 0 0 4px 0; padding: 0;
}
.live-status-pill {
    display: inline-flex; align-items: center; gap: 9px;
    padding: 7px 15px; border-radius: 30px;
    font-size: 11px; font-weight: 800; letter-spacing: 1.2px;
    margin: 4px 0 12px 0;
}
.live-status-pill .live-status-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.live-status-pill.live-on { color: #34D399; border: 1px solid rgba(52,211,153,0.35); background: rgba(52,211,153,0.09); box-shadow: 0 0 18px rgba(52,211,153,0.12); }
.live-status-pill.live-on .live-status-dot { background: #34D399; animation: pulse 2s infinite; }
.live-status-pill.live-off { color: #FBBF24; border: 1px solid rgba(251,191,36,0.32); background: rgba(251,191,36,0.08); }
.live-status-pill.live-off .live-status-dot { background: #FBBF24; box-shadow: 0 0 10px rgba(251,191,36,0.6); }
@media (max-width: 640px) {
    .st-key-data_source_panel, .st-key-live_monitoring_panel { min-height: 0; padding: 18px !important; }
}
</style>
""", unsafe_allow_html=True)

# Unified theme-aware styling for the data-source and live-monitoring cards.
# All controls inherit the selected palette instead of Streamlit's default blue/purple.
st.markdown("""
<style>
.st-key-data_source_panel, .st-key-live_monitoring_panel {
    min-height: 235px !important;
    box-shadow: 0 12px 34px rgba(0,0,0,.28),
      0 0 22px rgba(var(--theme-rgb), .10),
      inset 0 1px 0 rgba(255,255,255,.065) !important;
}
.st-key-data_source_panel:hover, .st-key-live_monitoring_panel:hover {
    box-shadow: 0 16px 40px rgba(0,0,0,.32),
      0 0 28px rgba(var(--theme-rgb), .17),
      inset 0 1px 0 rgba(255,255,255,.08) !important;
}
.st-key-data_source_panel [data-testid="stButton"] button,
.st-key-live_monitoring_panel [data-testid="stButton"] button,
.st-key-data_source_panel [data-testid="stRadio"] label,
.st-key-live_monitoring_panel [data-testid="stRadio"] label {
    border-radius: 12px !important;
}
.st-key-data_source_panel [data-testid="stButton"] button,
.st-key-live_monitoring_panel [data-testid="stButton"] button {
    color: var(--text) !important;
    background: linear-gradient(135deg, rgba(var(--theme-rgb), .17), rgba(var(--theme-rgb2), .10)) !important;
    border: 1px solid rgba(var(--theme-rgb), .38) !important;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.055) !important;
}
.st-key-data_source_panel [data-testid="stButton"] button:hover,
.st-key-live_monitoring_panel [data-testid="stButton"] button:hover {
    border-color: rgba(var(--theme-rgb), .72) !important;
    background: linear-gradient(135deg, rgba(var(--theme-rgb), .26), rgba(var(--theme-rgb2), .16)) !important;
    box-shadow: 0 0 18px rgba(var(--theme-rgb), .18) !important;
}
.st-key-data_source_panel [data-testid="stRadio"] [role="radiogroup"] label,
.st-key-live_monitoring_panel [data-testid="stRadio"] [role="radiogroup"] label {
    background: rgba(var(--theme-rgb), .075) !important;
    border: 1px solid rgba(var(--theme-rgb), .22) !important;
    padding: 7px 12px !important;
    transition: background .2s ease, border-color .2s ease;
}
.st-key-data_source_panel [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked),
.st-key-live_monitoring_panel [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {
    background: rgba(var(--theme-rgb), .19) !important;
    border-color: rgba(var(--theme-rgb), .62) !important;
}
.st-key-data_source_panel [data-testid="stRadio"] input,
.st-key-live_monitoring_panel [data-testid="stRadio"] input,
.st-key-data_source_panel [data-testid="stToggle"] input,
.st-key-live_monitoring_panel [data-testid="stToggle"] input {
    accent-color: var(--theme-accent) !important;
}
.st-key-data_source_panel [data-testid="stToggle"] [data-testid="stWidgetLabel"],
.st-key-live_monitoring_panel [data-testid="stToggle"] [data-testid="stWidgetLabel"] {
    color: var(--text) !important;
}
@media (max-width: 640px) {
    .st-key-data_source_panel, .st-key-live_monitoring_panel { min-height: 0 !important; }
}
</style>
""", unsafe_allow_html=True)

if "soc_live_monitoring_enabled" not in st.session_state:
    st.session_state["soc_live_monitoring_enabled"] = False
if "soc_live_threat_signatures" not in st.session_state:
    st.session_state["soc_live_threat_signatures"] = None

data_source_col, live_monitoring_col = st.columns(2, gap="large")

with data_source_col:
    with glass_panel("data_source_panel"):
        st.markdown("### Choose your security data")
        if st.button("↩ Reset to Demo Mode", key="reset_to_demo_mode"):
            st.session_state["soc_data_source_mode"] = "Demo Mode"
            st.rerun()

        source_mode = st.radio(
            "Data source",
            ["Demo Mode", "Upload Your Own Logs"],
            horizontal=True,
            key="soc_data_source_mode",
            help="Demo Mode uses the bundled sample CSV files. Upload Mode analyzes only the files you provide in this session."
        )

with live_monitoring_col:
    with glass_panel("live_monitoring_panel"):
        st.markdown("### Live Monitoring")
        st.toggle(
            "Live monitoring",
            key="soc_live_monitoring_enabled",
            help="Continuously check the selected log files without reloading the whole dashboard."
        )
        if st.session_state["soc_live_monitoring_enabled"]:
            st.html('<div class="live-status-pill live-on"><span class="live-status-dot"></span>ACTIVE</div>')
            st.success("Live monitoring is active — the dashboard checks for new log entries automatically.")
        else:
            st.html('<div class="live-status-pill live-off"><span class="live-status-dot"></span>PAUSED</div>')
            st.info("Live monitoring is paused.")

# Streamlit fragments rerun only this dashboard section. The hero, page header,
# navigation position and controls remain mounted, so polling does not send the
# browser back to the top of the page. One-second polling is internal; there is
# deliberately no user-facing timer/interval selector.
@st.fragment(run_every=1 if st.session_state["soc_live_monitoring_enabled"] else None)
def _render_live_dashboard():
    login_file_available = False
    website_file_available = False
    website_logs_data = pd.DataFrame(columns=["ip", "method", "path"])
    website_logs_error = None
    website_logs_healthy = False
    active_login_path = None
    active_website_path = None
    temporary_input_paths = []

    if source_mode == "Demo Mode":
        st.caption("Showing the bundled demonstration dataset. Your sample CSV files are not modified.")
        active_login_path = "logs.csv"
        active_website_path = "website_logs.csv"
        login_file_available = os.path.exists(active_login_path)
        website_file_available = os.path.exists(active_website_path)

        if not login_file_available:
            st.error("logs.csv is missing. Please check your project files or switch to Upload Your Own Logs.")
            st.stop()

        try:
            data = pd.read_csv(active_login_path)
        except pd.errors.EmptyDataError:
            data = pd.DataFrame(columns=["time", "username", "ip", "status"])
        except Exception as error:
            st.error(f"Unable to read logs.csv: {error}")
            st.stop()

        if website_file_available:
            try:
                website_logs_data = pd.read_csv(active_website_path)
                website_logs_healthy = all(
                    column in website_logs_data.columns
                    for column in ["ip", "method", "path"]
                )
                if not website_logs_healthy:
                    website_logs_error = "website_logs.csv must contain ip, method and path columns."
            except pd.errors.EmptyDataError:
                website_logs_data = pd.DataFrame(columns=["ip", "method", "path"])
                website_logs_healthy = True
            except Exception as error:
                website_logs_error = str(error)

    else:
        st.caption("Upload Mode analyzes your files separately. The bundled demo CSV files remain untouched.")
        login_upload = st.file_uploader(
            "Upload login logs (CSV)",
            type=["csv"],
            key="soc_login_csv_upload",
            help="Required columns: time, username, ip, status"
        )
        website_upload = st.file_uploader(
            "Upload website logs (CSV) — optional",
            type=["csv"],
            key="soc_website_csv_upload",
            help="Required columns when provided: ip, method, path"
        )

        if login_upload is None:
            st.info("Upload a login CSV to start analyzing your own security data. Website logs are optional.")
            st.stop()

        try:
            login_upload.seek(0)
            data = pd.read_csv(login_upload)
        except pd.errors.EmptyDataError:
            data = pd.DataFrame(columns=["time", "username", "ip", "status"])
        except Exception as error:
            st.error(f"Unable to read the uploaded login CSV: {error}")
            st.stop()

        required_login_columns = ["time", "username", "ip", "status"]
        missing_login_columns = [column for column in required_login_columns if column not in data.columns]
        if missing_login_columns:
            st.error("Uploaded login CSV is missing required columns: " + ", ".join(missing_login_columns))
            st.stop()

        login_temp = tempfile.NamedTemporaryFile(mode="wb", suffix=".csv", delete=False)
        login_upload.seek(0)
        login_temp.write(login_upload.getvalue())
        login_temp.close()
        active_login_path = login_temp.name
        temporary_input_paths.append(active_login_path)
        login_file_available = True

        if website_upload is not None:
            try:
                website_upload.seek(0)
                website_logs_data = pd.read_csv(website_upload)
            except pd.errors.EmptyDataError:
                website_logs_data = pd.DataFrame(columns=["ip", "method", "path"])
            except Exception as error:
                st.error(f"Unable to read the uploaded website CSV: {error}")
                for path in temporary_input_paths:
                    os.remove(path)
                st.stop()

            required_website_columns = ["ip", "method", "path"]
            missing_website_columns = [column for column in required_website_columns if column not in website_logs_data.columns]
            if missing_website_columns:
                st.error("Uploaded website CSV is missing required columns: " + ", ".join(missing_website_columns))
                for path in temporary_input_paths:
                    os.remove(path)
                st.stop()

            website_temp = tempfile.NamedTemporaryFile(mode="wb", suffix=".csv", delete=False)
            website_upload.seek(0)
            website_temp.write(website_upload.getvalue())
            website_temp.close()
            active_website_path = website_temp.name
            temporary_input_paths.append(active_website_path)
            website_file_available = True
            website_logs_healthy = True
        else:
            website_logs_data = pd.DataFrame(columns=["ip", "method", "path"])
            website_logs_healthy = False
            # A header-only temporary file lets the same detector run without
            # reading or modifying the bundled demo website logs.
            website_temp = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
            website_temp.write("ip,method,path\n")
            website_temp.close()
            active_website_path = website_temp.name
            temporary_input_paths.append(active_website_path)

    # A zero-byte login CSV is a valid empty dataset.
    empty_login_file = data.empty
    if empty_login_file:
        st.info("The selected login dataset is empty. The dashboard will show zero login records until data is provided.")

    # Validate required login columns before any dashboard calculations.
    required_columns = ["time", "username", "ip", "status"]
    missing_columns = [column for column in required_columns if column not in data.columns]
    if missing_columns:
        st.error("Missing required columns in the selected login data: " + ", ".join(missing_columns))
        st.stop()

    # ==========================================
    # DETECT THREATS
    # ==========================================

    engine_status = False

    try:

        # The detector safely handles an empty login CSV and can still analyze
        # website requests when the login dataset contains no rows.
        threats = detect_threats(
            logs_file=active_login_path,
            website_logs_file=active_website_path
        )

        if not isinstance(threats, pd.DataFrame):
            threats = pd.DataFrame(threats)

        engine_status = True

    except Exception as error:

        threats = pd.DataFrame(
            columns=[
                "IP Address",
                "Failed Attempts",
                "Severity",
                "Alert"
            ]
        )

        st.error(
            f"Threat detection engine error: {error}"
        )


    # Remove only the temporary copies created for this upload session.
    # Original demo files and user-selected source files are never overwritten.
    for temporary_path in temporary_input_paths:
        try:
            os.remove(temporary_path)
        except OSError:
            pass


    # ==========================================
    # HANDLE EMPTY THREAT DATAFRAME
    # ==========================================

    if "Severity" not in threats.columns:
        threats["Severity"] = pd.Series(
            dtype="object"
        )

    if "IP Address" not in threats.columns:
        threats["IP Address"] = pd.Series(
            dtype="object"
        )

    threats["Severity"] = (
        threats["Severity"]
        .fillna("")
        .astype(str)
        .str.strip()
        .str.upper()
    )

    # Compare each scan with the previous scan to identify newly appearing alerts.
    # The first scan establishes a baseline and does not create false "new threat" alerts.
    def _live_threat_signature(row):
        return tuple(
            (str(column), "" if pd.isna(value) else str(value))
            for column, value in row.items()
        )

    current_threat_signatures = {
        _live_threat_signature(row)
        for _, row in threats.iterrows()
    }
    previous_threat_signatures = st.session_state.get("soc_live_threat_signatures")
    new_live_threat_count = 0
    new_live_threats = pd.DataFrame(columns=threats.columns)

    if previous_threat_signatures is not None and st.session_state.get("soc_live_monitoring_enabled", False):
        new_signature_set = current_threat_signatures - previous_threat_signatures
        if new_signature_set:
            new_live_threats = threats[
                threats.apply(_live_threat_signature, axis=1).isin(new_signature_set)
            ].copy()
            new_live_threat_count = len(new_live_threats)

    st.session_state["soc_live_threat_signatures"] = current_threat_signatures

    if st.session_state.get("soc_live_monitoring_enabled", False):
        if new_live_threat_count:
            st.warning(f"🚨 Live alert: {new_live_threat_count} new threat(s) detected since the previous scan.")
            alert_columns = [column for column in ["Alert", "IP Address", "Severity"] if column in new_live_threats.columns]
            if alert_columns:
                display_table(new_live_threats[alert_columns], height=220)
        else:
            st.caption("Live scan complete — no newly appearing threats in this scan.")


    # ==========================================
    # CALCULATE STATISTICS
    # ==========================================

    total_logs = len(data)
    total_threats = len(threats)

    high = int(
        (threats["Severity"] == "HIGH").sum()
    )

    medium = int(
        (threats["Severity"] == "MEDIUM").sum()
    )

    low = int(
        (threats["Severity"] == "LOW").sum()
    )

    status = (
        data["status"]
        .astype(str)
        .str.strip()
        .str.lower()
    )

    failed_logins = int(
        (status == "failed").sum()
    )

    successful_logins = int(
        (status == "success").sum()
    )


    # ==========================================
    # SECURITY OVERVIEW
    # ==========================================

    section_heading(
        "🛡️",
        "Security Overview",
        "Real-time visibility into your security environment"
    )

    col1, col2, col3, col4 = st.columns(4)

    kpi_card(col1, "🗂️", "Total Logs", total_logs, "Login records in this dataset", "#C084FC")
    kpi_card(col2, "🎯", "Total Threats", total_threats, "Alerts from the detection engine", "#A78BFA")
    kpi_card(col3, "🚨", "High Threats", high, "Prioritise for investigation", "#F87171")
    kpi_card(col4, "⚠️", "Medium Threats", medium, "Review and validate", "#FBBF24")

    col5, col6 = st.columns(2)

    kpi_card(col5, "⛔", "Failed Logins", failed_logins, "Records with status failed", "#F87171")
    kpi_card(col6, "✅", "Successful Logins", successful_logins, "Records with status success", "#34D399")


    st.divider()


    # ==========================================
    # LOGIN ACTIVITY
    # ==========================================

    section_heading(
        "📊",
        "Login Activity",
        "Monitor successful and failed login attempts"
    )

    display_login_activity(
        failed_logins,
        successful_logins
    )


    st.divider()


    # ==========================================
    # RECENT THREAT ACTIVITY
    # ==========================================

    section_heading(
        "📡",
        "Recent Threat Activity",
        "Latest alerts returned by the detection engine"
    )

    display_threat_feed(threats)


    st.divider()


    # ==========================================
    # SECURITY LOGS
    # ==========================================

    section_heading(
        "📋",
        "Security Logs",
        "Filter authentication records and investigate suspicious activity"
    )

    filter1, filter2, filter3 = st.columns(3)

    with filter1:

        username_filter = st.selectbox(
            "Filter by Username",
            ["All"] + sorted(
                data["username"]
                .dropna()
                .astype(str)
                .unique()
                .tolist()
            )
        )

    with filter2:

        login_ip_filter = st.selectbox(
            "Filter by IP Address",
            ["All"] + sorted(
                data["ip"]
                .dropna()
                .astype(str)
                .unique()
                .tolist()
            )
        )

    with filter3:

        status_filter = st.selectbox(
            "Filter by Login Status",
            ["All", "success", "failed"]
        )


    # ==========================================
    # APPLY LOGIN FILTERS
    # ==========================================

    filtered_data = data.copy()

    if username_filter != "All":

        filtered_data = filtered_data[
            filtered_data["username"].astype(str)
            == username_filter
        ]

    if login_ip_filter != "All":

        filtered_data = filtered_data[
            filtered_data["ip"].astype(str)
            == login_ip_filter
        ]

    if status_filter != "All":

        filtered_data = filtered_data[
            filtered_data["status"]
            .astype(str)
            .str.strip()
            .str.lower()
            == status_filter
        ]

    st.caption(
        f"Showing {len(filtered_data)} of {total_logs} security log records"
    )

    display_table(
        filtered_data,
        height=350
    )


    st.divider()



    def _threat_category_for_filter(alert_name):
        """Group existing detector alert names for filtering; does not change detection."""
        name = str(alert_name).lower()
        if any(word in name for word in ["sql injection", "cross-site", "xss", "directory traversal", "http method", "website resource"]):
            return "Website attacks"
        if "brute force" in name or "failed login" in name or "password spraying" in name or "accounts attacked" in name:
            return "Credential attacks"
        if "successful login" in name or "multiple ips" in name or "unusual login" in name or "unusual hours" in name or "login frequency" in name:
            return "Account activity"
        if "suspicious ip" in name:
            return "Suspicious source"
        return "Other"


    def _threat_has_activity_in_window(threat_row, window_label, login_frame, website_frame):
        """
        Filter using source-log activity associated by IP/username.
        The detector does not attach event timestamps to alert rows, so this is
        explicitly a correlated source-activity window, not an exact alert time.
        """
        windows = {
            "00:00–05:00": (0, 5),
            "05:00–12:00": (5, 12),
            "12:00–18:00": (12, 18),
            "18:00–24:00": (18, 24),
        }
        if window_label == "All times":
            return True

        start_hour, end_hour = windows[window_label]
        ip_value = str(threat_row.get("IP Address", "")).strip()
        username_value = str(threat_row.get("Username", "")).strip()
        matched_times = []

        def collect_times(frame, ip_column, username_column=None):
            if frame is None or frame.empty or "time" not in frame.columns:
                return
            subset = frame.copy()
            if ip_value and ip_value.lower() not in {"multiple ips", "not available", "nan"} and ip_column in subset.columns:
                subset = subset[subset[ip_column].astype(str).str.strip() == ip_value]
            elif username_value and username_column and username_column in subset.columns:
                subset = subset[subset[username_column].astype(str).str.strip() == username_value]
            else:
                return
            parsed = pd.to_datetime(subset["time"].astype(str), errors="coerce")
            matched_times.extend(parsed.dropna().dt.hour.tolist())

        collect_times(login_frame, "ip", "username")
        collect_times(website_frame, "ip")

        return any(start_hour <= hour < end_hour for hour in matched_times)


    # ==========================================
    # THREAT DETECTION
    # ==========================================

    section_heading(
        "🚨",
        "Threat Detection Results",
        "Analyze detected threats and investigate suspicious IP addresses"
    )

    if total_threats > 0:

        if high > 0:

            st.html("""
            <div class="high-threat-alert">
                ⚠ HIGH SEVERITY THREAT DETECTED!
                Immediate investigation recommended.
            </div>
            """)

        else:

            st.warning(
                "Suspicious activity detected!"
            )

        st.write(
            "Investigate alerts using the filters below."
        )

        filter1, filter2, filter3 = st.columns(3)

        with filter1:
            severity_filter = st.selectbox(
                "Filter by Severity",
                ["All", "HIGH", "MEDIUM", "LOW"],
                key="threat_severity"
            )

        with filter2:
            threat_ip_filter = st.selectbox(
                "Filter by IP Address",
                ["All"] + sorted(
                    threats["IP Address"].dropna().astype(str).unique().tolist()
                ),
                key="threat_ip"
            )

        with filter3:
            threat_categories = sorted(
                threats["Alert"].astype(str).map(_threat_category_for_filter).unique().tolist()
            ) if "Alert" in threats.columns else ["Other"]
            category_filter = st.selectbox(
                "Filter by Attack Category",
                ["All"] + threat_categories,
                key="threat_category_filter"
            )

        filter4, filter5, filter6 = st.columns(3)

        with filter4:
            username_options = sorted(
                threats["Username"].dropna().astype(str).unique().tolist()
            ) if "Username" in threats.columns else []
            username_filter = st.selectbox(
                "Filter by Username",
                ["All"] + username_options,
                key="threat_username_filter"
            )

        with filter5:
            alert_search = st.text_input(
                "Search Threats",
                placeholder="Search alert, IP, username or request...",
                key="threat_text_search"
            )

        with filter6:
            source_time_filter = st.selectbox(
                "Source Activity Time",
                ["All times", "00:00–05:00", "05:00–12:00", "12:00–18:00", "18:00–24:00"],
                key="threat_source_time_filter",
                help="Uses matching source-log activity by IP/username. The current detector does not attach an exact timestamp to each alert."
            )

        # ==========================================
        # APPLY THREAT FILTERS
        # ==========================================

        filtered_threats = threats.copy()

        if severity_filter != "All":
            filtered_threats = filtered_threats[
                filtered_threats["Severity"] == severity_filter
            ]

        if threat_ip_filter != "All":
            filtered_threats = filtered_threats[
                filtered_threats["IP Address"].astype(str) == threat_ip_filter
            ]

        if category_filter != "All" and "Alert" in filtered_threats.columns:
            filtered_threats = filtered_threats[
                filtered_threats["Alert"].astype(str).map(_threat_category_for_filter) == category_filter
            ]

        if username_filter != "All" and "Username" in filtered_threats.columns:
            filtered_threats = filtered_threats[
                filtered_threats["Username"].astype(str) == username_filter
            ]

        if alert_search.strip() and not filtered_threats.empty:
            searchable = filtered_threats.astype(str).agg(" ".join, axis=1)
            filtered_threats = filtered_threats[
                searchable.str.contains(alert_search.strip(), case=False, regex=False, na=False)
            ]

        if source_time_filter != "All times" and not filtered_threats.empty:
            time_matches = filtered_threats.apply(
                lambda row: _threat_has_activity_in_window(
                    row, source_time_filter, data, website_logs_data
                ),
                axis=1
            )
            filtered_threats = filtered_threats[time_matches]


        st.metric(
            "Matching Threats",
            len(filtered_threats)
        )

        if not filtered_threats.empty:

            display_table(
                filtered_threats,
                height=420
            )

        else:

            st.info(
                "No threats match the selected filters."
            )


        # ==========================================
        # FILTERED THREAT SEVERITY DISTRIBUTION
        # ==========================================

        section_heading(
            "📊",
            "Threat Severity Distribution",
            "Breakdown of detected security incidents"
        )

        filtered_high = int(
            (filtered_threats["Severity"] == "HIGH").sum()
        )

        filtered_medium = int(
            (filtered_threats["Severity"] == "MEDIUM").sum()
        )

        filtered_low = int(
            (filtered_threats["Severity"] == "LOW").sum()
        )

        display_severity_distribution(
            filtered_high,
            filtered_medium,
            filtered_low
        )

    else:

        if engine_status:
            st.success(
                "✓ No Threats Detected"
            )
        else:
            st.warning(
                "Threat results are unavailable because the detection engine "
                "could not complete its analysis. Check the error shown above."
            )

        section_heading(
            "📊",
            "Threat Severity Distribution",
            "Breakdown of detected security incidents"
        )

        display_severity_distribution(0, 0, 0)


    # ==========================================
    # PHASE 3 — WEBSITE SECURITY MONITORING
    # ==========================================

    st.divider()

    section_heading(
        "🌐",
        "Website Security Monitoring",
        "Separate website alerts, request activity, scanning visibility and HTTP response patterns"
    )

    if not website_file_available:

        if source_mode == "Upload Your Own Logs":
            st.info(
                "No website CSV was uploaded. Upload a file with ip, method and path columns "
                "to activate website security monitoring for your data."
            )
        else:
            st.info(
                "website_logs.csv was not found. Add the file with ip, method and path columns "
                "to activate website security monitoring."
            )

    elif website_logs_error is not None:

        st.error(
            f"Unable to read website_logs.csv: {website_logs_error}"
        )

    else:

        required_website_columns = ["ip", "method", "path"]
        missing_website_columns = [
            column for column in required_website_columns
            if column not in website_logs_data.columns
        ]

        if missing_website_columns:

            st.warning(
                "Website monitoring needs these columns in website_logs.csv: "
                + ", ".join(required_website_columns)
                + ". Missing: "
                + ", ".join(missing_website_columns)
            )

        else:

            # Keep the existing detection rules unchanged. These alerts are
            # separated here using their existing alert names.
            website_alert_names = [
                "Possible SQL Injection Attack",
                "Possible Cross-Site Scripting (XSS) Attack",
                "Possible Directory Traversal Attack",
                "Suspicious HTTP Method Detected",
                "Suspicious Website Resource Access"
            ]

            if "Alert" in threats.columns:
                website_threats = threats[
                    threats["Alert"].astype(str).isin(website_alert_names)
                ].copy()
            else:
                website_threats = pd.DataFrame()

            website_request_count = len(website_logs_data)
            website_unique_ips = int(
                website_logs_data["ip"].dropna().astype(str).nunique()
            )

            website_ip_counts = (
                website_logs_data["ip"]
                .dropna()
                .astype(str)
                .value_counts()
            )

            repeated_ip_count = int((website_ip_counts > 1).sum())

            website_metric1, website_metric2, website_metric3, website_metric4 = st.columns(4)

            website_metric1.metric(
                "Website Requests",
                website_request_count
            )

            website_metric2.metric(
                "Unique Source IPs",
                website_unique_ips
            )

            website_metric3.metric(
                "IPs With Repeated Requests",
                repeated_ip_count
            )

            website_metric4.metric(
                "Website Threat Alerts",
                len(website_threats)
            )

            st.markdown(" ")

            # ------------------------------------------
            # LOGIN THREATS — SHOWN SEPARATELY
            # ------------------------------------------

            section_heading(
                "🔐",
                "Login Security Alerts",
                "Authentication-related alerts, kept separate from website request alerts"
            )

            login_threats = threats[
                ~threats["Alert"].astype(str).isin(website_alert_names)
            ].copy() if "Alert" in threats.columns else threats.copy()

            if not login_threats.empty:
                login_display_columns = [
                    column for column in
                    ["IP Address", "Username", "Alert", "Failed Attempts", "Severity"]
                    if column in login_threats.columns
                ]
                display_table(
                    login_threats[login_display_columns],
                    height=300
                )
            else:
                st.info(
                    "No login-related threat alerts were detected in the current data."
                )

            st.markdown(" ")

            # ------------------------------------------
            # SEPARATE WEBSITE THREAT ALERTS
            # ------------------------------------------

            section_heading(
                "🚨",
                "Website Threat Alerts",
                "Alerts generated by the existing website-security detection rules"
            )

            if not website_threats.empty:

                website_filter1, website_filter2 = st.columns(2)

                with website_filter1:
                    website_severity_filter = st.selectbox(
                        "Filter Website Alerts by Severity",
                        ["All", "HIGH", "MEDIUM", "LOW"],
                        key="website_threat_severity"
                    )

                with website_filter2:
                    website_ip_options = sorted(
                        website_threats["IP Address"]
                        .dropna()
                        .astype(str)
                        .unique()
                        .tolist()
                    ) if "IP Address" in website_threats.columns else []

                    website_threat_ip_filter = st.selectbox(
                        "Filter Website Alerts by IP",
                        ["All"] + website_ip_options,
                        key="website_threat_ip"
                    )

                filtered_website_threats = website_threats.copy()

                if website_severity_filter != "All":
                    filtered_website_threats = filtered_website_threats[
                        filtered_website_threats["Severity"].astype(str).str.upper()
                        == website_severity_filter
                    ]

                if website_threat_ip_filter != "All":
                    filtered_website_threats = filtered_website_threats[
                        filtered_website_threats["IP Address"].astype(str)
                        == website_threat_ip_filter
                    ]

                website_display_columns = [
                    column for column in
                    ["IP Address", "Request", "Alert", "Severity"]
                    if column in filtered_website_threats.columns
                ]

                st.caption(
                    f"Showing {len(filtered_website_threats)} of "
                    f"{len(website_threats)} website threat alert(s)"
                )

                display_table(
                    filtered_website_threats[website_display_columns],
                    height=350
                )

            else:

                st.html("""
                <div style="
                    background:rgba(52,211,153,0.07);
                    border:1px solid rgba(52,211,153,0.22);
                    border-radius:13px;
                    padding:16px;
                    color:#34D399;
                    font-size:13px;
                    line-height:1.7;
                ">
                    ✓ No website threats were detected by the existing website-security rules.
                </div>
                """)

            st.markdown(" ")

            # ------------------------------------------
            # REPEATED REQUEST VISIBILITY
            # ------------------------------------------

            section_heading(
                "🔁",
                "Repeated Request Activity",
                "Shows source IP addresses that generated multiple website requests; this is traffic visibility, not a new detection rule"
            )

            if not website_ip_counts.empty:

                repeated_requests = website_ip_counts[
                    website_ip_counts > 1
                ].rename("Request Count").reset_index()

                repeated_requests.columns = ["IP Address", "Request Count"]

                if not repeated_requests.empty:
                    display_table(
                        repeated_requests.head(10),
                        height=280
                    )
                else:
                    st.info(
                        "No source IP has made more than one request in the current website log."
                    )

            else:
                st.info(
                    "No usable source IP values were found in website_logs.csv."
                )

            st.markdown(" ")

            # ------------------------------------------
            # PATH SCANNING / PROBING VISIBILITY
            # ------------------------------------------

            section_heading(
                "🔎",
                "Website Path Scanning & Probing Visibility",
                "Highlights sources requesting the widest variety of paths without changing the existing detection thresholds"
            )

            website_paths = website_logs_data.copy()
            website_paths["ip"] = website_paths["ip"].astype(str)
            website_paths["path"] = website_paths["path"].astype(str)

            path_activity = (
                website_paths.groupby("ip")["path"]
                .nunique()
                .sort_values(ascending=False)
                .rename("Unique Paths Requested")
                .reset_index()
            )

            path_activity.columns = ["IP Address", "Unique Paths Requested"]

            if not path_activity.empty:
                display_table(
                    path_activity.head(10),
                    height=280
                )
                st.caption(
                    "A high number of unique paths can be worth investigating, but this view does not label a source as malicious by itself."
                )
            else:
                st.info(
                    "No website path activity is available to summarize."
                )

            st.markdown(" ")

            # ------------------------------------------
            # HTTP RESPONSE PATTERN VISIBILITY
            # ------------------------------------------

            section_heading(
                "📡",
                "HTTP Response Patterns",
                "Summarizes client and server error responses when a response-code column is present in website_logs.csv"
            )

            response_column_candidates = [
                "status_code",
                "response_code",
                "http_status",
                "status"
            ]

            response_column = next(
                (
                    column for column in response_column_candidates
                    if column in website_logs_data.columns
                ),
                None
            )

            if response_column is not None:

                response_values = pd.to_numeric(
                    website_logs_data[response_column]
                    .astype(str)
                    .str.extract(r"(\d{3})", expand=False),
                    errors="coerce"
                ).dropna()

                if not response_values.empty:

                    response_summary = pd.DataFrame({
                        "Response Group": [
                            "2xx Success",
                            "3xx Redirect",
                            "4xx Client Error",
                            "5xx Server Error"
                        ],
                        "Request Count": [
                            int(((response_values >= 200) & (response_values < 300)).sum()),
                            int(((response_values >= 300) & (response_values < 400)).sum()),
                            int(((response_values >= 400) & (response_values < 500)).sum()),
                            int(((response_values >= 500) & (response_values < 600)).sum())
                        ]
                    })

                    display_table(
                        response_summary,
                        height=240
                    )

                    server_error_count = int(
                        ((response_values >= 500) & (response_values < 600)).sum()
                    )
                    client_error_count = int(
                        ((response_values >= 400) & (response_values < 500)).sum()
                    )

                    response_metric1, response_metric2 = st.columns(2)

                    response_metric1.metric(
                        "4xx Client Errors",
                        client_error_count
                    )

                    response_metric2.metric(
                        "5xx Server Errors",
                        server_error_count
                    )

                    if server_error_count > 0:
                        st.warning(
                            f"{server_error_count} server-error response(s) (5xx) were recorded. "
                            "Review the affected paths, source IPs and server logs."
                        )

                else:
                    st.info(
                        f"The '{response_column}' column exists, but it contains no recognizable numeric HTTP response codes."
                    )

            else:

                st.info(
                    "No HTTP response-code column was found. Add status_code, response_code, "
                    "http_status or a numeric status column to website_logs.csv to enable this summary. "
                    "The existing website detection rules continue to work without it."
                )


    # ==========================================
    # AI SECURITY INTELLIGENCE
    # ==========================================


    def get_ai_threat_details(threat):

        def text_field(name, default):
            value = threat.get(name)
            if value is None or pd.isna(value) or str(value).strip() == "":
                return default
            return str(value)

        alert = text_field("Alert", "Security Alert")
        ip_address = text_field("IP Address", "Not available")
        severity = text_field("Severity", "UNKNOWN").upper()
        username = text_field("Username", "Not available")
        failed_attempts = threat.get("Failed Attempts", None)
        login_count = threat.get("Login Count", None)
        request = text_field("Request", "Not available")

        # These explanations and severity policies mirror detector.py.
        # They describe the configured rule; they do not change its logic.
        details = {
            "Possible Brute Force Attack": {
                "explanation": "The detector counted failed login events from this source IP in logs.csv. The rule triggers at 3 or more failures.",
                "severity_reason": (
                    f"The detector recorded {failed_attempts} failed login attempts from this IP. "
                    "The existing rule assigns MEDIUM for 3–4 failures and HIGH for 5 or more failures."
                ),
                "recommendation": "Review the targeted accounts and surrounding login events. Check for a later successful login, verify the source, and apply rate limiting or block the IP if the activity is unauthorized.",
                "category": "Login security"
            },
            "Successful Login After Multiple Failed Attempts": {
                "explanation": f"The detector observed a successful login from this IP after at least 3 failed login attempts in the same IP event sequence. Recorded failures before success: {failed_attempts}.",
                "severity_reason": "This rule assigns HIGH severity whenever a successful login follows 3 or more failed attempts from the same IP. The detector's configured severity is HIGH.",
                "recommendation": "Prioritize the account that authenticated successfully. Confirm the login with its owner, inspect activity after authentication, and revoke sessions or reset credentials if the login is not recognized.",
                "category": "Account compromise"
            },
            "Activity From Suspicious IP": {
                "explanation": "The source IP matches the suspicious IP address explicitly configured in detector.py: 203.0.113.10.",
                "severity_reason": "The suspicious-IP rule assigns HIGH severity when the configured IP appears in the login data. This is a fixed severity in the current detector.",
                "recommendation": "Validate the source against trusted threat-intelligence data, inspect all related events, and block it if confirmed malicious.",
                "category": "Suspicious source"
            },
            "Multiple Accounts Attacked From One IP": {
                "explanation": f"The detector found failed login attempts against {failed_attempts} distinct usernames from the same IP. This field represents distinct usernames for this rule, not the total number of failed requests.",
                "severity_reason": "The rule triggers when at least 3 distinct usernames have failed logins from one IP and assigns HIGH severity.",
                "recommendation": "Review the targeted accounts and source IP. Look for successful logins from the same source and apply rate limiting or temporary blocking if the activity is unauthorized.",
                "category": "Credential attack"
            },
            "Suspicious Login During Unusual Hours": {
                "explanation": "The detector found a successful login with a parsed hour earlier than 05:00 in logs.csv.",
                "severity_reason": "The current rule classifies successful logins before 05:00 as MEDIUM severity. This is the fixed severity configured in detector.py.",
                "recommendation": "Confirm whether the account owner expected this login. Review the source IP and session activity, and investigate further if the login is not recognized.",
                "category": "Unusual login time"
            },
            "Unusual Login Frequency Detected": {
                "explanation": f"The detector found {login_count} or more login events for username {username} inside a 10-minute window; the recorded count for the triggering window is {login_count}.",
                "severity_reason": "The rule triggers at 5 or more login events for one username within 10 minutes and assigns HIGH severity.",
                "recommendation": "Check whether the events came from expected user or application activity. Review the account's source IPs and investigate automated or scripted login behavior.",
                "category": "Abnormal login frequency"
            },
            "Multiple IPs Used By One User": {
                "explanation": f"The detector found at least 3 distinct source IP addresses associated with username {username} in the loaded login data.",
                "severity_reason": "The rule triggers at 3 or more distinct IP addresses for one username and assigns MEDIUM severity.",
                "recommendation": "Verify whether the user was traveling or using approved networks. Compare event times and sessions, and investigate any source that cannot be confirmed.",
                "category": "Account activity"
            },
            "Successful Logins From Multiple IPs": {
                "explanation": f"Successful logins for username {username} were recorded from at least 2 distinct IP addresses.",
                "severity_reason": "The rule triggers when successful logins for one username come from 2 or more distinct IP addresses and assigns MEDIUM severity.",
                "recommendation": "Confirm the devices and networks with the account owner, compare session times, and revoke unknown sessions or rotate credentials if necessary.",
                "category": "Possible account misuse"
            },
            "Possible Password Spraying Attack": {
                "explanation": f"The detector found {failed_attempts} failed login events from one IP across at least 3 distinct usernames.",
                "severity_reason": "The rule requires both conditions: at least 3 distinct usernames and at least 5 failed login events from the same IP. When both are met, severity is HIGH.",
                "recommendation": "Investigate the source IP and targeted accounts, check for successful logins from the same source, and apply rate limiting or blocking while protecting affected accounts.",
                "category": "Password spraying"
            },
            "Repeated Failed Logins For One Account": {
                "explanation": f"The detector found {failed_attempts} failed login attempts for username {username} within a 10-minute window.",
                "severity_reason": "The rule triggers at 5 or more failed attempts for one username within 10 minutes and assigns HIGH severity.",
                "recommendation": "Verify the account owner, inspect the source IP and any later successful login, then apply a temporary lockout or password reset according to your response policy.",
                "category": "Repeated authentication failures"
            },
            "Possible SQL Injection Attack": {
                "explanation": "The website request path matched at least one SQL-injection pattern configured in detector.py, such as UNION SELECT, information_schema, sleep(), or a SQL comment marker.",
                "severity_reason": "The SQL-injection detection rule assigns HIGH severity whenever a configured SQL pattern is found in the decoded request path.",
                "recommendation": "Preserve the request and related web logs. Inspect the affected endpoint and server-side query handling, and verify that parameterized queries and input validation are used.",
                "category": "Web application attack"
            },
            "Possible Cross-Site Scripting (XSS) Attack": {
                "explanation": "The website request path matched a configured XSS pattern, such as a script tag, javascript: URL, event handler, document.cookie, or an alert() call.",
                "severity_reason": "The XSS detection rule assigns HIGH severity whenever one of its configured patterns is found in the decoded request path.",
                "recommendation": "Inspect the affected endpoint and request. Verify output encoding and input handling, and check whether any user-facing page stored or rendered the submitted content.",
                "category": "Web application attack"
            },
            "Possible Directory Traversal Attack": {
                "explanation": "The website request path contained a configured directory-traversal sequence or sensitive file path, such as ../, /etc/passwd, /etc/shadow, or windows/win.ini.",
                "severity_reason": "The directory-traversal detection rule assigns HIGH severity whenever one of its configured traversal patterns is found in the repeatedly decoded request path.",
                "recommendation": "Inspect the requested path and web-server access logs. Verify path normalization and access controls, and confirm that sensitive files are not exposed.",
                "category": "Unauthorized file access"
            },
            "Suspicious HTTP Method Detected": {
                "explanation": "The request used an HTTP method listed as suspicious in detector.py: TRACE, TRACK, CONNECT, or DEBUG.",
                "severity_reason": "The suspicious HTTP-method branch assigns HIGH severity when the method matches one of the four configured methods.",
                "recommendation": "Check whether the method is required by the application. Disable unsupported methods at the web server or proxy and review nearby requests from the same source.",
                "category": "Suspicious web request"
            },
            "Suspicious Website Resource Access": {
                "explanation": "The request path matched a sensitive-resource pattern configured in detector.py, such as /.env, /.git, /wp-config.php, /phpmyadmin, /server-status, /actuator/env, or /etc/passwd.",
                "severity_reason": "The sensitive-resource branch assigns MEDIUM severity when a configured path is requested and the request did not first match the suspicious HTTP-method branch.",
                "recommendation": "Check whether the resource exists or was exposed, review the server response and nearby requests, and deny public access to configuration or repository files.",
                "category": "Sensitive resource probing"
            }
        }

        item = details.get(alert, {
            "explanation": "The detection engine generated this alert, but the alert name does not match a documented rule in the current explanation map.",
            "severity_reason": f"The detector returned severity {severity}. The available alert fields do not identify the exact rule condition, so no more specific severity rationale is claimed.",
            "recommendation": "Review the original login or website log records, validate the source, and follow your incident-response process.",
            "category": "Unclassified alert"
        })

        return {
            "alert": alert,
            "ip": ip_address,
            "severity": severity,
            "username": username,
            "request": request,
            "explanation": item["explanation"],
            "severity_reason": item["severity_reason"],
            "recommendation": item["recommendation"],
            "category": item["category"]
        }


    def get_log_event_dates(frame):
        """Return parsed event dates only when a real date/timestamp exists."""

        if frame is None or frame.empty:
            return None

        timestamp_columns = [
            "timestamp", "datetime", "created_at", "event_time",
            "date_time", "time_stamp", "logged_at"
        ]
        date_columns = ["date", "event_date", "log_date", "created_date"]

        lower_to_original = {str(column).lower(): column for column in frame.columns}

        for candidate in timestamp_columns:
            if candidate in lower_to_original:
                raw_values = frame[lower_to_original[candidate]].astype(str)
                # Do not let a time-only value such as "09:45" be interpreted
                # by pandas as today's date.
                has_date_text = raw_values.str.contains(
                    r"\b(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\b",
                    regex=True,
                    na=False
                )
                if not has_date_text.any():
                    continue
                parsed = pd.to_datetime(raw_values.where(has_date_text), errors="coerce")
                if parsed.notna().any():
                    return parsed.dt.date

        for candidate in date_columns:
            if candidate in lower_to_original:
                date_values = frame[lower_to_original[candidate]].astype(str)
                time_column = lower_to_original.get("time")
                if time_column is not None:
                    combined = date_values + " " + frame[time_column].astype(str)
                    parsed = pd.to_datetime(combined, errors="coerce")
                else:
                    parsed = pd.to_datetime(date_values, errors="coerce")
                if parsed.notna().any():
                    return parsed.dt.date

        return None



    def build_soc_pdf_report(report_lines):
        """Create a compact multi-page PDF using only Python's standard library."""
        import textwrap as _textwrap

        wrapped = []
        for line in report_lines:
            line = str(line)
            if not line:
                wrapped.append("")
            else:
                wrapped.extend(_textwrap.wrap(line, width=92) or [""])

        page_chunks = [wrapped[index:index + 45] for index in range(0, len(wrapped), 45)] or [[]]
        objects = {}

        page_ids = []
        content_ids = []
        next_id = 4
        for _ in page_chunks:
            page_ids.append(next_id)
            content_ids.append(next_id + 1)
            next_id += 2

        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
        objects[2] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

        for page_number, (page_id, content_id, chunk) in enumerate(zip(page_ids, content_ids, page_chunks), start=1):
            commands = [
                "0.04 0.07 0.13 rg 0 742 612 50 re f",
                "1 1 1 rg BT /F1 17 Tf 42 766 Td (SIN260 - SECURITY INTELLIGENCE REPORT) Tj ET",
                "0.12 0.18 0.29 rg 42 720 528 1 re f",
                f"0.30 0.25 0.45 rg BT /F1 8 Tf 520 20 Td (Page {page_number}) Tj ET",
                "0.08 0.11 0.18 rg BT /F1 9 Tf 42 710 Td 13 TL",
            ]
            for line in chunk:
                safe = line.encode("ascii", "replace").decode("ascii")
                safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
                commands.append(f"({safe}) Tj T*")
            commands.append("ET")
            stream = "\n".join(commands).encode("ascii")
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
            objects[content_id] = (
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )

        pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0] * (max(objects) + 1)
        for object_id in range(1, max(objects) + 1):
            offsets[object_id] = len(pdf)
            pdf.extend(f"{object_id} 0 obj\n".encode("ascii"))
            pdf.extend(objects[object_id])
            pdf.extend(b"\nendobj\n")

        xref_offset = len(pdf)
        pdf.extend(f"xref\n0 {max(objects) + 1}\n".encode("ascii"))
        pdf.extend(b"0000000000 65535 f \n")
        for object_id in range(1, max(objects) + 1):
            pdf.extend(f"{offsets[object_id]:010d} 00000 n \n".encode("ascii"))
        pdf.extend(
            f"trailer\n<< /Size {max(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF".encode("ascii")
        )
        return bytes(pdf)


    # Build explanations from the exact alerts returned by detector.py.
    ai_details = [
        get_ai_threat_details(row)
        for _, row in threats.iterrows()
    ]

    ai_high = sum(item["severity"] == "HIGH" for item in ai_details)
    ai_medium = sum(item["severity"] == "MEDIUM" for item in ai_details)
    ai_low = sum(item["severity"] == "LOW" for item in ai_details)
    ai_categories = Counter(item["category"] for item in ai_details)

    section_heading(
        "🧠",
        "AI Security Intelligence",
        "Rule-grounded threat explanations, severity reasoning and recommended investigation steps"
    )

    # A daily report is shown only when at least one input log contains a
    # calendar date or timestamp. Time-only values such as 09:45 are not dates.
    today = datetime.now().date()
    login_event_dates = get_log_event_dates(data)
    website_data_for_summary = None
    website_event_dates = None

    if website_file_available or source_mode == "Upload Your Own Logs":
        website_data_for_summary = website_logs_data
        website_event_dates = get_log_event_dates(website_data_for_summary)

    has_calendar_dates = login_event_dates is not None or website_event_dates is not None

    if has_calendar_dates:
        today_login_count = (
            int((login_event_dates == today).sum())
            if login_event_dates is not None else None
        )
        today_website_count = (
            int((website_event_dates == today).sum())
            if website_event_dates is not None else None
        )

        daily_parts = []
        if today_login_count is not None:
            daily_parts.append(f"{today_login_count} login event(s)")
        else:
            daily_parts.append("login events have no calendar date in this file")
        if today_website_count is not None:
            daily_parts.append(f"{today_website_count} website request(s)")
        elif website_file_available:
            daily_parts.append("website requests have no calendar date in this file")

        daily_summary_text = (
            f"For {today.strftime('%d %b %Y')}: " + "; ".join(daily_parts) + ". "
            f"The detection engine currently reports {len(ai_details)} alert(s) across the loaded log data. "
            "Alert totals are a loaded-data snapshot because detector.py does not attach event dates to its alert records."
        )
        daily_heading = "DATE-AWARE DAILY SECURITY SUMMARY"
    else:
        daily_summary_text = (
            f"The loaded log snapshot contains {len(data)} login event(s) "
            f"and {len(ai_details)} detected alert(s). "
            "The available login log has no calendar date/timestamp field, so a true daily total cannot be calculated. "
            "Add a date or timestamp column to the log data to enable date-specific daily reporting."
        )
        if website_data_for_summary is not None:
            daily_summary_text += f" The website log contains {len(website_data_for_summary)} request record(s) in its current snapshot."
        daily_heading = "SECURITY LOG SNAPSHOT — DATE NOT AVAILABLE"

    safe_daily_summary = html.escape(daily_summary_text)

    st.html(f"""
    <div style="
        background:linear-gradient(120deg,rgba(167,139,250,0.16),rgba(15,23,42,0.55));
        border:1px solid rgba(148,163,184,0.24);
        border-radius:15px;
        padding:18px 20px;
        margin:5px 0 16px 0;
    ">
        <div style="color:#C4B5FD;font-size:11px;font-weight:800;letter-spacing:1px;margin-bottom:8px;">
            {daily_heading}
        </div>
        <div style="color:#F8FAFC;font-size:14px;line-height:1.8;">
            {safe_daily_summary}
        </div>
    </div>
    """)

    if ai_details:

        ai_metric1, ai_metric2, ai_metric3, ai_metric4 = st.columns(4)
        ai_metric1.metric("AI Reviewed Alerts", len(ai_details))
        ai_metric2.metric("High Priority", ai_high)
        ai_metric3.metric("Medium Priority", ai_medium)
        ai_metric4.metric("Alert Categories", len(ai_categories))

        st.markdown(" ")

        report_lines = [
            "CONFIDENTIAL - SECURITY ANALYSIS",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Data source: {source_mode}",
            "",
            "EXECUTIVE SUMMARY",
            f"Login records analyzed: {len(data)}",
            f"Website request records analyzed: {len(website_logs_data) if website_logs_data is not None else 0}",
            f"Total detected alerts: {len(ai_details)}",
            f"High severity: {ai_high}",
            f"Medium severity: {ai_medium}",
            f"Low severity: {ai_low}",
            "",
            "DETECTED THREATS AND RESPONSE GUIDANCE",
        ]
        for report_index, report_item in enumerate(ai_details, start=1):
            report_lines.extend([
                "",
                f"{report_index}. [{report_item['severity']}] {report_item['alert']}",
                f"Source IP: {report_item['ip']}",
                f"Username: {report_item['username']}",
                f"Request: {report_item['request']}",
                f"Category: {report_item['category']}",
                f"Why detected: {report_item['explanation']}",
                f"Severity rationale: {report_item['severity_reason']}",
                f"Recommended response: {report_item['recommendation']}",
            ])

        report_pdf = build_soc_pdf_report(report_lines)
        st.download_button(
            "Download Security Report (PDF)",
            data=report_pdf,
            file_name=f"SIN260_Security_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            mime="application/pdf",
            key="download_soc_security_report",
            help="Exports the currently selected dataset's summary, detected threats and response guidance."
        )

        alert_options = [
            f"{index + 1}. [{item['severity']}] {item['alert']} — {item['ip']}"
            for index, item in enumerate(ai_details)
        ]

        selected_ai_alert = st.selectbox(
            "Select an alert to view its AI analysis",
            alert_options,
            key="ai_threat_analysis_selector"
        )

        selected_ai_index = alert_options.index(selected_ai_alert)
        selected_ai = ai_details[selected_ai_index]

        severity_color = {
            "HIGH": "#FCA5A5",
            "MEDIUM": "#FBBF24",
            "LOW": "#34D399"
        }.get(selected_ai["severity"], "#C4B5FD")

        safe_alert = html.escape(selected_ai["alert"])
        safe_ip = html.escape(selected_ai["ip"])
        safe_severity = html.escape(selected_ai["severity"])
        safe_explanation = html.escape(selected_ai["explanation"])
        safe_severity_reason = html.escape(selected_ai["severity_reason"])
        safe_recommendation = html.escape(selected_ai["recommendation"])
        safe_category = html.escape(selected_ai["category"])
        safe_username = html.escape(selected_ai["username"])
        safe_request = html.escape(selected_ai["request"])

        evidence_html = ""
        if safe_username != "Not available":
            evidence_html += f'<div style="color:#F4EDFF;font-size:13px;margin-bottom:8px;">USERNAME: {safe_username}</div>'
        if safe_request != "Not available":
            evidence_html += f'<div style="color:#F4EDFF;font-size:13px;margin-bottom:15px;word-break:break-word;">REQUEST: {safe_request}</div>'

        st.html(f"""
        <div style="
            background:rgba(15,23,42,0.82);
            border:1px solid rgba(148,163,184,0.22);
            border-radius:16px;
            padding:20px;
            margin-top:10px;
        ">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:15px;">
                <div style="color:#F8FAFC;font-size:16px;font-weight:750;">{safe_alert}</div>
                <div style="color:{severity_color};background:rgba(167,139,250,0.12);border:1px solid {severity_color}55;border-radius:20px;padding:6px 12px;font-size:11px;font-weight:800;">{safe_severity}</div>
            </div>
            <div style="color:#BBA9D5;font-size:11px;font-weight:750;letter-spacing:0.8px;margin-bottom:5px;">SOURCE / IP ADDRESS</div>
            <div style="color:#F4EDFF;font-size:13px;margin-bottom:14px;">{safe_ip}</div>
            {evidence_html}
            <div style="color:#C4B5FD;font-size:11px;font-weight:800;letter-spacing:0.8px;margin-bottom:6px;">WHY THIS ALERT WAS GENERATED</div>
            <div style="color:#F4EDFF;font-size:13px;line-height:1.75;margin-bottom:16px;">{safe_explanation}</div>
            <div style="color:#C4B5FD;font-size:11px;font-weight:800;letter-spacing:0.8px;margin-bottom:6px;">WHY THIS SEVERITY WAS ASSIGNED</div>
            <div style="color:#F4EDFF;font-size:13px;line-height:1.75;margin-bottom:16px;">{safe_severity_reason}</div>
            <div style="color:#C4B5FD;font-size:11px;font-weight:800;letter-spacing:0.8px;margin-bottom:6px;">RECOMMENDED INVESTIGATION STEP</div>
            <div style="color:#F4EDFF;font-size:13px;line-height:1.75;margin-bottom:14px;">{safe_recommendation}</div>
            <div style="color:#BBA9D5;font-size:11px;">THREAT CATEGORY: {safe_category}</div>
        </div>
        """)

        st.subheader("Threat Investigation")
        st.caption(
            "Correlated source-log evidence is shown where IP address, username or request fields match. "
            "The current detector does not assign a unique event ID to each alert. Identical alert fingerprints "
            "therefore share one incident record."
        )

        # Incident status, analyst notes and audit history are persisted in a
        # small JSON file beside appcode.py and survive normal Streamlit reruns.
        incident_key = make_incident_key(selected_ai)
        incident_store = load_incident_store()
        incident_record = incident_store.get(incident_key, {})
        if not isinstance(incident_record, dict):
            incident_record = {}
        incident_statuses = ["Open", "Investigating", "Resolved"]
        saved_status = incident_record.get("status", "Open")
        if saved_status not in incident_statuses:
            saved_status = "Open"
        saved_notes = incident_record.get("notes", [])
        if not isinstance(saved_notes, list):
            saved_notes = []
        incident_history = incident_record.get("history", [])
        if not isinstance(incident_history, list):
            incident_history = []

        st.markdown("#### Incident Management")
        st.caption("Incident updates are saved locally in incident_management.json and remain available after app reruns/restarts, provided the file is retained.")

        status_widget_key = f"incident_status_{incident_key}"
        notes_widget_key = f"incident_note_{incident_key}"
        # Keep the form's status selector synchronized with the persisted record.
        # This also ensures the quick status buttons below remain reflected in the selector.
        # Re-sync only when the persisted value changes, so a pending form choice survives submit.
        synced_key = f"incident_synced_{incident_key}"
        if status_widget_key not in st.session_state or st.session_state.get(synced_key) != saved_status:
            st.session_state[status_widget_key] = saved_status
            st.session_state[synced_key] = saved_status
        # Clear a saved note before the text area is created.
        if st.session_state.pop(f"clear_note_{incident_key}", False):
            st.session_state[notes_widget_key] = ""
            st.success("Incident update saved.")
        if notes_widget_key not in st.session_state:
            st.session_state[notes_widget_key] = ""

        with st.form(f"incident_update_form_{incident_key}", clear_on_submit=False):
            new_status = st.selectbox(
                "Update status",
                incident_statuses,
                key=status_widget_key,
                help="Choose whether this incident is Open, Investigating or Resolved."
            )
            analyst_note = st.text_area(
                "Analyst note",
                key=notes_widget_key,
                placeholder="Record what you checked, evidence reviewed, decisions made or follow-up required...",
                height=100
            )
            save_incident_update = st.form_submit_button("Save incident update", use_container_width=True)

        if save_incident_update:
            now_text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            old_status = saved_status
            updated_record = {
                "alert": selected_ai.get("alert", ""),
                "ip": selected_ai.get("ip", ""),
                "username": selected_ai.get("username", ""),
                "severity": selected_ai.get("severity", ""),
                "status": new_status,
                "notes": list(saved_notes),
                "history": list(incident_history),
            }
            if new_status != old_status:
                updated_record["history"].append({
                    "timestamp": now_text,
                    "type": "Status changed",
                    "details": f"{old_status} → {new_status}",
                })
            if analyst_note.strip():
                note_text = analyst_note.strip()
                updated_record["notes"].append({"timestamp": now_text, "text": note_text})
                updated_record["history"].append({
                    "timestamp": now_text,
                    "type": "Analyst note added",
                    "details": note_text,
                })
            if new_status == old_status and not analyst_note.strip():
                st.info("No changes to save. Update the status or enter an analyst note.")
            else:
                incident_store[incident_key] = updated_record
                try:
                    save_incident_store(incident_store)
                    st.session_state[f"clear_note_{incident_key}"] = True
                    st.rerun()
                except OSError as save_error:
                    st.error(f"Could not save incident update: {save_error}")

        # Reload after a save so the history shown below reflects persisted data.
        incident_record = load_incident_store().get(incident_key, incident_record)
        incident_history = incident_record.get("history", []) if isinstance(incident_record, dict) else []
        saved_notes = incident_record.get("notes", []) if isinstance(incident_record, dict) else []
        saved_status = incident_record.get("status", saved_status) if isinstance(incident_record, dict) else saved_status

        st.markdown("**Current incident status**")
        status_color = {"Open": "#FBBF24", "Investigating": "#C4B5FD", "Resolved": "#34D399"}.get(saved_status, "#C4B5FD")
        st.markdown(
            f'<div style="display:inline-block;padding:6px 12px;border-radius:18px;'
            f'border:1px solid {status_color};color:{status_color};font-weight:700;">'
            f'{html.escape(saved_status)}</div>',
            unsafe_allow_html=True
        )

        # Quick status actions: unlike the status badge, these buttons actively
        # persist a status change and append it to the incident audit history.
        st.caption("Quick status update")
        quick_status_columns = st.columns(3)
        for quick_column, target_status in zip(
            quick_status_columns, incident_statuses
        ):
            with quick_column:
                if st.button(
                    target_status,
                    key=f"quick_incident_status_{target_status.lower()}_{incident_key}",
                    use_container_width=True,
                    type="primary" if saved_status == target_status else "secondary",
                    disabled=(saved_status == target_status),
                ):
                    now_text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    quick_record = dict(incident_record) if isinstance(incident_record, dict) else {}
                    quick_history = quick_record.get("history", [])
                    if not isinstance(quick_history, list):
                        quick_history = []
                    quick_history.append({
                        "timestamp": now_text,
                        "type": "Status changed",
                        "details": f"{saved_status} → {target_status}",
                    })
                    quick_record.update({
                        "alert": selected_ai.get("alert", ""),
                        "ip": selected_ai.get("ip", ""),
                        "username": selected_ai.get("username", ""),
                        "severity": selected_ai.get("severity", ""),
                        "status": target_status,
                        "notes": list(saved_notes) if isinstance(saved_notes, list) else [],
                        "history": quick_history,
                    })
                    incident_store[incident_key] = quick_record
                    try:
                        save_incident_store(incident_store)
                        st.rerun()
                    except OSError as save_error:
                        st.error(f"Could not save incident status: {save_error}")

        with st.expander(f"Investigation history ({len(incident_history)})", expanded=bool(incident_history)):
            if incident_history:
                history_frame = pd.DataFrame(incident_history)
                display_table(history_frame, height=260)
            else:
                st.caption("No investigation updates have been recorded for this incident yet.")

        with st.expander(f"Saved analyst notes ({len(saved_notes)})"):
            if saved_notes:
                notes_frame = pd.DataFrame(saved_notes)
                display_table(notes_frame, height=260)
            else:
                st.caption("No analyst notes have been saved for this incident yet.")

        investigation_col1, investigation_col2 = st.columns(2)
        with investigation_col1:
            st.markdown("**Related login records**")
            login_evidence = data.copy()
            if selected_ai["ip"] not in {"Not available", "Multiple IPs"} and "ip" in login_evidence.columns:
                login_evidence = login_evidence[
                    login_evidence["ip"].astype(str) == selected_ai["ip"]
                ]
            if selected_ai["username"] != "Not available" and "username" in login_evidence.columns:
                login_evidence = login_evidence[
                    login_evidence["username"].astype(str) == selected_ai["username"]
                ]
            if not login_evidence.empty and (
                selected_ai["ip"] != "Not available" or selected_ai["username"] != "Not available"
            ):
                display_table(login_evidence.head(100), height=320)
            else:
                st.caption("No directly matching login records were found.")

        with investigation_col2:
            st.markdown("**Related website requests**")
            website_evidence = website_logs_data.copy() if website_logs_data is not None else pd.DataFrame()
            if not website_evidence.empty and selected_ai["ip"] not in {"Not available", "Multiple IPs"} and "ip" in website_evidence.columns:
                website_evidence = website_evidence[
                    website_evidence["ip"].astype(str) == selected_ai["ip"]
                ]
            if not website_evidence.empty and selected_ai["request"] != "Not available" and "path" in website_evidence.columns:
                request_fragment = selected_ai["request"].split(" ", 1)[-1]
                website_evidence = website_evidence[
                    website_evidence["path"].astype(str).str.contains(
                        request_fragment[:80], case=False, regex=False, na=False
                    )
                ]
            if not website_evidence.empty:
                display_table(website_evidence.head(100), height=320)
            else:
                st.caption("No directly matching website request records were found.")

        st.subheader("AI-Assisted Remediation Playbook")
        st.caption(
            "These are recommended analyst actions based on the matched detection rule. "
            "The dashboard does not automatically block IPs, disable accounts or change systems."
        )

        common_response_steps = [
            "Validate the alert and confirm that the source activity is not expected.",
            "Preserve the original log records and note the affected IP, account and request.",
            "Correlate nearby authentication and website events to identify related activity.",
            "Apply containment only after validation and according to your organization's incident-response policy.",
            "Record the investigation outcome and verify whether suspicious activity has stopped."
        ]

        if "SQL Injection" in selected_ai["alert"]:
            tailored_steps = [
                "Inspect the targeted endpoint and preserve the complete request and server-side logs.",
                "Check database query handling and verify parameterized queries are used.",
                "Review whether the request received a successful response or accessed sensitive data.",
            ] + common_response_steps[-2:]
        elif "Cross-Site" in selected_ai["alert"] or "XSS" in selected_ai["alert"]:
            tailored_steps = [
                "Inspect where the submitted input is rendered and verify context-aware output encoding.",
                "Check for stored payloads and review affected user sessions.",
                "Review Content Security Policy and input validation controls.",
            ] + common_response_steps[-2:]
        elif "Directory Traversal" in selected_ai["alert"] or "Website Resource" in selected_ai["alert"]:
            tailored_steps = [
                "Verify whether the requested file or resource exists and whether it was publicly accessible.",
                "Review web-server path normalization and access-control configuration.",
                "Check server responses and related requests for evidence of successful access.",
            ] + common_response_steps[-2:]
        elif "HTTP Method" in selected_ai["alert"]:
            tailored_steps = [
                "Confirm whether the HTTP method is required by the application.",
                "Disable unsupported methods at the web server or reverse proxy after change approval.",
                "Review nearby requests from the same source for additional probing.",
            ] + common_response_steps[-2:]
        elif any(term in selected_ai["alert"] for term in ["Brute Force", "Password", "Failed Login", "Accounts Attacked"]):
            tailored_steps = [
                "Identify all targeted accounts and check whether any later authentication succeeded.",
                "Confirm the source IP and review authentication events across affected accounts.",
                "Apply rate limiting or account-protection controls under the organization's response policy.",
            ] + common_response_steps[-2:]
        else:
            tailored_steps = [
                "Confirm the source, account and activity with the relevant system or account owner.",
                "Review related events for unexpected access or changes.",
                "Revoke unknown sessions or rotate credentials only when compromise is suspected and policy permits.",
            ] + common_response_steps[-2:]

        for remediation_index, remediation_step in enumerate(tailored_steps):
            st.checkbox(
                remediation_step,
                key=f"remediation_{incident_key}_{remediation_index}"
            )

        with st.expander("View plain-language overview of all detected threats"):
            for number, item in enumerate(ai_details, start=1):
                st.markdown(
                    f"**{number}. [{item['severity']}] {item['alert']}**  \n"
                    f"IP: `{item['ip']}`  \n"
                    f"{item['explanation']}  \n"
                    f"**Severity:** {item['severity_reason']}  \n"
                    f"**Next step:** {item['recommendation']}"
                )

    else:

        if engine_status:
            st.html("""
            <div style="
                background:rgba(52,211,153,0.07);
                border:1px solid rgba(52,211,153,0.22);
                border-radius:14px;
                padding:19px;
                color:#34D399;
                font-size:14px;
                line-height:1.7;
            ">
                <strong>✓ No threats detected in the current log data.</strong><br>
                The security analysis section will explain alerts here when the detection engine identifies suspicious activity.
            </div>
            """)
        else:
            st.warning(
                "AI threat explanations are unavailable because threat detection "
                "did not complete successfully."
            )


    st.divider()


    # ==========================================
    # SYSTEM HEALTH
    # ==========================================

    st.divider()

    section_heading(
        "⚙️",
        "System Health",
        "Current availability of SOC dashboard components"
    )

    display_system_health(
        engine_status,
        login_file_available,
        website_logs_healthy
    )


_render_live_dashboard()

# ==========================================
# SETTINGS — APPEARANCE
# ==========================================

st.markdown('<div id="settings" class="appearance-section"></div>', unsafe_allow_html=True)
st.markdown("""
<div class="appearance-card">
    <div class="appearance-kicker">PREFERENCES</div>
    <div class="appearance-title">Appearance</div>
    <div class="appearance-description">
        Choose a color palette for the entire Security Operations Center.
        Your selection updates the dashboard background, cards, navigation,
        tables, highlights and ambient glow.
    </div>
</div>
""", unsafe_allow_html=True)

st.markdown("#### Color palette")
st.caption("Select a palette to preview its colors across the dashboard.")

palette_keys = list(SOC_PALETTES.keys())
palette_rows = [palette_keys[i:i + 3] for i in range(0, len(palette_keys), 3)]

def _select_soc_palette(palette_key):
    st.session_state["soc_color_palette"] = palette_key

for palette_row in palette_rows:
    palette_columns = st.columns(3)
    for palette_column, palette_key in zip(palette_columns, palette_row):
        palette = SOC_PALETTES[palette_key]
        selected = st.session_state.get("soc_color_palette", "original") == palette_key
        swatches = "".join(
            f'<span style="display:inline-block;width:19px;height:19px;border-radius:50%;'
            f'background:{color};border:1px solid rgba(255,255,255,.34);'
            f'box-shadow:0 0 10px {color}55;margin-right:4px;"></span>'
            for color in palette["colors"]
        )
        palette_column.markdown(
            f'<div style="padding:13px 13px 9px;border:1px solid '
            f'rgba({palette["rgb"]},{0.55 if selected else 0.22});'
            f'border-radius:15px;background:linear-gradient(145deg,'
            f'rgba({hex_rgb(palette["surface"])},.84),rgba({hex_rgb(palette["bg"])},.92));'
            f'box-shadow:0 0 {22 if selected else 10}px rgba({palette["rgb"]},'
            f'{0.22 if selected else 0.06});margin-bottom:5px;">'
            f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:9px;">'
            f'<span style="display:inline-flex;width:29px;height:29px;align-items:center;'
            f'justify-content:center;border-radius:50%;background:{palette["accent"]};'
            f'box-shadow:0 0 15px {palette["accent"]}99;font-size:16px;">'
            f'{palette["logo"]}</span>'
            f'<span style="font-size:12px;font-weight:750;color:#F8FAFC;">{palette["name"]}</span>'
            f'{"<span style=color:#D8B4FE;font-size:9px;margin-left:auto>ACTIVE</span>" if selected else ""}'
            f'</div>{swatches}</div>',
            unsafe_allow_html=True
        )
        palette_column.button(
            "✓ Selected" if selected else f"Use {palette['name']}",
            key=f"soc_palette_{palette_key}",
            type="primary" if selected else "secondary",
            use_container_width=True,
            on_click=_select_soc_palette,
            args=(palette_key,)
        )

# ==========================================
# FOOTER — BELOW APPEARANCE SETTINGS
# ==========================================

st.divider()
st.html("""
<div class="soc-footer">
    SECURITY INTELLIGENCE PLATFORM
    <br><br>
    BUILT WITH PRECISION BY <span>SIN260</span>
    <br>
    <span style="color:var(--muted);font-weight:400;">Made in India 🇮🇳</span>
</div>
""")
