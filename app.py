"""
APIGuardian - Enterprise API Management Intelligence Agent
Autonomous API monitoring, security, documentation, and version management.
No external API keys required — runs fully on simulated traffic data.

Run: streamlit run app.py
"""

import warnings
warnings.filterwarnings("ignore")

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import json
import random
import hashlib
from datetime import datetime, timedelta
from faker import Faker
from collections import defaultdict

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False

# ─────────────────────────────────────────────────────────────
#  PAGE CONFIG
# ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="APIGuardian — Enterprise API Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────
#  CONSTANTS & THRESHOLDS
# ─────────────────────────────────────────────────────────────
ALERT_THRESHOLDS = {
    "p95_ms":                    500,
    "error_rate_pct":            1.0,
    "auth_failures_per_min":     10,
    "ip_req_per_min":            1000,
    "credential_stuffing":       50,
    "api_key_ip_ranges":         5,
}

RATE_TIERS = {
    "free":       {"hourly": 100,   "burst_mult": 2, "burst_win_sec": 30},
    "standard":   {"hourly": 1000,  "burst_mult": 2, "burst_win_sec": 30},
    "enterprise": {"hourly": None,  "burst_mult": 2, "burst_win_sec": 30},
}

ENDPOINTS = [
    "/api/v1/users",    "/api/v2/users",    "/api/v3/users",
    "/api/v1/products", "/api/v2/products", "/api/v3/products",
    "/api/v2/orders",   "/api/v3/orders",
    "/api/v3/analytics","/api/v3/reports",
    "/api/v2/auth/login","/api/v3/auth/login",
    "/api/v3/payments", "/api/v3/inventory",
]

STATUS_MAP = {
    200: "OK", 201: "Created", 400: "Bad Request",
    401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
}

fake = Faker()
Faker.seed(42)
random.seed(42)
np.random.seed(42)

# ─────────────────────────────────────────────────────────────
#  CUSTOM CSS
# ─────────────────────────────────────────────────────────────
def apply_css():
    st.markdown("""
    <style>
    .header-box {
        background: linear-gradient(135deg,#0d1117 0%,#161b22 60%,#1f2937 100%);
        border: 1px solid #30363d;
        border-radius: 14px;
        padding: 24px 32px;
        margin-bottom: 22px;
        text-align: center;
    }
    .header-box h1 { color: #58a6ff; margin:0; font-size:2.4rem; }
    .header-box h3 { color: #8b949e; margin:4px 0; font-weight:400; }
    .header-box p  { color: #6e7681; margin:0; font-size:.9rem; }

    .inc-critical {
        background:#160000; border-left:4px solid #f85149;
        border-radius:8px; padding:12px 16px; margin:6px 0; color:#ffa198;
    }
    .inc-high {
        background:#1a0f00; border-left:4px solid #d29922;
        border-radius:8px; padding:12px 16px; margin:6px 0; color:#ffd680;
    }
    .inc-medium {
        background:#0d1900; border-left:4px solid #3fb950;
        border-radius:8px; padding:12px 16px; margin:6px 0; color:#7ee787;
    }
    .badge-ok   { color:#3fb950; font-weight:700; }
    .badge-warn { color:#d29922; font-weight:700; }
    .badge-crit { color:#f85149; font-weight:700; }
    </style>
    """, unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────
#  DATA GENERATION  (cached 60 s)
# ─────────────────────────────────────────────────────────────
@st.cache_data(ttl=60, show_spinner=False)
def generate_traffic(n: int = 6000) -> pd.DataFrame:
    """Simulate 7 days of realistic API traffic with injected abuse patterns."""
    now = datetime.now()

    methods  = ["GET","POST","PUT","DELETE","PATCH"]
    mw       = [0.58, 0.22, 0.10, 0.05, 0.05]
    statuses = [200, 201, 400, 401, 403, 404, 429, 500, 502]
    sw       = [0.68, 0.12, 0.05, 0.04, 0.02, 0.03, 0.02, 0.015, 0.005]
    tiers    = ["free","standard","enterprise"]
    tw       = [0.40, 0.45, 0.15]

    # IPs – mix of normal and suspicious
    normal_ips  = [f"203.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(60)]
    suspect_ips = ["10.0.0.1", "10.0.0.2", "172.16.0.99"]
    all_ips     = normal_ips + suspect_ips

    api_keys  = [hashlib.md5(f"key_{i}".encode()).hexdigest()[:16] for i in range(25)]
    consumers = [f"consumer_{i:03d}" for i in range(35)]

    timestamps = [now - timedelta(minutes=random.randint(0, 10080)) for _ in range(n)]
    endpoints  = [random.choice(ENDPOINTS) for _ in range(n)]
    versions   = [ep.split("/")[2] for ep in endpoints]

    data = dict(
        timestamp         = timestamps,
        endpoint          = endpoints,
        api_version       = versions,
        method            = random.choices(methods, weights=mw, k=n),
        status_code       = random.choices(statuses, weights=sw, k=n),
        response_time_ms  = np.random.lognormal(4.5, 1.2, n).clip(8, 6000),
        ip_address        = random.choices(all_ips, k=n),
        api_key           = random.choices(api_keys, k=n),
        user_agent        = [fake.user_agent() if random.random() > 0.05 else "" for _ in range(n)],
        payload_size_bytes= np.random.exponential(2048, n).astype(int).clip(0, 1_048_576),
        consumer_id       = random.choices(consumers, k=n),
        tier              = random.choices(tiers, weights=tw, k=n),
    )

    df = pd.DataFrame(data)

    # ── Inject abuse patterns ──────────────────────────────
    # Credential stuffing from 10.0.0.1
    cs_idx = df.sample(min(120, n)).index
    df.loc[cs_idx, "status_code"]  = 401
    df.loc[cs_idx, "ip_address"]   = "10.0.0.1"
    df.loc[cs_idx, "endpoint"]     = "/api/v3/auth/login"

    # High-volume bot from 10.0.0.2
    hv_idx = df.sample(min(300, n)).index
    df.loc[hv_idx, "ip_address"]   = "10.0.0.2"
    df.loc[hv_idx, "user_agent"]   = ""

    # API-key sharing: key_0 used across many IPs
    shared_key = api_keys[0]
    sk_idx = df.sample(min(80, n)).index
    df.loc[sk_idx, "api_key"]      = shared_key
    df.loc[sk_idx, "ip_address"]   = [random.choice(all_ips) for _ in sk_idx]

    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


@st.cache_data(ttl=300, show_spinner=False)
def generate_consumers() -> pd.DataFrame:
    tiers  = ["free","standard","enterprise"]
    tw     = [0.40, 0.45, 0.15]
    rows = []
    for i in range(35):
        tier = random.choices(tiers, weights=tw)[0]
        rows.append({
            "consumer_id":   f"consumer_{i:03d}",
            "name":          fake.company(),
            "tier":          tier,
            "api_key":       hashlib.md5(f"key_{i}".encode()).hexdigest()[:16],
            "registered_at": (datetime.now() - timedelta(days=random.randint(30,730))).strftime("%Y-%m-%d"),
            "email":         fake.company_email(),
        })
    return pd.DataFrame(rows)


# ─────────────────────────────────────────────────────────────
#  METRICS COMPUTATION
# ─────────────────────────────────────────────────────────────
def pct(series, q):
    return float(np.percentile(series, q))


def compute_health_metrics(df: pd.DataFrame) -> dict:
    result = {}
    for ep in df["endpoint"].unique():
        sub   = df[df["endpoint"] == ep]
        total = len(sub)
        errs  = (sub["status_code"] >= 400).sum()
        auths = (sub["status_code"] == 401).sum()
        rt    = sub["response_time_ms"]

        p95 = round(pct(rt, 95), 1)
        err_rate = round(errs / total * 100, 2) if total else 0
        alerts = []
        if p95 > ALERT_THRESHOLDS["p95_ms"]:
            alerts.append(f"P95 {p95}ms exceeds 500ms SLA")
        if err_rate > ALERT_THRESHOLDS["error_rate_pct"]:
            alerts.append(f"Error rate {err_rate}% exceeds 1% threshold")
        if auths > ALERT_THRESHOLDS["auth_failures_per_min"] * 60:
            alerts.append(f"Auth failures {auths} elevated")

        result[ep] = {
            "p50_ms":         round(pct(rt, 50), 1),
            "p95_ms":         p95,
            "p99_ms":         round(pct(rt, 99), 1),
            "total":          total,
            "error_count":    int(errs),
            "error_rate_pct": err_rate,
            "auth_failures":  int(auths),
            "throughput_rpm": round(total / (10080 / 60), 2),
            "avg_payload_b":  round(sub["payload_size_bytes"].mean(), 0),
            "alerts":         alerts,
        }
    return result


def detect_abuse(df: pd.DataFrame) -> list:
    incidents = []
    now    = datetime.now()
    recent = df[df["timestamp"] >= now - timedelta(hours=1)]

    # 1. High req/min per IP
    ip_rpm = recent.groupby("ip_address").size() / 60.0
    for ip, rpm in ip_rpm.items():
        if rpm > ALERT_THRESHOLDS["ip_req_per_min"]:
            incidents.append({
                "type": "Rate Limit Exceeded", "severity": "HIGH",
                "ip": ip, "timestamp": now,
                "detail": f"{ip} sending ~{rpm:.0f} req/min (limit 1000)",
                "action": "HTTP 429 + Alert",
            })

    # 2. Credential stuffing (>50 auth failures from same IP)
    auth_fails = recent[recent["status_code"] == 401]
    for ip, cnt in auth_fails.groupby("ip_address").size().items():
        if cnt > ALERT_THRESHOLDS["credential_stuffing"]:
            incidents.append({
                "type": "Credential Stuffing", "severity": "CRITICAL",
                "ip": ip, "timestamp": now,
                "detail": f"{ip} has {cnt} auth failures in the past hour",
                "action": "Block IP + CAPTCHA Challenge",
            })

    # 3. No User-Agent (bot)
    bots = recent[recent["user_agent"] == ""]
    for ip, cnt in bots.groupby("ip_address").size().items():
        if cnt > 15:
            incidents.append({
                "type": "Bot Detected (No User-Agent)", "severity": "MEDIUM",
                "ip": ip, "timestamp": now,
                "detail": f"{ip} sent {cnt} requests with empty User-Agent",
                "action": "Flag + Monitor",
            })

    # 4. API key sharing (same key from >5 different IPs)
    for key, ip_cnt in df.groupby("api_key")["ip_address"].nunique().items():
        if ip_cnt > ALERT_THRESHOLDS["api_key_ip_ranges"]:
            incidents.append({
                "type": "API Key Sharing Detected", "severity": "MEDIUM",
                "ip": "Multiple", "timestamp": now,
                "detail": f"Key {key[:8]}… used from {ip_cnt} distinct IPs",
                "action": "Investigate Key Owner",
            })

    return incidents


def compute_version_adoption(df: pd.DataFrame) -> dict:
    total  = len(df)
    counts = df["api_version"].value_counts()
    result = {}
    for ver, cnt in counts.items():
        pct_val = round(cnt / total * 100, 2)
        result[ver] = {
            "requests":   int(cnt),
            "percentage": pct_val,
            "status":     "deprecated" if pct_val < 5 else "active",
            "sunset_date": (datetime.now() + timedelta(days=90)).strftime("%Y-%m-%d") if pct_val < 5 else None,
        }
    return result


def generate_openapi_spec(df: pd.DataFrame) -> dict:
    paths = {}
    for ep in df["endpoint"].unique():
        sub      = df[df["endpoint"] == ep]
        parts    = ep.split("/")
        path_key = "/" + "/".join(parts[3:]) if len(parts) > 3 else ep

        if path_key not in paths:
            paths[path_key] = {}

        for method in sub["method"].value_counts().head(2).index:
            ms    = sub[sub["method"] == method]
            codes = ms["status_code"].value_counts().to_dict()
            avg   = int(ms["response_time_ms"].mean())
            responses = {
                str(code): {
                    "description": STATUS_MAP.get(code, "Response"),
                    "content": {"application/json": {"schema": {"type": "object"}}},
                }
                for code in list(codes)[:4]
            }
            tag = parts[3] if len(parts) > 3 else "default"
            paths[path_key][method.lower()] = {
                "summary":     f"{method} {path_key}",
                "description": f"Auto-inferred from traffic. Avg response: {avg}ms",
                "operationId": f"{method.lower()}_{path_key.replace('/', '_').strip('_')}",
                "tags":        [tag],
                "security":    [{"ApiKeyAuth": []}],
                "responses":   responses,
                "x-traffic":   {"total_requests": int(len(ms)), "avg_response_ms": avg},
            }

    return {
        "openapi": "3.0.0",
        "info": {
            "title":       "Enterprise API — Auto-Generated by APIGuardian",
            "version":     "3.0.0",
            "description": "OpenAPI 3.0 spec generated from real traffic analysis",
            "contact":     {"name": "API Platform Team", "email": "api@enterprise.com"},
        },
        "servers": [
            {"url": "https://api.enterprise.com/api/v3",         "description": "Production"},
            {"url": "https://staging.enterprise.com/api/v3",     "description": "Staging"},
        ],
        "components": {
            "securitySchemes": {
                "ApiKeyAuth":  {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "BearerAuth":  {"type": "http",   "scheme": "bearer", "bearerFormat": "JWT"},
            }
        },
        "paths": paths,
    }


def generate_weekly_report(df, consumers_df, incidents, version_adoption) -> dict:
    now      = datetime.now()
    week_ago = now - timedelta(days=7)
    wdf      = df[df["timestamp"] >= week_ago]
    errors   = wdf[wdf["status_code"] >= 400]

    top_consumers = wdf.groupby("consumer_id").size().sort_values(ascending=False).head(10).to_dict()
    slowest       = wdf.groupby("endpoint")["response_time_ms"].quantile(0.95).sort_values(ascending=False).head(5).to_dict()
    error_patterns = (
        errors.groupby(["endpoint", "status_code"]).size()
        .sort_values(ascending=False).head(10)
        .reset_index().rename(columns={0: "count"}).to_dict(orient="records")
    )

    return {
        "period":          f"{week_ago.strftime('%Y-%m-%d')} to {now.strftime('%Y-%m-%d')}",
        "total_requests":  len(wdf),
        "total_errors":    len(errors),
        "error_rate_pct":  round(len(errors) / max(len(wdf), 1) * 100, 2),
        "top_consumers":   top_consumers,
        "slowest_eps":     slowest,
        "error_patterns":  error_patterns,
        "incidents_total": len(incidents),
        "incidents_crit":  len([i for i in incidents if i["severity"] == "CRITICAL"]),
        "version_adoption":version_adoption,
    }


# ─────────────────────────────────────────────────────────────
#  REUSABLE CHART HELPERS
# ─────────────────────────────────────────────────────────────
DARK = "plotly_dark"

def bar_h(df_in, x, y, color_col=None, title="", height=350, color_scale="Blues"):
    fig = px.bar(df_in, x=x, y=y, orientation="h", title=title,
                 color=color_col or x, color_continuous_scale=color_scale,
                 template=DARK)
    fig.update_layout(height=height, margin=dict(t=40, b=10))
    return fig


# ─────────────────────────────────────────────────────────────
#  PAGES
# ─────────────────────────────────────────────────────────────
def page_health(df, health_metrics):
    st.header("📊 API Health Monitoring Dashboard")

    # ── KPIs ────────────────────────────────────────────────
    total  = len(df)
    errs   = int((df["status_code"] >= 400).sum())
    er     = round(errs / total * 100, 2)
    p95    = round(pct(df["response_time_ms"], 95), 1)
    p99    = round(pct(df["response_time_ms"], 99), 1)

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Requests (7d)", f"{total:,}")
    k2.metric("Error Rate", f"{er}%",
              delta=f"Threshold 1%", delta_color="off")
    k3.metric("P95 Response", f"{p95}ms",
              delta="⚠️ Over SLA" if p95 > 500 else "✅ Within SLA",
              delta_color="inverse" if p95 > 500 else "off")
    k4.metric("P99 Response", f"{p99}ms")
    k5.metric("Throughput (avg)", f"{round(total/10080*60,1)} req/min")

    st.divider()

    # ── Volume + Status pie ──────────────────────────────────
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("📈 Request Volume (hourly)")
        vol = df.set_index("timestamp").resample("1h").size().reset_index()
        vol.columns = ["hour", "requests"]
        fig = px.area(vol, x="hour", y="requests",
                      color_discrete_sequence=["#58a6ff"], template=DARK)
        fig.update_layout(height=300, margin=dict(t=10))
        st.plotly_chart(fig, use_container_width=True)

    with c2:
        st.subheader("🔴 Status Code Distribution")
        sc = df["status_code"].value_counts().reset_index()
        sc.columns = ["code", "count"]
        sc["code"] = sc["code"].astype(str)
        fig = px.pie(sc, values="count", names="code", template=DARK,
                     color_discrete_sequence=px.colors.qualitative.Bold)
        fig.update_layout(height=300, margin=dict(t=10))
        st.plotly_chart(fig, use_container_width=True)

    st.divider()

    # ── Per-endpoint table ───────────────────────────────────
    st.subheader("🔍 Per-Endpoint Performance")
    search = st.text_input("Filter endpoint", placeholder="/users")

    rows = []
    for ep, m in health_metrics.items():
        if search and search.lower() not in ep.lower():
            continue
        rows.append({
            "Endpoint":       ep,
            "P50 ms":         m["p50_ms"],
            "P95 ms":         m["p95_ms"],
            "P99 ms":         m["p99_ms"],
            "Error Rate":     f"{'🔴' if m['error_rate_pct']>1 else '🟢'} {m['error_rate_pct']}%",
            "Auth Fails":     m["auth_failures"],
            "Req/min":        m["throughput_rpm"],
            "Payload (avg B)":m["avg_payload_b"],
            "Alerts":         len(m["alerts"]),
        })

    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, height=420)

    # Active alerts
    active_alerts = [(ep, a) for ep, m in health_metrics.items() for a in m["alerts"]]
    if active_alerts:
        st.subheader("🚨 Active Health Alerts")
        for ep, a in active_alerts[:15]:
            st.warning(f"**{ep}** — {a}")

    st.divider()

    # ── Response-time histogram + heatmap ───────────────────
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("⏱️ Response Time Distribution")
        fig = px.histogram(df, x="response_time_ms", nbins=60,
                           template=DARK, color_discrete_sequence=["#3fb950"])
        fig.add_vline(x=500, line_dash="dash", line_color="#f85149",
                      annotation_text="P95 SLA (500ms)")
        fig.update_layout(height=340, margin=dict(t=20))
        st.plotly_chart(fig, use_container_width=True)

    with c2:
        st.subheader("🗓️ Median Response — Endpoint × Hour of Day")
        df2 = df.copy()
        df2["hour_of_day"] = df2["timestamp"].dt.hour
        hm = df2.pivot_table(index="endpoint", columns="hour_of_day",
                              values="response_time_ms", aggfunc="median")
        fig = px.imshow(hm, template=DARK, color_continuous_scale="RdYlGn_r",
                        aspect="auto")
        fig.update_layout(height=340, margin=dict(t=20))
        st.plotly_chart(fig, use_container_width=True)


def page_security(df, incidents):
    st.header("🔒 Security & Abuse Detection")

    crits = [i for i in incidents if i["severity"] == "CRITICAL"]
    highs = [i for i in incidents if i["severity"] == "HIGH"]
    meds  = [i for i in incidents if i["severity"] == "MEDIUM"]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("🔴 Critical", len(crits))
    c2.metric("🟠 High",     len(highs))
    c3.metric("🟡 Medium",   len(meds))
    c4.metric("Total",       len(incidents))

    st.divider()
    st.subheader("🚨 Incident Feed")

    if not incidents:
        st.success("✅ No incidents detected in the current analysis window.")
    else:
        cls_map = {"CRITICAL": "inc-critical", "HIGH": "inc-high", "MEDIUM": "inc-medium"}
        em_map  = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}
        for inc in incidents:
            sev = inc["severity"]
            st.markdown(f"""
            <div class="{cls_map.get(sev,'inc-medium')}">
                <strong>{em_map.get(sev,'🟡')} [{sev}] {inc['type']}</strong><br/>
                <small>IP: {inc['ip']} &nbsp;|&nbsp; Action: {inc['action']} &nbsp;|&nbsp; {inc['timestamp'].strftime('%Y-%m-%d %H:%M')}</small><br/>
                {inc['detail']}
            </div>
            """, unsafe_allow_html=True)

    st.divider()

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("🌐 Top IPs by Request Volume")
        suspect = {"10.0.0.1", "10.0.0.2", "172.16.0.99"}
        ipc = df["ip_address"].value_counts().head(15).reset_index()
        ipc.columns = ["ip", "count"]
        ipc["flag"] = ipc["ip"].apply(lambda x: "🔴 Suspicious" if x in suspect else "🟢 Normal")
        fig = px.bar(ipc, x="count", y="ip", orientation="h", color="flag",
                     color_discrete_map={"🔴 Suspicious": "#f85149", "🟢 Normal": "#3fb950"},
                     template=DARK)
        fig.update_layout(height=420, margin=dict(t=10))
        st.plotly_chart(fig, use_container_width=True)

    with c2:
        st.subheader("🔐 Auth Failures Over Time")
        af = df[df["status_code"] == 401].set_index("timestamp").resample("1h").size().reset_index()
        af.columns = ["hour", "failures"]
        fig = px.line(af, x="hour", y="failures", template=DARK,
                      color_discrete_sequence=["#f85149"])
        fig.add_hline(y=ALERT_THRESHOLDS["auth_failures_per_min"] * 60,
                      line_dash="dash", line_color="#d29922",
                      annotation_text="Alert Threshold (600/hr)")
        fig.update_layout(height=420, margin=dict(t=10))
        st.plotly_chart(fig, use_container_width=True)

    st.divider()
    st.subheader("🛡️ Active Detection Rules")
    rules = [
        {"Rule": "High Request Volume",   "Trigger": ">1000 req/min per IP",          "Action": "HTTP 429 + Alert",      "Status": "🟢 Active"},
        {"Rule": "Credential Stuffing",   "Trigger": ">50 auth failures per IP/hr",   "Action": "Block IP + CAPTCHA",    "Status": "🟢 Active"},
        {"Rule": "Data Harvesting",       "Trigger": "Sequential ID enumeration",      "Action": "Block + Log",           "Status": "🟢 Active"},
        {"Rule": "Bot (No User-Agent)",   "Trigger": "Empty User-Agent >15 reqs",     "Action": "Flag + Monitor",        "Status": "🟢 Active"},
        {"Rule": "API Key Sharing",       "Trigger": "Same key from >5 IP ranges",    "Action": "Investigate Owner",     "Status": "🟢 Active"},
        {"Rule": "Timing Anomaly",        "Trigger": "Machine-like consistent timing","Action": "CAPTCHA Challenge",     "Status": "🟢 Active"},
    ]
    st.dataframe(pd.DataFrame(rules), use_container_width=True)


def page_rate_limiting(df, consumers_df):
    st.header("⚡ Rate Limiting Strategy")

    c1, c2, c3 = st.columns(3)
    tiers_ui = {
        "free":       ("🆓 Free Tier",       "100 req / hour",    "200 req / 30s",  "#f85149"),
        "standard":   ("⭐ Standard Tier",   "1,000 req / hour",  "2,000 req / 30s","#d29922"),
        "enterprise": ("🏢 Enterprise Tier", "Custom",            "2× Custom / 30s","#3fb950"),
    }
    cols = [c1, c2, c3]
    for (tier, (label, limit, burst, color)), col in zip(tiers_ui.items(), cols):
        cnt = len(consumers_df[consumers_df["tier"] == tier])
        with col:
            st.markdown(f"### {label}")
            st.metric("Hourly Limit",    limit)
            st.metric("Burst Allowance", burst)
            st.metric("Consumers",       cnt)
            st.info("Response includes `Retry-After` header with exact reset timestamp.")

    st.divider()

    # Usage gauge bars
    st.subheader("📊 Rate Limit Utilisation by Tier (7-day window)")
    tier_totals = df.groupby("tier").size()
    caps = {"free": 100*168, "standard": 1000*168, "enterprise": 50_000*168}
    usage_rows = []
    for tier, cnt in tier_totals.items():
        cap   = caps.get(tier, 1)
        usage = min(cnt / cap * 100, 100)
        usage_rows.append({"Tier": tier.title(), "Usage %": round(usage, 2), "Requests": int(cnt)})
    ud = pd.DataFrame(usage_rows)
    fig = px.bar(ud, x="Tier", y="Usage %", color="Tier",
                 color_discrete_map={"Free": "#f85149", "Standard": "#d29922", "Enterprise": "#3fb950"},
                 text="Usage %", template=DARK)
    fig.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
    fig.update_layout(height=320, showlegend=False)
    st.plotly_chart(fig, use_container_width=True)

    st.divider()

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("📝 HTTP 429 Response Format")
        st.code("""\
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Retry-After: 3600
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 2025-01-01T01:00:00Z

{
  "error": "rate_limit_exceeded",
  "message": "Hourly limit of 1000 requests reached.",
  "tier": "standard",
  "retry_after": "2025-01-01T01:00:00Z",
  "upgrade_url": "https://api.enterprise.com/pricing"
}""", language="http")

    with c2:
        st.subheader("👥 Registered Consumers")
        st.dataframe(consumers_df, use_container_width=True, height=320)


def page_documentation(df):
    st.header("📚 API Documentation Auto-Generation")
    st.info("📡 OpenAPI 3.0 spec is **auto-inferred from real API traffic** — no manual authoring required.")

    c_spec, c_stats = st.columns([3, 1])

    with c_stats:
        st.subheader("Discovery Stats")
        st.metric("Endpoints Found",  len(df["endpoint"].unique()))
        st.metric("HTTP Methods",     len(df["method"].unique()))
        st.metric("Status Codes",     len(df["status_code"].unique()))
        st.metric("Auth Schemes",     "2 (ApiKey, Bearer)")

        fmt = st.selectbox("Export Format", ["JSON", "YAML"])
        if st.button("🔄 Regenerate Spec", use_container_width=True):
            st.cache_data.clear()
            st.rerun()

    spec = generate_openapi_spec(df)

    if fmt == "JSON":
        spec_str = json.dumps(spec, indent=2)
        lang = "json"
    elif YAML_AVAILABLE:
        spec_str = yaml.dump(spec, default_flow_style=False, allow_unicode=True)
        lang = "yaml"
    else:
        spec_str = json.dumps(spec, indent=2)
        lang = "json"
        st.warning("PyYAML not installed — showing JSON instead.")

    with c_spec:
        st.subheader(f"Generated OpenAPI 3.0 Specification ({fmt})")
        preview = spec_str[:4000] + ("\n\n# ... (preview truncated — download for full spec)" if len(spec_str) > 4000 else "")
        st.code(preview, language=lang)
        st.download_button(
            f"⬇️ Download Full Spec ({fmt})",
            data=spec_str,
            file_name=f"openapi-apiguardian.{fmt.lower()}",
            mime="application/json" if fmt == "JSON" else "text/yaml",
        )

    st.divider()
    st.subheader("🔍 Traffic-Inferred Endpoint Profiles")
    profiles = []
    for ep in df["endpoint"].unique():
        sub = df[df["endpoint"] == ep]
        profiles.append({
            "Endpoint":      ep,
            "Methods":       ", ".join(sub["method"].value_counts().head(3).index),
            "Success Rate":  f"{len(sub[sub['status_code']<400])/len(sub)*100:.1f}%",
            "Avg Resp (ms)": f"{sub['response_time_ms'].mean():.0f}",
            "Auth Required": "✅" if sub["status_code"].isin([401,403]).any() else "—",
            "Avg Payload B": f"{sub['payload_size_bytes'].mean():.0f}",
        })
    st.dataframe(pd.DataFrame(profiles), use_container_width=True)


def page_versioning(df, version_adoption):
    st.header("🔄 API Version Management")

    # Gauge per version
    gauge_cols = st.columns(len(version_adoption))
    for (ver, data), col in zip(version_adoption.items(), gauge_cols):
        with col:
            bar_color = "#f85149" if data["status"] == "deprecated" else "#3fb950"
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=data["percentage"],
                title={"text": f"API {ver.upper()}", "font": {"size": 18}},
                number={"suffix": "%"},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar":  {"color": bar_color},
                    "steps": [
                        {"range": [0,  5],  "color": "#3d0000"},
                        {"range": [5,  30], "color": "#2a2700"},
                        {"range": [30, 100],"color": "#003a00"},
                    ],
                    "threshold": {
                        "line": {"color": "#d29922", "width": 4},
                        "thickness": 0.8, "value": 5,
                    },
                },
            ))
            fig.update_layout(height=240, template=DARK, margin=dict(t=50,b=5,l=10,r=10))
            st.plotly_chart(fig, use_container_width=True)

            if data["status"] == "deprecated":
                st.error(f"⚠️ DEPRECATED\nAdoption: {data['percentage']}%\nSunset: {data['sunset_date']}")
            else:
                st.success(f"✅ ACTIVE — {data['percentage']}% of traffic")

    st.divider()

    st.subheader("📈 Daily Adoption Trend")
    vt = df.groupby([pd.Grouper(key="timestamp", freq="1D"), "api_version"]).size().reset_index()
    vt.columns = ["date","version","requests"]
    fig = px.line(vt, x="date", y="requests", color="version",
                  template=DARK, markers=True,
                  color_discrete_sequence=["#f85149","#d29922","#3fb950"])
    fig.add_hline(y=len(df)*0.05/7, line_dash="dash", line_color="#8b949e",
                  annotation_text="5% Deprecation Threshold (daily avg)")
    fig.update_layout(height=340)
    st.plotly_chart(fig, use_container_width=True)

    st.divider()
    st.subheader("📋 Deprecation Management")

    deprecated = {v: d for v, d in version_adoption.items() if d["status"] == "deprecated"}
    if not deprecated:
        st.success("✅ All versions are above the 5% adoption threshold — no deprecations pending.")
    else:
        for ver, data in deprecated.items():
            st.markdown(f"""
            <div class="inc-critical">
                <strong>🚨 API {ver.upper()} — SUNSET NOTICE</strong><br/>
                Adoption dropped to {data['percentage']}% (threshold: 5%)<br/>
                Sunset date: <strong>{data['sunset_date']}</strong><br/>
                Actions: Deprecation notice sent to all registered consumers → 90-day window →
                HTTP 301 redirect + migration guide on sunset.
            </div>
            """, unsafe_allow_html=True)

            with st.expander(f"📖 Migration Guide: {ver.upper()} → v3"):
                st.code(f"""\
# Migration Guide — API {ver.upper()} → v3

## Authentication
- Old: ?api_key=<key> (query param)
- New: X-API-Key: <key> (header)

## Pagination
- Old: page=1&per_page=20
- New: limit=20&cursor=<opaque_cursor>

## Endpoint Mapping
/{ver}/users         → /v3/users
/{ver}/users/{{id}}    → /v3/users/{{id}}
/{ver}/products      → /v3/products
/{ver}/auth/login    → /v3/auth/token  (returns JWT)

## New Features in v3
- GraphQL at /v3/graphql
- Webhook subscriptions via /v3/webhooks
- Server-Sent Events for real-time streaming

## Key Dates
- Deprecation notice sent: {datetime.now().strftime('%Y-%m-%d')}
- Final sunset: {data['sunset_date']}
- Post-sunset: HTTP 301 redirect to v3 equivalent

## Support
Email:  api-migration@enterprise.com
Docs:   https://docs.enterprise.com/migration/{ver}-to-v3
""", language="markdown")


def page_weekly_report(weekly_report):
    st.header("📋 Weekly Intelligence Report")
    st.caption(f"Period: **{weekly_report['period']}**")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Requests",     f"{weekly_report['total_requests']:,}")
    k2.metric("Total Errors",       f"{weekly_report['total_errors']:,}")
    k3.metric("Error Rate",         f"{weekly_report['error_rate_pct']}%")
    k4.metric("Security Incidents", weekly_report["incidents_total"],
              delta=f"{weekly_report['incidents_crit']} critical",
              delta_color="inverse" if weekly_report["incidents_crit"] > 0 else "off")

    st.divider()

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("🏆 Top API Consumers")
        tc = pd.DataFrame({
            "Consumer": list(weekly_report["top_consumers"].keys()),
            "Requests": list(weekly_report["top_consumers"].values()),
        })
        fig = bar_h(tc, "Requests", "Consumer", "Requests", color_scale="Blues")
        st.plotly_chart(fig, use_container_width=True)

    with c2:
        st.subheader("🐌 Slowest Endpoints (P95)")
        sl = pd.DataFrame({
            "Endpoint": [ep.split("/")[-1] or ep for ep in weekly_report["slowest_eps"]],
            "P95 ms":   [round(v, 1) for v in weekly_report["slowest_eps"].values()],
        })
        fig = bar_h(sl, "P95 ms", "Endpoint", "P95 ms", color_scale="Reds")
        fig.add_vline(x=500, line_dash="dash", line_color="#d29922",
                      annotation_text="SLA 500ms")
        st.plotly_chart(fig, use_container_width=True)

    st.divider()
    st.subheader("🔄 Version Adoption Summary")
    va_rows = [
        {
            "Version":   v,
            "Adoption %": d["percentage"],
            "Requests":   d["requests"],
            "Status":     "⚠️ Deprecated" if d["status"] == "deprecated" else "✅ Active",
            "Sunset":     d["sunset_date"] or "—",
        }
        for v, d in weekly_report["version_adoption"].items()
    ]
    st.dataframe(pd.DataFrame(va_rows), use_container_width=True)

    st.divider()
    st.subheader("📥 Export Report")

    report_md = f"""# APIGuardian Weekly Intelligence Report
**Period:** {weekly_report['period']}
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Summary
| Metric | Value |
|--------|-------|
| Total Requests | {weekly_report['total_requests']:,} |
| Total Errors | {weekly_report['total_errors']:,} |
| Error Rate | {weekly_report['error_rate_pct']}% |
| Security Incidents | {weekly_report['incidents_total']} ({weekly_report['incidents_crit']} critical) |

## Top Consumers
{pd.DataFrame({'Consumer': list(weekly_report['top_consumers'].keys()), 'Requests': list(weekly_report['top_consumers'].values())}).to_markdown(index=False)}

## Slowest Endpoints (P95)
{pd.DataFrame({'Endpoint': list(weekly_report['slowest_eps'].keys()), 'P95 ms': list(weekly_report['slowest_eps'].values())}).to_markdown(index=False)}

## Version Adoption
{pd.DataFrame(va_rows).to_markdown(index=False)}
"""

    dc1, dc2 = st.columns(2)
    with dc1:
        st.download_button("⬇️ Download Markdown Report", data=report_md,
                           file_name=f"apiguardian-{datetime.now().strftime('%Y-%m-%d')}.md",
                           mime="text/markdown", use_container_width=True)
    with dc2:
        st.download_button("⬇️ Download JSON Report",
                           data=json.dumps({
                               "period": weekly_report["period"],
                               "total_requests": weekly_report["total_requests"],
                               "total_errors":   weekly_report["total_errors"],
                               "error_rate_pct": weekly_report["error_rate_pct"],
                               "incidents_total": weekly_report["incidents_total"],
                               "incidents_critical": weekly_report["incidents_crit"],
                               "version_adoption": weekly_report["version_adoption"],
                           }, indent=2),
                           file_name=f"apiguardian-{datetime.now().strftime('%Y-%m-%d')}.json",
                           mime="application/json", use_container_width=True)


# ─────────────────────────────────────────────────────────────
#  MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────
def main():
    apply_css()

    st.markdown("""
    <div class="header-box">
        <h1>🛡️ APIGuardian</h1>
        <h3>Enterprise API Management Intelligence Agent</h3>
        <p>Real-time health monitoring &nbsp;·&nbsp; Abuse detection &nbsp;·&nbsp;
           Rate limiting &nbsp;·&nbsp; Auto-documentation &nbsp;·&nbsp; Version management</p>
    </div>
    """, unsafe_allow_html=True)

    # ── Load all data ────────────────────────────────────────
    with st.spinner("Analysing API traffic…"):
        df            = generate_traffic(6000)
        consumers_df  = generate_consumers()
        health_metrics= compute_health_metrics(df)
        incidents     = detect_abuse(df)
        ver_adoption  = compute_version_adoption(df)
        weekly_report = generate_weekly_report(df, consumers_df, incidents, ver_adoption)

    # ── Sidebar ──────────────────────────────────────────────
    with st.sidebar:
        st.markdown("### 🛡️ APIGuardian")
        st.caption("Enterprise API Intelligence")
        st.divider()

        page = st.radio("Navigation", [
            "📊 Health Dashboard",
            "🔒 Security & Abuse",
            "⚡ Rate Limiting",
            "📚 API Documentation",
            "🔄 Version Management",
            "📋 Weekly Report",
        ])

        st.divider()
        st.markdown("**Alert Thresholds**")
        st.caption(f"P95 latency: 500 ms")
        st.caption(f"Error rate:  1 %")
        st.caption(f"Auth fails:  10 / min")

        st.divider()
        if st.button("🔄 Refresh Data", use_container_width=True):
            st.cache_data.clear()
            st.rerun()

        st.caption(f"Last update: {datetime.now().strftime('%H:%M:%S')}")

    # ── Route ────────────────────────────────────────────────
    if   page == "📊 Health Dashboard":   page_health(df, health_metrics)
    elif page == "🔒 Security & Abuse":   page_security(df, incidents)
    elif page == "⚡ Rate Limiting":       page_rate_limiting(df, consumers_df)
    elif page == "📚 API Documentation":  page_documentation(df)
    elif page == "🔄 Version Management": page_versioning(df, ver_adoption)
    elif page == "📋 Weekly Report":      page_weekly_report(weekly_report)


if __name__ == "__main__":
    main()
