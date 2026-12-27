import pandas as pd
import streamlit as st
from snowflake.snowpark.context import get_active_session

UTC_NOW = "CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ"   # logs are stored in UTC
WINDOWS = [15, 60, 360, 1440]

st.set_page_config(page_title="Gemma Gateway Monitor", layout="wide")
s = get_active_session()
s.sql("USE SCHEMA GEMMA_MON.LOGS").collect()

st.title("Gemma Security Gateway")
mins = st.sidebar.select_slider("Window (minutes)", WINDOWS, value=60)
assert mins in WINDOWS
refresh = st.sidebar.select_slider("Refresh", ["5s", "10s", "30s", "60s"], value="10s")

def show(container, kind, df, cols=None):
    if df.empty:
        container.caption("No data in this window")
        return
    df = df[cols] if cols else df
    getattr(container, kind)(df)

@st.fragment(run_every=refresh)
def live():
    q = lambda sql: s.sql(sql).to_pandas()
    w = f"ts >= DATEADD('minute', -{int(mins)}, {UTC_NOW})"

    # --- health banners ---
    age = q(f"SELECT DATEDIFF('second', MAX(ts), {UTC_NOW}) AS AGE FROM V_RESOURCES").iloc[0, 0]
    if pd.isna(age) or age > 60:
        st.warning("No metrics received in the last minute: the gateway or log shipper may be down.")
    recent = q(f"SELECT COUNT(*) AS N FROM V_INCIDENTS WHERE event IN ('upstream_crash','upstream_down','upstream_hung') "
               f"AND ts >= DATEADD('minute', -5, {UTC_NOW})").iloc[0, 0]
    if recent:
        st.error("Gemma crashed or went down in the last 5 minutes.")

    # --- KPIs ---
    k = q(f"""SELECT COUNT_IF(event='request_ok') ok,
        COUNT_IF(event IN ('attack_blocked','request_blocked','output_blocked')) blocked,
        COUNT_IF(event IN ('upstream_crash','upstream_down','upstream_hung')) crashes,
        ROUND(AVG(IFF(event='request_ok',queue_ms,NULL))) queue_ms,
        ROUND(AVG(IFF(event='request_ok',ttft_ms,NULL))) ttft_ms,
        ROUND(AVG(IFF(event='request_ok',latency_ms,NULL))) avg_ms,
        ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY IFF(event='request_ok',latency_ms,NULL))) p95_ms
        FROM V_EVENTS_LITE WHERE {w}""").iloc[0]
    last = q("SELECT upstream_up, cpu_pct, ram_pct FROM V_RESOURCES ORDER BY ts DESC LIMIT 1")
    num = lambda v: 0 if pd.isna(v) else int(v)
    c = st.columns(8)
    up = bool(last.iloc[0, 0]) if len(last) else None
    c[0].metric("Gemma", "UP" if up else ("DOWN" if up is False else "—"))
    c[1].metric("Requests OK", num(k.OK))
    c[2].metric("Blocked", num(k.BLOCKED))
    c[3].metric("Crashes", num(k.CRASHES))
    c[4].metric("Avg / p95 ms", f"{num(k.AVG_MS)} / {num(k.P95_MS)}")
    c[5].metric("Avg queue ms", num(k.QUEUE_MS))
    c[6].metric("Avg TTFT ms", num(k.TTFT_MS))
    c[7].metric("CPU / RAM %", f"{last.iloc[0,1]:.0f} / {last.iloc[0,2]:.0f}" if len(last) else "—")

    a, b = st.columns(2)
    t = q(f"SELECT * FROM V_TRAFFIC_1M WHERE minute >= DATEADD('minute', -{int(mins)}, {UTC_NOW}) ORDER BY minute")
    t = t.set_index("MINUTE") if not t.empty else t
    a.subheader("Traffic per minute"); show(a, "bar_chart", t, ["OK", "BLOCKED", "UPSTREAM_ERRORS"] if not t.empty else None)
    b.subheader("Latency (ms)"); show(b, "line_chart", t, ["AVG_LATENCY_MS", "P95_LATENCY_MS"] if not t.empty else None)

    r = q(f"SELECT * FROM V_RESOURCES WHERE {w} ORDER BY ts")
    r = r.set_index("TS") if not r.empty else r
    a.subheader("CPU / RAM %"); show(a, "line_chart", r, ["CPU_PCT", "RAM_PCT"] if not r.empty else None)
    b.subheader("Gemma process memory (MB)"); show(b, "line_chart", r, ["GEMMA_RSS_MB"] if not r.empty else None)

    if not r.empty and r["GPU_UTIL_PCT"].notna().any():
        a.subheader("GPU utilisation % / memory MB"); show(a, "line_chart", r, ["GPU_UTIL_PCT", "GPU_MEM_MB"])
    pr = q(f"SELECT ts, latency_ms FROM V_PROBES WHERE event='probe_ok' AND {w} ORDER BY ts")
    b.subheader("Liveness probe latency (ms)")
    if pr.empty: b.caption("No probe data (set PROBE_SECS on the gateway to enable)")
    else: b.line_chart(pr.set_index("TS"))

    by_rule = q(f"SELECT rule, COUNT(*) n FROM V_ATTACKS WHERE {w} GROUP BY 1 ORDER BY 2 DESC")
    a.subheader("Blocked by rule"); show(a, "bar_chart", by_rule.set_index("RULE") if not by_rule.empty else by_rule)
    b.subheader("Top offenders (pseudonymous client ids)")
    b.dataframe(q(f"SELECT client, COUNT(*) blocked FROM V_ATTACKS WHERE {w} GROUP BY 1 ORDER BY 2 DESC LIMIT 10"),
                use_container_width=True)

    st.subheader("Recent blocks")
    st.dataframe(q(f"SELECT * FROM V_ATTACKS WHERE {w} ORDER BY ts DESC LIMIT 50"), use_container_width=True)
    st.subheader("Crashes, hangs, restarts and monitor errors")
    st.dataframe(q("SELECT * FROM V_INCIDENTS ORDER BY ts DESC LIMIT 25"), use_container_width=True)
live()
