import sys
from pathlib import Path

# Add project root directory to Python path for module resolution
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import streamlit as st
import pandas as pd
import json
import plotly.express as px
from src.config import PROCESSED_LOGS_PATH, ALERTS_OUTPUT_PATH
from src.ai.investigator import AIInvestigator

st.set_page_config(page_title="LOGIN//TRACE — Threat Detection", page_icon="🛡️", layout="wide")

@st.cache_data
def load_data():
    if not PROCESSED_LOGS_PATH.exists() or not ALERTS_OUTPUT_PATH.exists():
        return None, None
    df_logs = pd.read_csv(PROCESSED_LOGS_PATH)
    with open(ALERTS_OUTPUT_PATH, "r") as f:
        alerts = json.load(f)
    return df_logs, alerts

df_logs, alerts = load_data()

st.title("LOGIN//TRACE")
st.caption("AI-Assisted Authentication Threat Detection & Investigation — CS-09")
st.markdown("---")

if df_logs is None or alerts is None:
    st.error("Processed logs or alerts missing. Run `python run.py` first.")
    st.stop()

col1, col2, col3, col4, col5, col6 = st.columns(6)
col1.metric("Total Events", f"{len(df_logs):,}")
col2.metric("Successful Logins", f"{len(df_logs[df_logs['status'] == 'SUCCESS']):,}")
col3.metric("Failed Logins", f"{len(df_logs[df_logs['status'] == 'FAILURE']):,}")
col4.metric("Total Alerts", f"{len(alerts)}")
col5.metric("High/Critical Alerts", f"{len([a for a in alerts if a['severity'] in ['HIGH', 'CRITICAL']])}")
col6.metric("Unique Users", f"{df_logs['username'].nunique()}")

st.markdown("---")

tab_overview, tab_alerts, tab_investigate, tab_logs = st.tabs([
    "📊 Activity Overview", "🚨 Security Alerts", "🔍 Deep Investigation", "📜 Raw Log Explorer"
])

with tab_overview:
    st.subheader("Authentication Telemetry & Security Metrics")
    df_logs["ts"] = pd.to_datetime(df_logs["timestamp"])
    
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Authentication Status Over Time**")
        time_chart = df_logs.groupby([pd.Grouper(key="ts", freq="1h"), "status"]).size().reset_index(name="count")
        fig_time = px.histogram(time_chart, x="ts", y="count", color="status", barmode="group",
                                color_discrete_map={"SUCCESS": "#2ECC71", "FAILURE": "#E74C3C"})
        st.plotly_chart(fig_time, use_container_width=True)

    with c2:
        st.markdown("**Alert Breakdown by Severity**")
        df_alerts = pd.DataFrame(alerts)
        if not df_alerts.empty:
            fig_rules = px.bar(df_alerts, x="rule_name", color="severity",
                               color_discrete_map={"CRITICAL": "#9B59B6", "HIGH": "#E74C3C", "MEDIUM": "#F1C40F", "LOW": "#2ECC71"})
            st.plotly_chart(fig_rules, use_container_width=True)

with tab_alerts:
    st.subheader("Alert Triage Console")
    f_col1, f_col2, f_col3 = st.columns(3)
    sev_filter = f_col1.multiselect("Severity Filter", options=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    rule_filter = f_col2.multiselect("Rule Filter", options=list(set([a["rule_name"] for a in alerts])))
    search_q = f_col3.text_input("Search User / Source IP", "")

    filtered = [
        a for a in alerts
        if a["severity"] in sev_filter
        and (not rule_filter or a["rule_name"] in rule_filter)
        and (not search_q or search_q.lower() in str(a.get("username", "")).lower() or search_q in str(a.get("source_ip", "")))
    ]

    st.write(f"Displaying **{len(filtered)}** active alerts.")
    if filtered:
        st.dataframe(pd.DataFrame(filtered)[["alert_id", "timestamp", "rule_name", "severity", "risk_score", "username", "source_ip", "event_count"]], use_container_width=True)

with tab_investigate:
    st.subheader("AI-Assisted Threat Workbench")
    alert_ids = [a["alert_id"] + " - " + a["rule_name"] for a in alerts]
    selected_option = st.selectbox("Select Alert for Deep Analysis", options=alert_ids)
    
    if selected_option:
        sel_id = selected_option.split(" - ")[0]
        alert_data = next((a for a in alerts if a["alert_id"] == sel_id), None)

        if alert_data:
            i_col1, i_col2 = st.columns([1, 1])
            with i_col1:
                st.markdown(f"### Alert Data: `{alert_data['alert_id']}`")
                st.write(f"**Rule:** {alert_data['rule_name']}")
                st.write(f"**Severity:** `{alert_data['severity']}` | **Risk Score:** `{alert_data['risk_score']}/100`")
                st.write(f"**Target Account:** `{alert_data['username'] or 'Multi-user target'}`")
                st.write(f"**Source IP:** `{alert_data['source_ip']}`")
                
                st.markdown("#### Evidence Traceability")
                for ev in alert_data["evidence"]:
                    st.info(f"📌 {ev}")

            with i_col2:
                st.markdown("### AI Analyst Summary")
                if st.button("🤖 Generate AI Contextual Analysis"):
                    with st.spinner("Analyzing threat evidence..."):
                        investigator = AIInvestigator()
                        st.session_state[f"ai_{sel_id}"] = investigator.analyze_alert(alert_data)

                ai_res = st.session_state.get(f"ai_{sel_id}")
                if ai_res:
                    st.success(f"**Confidence Level:** {ai_res.get('confidence')}")
                    st.markdown(f"**Assessment:** {ai_res.get('assessment')}")
                    st.markdown(f"**Likely Threat Behavior:** `{ai_res.get('likely_behavior')}`")
                    
                    st.markdown("**Investigation Steps:**")
                    for idx, step in enumerate(ai_res.get("investigation_steps", []), 1):
                        st.write(f"{idx}. {step}")

                    st.markdown("**Defensive Actions:**")
                    for act in ai_res.get("recommended_actions", []):
                        st.warning(f"⚡ {act}")

with tab_logs:
    st.subheader("Raw Normalized Authentication Logs")
    st.dataframe(df_logs, use_container_width=True)
