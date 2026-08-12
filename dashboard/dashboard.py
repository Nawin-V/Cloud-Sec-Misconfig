import streamlit as st
import pandas as pd
import json
import os

st.set_page_config(page_title="CloudSec AI Dashboard", page_icon="🛡️", layout="wide")

st.title("🛡️ CloudSec AI Dashboard")
st.write("Azure Cloud Security Misconfiguration Detection System")

REPORT_PATH = os.path.join("reports", "findings.json")

col_a, col_b = st.columns([6, 1])
with col_b:
    if st.button("🔄 Refresh"):
        st.rerun()

if not os.path.exists(REPORT_PATH):
    st.warning(
        "No scan results found yet. Run `python app.py` from the project "
        "root first so it can generate `reports/findings.json`. "
        "Showing sample data below in the meantime."
    )
    findings = [
        {"Resource": "Storage", "Issue": "Public Blob Access Enabled (cloudsecstorage01)", "Severity": "HIGH"},
        {"Resource": "Firewall", "Issue": "RDP Port 3389 Open To Internet", "Severity": "CRITICAL"},
        {"Resource": "IAM", "Issue": "Too Many Owner Accounts (3)", "Severity": "HIGH"}
    ]
    score = 100
    for row in findings:
        score -= {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(row["Severity"], 0)
    score = max(score, 0)
    scan_time = "N/A (sample data)"
else:
    with open(REPORT_PATH, "r") as f:
        report_data = json.load(f)

    findings = report_data.get("findings", [])
    score = report_data.get("score", 100)
    scan_time = report_data.get("scan_time", "Unknown")
    st.caption(f"Last scan: {scan_time}  |  Subscription: {report_data.get('subscription_id', 'N/A')}")

df = pd.DataFrame(findings)
if df.empty:
    df = pd.DataFrame(columns=["Resource", "Issue", "Severity"])

col1, col2, col3 = st.columns(3)
col1.metric("Total Vulnerabilities", len(findings))
critical = len(df[df["Severity"] == "CRITICAL"]) if not df.empty else 0
col2.metric("Critical Risks", critical)
col3.metric("Security Score", f"{score}/100")

st.divider()

st.subheader("Detected Risks")
if df.empty:
    st.success("No security findings detected in the latest scan.")
else:
    st.dataframe(df, use_container_width=True)

st.subheader("Recommendations")
recommendations = set()
for finding in findings:
    issue = finding.get("Issue", "")
    if "Blob" in issue:
        recommendations.add("Disable anonymous blob access on affected storage accounts.")
    elif "3389" in issue or "RDP" in issue:
        recommendations.add("Restrict RDP access to trusted IP addresses only.")
    elif "22" in issue or "SSH" in issue:
        recommendations.add("Restrict SSH access to trusted IP addresses only.")
    elif "3306" in issue or "MySQL" in issue:
        recommendations.add("Restrict MySQL access to trusted IP addresses only.")
    elif "Owner" in issue:
        recommendations.add("Reduce Owner role assignments using least-privilege principles.")

if recommendations:
    for rec in sorted(recommendations):
        st.warning(rec)
else:
    st.info("No recommendations — no active findings.")

st.divider()

st.subheader("Risk Distribution")
if not df.empty:
    severity = df["Severity"].value_counts()
    st.bar_chart(severity)
    st.subheader("Severity Breakdown")
    st.write(severity)
else:
    st.write("No data to chart.")

st.success("Cloud Security Scan Completed Successfully")