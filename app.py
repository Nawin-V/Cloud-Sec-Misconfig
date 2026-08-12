from Scanner.storage_scanner import scan as storage_scan
from Scanner.firewall_scanner import scan as firewall_scan
from Scanner.iam_scanner import scan as iam_scan

from risk_engine.scorer import RiskScorer

import json
import subprocess
import os
from datetime import datetime

SUBSCRIPTION_ID = "ba8460e9-ec89-4348-9c69-a687e41b6867"


def run_scan():

    print("\n=================================")
    print(" CLOUD SECURITY SCAN STARTED ")
    print("=================================\n")

    risk = RiskScorer()

    findings = []

    try:
        storage_findings = storage_scan(SUBSCRIPTION_ID)
        for issue, severity in storage_findings:
            findings.append({"Resource": "Storage", "Issue": issue, "Severity": severity})
            risk.add_finding(issue, severity)
    except Exception as e:
        print(f"Storage Scanner Error: {e}")

    try:
        firewall_findings = firewall_scan(SUBSCRIPTION_ID)
        for issue, severity in firewall_findings:
            findings.append({"Resource": "Firewall", "Issue": issue, "Severity": severity})
            risk.add_finding(issue, severity)
    except Exception as e:
        print(f"Firewall Scanner Error: {e}")

    try:
        iam_findings = iam_scan(SUBSCRIPTION_ID)
        for issue, severity in iam_findings:
            findings.append({"Resource": "IAM", "Issue": issue, "Severity": severity})
            risk.add_finding(issue, severity)
    except Exception as e:
        print(f"IAM Scanner Error: {e}")

    score = risk.calculate_score()
    risk_level = risk.risk_level()
    risk.report()

    os.makedirs("reports", exist_ok=True)

    report_data = {
        "subscription_id": SUBSCRIPTION_ID,
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "score": score,
        "risk_level": risk_level,
        "findings": findings
    }

    with open("reports/findings.json", "w") as file:
        json.dump(report_data, file, indent=4)

    print(f"\nSaved report to reports/findings.json\n")

    return report_data


def launch_dashboard():
    dashboard_path = os.path.join("dashboard", "dashboard.py")
    subprocess.run(["streamlit", "run", dashboard_path])


def main():
    run_scan()
    print("Launching Dashboard...")
    launch_dashboard()


if __name__ == "__main__":
    main()