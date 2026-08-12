class RiskScorer:

    def __init__(self):
        self.score = 100
        self.findings = []

    def add_finding(self, issue, severity):
        deductions = {"LOW": 5, "MEDIUM": 10, "HIGH": 20, "CRITICAL": 30}
        deduction = deductions.get(severity.upper(), 0)
        self.score -= deduction
        self.findings.append({"issue": issue, "severity": severity.upper(), "deduction": deduction})

    def calculate_score(self):
        return max(self.score, 0)

    def risk_level(self):
        score = self.calculate_score()
        if score >= 80:
            return "LOW"
        elif score >= 50:
            return "MEDIUM"
        return "HIGH"

    def report(self):
        print("\n========== CLOUD RISK REPORT ==========\n")
        if not self.findings:
            print("No security findings detected.")
        for finding in self.findings:
            print(f"Issue: {finding['issue']}")
            print(f"Severity: {finding['severity']}")
            print(f"Deduction: {finding['deduction']}")
            print("-" * 40)
        print(f"\nFinal Score: {self.calculate_score()}/100")
        print(f"Risk Level: {self.risk_level()}")
        print("\n=======================================\n")