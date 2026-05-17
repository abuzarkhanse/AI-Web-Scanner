def calculate_risk_score(findings):
    """
    Improved AI-style risk scoring.

    Logic:
    - SQL Injection and XSS increase risk strongly.
    - Missing headers increase risk moderately.
    - If only security headers are missing, risk is capped at Medium.
    """

    score = 0
    has_attack_vuln = False

    for finding in findings:
        vuln_type = finding.get("type", "").lower()
        severity = finding.get("severity", "").lower()

        if "sql" in vuln_type:
            score += 35
            has_attack_vuln = True

        elif "xss" in vuln_type:
            score += 30
            has_attack_vuln = True

        elif "missing security header" in vuln_type:
            score += 8

        elif severity == "high":
            score += 25

        elif severity == "medium":
            score += 10

        elif severity == "low":
            score += 4

        else:
            score += 1

    # If only headers are missing, do not mark as High Risk
    if not has_attack_vuln and score > 45:
        score = 45

    score = min(score, 100)

    if score >= 70:
        risk_level = "High Risk"
    elif score >= 35:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"

    return {
        "score": score,
        "risk_level": risk_level
    }
