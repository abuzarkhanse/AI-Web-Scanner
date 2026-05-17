def check_security_headers(headers):
    findings = []

    required_headers = {
        "Content-Security-Policy": "Missing CSP can allow XSS attacks.",
        "X-Frame-Options": "Missing X-Frame-Options can allow clickjacking.",
        "Strict-Transport-Security": "Missing HSTS can weaken HTTPS security.",
        "X-Content-Type-Options": "Missing X-Content-Type-Options can allow MIME sniffing.",
        "Referrer-Policy": "Missing Referrer-Policy may leak sensitive URLs."
    }

    for header, risk in required_headers.items():
        if header not in headers:
            findings.append({
                "type": "Missing Security Header",
                "name": header,
                "risk": risk,
                "severity": "Medium"
            })

    return findings
