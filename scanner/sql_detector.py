import requests

def test_sql_injection(url):
    findings = []
    payload = "'"

    if "?" in url:
        test_url = url + payload
    else:
        test_url = url + "?id=" + payload

    sql_errors = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark",
        "quoted string not properly terminated",
        "sqlite error",
        "syntax error"
    ]

    try:
        response = requests.get(test_url, timeout=5)
        page = response.text.lower()

        for error in sql_errors:
            if error in page:
                findings.append({
                    "type": "Possible SQL Injection",
                    "payload": payload,
                    "url": test_url,
                    "severity": "High",
                    "description": "SQL error message detected in response."
                })
                break

    except Exception as e:
        findings.append({
            "type": "SQL Test Error",
            "error": str(e),
            "severity": "Info"
        })

    return findings
