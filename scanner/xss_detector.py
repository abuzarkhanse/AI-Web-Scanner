import requests

def test_xss(url):
    findings = []
    payload = "<script>alert('xss')</script>"

    test_url = url

    if "?" in url:
        test_url = url + payload
    else:
        test_url = url + "?test=" + payload

    try:
        response = requests.get(test_url, timeout=5)

        if payload in response.text:
            findings.append({
                "type": "Reflected XSS",
                "payload": payload,
                "url": test_url,
                "severity": "High",
                "description": "User input is reflected in the page without proper filtering."
            })

    except Exception as e:
        findings.append({
            "type": "XSS Test Error",
            "error": str(e),
            "severity": "Info"
        })

    return findings
