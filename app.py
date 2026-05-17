from flask import Flask, render_template, request
import requests

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config

from scanner.headers import check_security_headers
from scanner.crawler import crawl_page
from scanner.xss_detector import test_xss
from scanner.sql_detector import test_sql_injection
from scanner.safety import (
    validate_public_url,
    normalize_url,
    check_redirect_chain_safety
)

from ai.risk_engine import calculate_risk_score

from database.db import init_db, save_scan, get_all_scans

from database.verification_db import (
    init_verification_db,
    create_or_update_verification,
    get_verification_by_id,
    mark_verified_by_id,
    is_domain_verified,
    normalize_domain
)


app = Flask(__name__)

# Load production/development settings from config.py and .env
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY

# Rate limiting for public SaaS safety
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["100 per hour"]
)

# Initialize databases
init_db()
init_verification_db()


@app.route("/", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def index():
    result = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        scan_type = request.form.get("scan_type", "quick")
        permission_confirmed = request.form.get("permission_confirmed")

        if not url:
            result = {
                "error": "Please enter a valid URL."
            }
            return render_template("index.html", result=result)

        if not permission_confirmed:
            result = {
                "error": "You must confirm that you own this website or have permission to scan it."
            }
            return render_template("index.html", result=result)

        try:
            # PUBLIC MODE:
            # Blocks localhost, private IPs, internal networks, unsafe ports,
            # and unsafe redirects.
            if Config.PUBLIC_MODE:
                is_valid, message, safe_url = validate_public_url(url)

                if not is_valid:
                    result = {
                        "error": message
                    }
                    return render_template("index.html", result=result)

                redirect_safe, redirect_message, final_url = check_redirect_chain_safety(safe_url)

                if not redirect_safe:
                    result = {
                        "error": redirect_message
                    }
                    return render_template("index.html", result=result)

                url = final_url

            else:
                # Local lab mode for DVWA/Juice Shop testing
                url = normalize_url(url)

            # Main request to target
            response = requests.get(
                url,
                timeout=Config.SCAN_TIMEOUT,
                allow_redirects=True,
                headers={
                    "User-Agent": Config.USER_AGENT
                }
            )

            # 1. Passive header security scan
            header_findings = check_security_headers(response.headers) or []

            # 2. Passive crawler
            crawl_data = crawl_page(url) or {
                "links": [],
                "forms": []
            }

            # 3. Quick scan = passive only
            xss_findings = []
            sql_findings = []

            # 4. Deep scan = only verified domain in public mode
            if scan_type == "deep":
                if Config.PUBLIC_MODE and not is_domain_verified(url):
                    result = {
                        "error": "Verified Deep Scan is only allowed after domain ownership verification. Please verify your domain first."
                    }
                    return render_template("index.html", result=result)

                xss_findings = test_xss(url) or []
                sql_findings = test_sql_injection(url) or []

            # 5. Combine all findings
            all_findings = header_findings + xss_findings + sql_findings

            # 6. AI risk calculation
            risk_result = calculate_risk_score(all_findings)

            # 7. Final scan result
            result = {
                "target_url": url,
                "scan_type": "Verified Deep Scan" if scan_type == "deep" else "Quick Public Scan",
                "public_mode": Config.PUBLIC_MODE,
                "status_code": response.status_code,
                "server": response.headers.get("Server", "Not Found"),
                "headers": dict(response.headers),
                "crawl_data": crawl_data,
                "vulnerabilities": all_findings,
                "total_vulnerabilities": len(all_findings),
                "ai_risk": risk_result
            }

            # 8. Save result to scan history
            save_scan(result)

        except requests.exceptions.ConnectionError:
            result = {
                "error": "Connection failed. Please check the URL or make sure the target website is reachable."
            }

        except requests.exceptions.Timeout:
            result = {
                "error": "Request timeout. The target website took too long to respond."
            }

        except requests.exceptions.TooManyRedirects:
            result = {
                "error": "Too many redirects detected on the target website."
            }

        except requests.exceptions.RequestException as e:
            result = {
                "error": f"Request error: {str(e)}"
            }

        except Exception as e:
            result = {
                "error": f"Unexpected error: {str(e)}"
            }

    return render_template("index.html", result=result)


@app.route("/history")
def history():
    scans = get_all_scans()
    return render_template("history.html", scans=scans)


@app.route("/verify", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def verify_domain():
    verification = None
    error = None
    success = None

    if request.method == "POST":
        domain_input = request.form.get("domain", "").strip()
        domain = normalize_domain(domain_input)

        if not domain:
            error = "Please enter a valid domain."
            return render_template(
                "verify.html",
                verification=verification,
                error=error,
                success=success
            )

        # Only allow public domains for verification
        is_valid, message, safe_url = validate_public_url("https://" + domain)

        if not is_valid:
            error = message
            return render_template(
                "verify.html",
                verification=verification,
                error=error,
                success=success
            )

        verification = create_or_update_verification(domain)

    return render_template(
        "verify.html",
        verification=verification,
        error=error,
        success=success
    )


@app.route("/verify/check/<int:verification_id>", methods=["POST"])
@limiter.limit("5 per minute")
def check_verification(verification_id):
    verification = get_verification_by_id(verification_id)

    if not verification:
        return render_template(
            "verify.html",
            verification=None,
            error="Verification request not found.",
            success=None
        )

    verification_url = f"https://{verification['domain']}/.well-known/ai-wvs-verification.txt"

    try:
        # Check the verification token file
        response = requests.get(
            verification_url,
            timeout=Config.SCAN_TIMEOUT,
            allow_redirects=True,
            headers={
                "User-Agent": Config.USER_AGENT
            }
        )

        file_content = response.text.strip()

        if response.status_code == 200 and file_content == verification["token"]:
            mark_verified_by_id(verification_id)

            return render_template(
                "verify.html",
                verification=None,
                error=None,
                success=f"{verification['domain']} has been verified successfully. You can now run Verified Deep Scan."
            )

        return render_template(
            "verify.html",
            verification=verification,
            error="Verification failed. Token file was not found or token did not match.",
            success=None
        )

    except requests.exceptions.Timeout:
        return render_template(
            "verify.html",
            verification=verification,
            error="Verification request timed out. Please check if the token file is publicly accessible.",
            success=None
        )

    except requests.exceptions.ConnectionError:
        return render_template(
            "verify.html",
            verification=verification,
            error="Could not connect to the domain. Please check DNS, hosting, or HTTPS setup.",
            success=None
        )

    except requests.exceptions.RequestException as e:
        return render_template(
            "verify.html",
            verification=verification,
            error=f"Verification check failed: {str(e)}",
            success=None
        )

    except Exception as e:
        return render_template(
            "verify.html",
            verification=verification,
            error=f"Unexpected verification error: {str(e)}",
            success=None
        )


if __name__ == "__main__":
    app.run(debug=not Config.PUBLIC_MODE)
