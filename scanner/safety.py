from urllib.parse import urlparse, urljoin
import socket
import ipaddress
import requests

from config import Config


BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}

BLOCKED_IPS = {
    "169.254.169.254",  # cloud metadata service
    "0.0.0.0",
}


def normalize_url(url):
    url = url.strip()

    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    return url


def is_ip_blocked(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)

        if str(ip_obj) in BLOCKED_IPS:
            return True

        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )

    except ValueError:
        return True


def resolve_all_ips(hostname):
    ips = set()

    try:
        results = socket.getaddrinfo(hostname, None)

        for result in results:
            ip = result[4][0]
            ips.add(ip)

    except Exception:
        return None

    return list(ips)


def validate_public_url(url):
    """
    Strong public URL validator.

    Blocks:
    - localhost
    - private IPs
    - internal networks
    - cloud metadata IP
    - unsupported schemes
    - dangerous ports
    """

    url = normalize_url(url)
    parsed = urlparse(url)

    if parsed.scheme not in Config.ALLOWED_SCHEMES:
        return False, "Only HTTP and HTTPS URLs are allowed.", None

    if not parsed.netloc:
        return False, "Invalid URL. Please enter a valid public website URL.", None

    hostname = parsed.hostname

    if not hostname:
        return False, "Invalid hostname.", None

    hostname = hostname.lower()

    if hostname in BLOCKED_HOSTNAMES:
        return False, "Localhost scanning is disabled in public mode.", None

    port = parsed.port

    if port and port not in Config.ALLOWED_PORTS:
        return False, "This port is not allowed for public scanning.", None

    ips = resolve_all_ips(hostname)

    if not ips:
        return False, "Could not resolve domain name.", None

    for ip in ips:
        if is_ip_blocked(ip):
            return False, "Private/internal network scanning is blocked for safety.", None

    return True, "URL is safe for public scanning.", url


def check_redirect_chain_safety(url):
    """
    Checks redirects safely before allowing scan.
    Prevents public URL redirecting to localhost/private IP.
    """

    try:
        session = requests.Session()

        response = session.get(
            url,
            timeout=Config.SCAN_TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": Config.USER_AGENT},
            stream=True
        )

        all_urls = [r.url for r in response.history] + [response.url]

        for redirect_url in all_urls:
            is_valid, message, safe_url = validate_public_url(redirect_url)

            if not is_valid:
                return False, f"Unsafe redirect detected: {message}", None

        return True, "Redirect chain is safe.", response.url

    except requests.exceptions.RequestException as e:
        return False, f"Redirect safety check failed: {str(e)}", None
