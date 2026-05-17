import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-me")

    PUBLIC_MODE = os.getenv("PUBLIC_MODE", "true").lower() == "true"

    SCAN_TIMEOUT = int(os.getenv("SCAN_TIMEOUT", "8"))

    MAX_RESPONSE_SIZE = int(os.getenv("MAX_RESPONSE_SIZE", "2000000"))

    MAX_CRAWL_LINKS = int(os.getenv("MAX_CRAWL_LINKS", "20"))

    USER_AGENT = "AI-Web-Security-Scanner/1.0"

    ALLOWED_SCHEMES = ["http", "https"]

    ALLOWED_PORTS = [80, 443, 8080, 8443]
