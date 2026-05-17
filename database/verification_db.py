import sqlite3
import secrets
from datetime import datetime
from urllib.parse import urlparse

DB_PATH = "database/scans.db"


def normalize_domain(domain_or_url):
    value = domain_or_url.strip().lower()

    if not value:
        return ""

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)
    hostname = parsed.hostname

    if not hostname:
        return ""

    return hostname.strip().lower()


def init_verification_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS domain_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            token TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at TEXT,
            verified_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def create_or_update_verification(domain):
    domain = normalize_domain(domain)
    token = secrets.token_urlsafe(32)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM domain_verifications WHERE domain = ?", (domain,))
    existing = cursor.fetchone()

    if existing:
        cursor.execute("""
            UPDATE domain_verifications
            SET token = ?, status = 'pending', created_at = ?, verified_at = NULL
            WHERE domain = ?
        """, (token, now, domain))
    else:
        cursor.execute("""
            INSERT INTO domain_verifications (domain, token, status, created_at)
            VALUES (?, ?, 'pending', ?)
        """, (domain, token, now))

    conn.commit()

    cursor.execute("SELECT * FROM domain_verifications WHERE domain = ?", (domain,))
    row = cursor.fetchone()

    conn.close()

    return dict(row)


def get_verification_by_id(verification_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM domain_verifications WHERE id = ?", (verification_id,))
    row = cursor.fetchone()

    conn.close()

    if row:
        return dict(row)

    return None


def mark_verified_by_id(verification_id):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE domain_verifications
        SET status = 'verified', verified_at = ?
        WHERE id = ?
    """, (now, verification_id))

    conn.commit()
    conn.close()


def is_domain_verified(domain_or_url):
    domain = normalize_domain(domain_or_url)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT status FROM domain_verifications
        WHERE domain = ? AND status = 'verified'
    """, (domain,))

    row = cursor.fetchone()
    conn.close()

    return row is not None
