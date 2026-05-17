import sqlite3
import json
from datetime import datetime

DB_PATH = "database/scans.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT,
            status_code INTEGER,
            server TEXT,
            total_vulnerabilities INTEGER,
            risk_score INTEGER,
            risk_level TEXT,
            vulnerabilities TEXT,
            scan_time TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan(result):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans (
            target_url,
            status_code,
            server,
            total_vulnerabilities,
            risk_score,
            risk_level,
            vulnerabilities,
            scan_time
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result.get("target_url"),
        result.get("status_code"),
        result.get("server"),
        result.get("total_vulnerabilities"),
        result.get("ai_risk", {}).get("score"),
        result.get("ai_risk", {}).get("risk_level"),
        json.dumps(result.get("vulnerabilities")),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_all_scans():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    scans = cursor.fetchall()

    conn.close()
    return scans
