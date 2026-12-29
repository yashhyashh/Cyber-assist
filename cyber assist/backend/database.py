
import sqlite3

DB_NAME = "cyber_assist.db"

def create_database():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT,
            target TEXT,
            risk TEXT,
            score INTEGER,
            details TEXT,
            scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


def save_scan(scan_type, target, risk, score, details=""):

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans
        (scan_type, target, risk, score, details)
        VALUES (?, ?, ?, ?, ?)
    """, (scan_type, target, risk, score, details))

    conn.commit()
    conn.close()
