import sqlite3
import pandas as pd

from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path(__file__).parent / "cyber_threat_history.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)

    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")

    return conn


def initialize_database():

    conn = get_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT,
                timestamp TEXT,
                country TEXT,

                threat_score REAL,
                abuse_score REAL,
                total_reports INTEGER,
                otx_pulses INTEGER,

                abuseipdb_status TEXT,
                otx_status TEXT,

                risk_level TEXT,
                anomaly_score REAL,

                detection_agent TEXT,
                response_agent TEXT,
                monitoring_agent TEXT,
                final_decision TEXT,

                latitude REAL,
                longitude REAL
            )
        """)

        # Automatically update existing databases
        columns = [
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(threat_history)"
            ).fetchall()
        ]

        new_columns = {
            "latitude": "REAL",
            "longitude": "REAL",
            "abuse_score": "REAL",
            "total_reports": "INTEGER",
            "otx_pulses": "INTEGER",
            "abuseipdb_status": "TEXT",
            "otx_status": "TEXT"
        }

        for column, data_type in new_columns.items():

            if column not in columns:

                conn.execute(
                    f"ALTER TABLE threat_history "
                    f"ADD COLUMN {column} {data_type}"
                )

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_threat_history_ip
            ON threat_history(ip)
        """)

        conn.commit()

    finally:
        conn.close()


def save_to_database(data, threat_score, anomaly_score, agents):

    conn = get_connection()

    try:
        conn.execute("""
            INSERT INTO threat_history (
                ip,
                timestamp,
                country,

                threat_score,
                abuse_score,
                total_reports,
                otx_pulses,

                abuseipdb_status,
                otx_status,

                risk_level,
                anomaly_score,

                detection_agent,
                response_agent,
                monitoring_agent,
                final_decision,

                latitude,
                longitude
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
        """, (
            data["ip"],
            datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            data.get("country", "Unknown"),

            threat_score,
            data.get("abuse_score"),
            data.get("total_reports"),
            data.get("otx_pulses"),

            data.get("abuseipdb_status", "Unknown"),
            data.get("otx_status", "Unknown"),

            agents["risk_level"],
            anomaly_score,

            agents["detection_agent"],
            agents["response_agent"],
            agents["monitoring_agent"],
            agents["final_decision"],

            data.get("latitude"),
            data.get("longitude")
        ))

        conn.commit()

    finally:
        conn.close()


def get_history():

    conn = get_connection()

    try:
        df = pd.read_sql_query(
            """
            SELECT *
            FROM threat_history
            ORDER BY id DESC
            """,
            conn
        )

        return df

    finally:
        conn.close()


def get_ip_history_stats(ip):

    conn = get_connection()

    try:
        result = conn.execute("""
            SELECT
                COUNT(*) AS total_count,
                AVG(threat_score) AS average_threat_score
            FROM threat_history
            WHERE ip = ?
        """, (ip,)).fetchone()

        return tuple(result)

    finally:
        conn.close()