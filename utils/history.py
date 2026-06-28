import sqlite3
from datetime import datetime
import pandas as pd

DATABASE = "chronosentinel.db"


def initialize_database():

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scan_history(

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        timestamp TEXT,

        filename TEXT,

        threat TEXT,

        risk INTEGER,

        attack TEXT,

        prediction TEXT

    )
    """)

    conn.commit()
    conn.close()


def save_scan(final_report, filename):

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""

    INSERT INTO scan_history

    (timestamp, filename, threat, risk, attack, prediction)

    VALUES (?, ?, ?, ?, ?, ?)

    """, (

        timestamp,

        filename,

        final_report.get("Threat Level", "Unknown"),

        final_report.get("Risk Score", 0),

        final_report.get("Dominant Attack", "Unknown"),

        final_report.get("Next Attack Prediction", "Unknown")

    ))

    conn.commit()
    conn.close()


def load_history():

    conn = sqlite3.connect(DATABASE)

    history = pd.read_sql_query(

        "SELECT * FROM scan_history ORDER BY id DESC",

        conn

    )

    conn.close()

    return history