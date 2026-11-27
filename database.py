import sqlite3
import json
from datetime import datetime

def init_db():
    """Initializes the SQLite database and handles automatic column migration."""
    conn = sqlite3.connect("vanguard_intel.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_dossiers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_name TEXT UNIQUE,
            dossier_json TEXT,
            sources_json TEXT,
            updated_at TEXT
        )
    """)
    
    # --- AUTOMATIC MIGRATION ---
    # Prevents crashes if the database file was already created without sources_json
    try:
        cursor.execute("ALTER TABLE threat_dossiers ADD COLUMN sources_json TEXT")
    except sqlite3.OperationalError:
        pass  # Column already exists, safe to ignore
        
    conn.commit()
    conn.close()

def save_dossier_to_db(actor_name, dossier_json_str, sources_json_str):
    """Inserts or overwrites a threat actor dossier along with its source verification trail."""
    conn = sqlite3.connect("vanguard_intel.db")
    cursor = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        cursor.execute("""
            INSERT OR REPLACE INTO threat_dossiers (actor_name, dossier_json, sources_json, updated_at)
            VALUES (?, ?, ?, ?)
        """, (actor_name.upper().strip(), dossier_json_str, sources_json_str, now))
        conn.commit()
        return True
    except Exception as e:
        print(f"Database Error: {e}")
        return False
    finally:
        conn.close()

def get_saved_actors():
    """Retrieves a list of all threat actors currently cached in the database."""
    conn = sqlite3.connect("vanguard_intel.db")
    cursor = conn.cursor()
    cursor.execute("SELECT actor_name FROM threat_dossiers ORDER BY actor_name ASC")
    actors = [row[0] for row in cursor.fetchall()]
    conn.close()
    return actors

def load_dossier_from_db(actor_name):
    """Fetches both the JSON dossier and saved sources for a specific threat actor."""
    conn = sqlite3.connect("vanguard_intel.db")
    cursor = conn.cursor()
    cursor.execute("SELECT dossier_json, sources_json FROM threat_dossiers WHERE actor_name = ?", (actor_name.upper().strip(),))
    row = cursor.fetchone()
    conn.close()
    return row if row else (None, None)
