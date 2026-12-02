import sqlite3
from pathlib import Path
from typing import Set
from .config import DB_PATH


def connect_db(db_path: Path | str = DB_PATH, row_factory: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    if row_factory:
        conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    return conn


def get_table_columns(conn: sqlite3.Connection, table: str = "leads") -> Set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table});").fetchall()}
