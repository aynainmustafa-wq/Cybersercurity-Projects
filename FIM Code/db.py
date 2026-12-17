import os
from datetime import datetime, timezone
from typing import Dict

import mysql.connector


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS baseline (
    path VARCHAR(512) PRIMARY KEY,
    sha256 CHAR(64) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    size BIGINT NOT NULL,
    mtime DOUBLE NOT NULL,
    updated_at VARCHAR(40) NOT NULL
);
"""


class BaselineDB:
    def __init__(
        self,
        db_path: str = "",  
        host: str = "localhost",
        user: str = "root",
        password: str = "",
        database: str = "",
    ) -> None:
        self.conn = mysql.connector.connect(
            host=os.getenv("FIM_DB_HOST", host),
            user=os.getenv("FIM_DB_USER", user),
            password=os.getenv("FIM_DB_PASSWORD", password),
            database=os.getenv("FIM_DB_NAME", database),
        )
        cursor = self.conn.cursor()
        try:
            cursor.execute(SCHEMA_SQL)
            self.conn.commit()
        finally:
            cursor.close()

    def replace_baseline(self, records: Dict[str, dict]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        rows = [
            (
                r["path"],
                r["sha256"],
                r["mode"],
                r["size"],
                r["mtime"],
                now,
            )
            for r in records.values()
        ]
        cursor = self.conn.cursor()
        try:
            cursor.execute("DELETE FROM baseline")
            if rows:
                cursor.executemany(
                    """
                    INSERT INTO baseline (path, sha256, mode, size, mtime, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    rows,
                )
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        finally:
            cursor.close()

    def load_baseline(self) -> Dict[str, dict]:
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                "SELECT path, sha256, mode, size, mtime FROM baseline"
            )
            baseline: Dict[str, dict] = {}
            for path, sha256, mode, size, mtime in cursor.fetchall():
                baseline[path] = {
                    "path": path,
                    "sha256": sha256,
                    "mode": mode,
                    "size": size,
                    "mtime": mtime,
                }
            return baseline
        finally:
            cursor.close()

    def close(self) -> None:
        if self.conn.is_connected():
            self.conn.close()
