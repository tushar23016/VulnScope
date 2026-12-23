import sqlite3
from contextlib import contextmanager
from pathlib import Path

from config import Config


class DatabaseManager:
    """
    Manages SQLite database connections, initialization,
    transactions and database queries for VulnScope.
    """

    def __init__(self, database_path=None):
        self.database_path = Path(
            database_path or Config.DATABASE_PATH
        )

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

    @contextmanager
    def connection(self):
        """
        Provides a database connection with automatic
        commit, rollback and connection closing.
        """
        conn = sqlite3.connect(
            str(self.database_path),
            timeout=10
        )

        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")

        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _migrate_scan_vulnerabilities(conn):
        """
        Add diagnostic columns to existing databases without
        deleting or rebuilding existing scan records.

        Safe to run repeatedly: columns are added only when absent.
        """
        table_info = conn.execute(
            "PRAGMA table_info(scan_vulnerabilities)"
        ).fetchall()

        if not table_info:
            raise RuntimeError(
                "scan_vulnerabilities table was not created."
            )

        existing_columns = {
            row["name"] for row in table_info
        }

        migrations = {
            "match_reason": "TEXT",
            "evidence_level": "TEXT",
        }

        added_columns = []

        for column_name, column_type in migrations.items():
            if column_name not in existing_columns:
                conn.execute(
                    f"ALTER TABLE scan_vulnerabilities "
                    f"ADD COLUMN {column_name} {column_type}"
                )
                added_columns.append(column_name)

        return added_columns

    def initialize_database(self):
        """
        Creates all VulnScope database tables and indexes,
        then applies non-destructive schema migrations.
        """

        tables = [

            # Scan records
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                hostname TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                scan_type TEXT,
                port_range TEXT,
                scan_duration REAL,
                started_at TEXT,
                completed_at TEXT,
                error_message TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """,

            # Host inventory
            """
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                hostname TEXT,
                status TEXT DEFAULT 'unknown',
                first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
                last_seen TEXT
            )
            """,

            # Hosts discovered during scans
            """
            CREATE TABLE IF NOT EXISTS scan_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                host_id INTEGER NOT NULL,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (host_id)
                    REFERENCES hosts(id) ON DELETE CASCADE,
                UNIQUE(scan_id, host_id)
            )
            """,

            # Services discovered on hosts
            """
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                host_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service_name TEXT,
                product TEXT,
                vendor TEXT,
                version TEXT,
                original_version TEXT,
                state TEXT,
                extra_info TEXT,
                tunnel TEXT,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (host_id)
                    REFERENCES hosts(id) ON DELETE CASCADE,
                UNIQUE(scan_id, host_id, port, protocol)
            )
            """,

            # CVE information retrieved from NVD
            """
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL UNIQUE,
                description TEXT,
                cvss_version TEXT,
                cvss_score REAL,
                severity TEXT,
                cvss_vector TEXT,
                published TEXT,
                last_modified TEXT,
                vulnerability_status TEXT,
                references_json TEXT,
                weaknesses_json TEXT,
                configurations_json TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """,

            # Vulnerabilities associated with scanned services
            """
            CREATE TABLE IF NOT EXISTS scan_vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                service_id INTEGER NOT NULL,
                vulnerability_id INTEGER NOT NULL,
                match_status TEXT NOT NULL,
                risk_score REAL,
                severity TEXT,
                assessment_status TEXT,
                match_reason TEXT,
                evidence_level TEXT,
                detected_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (service_id)
                    REFERENCES services(id) ON DELETE CASCADE,
                FOREIGN KEY (vulnerability_id)
                    REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                UNIQUE(scan_id, service_id, vulnerability_id)
            )
            """,

            # Generated PDF and CSV reports
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                report_type TEXT NOT NULL,
                filename TEXT NOT NULL,
                filepath TEXT NOT NULL,
                status TEXT DEFAULT 'completed',
                generated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id)
                    REFERENCES scans(id) ON DELETE CASCADE
            )
            """
        ]

        indexes = [
            """
            CREATE INDEX IF NOT EXISTS idx_scans_target
            ON scans(target)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_scans_status
            ON scans(status)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_hosts_ip
            ON hosts(ip_address)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_services_host
            ON services(host_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_services_scan
            ON services(scan_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity
            ON vulnerabilities(severity)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_scan_vulnerabilities_scan
            ON scan_vulnerabilities(scan_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_reports_scan
            ON reports(scan_id)
            """
        ]

        added_columns = []

        with self.connection() as conn:
            for statement in tables:
                conn.execute(statement)

            # CREATE TABLE IF NOT EXISTS does not alter existing tables.
            # This migration adds the columns to older VulnScope databases.
            added_columns = self._migrate_scan_vulnerabilities(conn)

            for statement in indexes:
                conn.execute(statement)

        return {
            "success": True,
            "database": str(self.database_path),
            "tables_created": len(tables),
            "indexes_created": len(indexes),
            "columns_added": added_columns,
            "message": "Database initialized successfully."
        }

    def execute(self, query, parameters=()):
        """
        Executes INSERT, UPDATE or DELETE statements.
        Returns the inserted row ID when available.
        """
        with self.connection() as conn:
            cursor = conn.execute(query, parameters)

            return {
                "lastrowid": cursor.lastrowid,
                "rowcount": cursor.rowcount
            }

    def executemany(self, query, parameters):
        """
        Executes a statement against multiple parameter sets.
        """
        with self.connection() as conn:
            cursor = conn.executemany(query, parameters)

            return {
                "rowcount": cursor.rowcount
            }

    def fetch_one(self, query, parameters=()):
        """
        Retrieves a single database record.
        """
        with self.connection() as conn:
            cursor = conn.execute(query, parameters)
            row = cursor.fetchone()

            return dict(row) if row else None

    def fetch_all(self, query, parameters=()):
        """
        Retrieves multiple database records.
        """
        with self.connection() as conn:
            cursor = conn.execute(query, parameters)

            return [
                dict(row)
                for row in cursor.fetchall()
            ]

    def get_table_names(self):
        """
        Returns all user-created database table names.
        """
        query = """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
            ORDER BY name
        """

        rows = self.fetch_all(query)

        return [row["name"] for row in rows]

    def check_connection(self):
        """
        Checks whether the SQLite database is accessible.
        """
        try:
            result = self.fetch_one("SELECT 1 AS connection_status")

            return {
                "success": result is not None,
                "message": "Database connection successful."
            }
        except sqlite3.Error as error:
            return {
                "success": False,
                "message": str(error)
            }
