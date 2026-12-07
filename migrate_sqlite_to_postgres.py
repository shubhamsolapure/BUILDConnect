from __future__ import annotations

import getpass
import os
import sqlite3
import sys
from pathlib import Path

# Ask before importing app.py, because app.py initializes its configured database.
database_url = os.environ.get("DATABASE_URL", "").strip()
if not database_url:
    database_url = getpass.getpass("Render PostgreSQL External Database URL (input hidden): ").strip()
if not database_url:
    raise SystemExit("No DATABASE_URL supplied; nothing was migrated.")
if database_url.startswith("postgres://"):
    database_url = "postgresql://" + database_url[len("postgres://"):]
os.environ["DATABASE_URL"] = database_url

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

import app

BASE_DIR = Path(__file__).resolve().parent
SOURCE_DB = Path(os.environ.get("BUILDCONNECT_DB", BASE_DIR / "instance" / "buildconnect.sqlite3"))
TABLES = (
    "users",
    "organizations",
    "organization_members",
    "worker_profiles",
    "worker_profile_links",
    "professional_profiles",
    "notifications",
    "professional_reviews",
    "admin_audit_log",
    "workspace_records",
    "project_applications",
    "project_assignments",
    "direct_work_offers",
    "site_issues",
    "app_state",
    "requests",
    "api_events",
    "work_offers",
    "auth_attempts",
)
SERIAL_TABLES = (
    "users",
    "organizations",
    "worker_profiles",
    "professional_profiles",
    "notifications",
    "professional_reviews",
    "admin_audit_log",
    "workspace_records",
    "project_applications",
    "project_assignments",
    "direct_work_offers",
    "site_issues",
    "requests",
    "api_events",
    "work_offers",
)


def main() -> None:
    if not SOURCE_DB.is_file():
        raise SystemExit(f"SQLite source database not found: {SOURCE_DB}")

    source = sqlite3.connect(SOURCE_DB)
    source.row_factory = sqlite3.Row
    try:
        source_tables = {
            row["name"]
            for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        # Only require the baseline legacy tables; newer workflow tables are optional
        # in old SQLite backups and are skipped if they do not exist.
        required = {"users", "app_state", "requests", "api_events"}
        missing = required - source_tables
        if missing:
            raise SystemExit("SQLite database is missing required tables: " + ", ".join(sorted(missing)))

        # app.init_db() creates the PostgreSQL schema before any data is copied.
        app.init_db()

        with psycopg.connect(database_url, row_factory=dict_row) as target:
            for table in TABLES:
                if table not in source_tables:
                    continue
                count = target.execute(
                    sql.SQL("SELECT COUNT(*) AS n FROM {}").format(sql.Identifier(table))
                ).fetchone()["n"]
                if count:
                    raise SystemExit(
                        f"PostgreSQL table {table!r} already contains {count} rows. "
                        "Migration stopped without copying data to avoid overwriting existing records."
                    )

            copied: dict[str, int] = {}
            with target.cursor() as cursor:
                for table in TABLES:
                    if table not in source_tables:
                        copied[table] = 0
                        continue

                    columns = [row["name"] for row in source.execute(
                        f'PRAGMA table_info("{table}")'
                    ).fetchall()]
                    rows = source.execute(f'SELECT * FROM "{table}"').fetchall()
                    if not rows:
                        copied[table] = 0
                        continue

                    placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in columns)
                    statement = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                        sql.Identifier(table),
                        sql.SQL(", ").join(sql.Identifier(column) for column in columns),
                        placeholders,
                    )
                    cursor.executemany(
                        statement,
                        [tuple(row[column] for column in columns) for row in rows],
                    )
                    copied[table] = len(rows)

                # Align PostgreSQL-generated IDs with the migrated maximum IDs.
                for table in SERIAL_TABLES:
                    if table in source_tables:
                        target.execute(
                            sql.SQL(
                                "SELECT setval(pg_get_serial_sequence(%s, 'id'), "
                                "COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM {}"
                            ).format(sql.Identifier(table)),
                            (table,),
                        )

            # Verify row counts before the transaction commits.
            for table, expected in copied.items():
                actual = target.execute(
                    sql.SQL("SELECT COUNT(*) AS n FROM {}").format(sql.Identifier(table))
                ).fetchone()["n"]
                if actual != expected:
                    raise RuntimeError(
                        f"Verification failed for {table}: expected {expected} rows, found {actual}."
                    )

        # Re-run the idempotent schema initializer after copying users. It
        # creates directory profiles for migrated Engineer/Supplier accounts
        # when the source SQLite database predates the professional_profiles table.
        app.init_db()
        with app.connect_db() as target:
            professional_count = target.execute(
                "SELECT COUNT(*) AS n FROM professional_profiles"
            ).fetchone()["n"]

        print("Migration completed and row counts verified:")
        for table, count in copied.items():
            print(f"  {table}: {count} rows")
        print(f"  professional_profiles: {professional_count} rows present after account backfill")
        print("No passwords or password hashes were printed.")
    finally:
        source.close()


if __name__ == "__main__":
    try:
        main()
    except (psycopg.Error, sqlite3.Error, RuntimeError, ValueError) as exc:
        print(f"Migration failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
