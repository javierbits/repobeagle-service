"""Small stdlib-only DB-API compatibility helpers for the MySQL catalog.

The service core stays standard-library only. MySQL connections lazily import
an optional driver inside ``connect_mysql``; SQLite is used only by local tests
and offline projection rehearsals.
"""

from __future__ import annotations

import os
import re
import sqlite3
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable


class DBError(RuntimeError):
    """Database configuration or driver error with a safe message."""


def split_sql(sql: str) -> list[str]:
    """Split SQL files into statements, ignoring comments and quoted semicolons."""
    statements: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                if i + 1 < n and sql[i + 1] == quote:
                    buf.append(sql[i + 1])
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            newline = sql.find("\n", i)
            if newline == -1:
                break
            i = newline + 1
            continue
        if ch == ";":
            statement = "".join(buf).strip()
            if statement:
                statements.append(statement)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    statement = "".join(buf).strip()
    if statement:
        statements.append(statement)
    return statements


def translate_mysql_ddl_for_sqlite(sql: str) -> str:
    """Translate the small DDL subset used by migrations to SQLite."""
    sql = re.sub(
        r"\s+ENGINE\s*=\s*InnoDB(?:\s+DEFAULT\s+CHARSET\s*=\s*[A-Za-z0-9_]+)?",
        "",
        sql,
        flags=re.IGNORECASE,
    )
    sql = re.sub(r"\s+COLLATE\s*=\s*[A-Za-z0-9_]+", "", sql, flags=re.IGNORECASE)
    sql = re.sub(r"\s+CHARSET\s*=\s*[A-Za-z0-9_]+", "", sql, flags=re.IGNORECASE)
    return sql


class Result:
    def __init__(self, cursor: Any, *, rowcount: int = -1, lastrowid: Any = None):
        self._cursor = cursor
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self) -> dict[str, Any] | None:
        row = self._cursor.fetchone()
        if row is None:
            return None
        return dict(row)

    def fetchall(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._cursor.fetchall()]

    def close(self) -> None:
        try:
            self._cursor.close()
        except Exception:
            pass


class Connection:
    """Uniform connection wrapper with dict rows and explicit transactions."""

    def __init__(self, raw: Any, dialect: str):
        self.raw = raw
        self.dialect = dialect

    def _sql(self, sql: str) -> str:
        if self.dialect == "sqlite":
            return sql.replace("%s", "?")
        return sql

    def execute(self, sql: str, params: Iterable[Any] = ()) -> Result:
        cursor = self.raw.cursor()
        try:
            cursor.execute(self._sql(sql), tuple(params))
        except Exception:
            try:
                cursor.close()
            except Exception:
                pass
            raise
        return Result(
            cursor, rowcount=cursor.rowcount, lastrowid=getattr(cursor, "lastrowid", None)
        )

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> Result:
        cursor = self.raw.cursor()
        try:
            cursor.executemany(self._sql(sql), [tuple(row) for row in rows])
        except Exception:
            try:
                cursor.close()
            except Exception:
                pass
            raise
        return Result(cursor, rowcount=cursor.rowcount)

    def begin(self) -> None:
        if self.dialect == "sqlite":
            self.raw.execute("BEGIN IMMEDIATE")
        else:
            self.raw.begin()

    def commit(self) -> None:
        self.raw.commit()

    def rollback(self) -> None:
        self.raw.rollback()

    @contextmanager
    def transaction(self):
        self.begin()
        try:
            yield self
        except BaseException:
            self.rollback()
            raise
        else:
            self.commit()

    def close(self) -> None:
        self.raw.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def connect_sqlite(path: str | Path | None = ":memory:") -> Connection:
    if path is None or str(path) == ":memory:":
        raw = sqlite3.connect(":memory:", isolation_level=None)
    else:
        raw = sqlite3.connect(str(path), isolation_level=None)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys=ON")
    return Connection(raw, "sqlite")


def parse_mysql_dsn(dsn: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(dsn)
    if parsed.scheme not in {"mysql", "mysql+tls"}:
        raise DBError("MySQL DSN must use mysql:// or mysql+tls://")
    if not parsed.hostname or not parsed.path.lstrip("/"):
        raise DBError("MySQL DSN requires host and database")
    query = urllib.parse.parse_qs(parsed.query)
    ssl_mode = (query.get("ssl") or ["required" if parsed.scheme == "mysql+tls" else "required"])[0]
    if ssl_mode not in {"required", "disabled"}:
        raise DBError("MySQL DSN ssl must be required or disabled")
    ssl_ca = (query.get("ssl_ca") or [None])[0]
    return {
        "host": parsed.hostname,
        "port": parsed.port or 3306,
        "user": urllib.parse.unquote(parsed.username or ""),
        "password": urllib.parse.unquote(parsed.password or ""),
        "database": parsed.path.lstrip("/"),
        "ssl_mode": ssl_mode,
        "ssl_ca": ssl_ca,
    }


def connect_mysql(dsn: str, *, allow_insecure: bool = False) -> Connection:
    """Connect to MySQL through the optional PyMySQL driver.

    TLS is required unless ``allow_insecure`` is explicitly set by a local
    disposable test harness. The driver is intentionally not a core package
    dependency; missing driver yields a clear, actionable error.
    """
    config = parse_mysql_dsn(dsn)
    if config["ssl_mode"] == "disabled" and not allow_insecure:
        raise DBError("MySQL TLS is required; refusing insecure connection")
    try:
        import pymysql  # type: ignore
        import pymysql.cursors  # type: ignore
    except ImportError as exc:  # pragma: no cover - depends on optional environment
        raise DBError(
            "MySQL driver unavailable: install PyMySQL in the isolated API/projection environment"
        ) from exc
    kwargs: dict[str, Any] = {
        "host": config["host"],
        "port": config["port"],
        "user": config["user"],
        "password": config["password"],
        "database": config["database"],
        "charset": "utf8mb4",
        "autocommit": False,
        "cursorclass": pymysql.cursors.DictCursor,
    }
    if config["ssl_mode"] == "required":
        import ssl

        context = ssl.create_default_context()
        if config["ssl_ca"]:
            context.load_verify_locations(config["ssl_ca"])
        kwargs["ssl"] = context
    raw = pymysql.connect(**kwargs)
    return Connection(raw, "mysql")


def _table_exists(conn: Connection, table: str) -> bool:
    if conn.dialect == "sqlite":
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=%s", (table,)
        ).fetchone()
        return row is not None
    row = conn.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema=DATABASE() AND table_name=%s",
        (table,),
    ).fetchone()
    return row is not None


def load_migrations(migrations_dir: str | Path) -> list[tuple[int, str, Path]]:
    root = Path(migrations_dir)
    if not root.is_dir():
        raise DBError(f"migration directory missing: {root}")
    found: list[tuple[int, str, Path]] = []
    for path in sorted(root.glob("*.sql")):
        match = re.fullmatch(r"(\d{4})_([a-z0-9_]+)\.sql", path.name)
        if not match:
            raise DBError(f"invalid migration filename: {path.name}")
        found.append((int(match.group(1)), match.group(2), path))
    if not found:
        raise DBError("no migrations found")
    versions = [version for version, _, _ in found]
    if len(versions) != len(set(versions)):
        raise DBError("duplicate migration version")
    if versions != sorted(versions):
        raise DBError("migrations are not ordered by version")
    return found


def apply_migrations(
    conn: Connection, migrations_dir: str | Path, *, now: str | None = None
) -> list[int]:
    """Apply versioned migrations idempotently and return newly applied versions."""
    from datetime import UTC, datetime

    migrations = load_migrations(migrations_dir)
    applied: set[int] = set()
    if _table_exists(conn, "schema_migrations"):
        rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
        applied = {int(row["version"]) for row in rows}
    newly: list[int] = []
    stamp = now or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for version, name, path in migrations:
        if version in applied:
            continue
        statements = split_sql(path.read_text(encoding="utf-8"))
        if not statements:
            raise DBError(f"empty migration: {path.name}")
        try:
            conn.begin()
            for statement in statements:
                sql = (
                    translate_mysql_ddl_for_sqlite(statement)
                    if conn.dialect == "sqlite"
                    else statement
                )
                try:
                    conn.execute(sql)
                except Exception as exc:
                    duplicate_index = (
                        conn.dialect == "mysql"
                        and sql.lstrip().upper().startswith("CREATE INDEX")
                        and (
                            "Duplicate key name" in str(exc)
                            or getattr(exc, "args", (None, None))[0] == 1061
                        )
                    )
                    if not duplicate_index:
                        raise
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES(%s,%s,%s)",
                (version, name, stamp),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        newly.append(version)
    return newly
