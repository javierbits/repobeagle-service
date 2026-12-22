"""API database connection from a private environment DSN."""

from __future__ import annotations

import os

from rb_service.sqlcompat import DBError, Connection, connect_mysql


def dsn_from_env() -> str:
    dsn = os.environ.get("RB_ORACLE_MYSQL_DSN", "")
    if not dsn:
        raise DBError("RB_ORACLE_MYSQL_DSN is not set")
    return dsn


def connect() -> Connection:
    """Connect with TLS required; the DSN is never logged or returned."""
    return connect_mysql(dsn_from_env())
