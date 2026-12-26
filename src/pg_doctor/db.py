"""Read-only access to the target database.

Safety is enforced by Postgres, not by inspecting SQL text:
* every call runs in a READ ONLY transaction with a statement timeout;
* user SQL is the body of DECLARE CURSOR, which the parser only accepts for SELECT/VALUES
  (no DDL, no COPY, no data-modifying CTEs);
* the extended protocol is used, so a second statement after ";" is a syntax error.
Functions can still have side effects, so superusers are refused unless explicitly allowed.
"""

import os
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

TIMEOUT_MS = 10_000
MAX_ROWS = 200


class UnsafeRole(Exception):
    pass


def database_url() -> str:
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("Set DATABASE_URL to the database pg-doctor should inspect.")
    return url


@contextmanager
def readonly(url: str | None = None):
    with psycopg.connect(url or database_url(), row_factory=dict_row, connect_timeout=10) as conn:
        conn.read_only = True
        conn.execute("SELECT set_config('statement_timeout', %s, true)", (str(TIMEOUT_MS),))
        yield conn
        conn.rollback()


def _refuse_superuser(conn: psycopg.Connection) -> None:
    if os.environ.get("PG_DOCTOR_ALLOW_SUPERUSER") == "1":
        return
    row = conn.execute(
        "SELECT rolsuper OR pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER')"
        " OR pg_has_role(current_user, 'pg_write_server_files', 'MEMBER') AS unsafe"
        " FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    if row and row["unsafe"]:
        raise UnsafeRole(
            "Refusing to run free-form SQL as a superuser or a role with server file/program access. "
            "Use a least-privilege role, or set PG_DOCTOR_ALLOW_SUPERUSER=1 for a throwaway database."
        )


def query(sql: str, limit: int = 50, url: str | None = None) -> dict[str, Any]:
    limit = max(1, min(limit, MAX_ROWS))
    with readonly(url) as conn:
        _refuse_superuser(conn)
        conn.execute("DECLARE pgd NO SCROLL CURSOR FOR " + sql, prepare=True)
        rows = conn.execute(f"FETCH {limit + 1} FROM pgd").fetchall()
    return {"rows": rows[:limit], "truncated": len(rows) > limit}


def explain(sql: str, url: str | None = None) -> Any:
    """Plan only. The statement is never executed."""
    with readonly(url) as conn:
        _refuse_superuser(conn)
        row = conn.execute("EXPLAIN (FORMAT JSON) " + sql, prepare=True).fetchone()
    return row["QUERY PLAN"][0]["Plan"]
