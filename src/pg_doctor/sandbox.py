"""Throwaway databases for testing migrations. Untrusted SQL runs as a non-superuser owner, never as admin."""

import secrets
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg import sql as pgsql
from psycopg.conninfo import make_conninfo
from psycopg.pq import TransactionStatus

from .checks import run_checks

# The parts of a Supabase project that migrations usually refer to.
ROLES = """
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN EXECUTE format('CREATE ROLE %I NOLOGIN', r); END IF;
  END LOOP;
  ALTER ROLE service_role BYPASSRLS;
END $$;"""
SUPABASE = """
CREATE SCHEMA auth;
CREATE TABLE auth.users (id uuid PRIMARY KEY, email text);
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE
  AS $$ SELECT coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb $$;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT (auth.jwt() ->> 'sub')::uuid $$;
CREATE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS $$ SELECT auth.jwt() ->> 'role' $$;
GRANT USAGE ON SCHEMA public, auth TO anon, authenticated, service_role;
GRANT ALL ON SCHEMA public TO {owner};
GRANT USAGE ON SCHEMA auth TO {owner};
GRANT SELECT, REFERENCES, INSERT ON auth.users TO {owner};
SET ROLE {owner};
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;
RESET ROLE;"""


class Sandbox:
    """One database that can be reset to its baseline before each attempt."""

    def __init__(self, admin_url: str, baseline: str):
        self.admin_url, self.baseline = admin_url, baseline
        self.name = f"pgd_{secrets.token_hex(5)}"
        self.password = secrets.token_hex(16)
        self.admin_db = make_conninfo(admin_url, dbname=self.name)
        self.url = make_conninfo(admin_url, dbname=self.name, user=self.name, password=self.password)

    def __enter__(self) -> "Sandbox":
        with psycopg.connect(self.admin_url, autocommit=True) as c:
            c.execute(ROLES)
            c.execute(pgsql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                pgsql.Identifier(self.name), pgsql.Literal(self.password)))
            c.execute(pgsql.SQL("GRANT anon, authenticated, service_role TO {} WITH INHERIT FALSE").format(
                pgsql.Identifier(self.name)) if c.info.server_version >= 160000 else pgsql.SQL(
                "GRANT anon, authenticated, service_role TO {}").format(pgsql.Identifier(self.name)))
        try:
            self.reset()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        with psycopg.connect(self.admin_url, autocommit=True) as c:
            c.execute(f"DROP DATABASE IF EXISTS {self.name} WITH (FORCE)")
            c.execute(f"DROP ROLE IF EXISTS {self.name}")

    def reset(self) -> None:
        with psycopg.connect(self.admin_url, autocommit=True) as c:
            c.execute(f"DROP DATABASE IF EXISTS {self.name} WITH (FORCE)")
            c.execute(f"CREATE DATABASE {self.name}")
        with psycopg.connect(self.admin_db) as c:
            c.execute(SUPABASE.replace("{owner}", self.name))
        self.apply(self.baseline)

    def apply(self, sql: str) -> None:
        """All or nothing, as the owner role, with a time limit."""
        with psycopg.connect(self.url, options="-c statement_timeout=15000 -c lock_timeout=5000") as c:
            c.execute(sql)
            if c.info.transaction_status != TransactionStatus.INTRANS:
                raise psycopg.ProgrammingError(
                    "Remove BEGIN/COMMIT/ROLLBACK: the migration already runs in a transaction.")

    def row_counts(self) -> dict[str, int]:
        with psycopg.connect(self.admin_db) as c:
            names = [r[0] for r in c.execute(
                "SELECT c.oid::regclass::text FROM pg_class c WHERE relkind IN ('r','p')"
                " AND relnamespace = 'public'::regnamespace")]
            return {n: c.execute(f"SELECT count(*) FROM {n}").fetchone()[0] for n in names}

    def findings(self) -> list[dict[str, Any]]:
        # The recursion check can call functions the migration created, so it runs as the owner, not as admin.
        return run_checks(url=self.admin_db, probe_url=self.url)

    def try_migration(self, sql: str) -> dict[str, Any]:
        """Apply to a clean baseline and report what changed. This is all the agent gets to see."""
        self.reset()
        before, rows = self.findings(), self.row_counts()
        try:
            self.apply(sql)
        except psycopg.Error as e:
            return {"applied": False, "error": str(e).strip()}
        after, now = self.findings(), self.row_counts()
        old = {(f["check"], f["object"], f["detail"]) for f in before}
        return {
            "applied": True,
            "remaining": after,
            "introduced": [f for f in after if (f["check"], f["object"], f["detail"]) not in old],
            "lost_data": [t for t, n in rows.items() if now.get(t, -1) < n],
        }


@contextmanager
def docker_postgres(image: str = "pgvector/pgvector:pg17") -> Iterator[str]:
    """A capped container on a random loopback port, removed afterwards."""
    password = secrets.token_hex(16)
    cid = subprocess.run(
        ["docker", "run", "-d", "--rm", "--memory", "1g", "--cpus", "2", "--pids-limit", "200",
         "-e", f"POSTGRES_PASSWORD={password}", "-p", "127.0.0.1::5432", image],
        check=True, capture_output=True, text=True).stdout.strip()
    try:
        port = subprocess.run(["docker", "port", cid, "5432/tcp"], check=True, capture_output=True,
                              text=True).stdout.split(":")[-1].strip()
        url = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres"
        for _ in range(60):
            try:
                psycopg.connect(url, connect_timeout=2).close()
                break
            except psycopg.OperationalError:
                time.sleep(0.5)
        else:
            raise RuntimeError("Sandbox Postgres did not start")
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
