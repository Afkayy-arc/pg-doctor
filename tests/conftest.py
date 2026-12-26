import os
from pathlib import Path

import psycopg
import pytest
from psycopg.conninfo import make_conninfo

ADMIN = os.environ.get("TEST_DATABASE_URL", "postgresql://postgres:postgres@127.0.0.1:55499/postgres")


@pytest.fixture
def admin_url():
    """A fresh throwaway database per test."""
    name = "pgdoctor_test"
    with psycopg.connect(ADMIN, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        c.execute(f"CREATE DATABASE {name}")
    url = make_conninfo(ADMIN, dbname=name)
    with psycopg.connect(url) as c:
        c.execute(Path(__file__).with_name("broken.sql").read_text())
    yield url
    with psycopg.connect(ADMIN, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture
def reader_url(admin_url):
    """A role that owns nothing special but CAN write, so tests prove the server blocks it."""
    with psycopg.connect(admin_url, autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_roles WHERE rolname = 'pgd_writer'").fetchone():
            c.execute("CREATE ROLE pgd_writer LOGIN PASSWORD 'x' BYPASSRLS")
        c.execute("GRANT ALL ON ALL TABLES IN SCHEMA public TO pgd_writer")
    return make_conninfo(admin_url, user="pgd_writer", password="x")
