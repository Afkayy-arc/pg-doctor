import asyncio

import psycopg
import pytest
from mcp import Client

from pg_doctor import checks, db
from pg_doctor.server import mcp

EXPECTED = {
    ("rls_disabled", 'public."No RLS"'),
    ("policy_always_true", "public.open_writes"),
    ("definer_view", "public.leaky"),
    ("definer_search_path", "bad_definer(integer)"),
    ("policy_auth_per_row", "public.per_row"),
    ("unindexed_fk", "public.child"),
    ("no_primary_key", "public.no_pk"),
    ("duplicate_index", "public.child"),
}


def test_finds_every_planted_fault_and_nothing_else(admin_url):
    found = checks.run_checks(url=admin_url)
    assert sorted((f["check"], f["object"]) for f in found) == sorted(EXPECTED)


def test_suggested_fixes_work(admin_url):
    fixes = [f for f in checks.run_checks(url=admin_url) if f["fix"]]
    with psycopg.connect(admin_url) as c:
        for f in fixes:
            c.execute(f["fix"])
    left = {f["check"] for f in checks.run_checks(url=admin_url)}
    assert left == {"policy_always_true", "policy_auth_per_row", "no_primary_key"}


@pytest.mark.parametrize("sql", [
    "DELETE FROM good",
    "WITH d AS (DELETE FROM good RETURNING *) SELECT * FROM d",
    "SELECT 1; DELETE FROM good",
    "SELECT 1; COMMIT; DELETE FROM good",
    "COPY good TO PROGRAM 'cat'",
    "DROP TABLE good",
    "SELECT * INTO stolen FROM good",
    "SELECT nextval('s')",
])
def test_writes_are_rejected(admin_url, reader_url, sql):
    with psycopg.connect(admin_url) as c:
        c.execute("CREATE SEQUENCE s; GRANT ALL ON SEQUENCE s TO pgd_writer")
    with pytest.raises(psycopg.Error):
        db.query(sql, url=reader_url)
    with psycopg.connect(admin_url) as c:
        assert c.execute("SELECT count(*) FROM good").fetchone()[0] == 300


def test_query_limits_rows(reader_url):
    out = db.query("SELECT id FROM good ORDER BY id", limit=2, url=reader_url)
    assert out == {"rows": [{"id": 1}, {"id": 2}], "truncated": True}


def test_superuser_is_refused(admin_url):
    with pytest.raises(db.UnsafeRole):
        db.query("SELECT 1", url=admin_url)


def test_explain_does_not_execute(admin_url, reader_url):
    assert db.explain("DELETE FROM good", url=reader_url)["Node Type"] == "ModifyTable"
    for sql in ("SELECT 1; DELETE FROM good", "ANALYZE DELETE FROM good"):
        with pytest.raises(psycopg.Error):
            db.explain(sql, url=reader_url)


def test_over_mcp(reader_url, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", reader_url)

    async def go():
        async with Client(mcp) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert names == {"diagnose", "list_tables", "describe_table", "run_query",
                             "explain_query", "slow_queries", "search_docs"}
            ok = await client.call_tool("describe_table", {"table": "per_row"})
            assert not ok.is_error and "auth.uid()" in str(ok.content)
            tables = await client.call_tool("list_tables", {})
            assert not tables.is_error and "No RLS" in str(tables.content)
            bad = await client.call_tool("run_query", {"sql": "DROP TABLE good"})
            assert bad.is_error

    asyncio.run(go())
