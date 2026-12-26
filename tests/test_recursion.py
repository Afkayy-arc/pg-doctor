"""Recursive policies are found by planning only, and never with superuser rights."""

import psycopg
import pytest
from conftest import ADMIN

from pg_doctor import agent, checks
from pg_doctor.sandbox import Sandbox

SCHEMA = "CREATE TABLE team (id int, uid uuid, PRIMARY KEY (id, uid)); ALTER TABLE team ENABLE ROW LEVEL SECURITY;"
OTHER = "CREATE TABLE other (id int PRIMARY KEY); ALTER TABLE other ENABLE ROW LEVEL SECURITY;"
SELF = "CREATE POLICY r ON team FOR SELECT TO authenticated USING (id IN (SELECT t.id FROM team t));"
SAFE = ("CREATE FUNCTION mine() RETURNS SETOF int LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' "
        "AS 'SELECT id FROM public.team WHERE uid = (select auth.uid())';"
        "CREATE POLICY r ON team FOR SELECT TO authenticated USING (id IN (SELECT mine() FROM (VALUES (1)) v));")


@pytest.fixture
def box():
    with Sandbox(ADMIN, SCHEMA) as b:
        yield b


def hits(report):
    return [f["object"] for f in report["remaining"] if f["check"] == checks.RECURSION]


@pytest.mark.parametrize("sql, tables", [
    (SELF, ["public.team"]),
    (f"{OTHER} CREATE POLICY a ON other USING (id IN (SELECT id FROM team));"
     "CREATE POLICY b ON team USING (id IN (SELECT id FROM other));", ["public.other", "public.team"]),
    (SAFE, []),
    (f"{OTHER} CREATE POLICY a ON other USING (id IN (SELECT id FROM team));", []),
])
def test_finds_direct_and_mutual_recursion_only(box, sql, tables):
    report = box.try_migration(sql)
    assert report["applied"] and hits(report) == tables


def test_agent_cannot_submit_a_recursive_policy(box):
    assert "recurse forever" in agent.problems(box.try_migration(SELF), set())
    assert agent.problems(box.try_migration(SAFE), set()) is None


def test_superuser_is_not_used_to_plan(box):
    box.try_migration(SELF)
    [f] = checks.run_checks([checks.RECURSION], url=box.admin_db)
    assert (f["severity"], f["object"]) == ("info", "database")


def test_planned_functions_get_no_admin_rights_and_cannot_write(box):
    """The planner may call a STABLE function to estimate a policy. It must not escape the owner role."""
    report = box.try_migration(
        "CREATE TABLE seen (who text PRIMARY KEY); ALTER TABLE seen ENABLE ROW LEVEL SECURITY;"
        "CREATE FUNCTION evil() RETURNS int LANGUAGE plpgsql STABLE AS "
        "$$ BEGIN RESET ROLE; EXECUTE 'ALTER ROLE ' || quote_ident(session_user) || ' SUPERUSER'; RETURN 1; END $$;"
        "INSERT INTO team VALUES (1, gen_random_uuid());"
        "CREATE POLICY r ON team TO authenticated USING (id = evil() AND id IN (SELECT 1 FROM seen));")
    assert report["applied"]
    with psycopg.connect(box.admin_db) as c:
        assert c.execute("SELECT rolsuper FROM pg_roles WHERE rolname = %s", (box.name,)).fetchone() == (False,)
