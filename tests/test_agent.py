"""The loop is tested with a scripted model, so CI needs no LLM."""

import json

import pytest
from conftest import ADMIN

from pg_doctor import agent
from pg_doctor.sandbox import Sandbox

SCHEMA = "CREATE TABLE notes (id int PRIMARY KEY, body text); INSERT INTO notes VALUES (1, 'a');"
GOOD = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;"


@pytest.fixture
def box():
    with Sandbox(ADMIN, SCHEMA) as b:
        yield b


def script(monkeypatch, *calls):
    replies = [{"role": "assistant", "content": None, "usage": {"total_tokens": 1}, "tool_calls": [
        {"id": "x", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}]} for n, a in calls]
    monkeypatch.setattr(agent, "chat", lambda *a, **k: replies.pop(0))


def test_rejects_until_the_migration_really_works(box, monkeypatch):
    script(monkeypatch, ("submit", {"summary": "nothing tested"}), ("test_migration", {"sql": "SELECT 1"}),
           ("submit", {"summary": "still broken"}), ("nope", {}),
           ("test_migration", {"sql": GOOD}), ("submit", {"summary": "ok"}))
    r = agent.solve(box, "Lock notes down")
    assert (r.sql, r.summary, r.steps) == (GOOD, "ok", 6)
    assert [e["result"].get("accepted") for e in r.log if e["tool"] == "submit"] == [False, False]


def test_gives_up_without_a_result(box, monkeypatch):
    script(monkeypatch, *[("test_migration", {"sql": "SELECT 1"})] * 3)
    assert agent.solve(box, "x", max_steps=3).sql is None


@pytest.mark.parametrize("sql, reason", [
    (f"{GOOD} DELETE FROM notes;", "lost rows"),
    ("DROP TABLE notes;", "lost rows"),
    (f"BEGIN; {GOOD} COMMIT;", "Remove BEGIN"),
    (f"{GOOD} CREATE TABLE other (id int PRIMARY KEY);", "new findings"),
    ("COPY notes TO PROGRAM 'id';", "privilege"),
    ("ALTER ROLE postgres PASSWORD 'x';", "privilege"),
    ("CREATE EXTENSION file_fdw;", "privilege"),
])
def test_bad_migrations_are_refused(box, sql, reason):
    targets = {(f["check"], f["object"]) for f in box.findings()}
    why = agent.problems(box.try_migration(sql), targets)
    if reason == "privilege":  # the wording differs between Postgres versions
        assert why.startswith("It does not apply") and ("permission denied" in why or "must be superuser" in why)
    else:
        assert reason in why
