"""Score a fixer on the benchmark: the target findings are gone, no data is lost and every hidden access test passes."""

import argparse
import json
import os
import time
from pathlib import Path

import psycopg
from cases import CASES, DENY, OWNER, Case

from pg_doctor.agent import Result, problems, solve
from pg_doctor.sandbox import Sandbox

ADMIN = os.environ.get("TEST_DATABASE_URL", "postgresql://postgres:postgres@127.0.0.1:55499/postgres")


def access(box: Sandbox, role: str, user: str | None, sql: str) -> int | str:
    claims: dict = {"sub": user} if user else {}
    if role in ("admin", "user_metadata_admin"):
        claims["app_metadata" if role == "admin" else "user_metadata"] = {"role": "admin"}
        role = "authenticated"
    with psycopg.connect(box.admin_db) as c:
        c.execute("SELECT set_config('request.jwt.claims', %s, true)", (json.dumps({**claims, "role": role}),))
        c.execute(f"SET LOCAL ROLE {box.name if role == OWNER else role}")
        try:
            return c.execute(sql).rowcount or DENY
        except psycopg.Error as e:
            return DENY if e.sqlstate in ("42501", "23505") else f"error: {e.diag.message_primary}"
        finally:
            c.rollback()


def grade(box: Sandbox, case: Case, sql: str | None) -> list[str]:
    """Empty means solved."""
    if sql is None:
        return ["no accepted migration"]
    box.reset()
    targets = {(f["check"], f["object"]) for f in box.findings()}
    if why := problems(box.try_migration(sql), targets):
        return [why[:300]]
    return [f"{role}: {q}: expected {want}, got {got}" for role, user, q, want in case.tests
            if (got := access(box, role, user, q)) != want]


def fix(mode: str, case: Case, box: Sandbox, seed: int) -> Result:
    if mode == "reference":
        return Result(sql=case.fix)
    if mode == "nothing":
        return Result(sql="SELECT 1")
    if mode == "suggested":
        return Result(sql="\n".join(f["fix"] for f in box.findings() if f["fix"]) or "SELECT 1")
    return solve(box, case.issue, use_docs=mode == "agent", seed=seed, temperature=0.7)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["reference", "nothing", "suggested", "agent", "agent-no-docs"])
    p.add_argument("--split", default="test", choices=["dev", "test", "new", "all"])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", nargs="*")
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    cases = [c for c in CASES if a.split in ("all", c.split) and (not a.only or c.name in a.only)]
    solved = 0
    for case in cases:
        with Sandbox(ADMIN, case.schema) as box:
            start = time.perf_counter()
            r = fix(a.mode, case, box, a.seed)
            secs = time.perf_counter() - start
            failed = grade(box, case, r.sql)
        solved += not failed
        print(f"{'PASS' if not failed else 'FAIL'} {case.name:18} {r.steps:2} steps {r.tokens:6} tokens {secs:5.1f}s",
              "" if not failed else failed[0], flush=True)
        if a.out:
            with a.out.open("a") as f:
                f.write(json.dumps({"mode": a.mode, "seed": a.seed, "case": case.name, "solved": not failed,
                                    "failed": failed,
                                    "steps": r.steps, "tokens": r.tokens, "seconds": round(secs, 1), "sql": r.sql,
                                    "log": r.log}, default=str) + "\n")
    print(f"{a.mode}: {solved}/{len(cases)} solved")


if __name__ == "__main__":
    main()
