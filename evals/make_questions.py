"""Hand-written retrieval questions. Written before any search results were seen.

Each has every section that answers it. P = Postgres docs, S = Supabase docs.
Odd rows are the dev split (for tuning), even rows the test split (reported).
"""

import json
from pathlib import Path

P, S = "https://www.postgresql.org/docs/17/", "https://supabase.com/docs/guides/"
RLS, PERF = S + "database/postgres/row-level-security", S + "database/postgres/row-level-security-performance"
Q = [
    ("I turned on RLS and now my query returns nothing, why?", [P + "ddl-rowsecurity.html", RLS + "#what-a-policy-does", RLS + "#grants-and-policies", RLS + "#enable-rls-and-set-the-grants"]),
    ("policy is slow because auth.uid() runs for every row", [RLS + "#call-functions-with-select"]),
    ("does a view ignore the row security of the tables under it", [RLS + "#views-and-rls", RLS + "#expose-a-view-safely", P + "sql-createview.html", P + "ddl-rowsecurity.html"]),
    ("add an index without blocking writes in production", [P + "sql-createindex.html#SQL-CREATEINDEX-CONCURRENTLY"]),
    ("do foreign keys get an index automatically", [P + "ddl-constraints.html#DDL-CONSTRAINTS-FK"]),
    ("how do I write a security definer function safely", [P + "sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY", S + "database/functions#security-definer-vs-invoker", RLS + "#use-security-definer-functions"]),
    ("infinite recursion detected in policy", [RLS + "#avoid-recursive-policies"]),
    ("which column should come first in a two column index", [P + "indexes-multicolumn.html", S + "database/query-optimization#composite-indexes"]),
    ("index only the rows where status is active", [P + "indexes-partial.html", S + "database/postgres/indexes#partial-indexes", S + "database/query-optimization#partial-indexes"]),
    ("find the queries that use the most time overall", [P + "pgstatstatements.html", P + "pgstatstatements.html#PGSTATSTATEMENTS-PG-STAT-STATEMENTS", P + "pgstatstatements.html#PGSTATSTATEMENTS-SAMPLE-OUTPUT", S + "database/extensions/pg_stat_statements", S + "database/extensions/pg_stat_statements#inspecting-activity"]),
    ("what do cost and rows mean in a query plan", [P + "using-explain.html#USING-EXPLAIN-BASICS", P + "using-explain.html"]),
    ("why is postgres doing a seq scan and not using my index", [P + "indexes-examine.html"]),
    ("table keeps growing even though I delete rows", [P + "routine-vacuuming.html#VACUUM-FOR-SPACE-RECOVERY", P + "routine-vacuuming.html#VACUUM-BASICS"]),
    ("best index for a jsonb or array column", [P + "indexes-types.html#INDEXES-TYPES-GIN", P + "datatype-json.html#JSON-INDEXING"]),
    ("case insensitive lookup on email with an index", [P + "indexes-expressional.html"]),
    ("two transactions are stuck waiting on each other", [P + "explicit-locking.html#LOCKING-DEADLOCKS"]),
    ("stop two workers from picking the same job row", [P + "explicit-locking.html#LOCKING-ROWS", P + "sql-select.html#SQL-FOR-UPDATE-SHARE"]),
    ("test a what-if index without building it", [S + "database/extensions/hypopg", S + "database/extensions/hypopg#speeding-up-a-query"]),
    ("delete child rows when the parent is deleted", [P + "ddl-constraints.html#DDL-CONSTRAINTS-FK", S + "database/postgres/cascade-deletes", S + "database/postgres/cascade-deletes#example"]),
    ("difference between restrict and no action on a foreign key", [S + "database/postgres/cascade-deletes#restrict-vs-no-action", S + "database/postgres/cascade-deletes#restrict", S + "database/postgres/cascade-deletes#no-action", P + "ddl-constraints.html#DDL-CONSTRAINTS-FK"]),
    ("only admins should be able to edit, using a role in the JWT", [S + "api/custom-claims-and-role-based-access-control-rbac", S + "api/custom-claims-and-role-based-access-control-rbac#accessing-custom-claims-in-rls-policies", S + "api/custom-claims-and-role-based-access-control-rbac#create-auth-hook-to-apply-user-role", RLS + "#authjwt"]),
    ("require two factor login before someone can read a table", [RLS + "#mfa", S + "auth/auth-mfa#enforce-rules-for-mfa-logins", S + "auth/auth-mfa#database"]),
    ("let users insert only their own rows", [RLS + "#insert-policies"]),
    ("which key or role skips row level security completely", [RLS + "#bypassing-row-level-security", S + "database/postgres/roles#service_role", P + "ddl-rowsecurity.html"]),
    ("turn off the auto generated REST API", [S + "api/securing-your-api#disable-the-data-api"]),
    ("query gets cancelled after 8 seconds, raise the limit", [S + "database/postgres/timeouts", S + "database/postgres/timeouts#change-postgres-timeout", S + "database/postgres/timeouts#role-level", S + "database/postgres/timeouts#function-level", S + "database/postgres/timeouts#global-level", S + "database/postgres/timeouts#session-level"]),
    ("too many connections from my serverless functions", [S + "database/connecting-to-postgres#pooler-transaction-mode", S + "database/connecting-to-postgres#choose-a-connection-method", S + "database/connecting-to-postgres/pooling-and-limits", S + "database/connecting-to-postgres/pooling-and-limits#how-connection-pooling-works", S + "database/connecting-to-postgres/serverless-drivers"]),
    ("prepared statements fail through the pooler", [S + "database/connecting-to-postgres#transaction-mode-limitations", S + "database/connecting-to-postgres#pooler-transaction-mode"]),
    ("split a huge table by month", [P + "ddl-partitioning.html#DDL-PARTITIONING-DECLARATIVE", P + "ddl-partitioning.html#DDL-PARTITIONING-DECLARATIVE-EXAMPLE", P + "ddl-partitioning.html#DDL-PARTITIONING-OVERVIEW"]),
    ("can a partitioned table have a unique constraint", [P + "ddl-partitioning.html#DDL-PARTITIONING-DECLARATIVE-LIMITATIONS"]),
    ("how to see which indexes are never used", [P + "monitoring-stats.html#MONITORING-PG-STAT-ALL-INDEXES-VIEW"]),
    ("what is my database running right now", [P + "monitoring-stats.html#MONITORING-PG-STAT-ACTIVITY-VIEW"]),
    ("write automated tests for my policies", [RLS + "#policy-tests", RLS + "#run-the-test-suite", S + "database/postgres/testing-row-level-security", S + "database/postgres/testing-row-level-security#write-and-run-a-policy-test"]),
    ("policy that joins another table is slow", [PERF + "#avoid-joins-in-policy-expressions"]),
    ("prevent overlapping bookings for the same room", [P + "ddl-constraints.html#DDL-CONSTRAINTS-EXCLUSION", P + "rangetypes.html#RANGETYPES-CONSTRAINT"]),
    ("serve a query from the index without touching the table", [P + "indexes-index-only-scans.html"]),
    ("small index for a giant append only log table ordered by time", [P + "indexes-types.html#INDEXES-TYPES-BRIN", P + "brin.html", P + "brin.html#BRIN-INTRO"]),
    ("transaction id wraparound warning", [P + "routine-vacuuming.html#VACUUM-FOR-WRAPAROUND"]),
    ("function can be called by anyone, how do I restrict execute", [S + "database/functions#function-privileges", P + "sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY", P + "sql-grant.html#SQL-GRANT-DESCRIPTION-OBJECTS"]),
    ("having too many indexes slows down inserts", [S + "database/query-optimization#over-indexing", P + "indexes-intro.html"]),
]

if __name__ == "__main__":
    out = Path(__file__).with_name("retrieval.jsonl")
    out.write_text("".join(json.dumps({"id": i, "split": "dev" if i % 2 else "test", "question": q, "gold": g}) + "\n"
                           for i, (q, g) in enumerate(Q, 1)))
    print(len(Q), "questions")
