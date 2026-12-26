# How pg-doctor works

A walkthrough of the design and the reasons behind it, in the order the parts were built.

## 1. The MCP server (`server.py`, `db.py`, `checks.py`)

An AI client connects over stdio and calls tools: `diagnose`, `describe_table`, `run_query`, `explain_query`, `slow_queries` and `search_docs`.

**Read-only by construction, not by filtering.** Regular expressions that look for `DELETE` or `DROP` are easy to get around, for example with comments, data-modifying CTEs or functions that write. So the database enforces the limits:

1. Every call opens a `READ ONLY` transaction with a 10-second `statement_timeout`.
2. `run_query` wraps the user's SQL as `DECLARE pgd CURSOR FOR <sql>`. The Postgres grammar only accepts a query there. `DROP`, `COPY`, `SELECT INTO` and `WITH d AS (DELETE …)` all fail with a syntax or permission error.
3. Statements are sent with the extended protocol (`prepare=True`), which accepts a single statement. `SELECT 1; COMMIT; DELETE …` is rejected before anything runs.
4. Superusers and roles that can run programs or write server files are refused, because a `SELECT` can still call functions with side effects.

`tests/test_pg_doctor.py` throws all of these at a role that *does* have write grants and checks that the row count never changes.

**Checks are plain catalog SQL.** Each check is one query over `pg_class`, `pg_policy`, `pg_proc`, `pg_index` and similar catalogs, returning `object`, `detail` and an optional `fix`. All user-controlled names go through `format('%I')`, so a table called `x"; DROP TABLE y; --` cannot break the suggested fix. `tests/broken.sql` plants one fault per check next to a healthy twin. The test asserts the exact set of findings (no false positives), then applies every suggested fix and checks that those findings disappear.

## 2. Docs search (`chunking.py`, `docs.py`)

**Sources.** The Postgres 17 docs come from their SGML source and the Supabase guides from MDX. Both are split at headings, so each chunk keeps a URL that points to its exact section. Postgres anchors are upper-case element IDs; Supabase anchors are slugified headings or explicit `[#id]` overrides. I checked 20 random generated URLs against the live sites: all pages and anchors exist.

**Index.** Chunks go into Postgres itself: a `tsvector` column with a GIN index for keyword search, and a 768-dimension `nomic-embed-text` vector with an HNSW index (pgvector). One database is easier to run than a separate vector store.

**Evaluation before opinions.** I wrote 40 questions in everyday wording, each with every section that answers it, before seeing any search results. They're split into 20 dev questions for tuning and 20 test questions run once at the end. Results on the test split:

| Mode | Hit@1 | Hit@5 | MRR@10 |
|---|---|---|---|
| Keyword | 2/20 | 5/20 | 0.18 |
| Hybrid (reciprocal rank fusion) | 7/20 | 11/20 | 0.45 |
| Vector | 8/20 | 15/20 | 0.58 |
| Vector + LLM rerank | 12/20 | 16/20 | 0.71 |

Hybrid search is a common default, but it lost here. Keyword search almost never finds the right section for questions like *"stop two workers from picking the same job row"*, so fusing it in mostly adds noise. Changing the keyword weight on the dev split didn't fix that. The server uses vector search, because the client's model reranks the results itself anyway. The 20-question set is small, so a difference of one or two questions is noise.

## 3. The agent (`agent.py`, `sandbox.py`)

The agent gets the issue text, the current schema and the findings, plus four tools: `describe_table`, `search_docs`, `test_migration` and `submit`. The loop is about 60 lines of plain Python with no agent framework, so every message and tool call is visible.

**The sandbox decides, not the model.** `test_migration` resets a throwaway database to the baseline schema, applies the migration as a *non-superuser* owner role with statement and lock timeouts, then reruns the checks. It reports which findings remain, which are new, and whether any table lost rows. `submit` takes no SQL: it re-tests the last migration that was tested, so the model can't submit something different from what it checked. Bad submissions are sent back with the reason.

**Supabase in a box.** The sandbox creates `anon`, `authenticated` and `service_role`, and an `auth` schema whose `auth.uid()` and `auth.jwt()` read `request.jwt.claims` just as Supabase does. That lets the tests act as a specific signed-in user.

## 4. The benchmark (`evals/cases.py`, `evals/agent.py`)

Each case is an issue in plain words, a broken schema, a hidden reference fix and hidden access tests: *as user A, `UPDATE posts … WHERE id = 2` must be denied*. A case is solved only if the target findings are gone, no data is lost and every access test passes.

The harness was checked before it was used: the reference fixes solve 16/16 and doing nothing solves 0/16. Applying `diagnose`'s one-line suggestions solves 4/16. The issues where enabling RLS locks out legitimate users are exactly why an agent is needed.

The test cases were written before the agent first ran, and were not changed to suit its output.

## Known limits

- A model can pass the findings and still write a policy that is wrong for the business. The hidden access tests catch that in the benchmark, but a real user must still review the migration.
- Recursive policies caused 5 of the agent's 8 benchmark failures. Postgres detects them while planning, so `diagnose` and `test_migration` now run `EXPLAIN` as each API role. Planning can call functions, so this never happens as a superuser: the sandbox uses the restricted owner role. Recursion hidden inside a function that isn't `SECURITY DEFINER` only shows up when the query runs, so it is still missed. Because the check was designed after seeing those failures, a fair measurement needs unseen cases: the `new` split has 8, written before any model ran on them.
- The read-only guarantee covers the database, not the data's privacy: query results go to the AI client.
