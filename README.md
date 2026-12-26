# pg-doctor

An MCP server that lets an AI assistant find security and performance problems in a Postgres or Supabase database, without being able to change it.

## Tools

| Tool | What it does |
|---|---|
| `diagnose` | Runs 9 checks and suggests SQL fixes |
| `describe_table`, `list_tables` | Schema, indexes, constraints and RLS policies |
| `run_query` | One `SELECT`, capped at 200 rows and 10 seconds |
| `explain_query` | Estimated plan, without executing the statement |
| `slow_queries` | Top statements from `pg_stat_statements` |
| `search_docs` | Finds the Postgres 17 or Supabase docs section that answers a question, with its URL |

`diagnose` looks for tables exposed without RLS, write policies open to everyone, views that bypass RLS, `SECURITY DEFINER` functions without a fixed `search_path`, auth calls evaluated per row, unindexed foreign keys, missing primary keys, duplicate indexes and policies that recurse forever.

The recursion check plans a query as each API role without running it. It needs a role that is not a superuser and can `SET ROLE` to `anon` and `authenticated`; otherwise it reports that it was not tested.

## Use it

```json
{
  "mcpServers": {
    "pg-doctor": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Afkayy-arc/pg-doctor", "pg-doctor"],
      "env": { "DATABASE_URL": "postgresql://readonly_user:password@host:5432/db" }
    }
  }
}
```

## How it stays read-only

SQL is not filtered with regular expressions. Postgres enforces the limits:

- Every call runs in a `READ ONLY` transaction with a statement timeout.
- `run_query` uses your SQL as the body of `DECLARE CURSOR`, which only accepts queries. DDL, `COPY` and data-modifying CTEs are rejected.
- The extended protocol allows one statement per call, so `SELECT 1; DROP TABLE x` fails.
- Free-form SQL is refused for superusers and roles with server file or program access.

**Limits:** a `SELECT` can still call functions with side effects outside the transaction, such as `pg_terminate_backend`. Connect with a least-privilege role. Query results are sent to your AI client, so don't give the role access to data you wouldn't share with it.

## Docs search

`search_docs` is optional. It needs a Postgres database with pgvector and [Ollama](https://ollama.com) with `nomic-embed-text`. Build the index from checkouts of `postgres/postgres` (branch `REL_17_STABLE`) and `supabase/supabase`:

```sh
export DOCS_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:55499/docs
uv run python -m pg_doctor.docs --postgres ../postgres --supabase ../supabase
```

That gives 9,492 chunks, each linked to its exact section.

### Which search works best?

Measured on 20 held-out questions written before any results were seen. A separate set of 20 was used for tuning.

| Mode | Right section first | In top 5 | MRR@10 | Time per query |
|---|---|---|---|---|
| Keyword | 2/20 | 5/20 | 0.18 | 20 ms |
| Hybrid (rank fusion) | 7/20 | 11/20 | 0.45 | 67 ms |
| Vector | 8/20 | 15/20 | 0.58 | 57 ms |
| Vector + LLM rerank | **12/20** | **16/20** | **0.71** | 2.7 s |

Hybrid search is often recommended by default, but here it was worse than vectors alone: the questions are phrased the way users talk, so they share few words with the docs. `search_docs` uses vector search, because the client's own model can judge the results. Reranking used gpt-oss 20B on a local RX 6900 XT.

The set is small, so treat differences of one or two questions as noise. Reproduce with `uv run python evals/retrieval.py test`.

## The agent

`pg_doctor.agent` fixes problems by writing a migration. It reads the issue, the schema and the findings, then tests each draft in a throwaway database as a non-superuser. It can only submit a migration that has passed those tests, and every submission is checked again. It works with any OpenAI-compatible endpoint (`LLM_BASE_URL`, `LLM_MODEL`); the results below used **gpt-oss 20B running locally** in Ollama on an RX 6900 XT.

### Benchmark

12 held-out cases (plus 4 practice cases used during development), each with an issue written in plain words and hidden access tests. For example: *as user B, editing user A's post must be denied; visitors can still read published posts*. A case counts as solved only when the findings are gone, no rows are lost and every access test passes.

| Fixer | Solved |
|---|---|
| Do nothing | 0/12 |
| Apply `diagnose`'s one-line suggestions | 2/12 |
| **Agent, gpt-oss 20B** (3 seeds, temperature 0.7) | **9, 9 and 10 of 12** (28/36) |
| Reference fixes | 12/12 |

The one-line suggestions mostly fail because enabling RLS without the right policies locks real users out. Writing those policies is the agent's job. A typical solved case took 4 steps, about 8k tokens and 30 seconds.

**Where it fails.** `shared_files` failed on all 3 seeds and `team_members` on 2. In both, the agent wrote a policy that queries its own table, which causes infinite recursion. At the time the sandbox didn't check for that; only the hidden access tests caught it. It does now: replaying the saved runs, the new check rejects all 8 recursive migrations (5 with docs, 3 without) and none of the ones that passed. The scores above are from before this change, and the agent has not been rerun yet. The other failures left a table writable or readable by `anon`. Raw runs, with every tool call, are in `evals/results/`.

**Docs search barely mattered.** With docs available, the agent searched only 4 times in 36 runs. The comparison without docs was cut short by a power outage (one complete seed: 8/12, against 9/12 with docs on the same seed), so I'm not claiming a difference.

Run it: `uv run python evals/agent.py agent --split test --seed 1`

## Develop

```sh
docker run -d -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55499:5432 pgvector/pgvector:pg17
uv run pytest
```

Supabase's own [splinter](https://github.com/supabase/splinter) linter covers similar checks as plain SQL.
