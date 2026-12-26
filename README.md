# pg-doctor

An MCP server that lets an AI assistant find security and performance problems in a Postgres or Supabase database, without being able to change it.

## Tools

| Tool | What it does |
|---|---|
| `diagnose` | Runs 8 catalog checks and suggests SQL fixes |
| `describe_table`, `list_tables` | Schema, indexes, constraints and RLS policies |
| `run_query` | One `SELECT`, capped at 200 rows and 10 seconds |
| `explain_query` | Estimated plan, without executing the statement |
| `slow_queries` | Top statements from `pg_stat_statements` |
| `search_docs` | Finds the Postgres 17 or Supabase docs section that answers a question, with its URL |

`diagnose` looks for tables exposed without RLS, write policies open to everyone, views that bypass RLS, `SECURITY DEFINER` functions without a fixed `search_path`, auth calls evaluated per row, unindexed foreign keys, missing primary keys and duplicate indexes.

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

## Develop

```sh
docker run -d -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55499:5432 pgvector/pgvector:pg17
uv run pytest
```

Supabase's own [splinter](https://github.com/supabase/splinter) linter covers similar checks as plain SQL.
