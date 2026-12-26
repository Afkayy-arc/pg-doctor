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

## Develop

```sh
docker run -d -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55499:5432 pgvector/pgvector:pg17
uv run pytest
```

Supabase's own [splinter](https://github.com/supabase/splinter) linter covers similar checks as plain SQL.
