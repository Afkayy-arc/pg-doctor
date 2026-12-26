"""Catalog checks. Each query returns: object, detail, fix (SQL, or NULL when a human must decide)."""

from typing import Any

from .db import readonly

SYSTEM = "('pg_catalog','information_schema','pg_toast','auth','storage','realtime','vault','extensions','cron')"

# id -> (severity, title, sql). %(schemas)s = schemas reachable through the API.
CHECKS: dict[str, tuple[str, str, str]] = {
    "rls_disabled": ("critical", "Table exposed without row level security", """
        SELECT format('%%I.%%I', n.nspname, c.relname) AS object,
               CASE WHEN EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
                    THEN 'Policies exist but RLS is off, so they are ignored.'
                    ELSE 'Any API role with table grants can access every row.' END AS detail,
               format('ALTER TABLE %%I.%%I ENABLE ROW LEVEL SECURITY;', n.nspname, c.relname) AS fix
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r','p') AND NOT c.relrowsecurity AND n.nspname = ANY(%(schemas)s)"""),
    "policy_always_true": ("critical", "Write policy that allows everyone", """
        SELECT format('%%I.%%I', schemaname, tablename) AS object,
               format('Policy %%I allows %%s for %%s with no row condition.',
                      policyname, cmd, array_to_string(roles, ', ')) AS detail,
               NULL AS fix
        FROM pg_policies
        WHERE schemaname = ANY(%(schemas)s) AND permissive = 'PERMISSIVE' AND cmd <> 'SELECT'
          AND roles && ARRAY['public','anon','authenticated']::name[]
          AND CASE WHEN cmd = 'DELETE' THEN qual = 'true'
                   ELSE coalesce(with_check, qual) = 'true' END"""),
    "definer_view": ("critical", "View bypasses row level security", """
        SELECT format('%%I.%%I', n.nspname, c.relname) AS object,
               'The view runs with its owner''s rights, so RLS on its tables may not apply.' AS detail,
               format('ALTER VIEW %%I.%%I SET (security_invoker = true);', n.nspname, c.relname) AS fix
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind = 'v' AND n.nspname = ANY(%(schemas)s)
          AND NOT coalesce((SELECT option_value::boolean FROM pg_options_to_table(c.reloptions)
                            WHERE option_name = 'security_invoker'), false)
          AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.objid = c.oid AND e.deptype = 'e')"""),
    "definer_search_path": ("warning", "SECURITY DEFINER function without a fixed search_path", f"""
        SELECT p.oid::regprocedure::text AS object,
               'A caller can change search_path and make it run their own objects.' AS detail,
               format('ALTER FUNCTION %%I.%%I(%%s) SET search_path = %%I, pg_temp;', n.nspname, p.proname,
                      pg_get_function_identity_arguments(p.oid), n.nspname) AS fix
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.prosecdef AND p.prokind = 'f' AND n.nspname NOT IN {SYSTEM}
          AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) x WHERE x LIKE 'search_path=%%')
          AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.objid = p.oid AND e.deptype = 'e')"""),
    "policy_auth_per_row": ("warning", "Policy calls auth function once per row", """
        SELECT format('%%I.%%I', schemaname, tablename) AS object,
               format('Policy %%I: wrap the auth call as (select auth.uid()) so it runs once.', policyname) AS detail,
               NULL AS fix
        FROM pg_policies
        WHERE schemaname = ANY(%(schemas)s)
          AND regexp_replace(concat_ws(' ', qual, with_check),
                             'SELECT auth\\.(uid|jwt|role)\\(\\)', '', 'gi') ~* 'auth\\.(uid|jwt|role)\\(\\)'"""),
    "unindexed_fk": ("warning", "Foreign key without an index", f"""
        SELECT format('%%I.%%I', n.nspname, c.relname) AS object,
               format('%%I (%%s): joins and parent deletes scan the whole table.', k.conname, cols.list) AS detail,
               format('CREATE INDEX ON %%I.%%I (%%s);', n.nspname, c.relname, cols.list) AS fix
        FROM pg_constraint k
        JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL (
            SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY u.ord) AS list
            FROM unnest(k.conkey) WITH ORDINALITY u(num, ord)
            JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.num) cols
        WHERE k.contype = 'f' AND n.nspname NOT IN {SYSTEM}
          AND NOT EXISTS (
            SELECT 1 FROM pg_index i WHERE i.indrelid = k.conrelid AND i.indisvalid AND i.indpred IS NULL
              AND (string_to_array(i.indkey::text, ' ')::int2[])[1:cardinality(k.conkey)] @> k.conkey)"""),
    "no_primary_key": ("warning", "Table without a primary key", f"""
        SELECT format('%%I.%%I', n.nspname, c.relname) AS object,
               'Rows cannot be identified reliably and logical replication of updates fails.' AS detail, NULL AS fix
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND n.nspname NOT IN {SYSTEM}
          AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'p')"""),
    "duplicate_index": ("info", "Duplicate index", f"""
        SELECT format('%%I.%%I', n.nspname, c.relname) AS object,
               format('%%s is identical to %%s.', b.indexrelid::regclass, a.indexrelid::regclass) AS detail,
               format('DROP INDEX %%s;', b.indexrelid::regclass) AS fix
        FROM pg_index a JOIN pg_index b ON a.indrelid = b.indrelid AND a.indexrelid <> b.indexrelid
         AND a.indkey::text = b.indkey::text AND a.indclass::text = b.indclass::text
         AND a.indoption::text = b.indoption::text AND a.indcollation::text = b.indcollation::text
         AND coalesce(pg_get_expr(a.indexprs, a.indrelid), '') = coalesce(pg_get_expr(b.indexprs, b.indrelid), '')
         AND coalesce(pg_get_expr(a.indpred, a.indrelid), '') = coalesce(pg_get_expr(b.indpred, b.indrelid), '')
        JOIN pg_class ca ON ca.oid = a.indexrelid JOIN pg_class cb ON cb.oid = b.indexrelid AND ca.relam = cb.relam
        JOIN pg_class c ON c.oid = a.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN {SYSTEM} AND NOT b.indisunique AND a.indisvalid
          AND (a.indisunique OR a.indexrelid < b.indexrelid)"""),
}
ORDER = {"critical": 0, "warning": 1, "info": 2}


def run_checks(only: list[str] | None = None, schemas: list[str] | None = None,
               url: str | None = None) -> list[dict[str, Any]]:
    if unknown := set(only or []) - set(CHECKS):
        raise ValueError(f"Unknown checks: {sorted(unknown)}. Available: {list(CHECKS)}")
    found = []
    with readonly(url) as conn:
        for cid in only or CHECKS:
            severity, title, sql = CHECKS[cid]
            for row in conn.execute(sql, {"schemas": schemas or ["public"]}).fetchall():
                found.append({"check": cid, "severity": severity, "title": title, **row})
    return sorted(found, key=lambda f: (ORDER[f["severity"]], f["check"], f["object"], f["detail"]))
