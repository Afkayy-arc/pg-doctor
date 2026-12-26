"""Documentation search: keyword, vector and hybrid, over a Postgres index with pgvector."""

import argparse
import os
from pathlib import Path
from typing import Any, Literal

import httpx
import psycopg
from psycopg.rows import dict_row

from .chunking import load

Mode = Literal["keyword", "vector", "hybrid"]
EMBED_MODEL = "nomic-embed-text"
SCHEMA = """
CREATE EXTENSION IF NOT EXISTS vector;
DROP TABLE IF EXISTS doc_chunks;
CREATE TABLE doc_chunks (
  id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source text NOT NULL, url text NOT NULL, title text NOT NULL, body text NOT NULL,
  embedding vector(768) NOT NULL,
  tsv tsvector GENERATED ALWAYS AS (setweight(to_tsvector('english', title), 'A')
                                    || to_tsvector('english', body)) STORED);
"""
KEYWORD = """
SELECT id, ts_rank_cd(tsv, q, 1) AS score FROM doc_chunks,
  -- OR the terms: natural questions rarely have every word in one section
  (SELECT nullif(replace(plainto_tsquery('english', %(q)s)::text, '&', '|'), '')::tsquery AS q) t
WHERE tsv @@ q ORDER BY score DESC, id LIMIT %(n)s"""
VECTOR = """
SELECT id, 1 - (embedding <=> %(v)s::vector) AS score FROM doc_chunks
ORDER BY embedding <=> %(v)s::vector LIMIT %(n)s"""


def docs_url() -> str:
    url = os.environ.get("DOCS_DATABASE_URL")
    if not url:
        raise RuntimeError("Set DOCS_DATABASE_URL to a Postgres database with pgvector for the docs index.")
    return url


def embed(texts: list[str], kind: Literal["document", "query"]) -> list[str]:
    base = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
    r = httpx.post(f"{base}/api/embed", timeout=120, json={
        "model": EMBED_MODEL, "input": [f"search_{kind}: {t}" for t in texts], "truncate": True})
    r.raise_for_status()
    return [str(e) for e in r.json()["embeddings"]]


def fuse(rankings: list[list[int]], k: int = 60) -> list[int]:
    """Reciprocal rank fusion: needs only positions, so the two score scales never have to match."""
    scores: dict[int, float] = {}
    for ranking in rankings:
        for pos, item in enumerate(ranking):
            scores[item] = scores.get(item, 0) + 1 / (k + pos + 1)
    return sorted(scores, key=lambda i: (-scores[i], i))


def search(question: str, limit: int = 5, mode: Mode = "hybrid", url: str | None = None) -> list[dict[str, Any]]:
    """Best sections, one result per URL."""
    pool = 50
    with psycopg.connect(url or docs_url(), row_factory=dict_row) as conn:
        rankings = []
        if mode != "vector":
            rankings.append([r["id"] for r in conn.execute(KEYWORD, {"q": question, "n": pool})])
        if mode != "keyword":
            vec = embed([question], "query")[0]
            rankings.append([r["id"] for r in conn.execute(VECTOR, {"v": vec, "n": pool})])
        ids = fuse(rankings)
        rows = {r["id"]: r for r in conn.execute(
            "SELECT id, source, url, title, body FROM doc_chunks WHERE id = ANY(%s)", (ids,))}
    out: dict[str, dict] = {}
    for i in ids:
        row = rows[i]
        out.setdefault(row["url"], {k: row[k] for k in ("title", "url", "source", "body")})
    return list(out.values())[:limit]


def build(postgres_dir: Path | None, supabase_dir: Path | None, url: str | None = None) -> int:
    chunks = list(load(postgres_dir, supabase_dir))
    with psycopg.connect(url or docs_url()) as conn:
        conn.execute(SCHEMA)
        for i in range(0, len(chunks), 64):
            batch = chunks[i : i + 64]
            vectors = embed([f"{c.title}\n{c.body}" for c in batch], "document")
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO doc_chunks (source, url, title, body, embedding) VALUES (%s, %s, %s, %s, %s)",
                    [(c.source, c.url, c.title, c.body, v) for c, v in zip(batch, vectors, strict=True)])
            print(f"\r{i + len(batch)}/{len(chunks)}", end="", flush=True)
        conn.execute("CREATE INDEX ON doc_chunks USING gin (tsv)")
        conn.execute("CREATE INDEX ON doc_chunks USING hnsw (embedding vector_cosine_ops)")
    print()
    return len(chunks)


def main() -> None:
    p = argparse.ArgumentParser(description="Build the documentation index.")
    p.add_argument("--postgres", type=Path, help="checkout of postgres/postgres")
    p.add_argument("--supabase", type=Path, help="checkout of supabase/supabase")
    a = p.parse_args()
    if not (a.postgres or a.supabase):
        p.error("give --postgres and/or --supabase")
    print(build(a.postgres, a.supabase), "chunks indexed")


if __name__ == "__main__":
    main()
