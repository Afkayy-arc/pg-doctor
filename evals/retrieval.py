"""Compare search modes. Hit@k: a gold section is in the top k. MRR: 1/rank of the first gold section (top 10)."""

import json
import sys
import time
from pathlib import Path

import psycopg

from pg_doctor.docs import docs_url, search

rows = [json.loads(line) for line in Path(__file__).with_name("retrieval.jsonl").read_text().splitlines()]
with psycopg.connect(docs_url()) as c:
    known = {r[0] for r in c.execute("SELECT DISTINCT url FROM doc_chunks")}
if missing := {g for r in rows for g in r["gold"]} - known:
    sys.exit("Gold URLs not in the index:\n" + "\n".join(sorted(missing)))

split = sys.argv[1] if len(sys.argv) > 1 else "test"
rows = [r for r in rows if r["split"] == split]
print(f"{split} split, {len(rows)} questions\n\n| mode | hit@1 | hit@5 | MRR@10 | ms/query |\n|---|---|---|---|---|")
missed = {}
for mode in sys.argv[2:] or ("keyword", "vector", "hybrid", "rerank"):
    ranks, start = [], time.perf_counter()
    for r in rows:
        urls = [x["url"] for x in search(r["question"], 10, mode)]
        ranks.append(next((i for i, u in enumerate(urls, 1) if u in r["gold"]), None))
    ms = (time.perf_counter() - start) * 1000 / len(rows)
    hit = [sum(1 for x in ranks if x and x <= k) for k in (1, 5)]
    mrr = sum(1 / x for x in ranks if x) / len(rows)
    print(f"| {mode} | {hit[0]}/{len(rows)} | {hit[1]}/{len(rows)} | {mrr:.2f} | {ms:.0f} |")
    missed[mode] = [r["question"] for r, x in zip(rows, ranks, strict=True) if not x or x > 5]
if split == "dev":
    print(json.dumps(missed, indent=1))
