from pg_doctor import docs
from pg_doctor.chunking import mdx, sgml, split_body
from pg_doctor.docs import fuse


def test_mdx_sections_keep_their_anchor():
    text = "---\ntitle: 'RLS'\n---\nIntro\n\n"
    text += "## Use `auth.uid()`\n\nBody\n\n```sql\n## not a heading\n```\n### Deep\n\nMore"
    got = [(c.url.split("guides/")[1], c.title) for c in mdx(text, "guides/rls")]
    assert got == [("rls", "RLS"), ("rls#use-authuid", "RLS > Use auth.uid()"),
                   ("rls#deep", "RLS > Use auth.uid() > Deep")]


def test_sgml_pages_and_anchors():
    text = """<chapter id="ddl"><title>Data Definition</title><para>Intro</para>
    <sect1 id="ddl-rowsecurity"><title>Row <literal>Security</literal></title><para>a &lt; b</para>
    <sect2 id="ddl-x"><title>Sub</title><para>Deep</para></sect2></sect1></chapter>"""
    got = [(c.url.split("/17/")[1], c.title, c.body.strip()) for c in sgml(text)]
    assert got == [
        ("ddl.html", "Data Definition", "Intro"),
        ("ddl-rowsecurity.html", "Data Definition > Row Security", "a < b"),
        ("ddl-rowsecurity.html#DDL-X", "Data Definition > Row Security > Sub", "Deep"),
    ]


def test_split_loses_nothing():
    text = "\n\n".join(["word " * 100, "x" * 4000, "end"])
    parts = split_body(text, 1000)
    assert all(len(p) <= 1000 for p in parts)
    assert "".join("".join(parts).split()) == "".join(text.split())


def test_fusion_prefers_agreement():
    assert fuse([[1, 2, 3], [2, 4, 1]])[:2] == [2, 1]


def test_build_and_search(admin_url, tmp_path, monkeypatch):
    """End to end on a tiny corpus with a fake embedder, so CI needs no model."""
    guides = tmp_path / "apps/docs/content/guides"
    guides.mkdir(parents=True)
    (guides / "a.mdx").write_text("---\ntitle: Vacuum\n---\nReclaim dead rows.\n\n" + "Dead rows again. " * 150)
    (guides / "b.mdx").write_text("---\ntitle: Policies\n---\nWho may read a row.")
    monkeypatch.setattr(docs, "embed", lambda texts, kind: [
        str([1.0 if ("dead" in t.lower()) == (i == 0) else 0.0 for i in range(768)]) for t in texts])
    assert docs.build(None, tmp_path, admin_url) >= 3
    for mode in ("keyword", "vector", "hybrid"):
        got = docs.search("how do dead rows get removed?", mode=mode, url=admin_url)
        assert got[0]["url"].endswith("guides/a")
        assert len({g["url"] for g in got}) == len(got)
    assert docs.search("???", mode="keyword", url=admin_url) == []
