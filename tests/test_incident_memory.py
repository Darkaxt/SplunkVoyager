"""Tests for incident report streaming/memory fixes: byte-for-byte output equality and bounded allocation."""
import sqlite3
from pathlib import Path

from voyager.analyzers.incident import doc, pages
from voyager.analyzers.incident.workspace import store


def test_streaming_doc_and_outside_match_monolithic(tmp_path):
    blocks = [
        ("h", 1, "Synthetic Case", None),
        ("p", [("b", "Summary"), ": value SECRET123 in prose"]),
        ("h", 2, "Credentials found", None),
        ("table", ["Ref", "Value"], [["K1", [("code", "SECRET123")]]], None),
        ("h", 2, "Events", None),
        ("raw_iter", ["<section>", "<pre>line1 SECRET123</pre>", "<pre>line2 SECRET123</pre>", "</section>"], None),
    ]
    mask = lambda s: s.replace("SECRET123", "K1")

    # HTML streaming matches monolithic
    html_mono = pages._outside(pages.page_of("T", doc.to_html(blocks)), "<h2>Credentials found</h2>", "<h2", mask)
    html_stream = "".join(
        pages._outside_iter(
            pages.iter_page_of("T", doc.iter_html(blocks)),
            "<h2>Credentials found</h2>", "<h2", mask, buf_limit=32,
        )
    )
    assert html_stream == html_mono
    # Clear value preserved in Credentials found, masked outside
    assert "<code>SECRET123</code>" in html_stream
    assert "value K1 in prose" in html_stream
    assert "line1 K1" in html_stream

    # Markdown streaming matches monolithic
    md_mono = pages._outside(doc.to_markdown(blocks), "\n## Credentials found", "\n## ", mask)
    md_stream = "".join(
        pages._outside_iter(doc.iter_markdown(blocks), "\n## Credentials found", "\n## ", mask, buf_limit=32)
    )
    assert md_stream == md_mono

    # iter_html_body_from_file matches body_of byte-for-byte
    p = tmp_path / "incident_report.html"
    p.write_text(html_stream, encoding="utf-8", newline="\n")
    body_stream = "".join(pages.iter_html_body_from_file(p, chunk_size=19))
    assert body_stream == pages.body_of(html_stream)

    # StreamText round-trips through workspace.store._put_value/_value identically to str
    db = tmp_path / "m.db"
    con = sqlite3.connect(db)
    try:
        con.executescript(store.SCHEMA)
        with con:
            store._put_value(con, "report_html", store.StreamText(lambda: pages.iter_html_body_from_file(p, chunk_size=19)))
        assert store._value(con, "report_html") == pages.body_of(html_stream)
    finally:
        con.close()


def test_mask_data_in_place_matches_mask_data():
    import copy
    from voyager import cred_seeds
    src = {
        "a": "SECRET123 here",
        "SECRET123_key": ["x", {"inner": ("SECRET123", 42, None)}],
        "episodes": [{"events": [[1, "h", "raw SECRET123", "sum", {"k": "SECRET123"}]]}],
    }
    mask = lambda s: s.replace("SECRET123", "K1")
    expected = cred_seeds.mask_data(copy.deepcopy(src), mask)
    ep_list = src["episodes"]
    result = cred_seeds.mask_data_in_place(src, mask)
    assert result == expected
    assert result is src
    assert result["episodes"] is ep_list


def test_lazy_hit_and_step_events_do_not_hold_raw_in_dict(tmp_path):
    from voyager.analyzers.anomalies.detect import _LazyHit, _RawHitReader
    from voyager.analyzers.incident.model import StepEvents
    db = tmp_path / "mapper.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE anom_hit (id INTEGER PRIMARY KEY, raw TEXT)")
    con.executemany("INSERT INTO anom_hit (id, raw) VALUES (?, ?)", [(1, "GET /a?x=1"), (2, "GET /b?y=2")])
    con.commit()
    con.close()

    reader = _RawHitReader(db, batch_size=2)
    h1 = _LazyHit(reader, 1, t=100.0, host="web-01")
    h2 = _LazyHit(reader, 2, t=200.0, host="web-02")
    # 'raw' is not materialized in dict storage, yet resolves transparently
    assert not dict.__contains__(h1, "raw")
    assert "raw" in h1
    assert h1["raw"] == "GET /a?x=1"
    assert h2.get("raw") == "GET /b?y=2"
    assert not dict.__contains__(h1, "raw")

    ev = StepEvents([h1, h2], [(100.0, True, 0), (150.0, False, ("dc-01", "logon raw")), (200.0, True, 1)])
    assert len(ev) == 3
    assert bool(ev)
    assert list(ev) == [
        (100.0, "web-01", "GET /a?x=1"),
        (150.0, "dc-01", "logon raw"),
        (200.0, "web-02", "GET /b?y=2"),
    ]
    assert ev[-1] == (200.0, "web-02", "GET /b?y=2")
    assert ev[:2] == [(100.0, "web-01", "GET /a?x=1"), (150.0, "dc-01", "logon raw")]


