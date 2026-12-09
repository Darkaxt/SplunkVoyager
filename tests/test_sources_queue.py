"""Release 8.1: the outbox is a queue, not a ledger. A posted or discarded entry leaves it; what a source has
already reported (its issue) is kept per source, outside the queue."""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.sources import store as store_mod  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        self.st = open_sources(self.data)
        self.addCleanup(lambda: self.st.close())

    def queue(self, name, shape="a"):
        ps = self.st.pseudonym("sourcetype", name)
        return ps, self.st.queue(ps, "sourcetype", f"body {shape}", "h-" + shape, "pending", "", {}, "saved")

    def test_posted_entry_leaves_the_queue(self):
        ps, eid = self.queue("a")
        self.assertTrue(self.st.mark_posted(eid, "body a", 7))
        self.assertEqual(self.st.outbox(), [])
        self.assertIsNone(self.st.entry(eid))
        self.assertEqual(self.st.issue_of(ps), 7)
        self.assertIsNone(self.queue("a")[1])                            # unchanged shape: nothing new
        _, eid2 = self.queue("a", "b")                                   # changed: a comment on issue 7
        self.assertEqual(self.st.entry(eid2)["action"], "comment")
        self.assertEqual(len(self.st.outbox()), 1)

    def test_discarded_entry_leaves_the_queue(self):
        ps, eid = self.queue("a")
        self.st.set_status(eid, "discarded")
        self.assertEqual(self.st.outbox(), [])
        self.assertIsNone(self.queue("a")[1])                            # discarded shape stays discarded
        _, eid2 = self.queue("a", "b")
        self.assertEqual(self.st.entry(eid2)["action"], "issue")         # never posted: still a new issue
        self.assertIsNone(self.st.issue_of(ps))

    def test_issue_made_by_a_halfway_post_is_kept(self):
        ps, eid = self.queue("a")
        self.st.set_issue(eid, 5)
        self.st.set_status(eid, "pending", "network", issue=5)
        self.assertEqual(self.st.issue_of(ps), 5)
        self.st.forget_issue(ps, 5)
        self.assertIsNone(self.st.issue_of(ps))

    def test_v1_database_migrated(self):
        self.st.close()
        path = self.data / "sources" / "sources.db"
        db = sqlite3.connect(str(path))
        db.execute("UPDATE meta SET value='1' WHERE key='schema_version'")
        db.execute("DROP TABLE IF EXISTS reports")
        rows = [("st-a", "issue", "posted", 3), ("st-a", "comment", "posted", 3), ("st-a", "comment", "pending", None),
                ("st-b", "issue", "discarded", None), ("st-c", "issue", "posted", 9), ("st-d", "issue", "blocked", None)]
        for ps, action, status, issue in rows:
            db.execute("INSERT INTO outbox (pseudonym, action, body, status, created, issue) VALUES (?,?,?,?,1,?)",
                       (ps, action, "b", status, issue))
        db.commit()
        db.close()
        self.st = open_sources(self.data)
        self.assertEqual(self.st.get_meta("schema_version"), str(store_mod.SCHEMA_VERSION))
        self.assertEqual(sorted((e["pseudonym"], e["status"]) for e in self.st.outbox()),
                         [("st-a", "pending"), ("st-d", "blocked")])
        self.assertEqual((self.st.issue_of("st-a"), self.st.issue_of("st-b"), self.st.issue_of("st-c")), (3, None, 9))


class PageTest(unittest.TestCase):
    def test_rows_numbered_by_position(self):
        page = (ROOT / "app" / "templates" / "sources.html").read_text(encoding="utf-8")
        self.assertIn("loop.index", page)
        self.assertNotIn("<td>{{ e.id }}</td>", page)


if __name__ == "__main__":
    unittest.main()
