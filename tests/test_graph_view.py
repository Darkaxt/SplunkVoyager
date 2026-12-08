"""G5 review fix (I3): neighbours that link to the same few hubs fold into one cluster, not only degree-1 leaves."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.graph import store, view  # noqa: E402
from voyager.graph.store import Fact  # noqa: E402

A, B = ("ip", "198.51.100.23"), ("account", "jdoe")


def fact(src, dst, count=1):
    return Fact(src=src, dst=dst, rel="seen-with", count=count, first=100.0, last=200.0, index="main",
                sourcetype="fw", parser="generic", parser_version="1", excerpt="raw")


class ViewClusterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.st = store.open_store(Path(self.tmp.name) / "g.db")
        self.addCleanup(self.st.close)

    def test_shared_neighbours_cluster(self):
        """Two seeds (a machine's group, or step 2 of a two-hop): 120 IPs seen with both of them form one cluster
        linked to both hubs; 60 IPs seen only with A form A's own cluster; a few IPs stay nodes."""
        both = [("ip", f"10.0.0.{i}") for i in range(120)]
        only_a = [("ip", f"10.1.0.{i}") for i in range(60)]
        facts = [fact(A, x, i + 1) for i, x in enumerate(both)] + [fact(B, x) for x in both]
        lone = ("ip", "192.0.2.1")                                    # also links elsewhere: stays a node
        facts += [fact(A, x) for x in only_a] + [fact(A, lone), fact(lone, ("domain", "c2.example")), fact(A, B)]
        self.st.ingest_window("r1", {"n": 1, "earliest": 0, "latest": 1000}, "h", facts, {})
        g = view.feed(self.st, 0)
        cl = {tuple(map(tuple, c["hubs"])): c for c in g["clusters"]}
        self.assertEqual(set(cl), {(A,), tuple(sorted([A, B]))})
        self.assertEqual(cl[tuple(sorted([A, B]))]["size"], 120)
        self.assertEqual(cl[(A,)]["size"], 60)
        for c in g["clusters"]:
            self.assertEqual(c["kind"], "ip")
            self.assertIn(c["of"], c["hubs"])
        hidden = {x[1] for x in both + only_a}
        self.assertFalse([r for r in g["relations"] if r["dst"][1] in hidden or r["src"][1] in hidden])
        self.assertFalse([e for e in g["entities"] if e["key"] in hidden])
        keys = {e["key"] for e in g["entities"]}
        self.assertTrue({A[1], B[1], "192.0.2.1"} <= keys)
        # paging covers every member, each with its relation to every hub
        cid, seen = cl[tuple(sorted([A, B]))]["cluster"], []
        for off in range(0, 150, 50):
            page = view.cluster_members(self.st, cid, off, 50)
            self.assertEqual(page["size"], 120)
            for m in page["members"]:
                self.assertEqual(sorted(tuple(r["hub"]) for r in m["rels"]), sorted([A, B]))
            seen += [m["key"] for m in page["members"]]
        self.assertEqual(sorted(seen), sorted(x[1] for x in both))
        self.assertEqual(seen[0], "10.0.0.119")                      # most events first
        self.assertIsNone(view.cluster_members(self.st, "ip-999", 0, 50))
        self.assertIsNone(view.cluster_members(self.st, "nonsense", 0, 50))

    def test_incremental_feed_reports_whole_group(self):
        """A later window adds 10 more shared IPs: the feed since then still reports the cluster at its full size."""
        both = [("ip", f"10.0.0.{i}") for i in range(60)]
        self.st.ingest_window("r1", {"n": 1, "earliest": 0, "latest": 10}, "h",
                              [fact(A, x) for x in both] + [fact(B, x) for x in both], {})
        v = self.st.version()
        more = [("ip", f"10.2.0.{i}") for i in range(10)]
        self.st.ingest_window("r1", {"n": 2, "earliest": 10, "latest": 20}, "h",
                              [fact(A, x) for x in more] + [fact(B, x) for x in more], {})
        g = view.feed(self.st, v)
        self.assertEqual([(c["size"], sorted(map(tuple, c["hubs"]))) for c in g["clusters"]], [(70, sorted([A, B]))])
        self.assertEqual(g["relations"], [])


if __name__ == "__main__":
    unittest.main()
