"""Release 10.1: one keep-alive thread per Splunk session. The userscript posts the cookies every 30 s and each post
"ensures" the session's keep-alive; that must not add a thread per post (the app's CPU grew hour after hour)."""
import sys
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.services import session as ss  # noqa: E402


def keepalive_threads(key):
    """The live threads running the keep-alive of session `key` (domain_id)."""
    out = []
    for t in threading.enumerate():
        args = getattr(t, "_args", ())
        if t.is_alive() and getattr(t, "_target", None) is ss.session_beacon and "_".join(map(str, args)) == key:
            out.append(t)
    return out


class OneThreadPerSessionTest(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.pings = []
        fake_session = type("S", (), {"get_by_id": staticmethod(lambda i: {"id": i}),
                                      "update_status": staticmethod(lambda i, v: None)})
        fake_cookie = type("C", (), {"get_for_session": staticmethod(lambda i: {"splunkd_8000": "x"})})

        def ping(cookies, domain):
            self.pings.append(domain)
            self.release.wait(5)
            return "ok", "tester"
        patches = [unittest.mock.patch.object(ss, "keepalive_ping", ping),
                   unittest.mock.patch.object(ss, "Session", fake_session),
                   unittest.mock.patch.object(ss, "Cookie", fake_cookie),
                   unittest.mock.patch.object(ss, "BEACON_INTERVAL", 0.01)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.release.set)

    def wait_until(self, cond, timeout=5):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.01)
        return cond()

    def test_every_cookie_post_keeps_the_one_thread(self):
        for _ in range(5):                      # five cookie posts, 30 s apart in real life
            ss.start_beacon("example.test", 7)
        self.assertTrue(self.wait_until(lambda: self.pings))
        self.assertEqual(len(keepalive_threads("example.test_7")), 1)
        ss.stop_beacon("example.test", 7)
        self.release.set()
        self.assertTrue(self.wait_until(lambda: not keepalive_threads("example.test_7")))

    def test_a_start_after_a_stop_does_not_add_a_second(self):
        ss.start_beacon("example.test", 8)
        self.assertTrue(self.wait_until(lambda: self.pings))
        ss.stop_beacon("example.test", 8)          # the thread is still in its request
        ss.start_beacon("example.test", 8)          # a post right after: the same thread carries on
        self.assertEqual(len(keepalive_threads("example.test_8")), 1)
        ss.stop_beacon("example.test", 8)
        self.release.set()
        self.assertTrue(self.wait_until(lambda: not keepalive_threads("example.test_8")))


if __name__ == "__main__":
    unittest.main()
