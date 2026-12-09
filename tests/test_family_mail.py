"""Stage 10.2 (V10): mail transport logs. A mail server's message tracking rows (the documented 30-column CSV:
date-time, client-ip, ... log-id, schema-version), the tail of a row a line break split, and the same fields as keys.
Every fixture is invented (documentation addresses, example domains)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_families import FIX, events, parsed, profile  # noqa: E402
from voyager import families  # noqa: E402
from voyager.sources.shape import detect_format, fields  # noqa: E402


def mail():
    fam = families.get("mail")
    assert fam is not None, "no mail family"
    return fam


def read(name, i):
    raw = events(name)[i]["_raw"]
    fmt = detect_format(raw)
    return mail().parse(raw, fmt, fields(raw, fmt))


class MessageTrackingTest(unittest.TestCase):
    def test_full_row_read_by_column(self):
        f, src, _ = read("mail_msgtrk.log", 0)
        self.assertEqual(f["time"], "2026-12-09T10:00:01.123Z")
        self.assertEqual((f["client_ip"], f["server_ip"], f["event"], f["source"]),
                         ("192.0.2.10", "198.51.100.20", "RECEIVE", "SMTP"))
        self.assertEqual((f["sender"], f["recipient"], f["message_id"]),
                         ("asmith@example.org", "jdoe@corp.example", "<msg1@example.org>"))
        self.assertEqual((f["bytes"], f["direction"], f["original_client_ip"]), ("2048", "Incoming", "203.0.113.5"))
        self.assertEqual(f["subject"], "Quarterly report")
        self.assertEqual(src["sender"], "text: message tracking")
        self.assertTrue(mail().recognised(f))

    def test_quoted_commas_and_recipient_lists(self):
        f, _, _ = read("mail_msgtrk.log", 2)
        self.assertEqual(f["subject"], 'Re: invoices, March, "final"')
        self.assertEqual(f["recipient"], "bsmith@example.com;cjones@example.com")
        self.assertEqual(f["event"], "SEND")
        facts = mail().facts(f)
        self.assertIn(("email", "svc_web@corp.example", "sent-mail-to", "email", "cjones@example.com"), facts)
        self.assertIn(("ip", "192.0.2.11", "sent-mail-as", "email", "svc_web@corp.example"), facts)

    def test_every_row_recognised_with_its_event(self):
        for i, ev in enumerate(("RECEIVE", "DELIVER", "SEND", "FAIL")):
            f, _, _ = read("mail_msgtrk.log", i)
            self.assertTrue(mail().recognised(f), i)
            self.assertEqual(mail().event_type(f), ev)

    def test_split_row_head_and_tail_both_read(self):
        head, _, _ = read("mail_fragment.log", 0)
        self.assertEqual((head["event"], head["recipient"]), ("RECEIVE", "jdoe@corp.example"))
        self.assertNotIn("sender", head)                       # the head ends inside the subject
        self.assertTrue(mail().recognised(head))
        tail, src, _ = read("mail_fragment.log", 1)
        self.assertEqual((tail["sender"], tail["original_client_ip"], tail["log_id"]),
                         ("asmith@example.org", "203.0.113.5", "6f708192-aaaa-4bbb-8ccc-ddddeeeeffff"))
        self.assertNotIn("event", tail)
        self.assertEqual(src["sender"], "text: message tracking tail")
        self.assertTrue(mail().recognised(tail))

    def test_tail_behind_a_header_like_start(self):
        for i in (2, 3):
            f, _, _ = read("mail_fragment.log", i)
            self.assertTrue(mail().recognised(f), i)
        f, _, _ = read("mail_fragment.log", 2)
        self.assertEqual(f["original_client_ip"], "203.0.113.6")
        self.assertNotIn("host", f)
        f, _, _ = read("mail_fragment.log", 3)
        self.assertEqual(f["sender"], "svc_web@corp.example")

    def test_same_fields_as_keys(self):
        for i, (ev, sender) in enumerate((("RECEIVE", "asmith@example.org"), ("SEND", "svc_web@corp.example"))):
            f, _, _ = read("mail_kv.log", i)
            self.assertEqual((f["event"], f["sender"]), (ev, sender))
            self.assertTrue(mail().recognised(f))


class GenericKeysTest(unittest.TestCase):
    def test_generic_key_names_are_not_mail_fields(self):
        raw = "time=2026-12-09T10:00:00Z source=agent event=start bytes=10 reference=abc subject=x client_ip=192.0.2.1"
        f, _, _ = mail().parse(raw, detect_format(raw), fields(raw, detect_format(raw)))
        self.assertEqual(f, {})

    def test_line_with_few_commas_not_parsed_as_a_row(self):
        raw = "2026-12-09T10:00:00Z,RECEIVE"
        self.assertEqual(list(mail().text_fields(raw, detect_format(raw))), [])


class ChoiceTest(unittest.TestCase):
    def test_mail_fixtures_chosen_as_mail(self):
        for name in ("mail_msgtrk.log", "mail_fragment.log", "mail_kv.log"):
            d, _ = profile(name)
            self.assertEqual(d["family"]["name"], "mail", name)

    def test_other_fixtures_not_mail(self):
        for p in sorted(FIX.glob("*.log")):
            if p.name.startswith("mail_"):
                continue
            for i in range(len(events(p.name))):
                with self.subTest(fixture=p.name, event=i):
                    raw = events(p.name)[i]["_raw"]
                    fmt = detect_format(raw)
                    f, _, _ = mail().parse(raw, fmt, fields(raw, fmt))
                    self.assertFalse(mail().recognised(f))

    def test_existing_fixtures_keep_their_family(self):
        expect = {"http_kv.log": "http", "win_kv.log": "windows", "firewall.log": "network", "unrelated.log": None}
        for name, fam in expect.items():
            self.assertEqual(profile(name)[0]["family"]["name"], fam, name)
        self.assertEqual(parsed("mail_msgtrk.log")[0], "mail")


if __name__ == "__main__":
    unittest.main()
