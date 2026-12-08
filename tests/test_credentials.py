"""N2: the credentials section keeps every credential, source and attack source."""
import base64
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import credentials  # noqa: E402


def cred(i, src=()):
    return {"kind": "password", "site": "s.example", "path": f"/p{i}", "param": "pw", "user": "", "secret": f"secret-{i:05d}",
            "requests": 1, "groups": 1, "status": ["200"], "src": sorted(src), "first": "2026-11-26 00:00:00",
            "last": "2026-11-26 00:00:00", "same_secret": 0, "evidence": ["/p?pw=", {"h": credentials._b64(f"secret-{i:05d}")}]}


class CredentialsNoCapsTest(unittest.TestCase):
    def test_report_keeps_every_credential_and_source(self):
        many_src = [f"10.0.{i // 250}.{i % 250}" for i in range(60)]
        creds = [cred(0, many_src)] + [cred(i) for i in range(1, 5001)]
        attack = many_src[:25]
        section, _, _ = credentials.report_section(creds, attack)
        blob = re.search(r'id="cred-data">([^<]*)</script>', section).group(1)
        data = json.loads(base64.b64decode(blob))
        self.assertEqual(len(data["items"]), 5001)
        self.assertEqual(len(data["items"][0]["src"]), 60)
        self.assertNotIn("first are listed", section)
        self.assertEqual(len(credentials.summary(creds, attack)[0]["attack_sources"]), 25)


if __name__ == "__main__":
    unittest.main()
