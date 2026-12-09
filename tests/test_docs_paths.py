"""A5: the design notes name only files and folders that exist (a rename that forgets the notes fails here)."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

DOCS = ["docs/DESIGN_NOTES.md", "docs/analyzers.md"]


def named_paths(text):
    """Code spans that look like a repository path: a slash or a file suffix, no placeholder, not under data/
    (the user's folder, absent in a checkout) and not a URL route."""
    for span in re.findall(r"`([^`\s]+)`", text):
        if "<" in span or span.startswith(("data/", "/", "#")) or "(" in span:
            continue
        if "/" in span or re.search(r"\.(py|md|json|toml|tmpl|html|txt)$", span):
            yield span.rstrip("/")


class DocsPathsTest(unittest.TestCase):
    def test_every_named_path_exists(self):
        for doc in DOCS:
            text = (ROOT / doc).read_text(encoding="utf-8")
            for p in named_paths(text):
                if "/" not in p and not (ROOT / p).exists():
                    continue           # a bare file name (job.json, stage.json) names a kind of file, not a path
                with self.subTest(doc=doc, path=p):
                    self.assertTrue((ROOT / p).exists(), f"{doc} names {p}, which does not exist")

    def test_the_notes_cover_the_architecture(self):
        text = (ROOT / "docs/DESIGN_NOTES.md").read_text(encoding="utf-8")
        for heading in ("## Processes", "## Data folders", "## Data flow", "## Plugin layer", "## Storage and versions",
                        "## Security boundaries"):
            self.assertIn(heading, text)
        self.assertNotIn("Dashboard Framework", text)       # the 2025 prototype's notes are gone


if __name__ == "__main__":
    unittest.main()
