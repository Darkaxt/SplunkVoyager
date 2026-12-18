"""The investigation page is dark. The "Discard and search again" and "Extend searches backwards" panels use the
page's themed panel, not the old white card that left their near-white title and explanation unreadable, and every
colour pair they show keeps readable contrast (WCAG AA, 4.5:1). Static check of the shipped JS and CSS."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "app" / "static" / "js" / "workbench_inv.js").read_text(encoding="utf-8")
CSS = (ROOT / "app" / "static" / "css" / "workbench.css").read_text(encoding="utf-8")


def var(name):
    return re.search(r"--" + name + r":\s*(#[0-9a-fA-F]{6})", CSS).group(1)


def lum(hexc):
    def ch(c):
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hexc[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast(a, b):
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class DarkPanelsTest(unittest.TestCase):
    def test_both_confirmation_panels_use_the_themed_panel(self):
        for box in ("em-rc-box", "em-ext-box"):
            m = re.search(r"box\.id = '" + box + r"'; box\.className = '([^']+)'", JS)
            self.assertIsNotNone(m, box)
            self.assertEqual(m.group(1), "panel", box)

    def test_their_title_is_styled_by_the_page_itself(self):
        # acct-sec-title lives in workspace.css, which the investigation page does not load
        self.assertNotIn("head.className = 'acct-sec-title'", JS)

    def test_text_on_the_panel_is_readable(self):
        self.assertRegex(CSS, r"\.wb \.panel \{ background:var\(--panel\)")
        for fg in ("text", "muted"):
            self.assertGreaterEqual(contrast(var(fg), var("panel")), 4.5, fg)


if __name__ == "__main__":
    unittest.main()
