"""The sanitizer's IOC patterns run in linear time on long tokens, and write what the reference release wrote."""
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('linear_analyzer', ROOT / 'payload_analyzer.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
sys.path.insert(0, str(ROOT / 'tests' / 'fixtures'))
import make_sanitize_corpus  # noqa: E402

SIZE = 200_000
# long tokens with no match at their end: a pattern tried at every offset rescans the rest each time
SHAPES = {
    'dots': "'a.' * (SIZE // 2)",
    'at': "'a' * SIZE + '@'",
    'plus_scheme': "'a+' * (SIZE // 2) + ':/'",
    'word_scheme': "'ab' * (SIZE // 2) + ':'",
    'digits_letters': "'1a' * (SIZE // 2)",
    # matches ending inside one long token, which ends in '@' with no domain: each resume must not rescan it
    'resume_mail': "'1.1.1.1-' * (SIZE // 8) + 'a@'",
    'resume_scheme': "'1.1.1.1-' * (SIZE // 8) + '1:/'",
}
# an IOC that touches the previous one keeps nothing in clear (1.9.9 left these local parts and the URL behind)
TOUCHING = {'fe80::1-john.doe@example.com': 'john.doe', '\\srv+abc@x.example.com': 'abc',
            '2001:db8::5_bob@corp.example.com': 'bob', '::1.alice@mail.example.org': 'alice',
            'fe80::1-http://admin@files.example.org/x': 'files.example'}
PROBE = '''
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("probe_analyzer", sys.argv[1])
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
SIZE = {size}
text = {expr}
t = time.perf_counter(); a._sanitizer().clean(text); print(time.perf_counter() - t)
'''


class IocLinearTests(unittest.TestCase):
    def test_ioc_patterns_are_linear(self):
        for name, expr in SHAPES.items():
            with self.subTest(name):
                try:
                    p = subprocess.run([sys.executable, '-I', '-c', PROBE.format(size=SIZE, expr=expr),
                                        str(ROOT / 'payload_analyzer.py')], capture_output=True, text=True, timeout=20)
                except subprocess.TimeoutExpired:
                    self.fail(f'{name}: {SIZE:,} characters took over 20 s')
                self.assertEqual(p.returncode, 0, p.stderr[-500:])
                self.assertLess(float(p.stdout.strip()), 2.0, name)

    def test_touching_iocs_leave_nothing_in_clear(self):
        for text, secret in TOUCHING.items():
            with self.subTest(text):
                self.assertNotIn(secret, a._sanitizer().clean(text))

    def test_sanitize_output_unchanged(self):
        with gzip.open(ROOT / 'tests' / 'fixtures' / 'sanitize_corpus.json.gz', 'rt', encoding='utf-8') as f:
            ref = json.load(f)
        self.assertEqual(ref['inputs'], make_sanitize_corpus.corpus())
        got = make_sanitize_corpus.run(a)
        for kind in ('single', 'shared'):
            diff = [(t, r, g) for t, r, g in zip(ref['inputs'], ref[kind], got[kind]) if r != g]
            self.assertEqual(diff[:5], [], f'{kind}: {len(diff)} inputs written differently from {ref["analyzer_version"]}')


if __name__ == '__main__':
    unittest.main()
