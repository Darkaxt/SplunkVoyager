"""Freeze what the sanitizer writes for a corpus of inputs (run with the release whose output is the reference):
every string of the assessor fixture plus generated IOCs (emails, URLs, IPs, host names, paths) next to prefixes
and suffixes, and pairs of IOCs touching. Pass the reference release's payload_analyzer.py as the argument. tests/test_ioc_linear.py checks that later releases write the same."""
import gzip
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

PREFIXES = ['', 'x', 'ab', '1', '12', '_', 'a.', '1.', '+', '-', '.', '\u00e9', '\u00e91', '(', "'", '%27', '=', ' ',
            'q=', 'a+b', '1a', '_x', '-1.', 'mailto:']
ITEMS = ['user@example.com', 'a.b+c@mail.example.org', 'x_y-z@sub.example.co.uk', 'http://host.example.com/p?q=10.0.0.1',
         'hxxps://evil.example.net:8080/x/y.php?a=b', 'ftp://u:p@192.0.2.4/f', 'svn+ssh://repo.example.io/r',
         'jdbc:mysql://db.example.org:3306/app', 'http://[2001:db8::5]:80/', 'ldap://198.51.100.7/a',
         '10.1.2.3', '192.0.2.200:8080', '2001:db8::1', 'fe80::1:2', 'files.example.org', 'a.b.example.net',
         '\\\\srv\\share\\x.txt', '/var/www/a.php', 'C:\\inetpub\\wwwroot\\a.aspx', 'a://b', '1.ab://c.example.com/']
SUFFIXES = ['', '.', 'x', ')', "'", ' tail', '/', '@', ':', '%20']
# two IOCs touching (a match ending inside a token: the next one must still be found whole)
PAIR_ITEMS = ITEMS + ['fe80::1', '\\srv', '::1', 'john.doe@example.com', 'x.example.com']
JOINERS = ['', '-', '_', '.', '+']


def strings(o, out):
    if isinstance(o, str):
        out.add(o)
    elif isinstance(o, dict):
        for k, v in o.items():
            strings(k, out)
            strings(v, out)
    elif isinstance(o, list):
        for v in o:
            strings(v, out)


def corpus():
    found = set()
    with gzip.open(HERE / 'assessor_output.json.gz', 'rt', encoding='utf-8') as f:
        strings(json.load(f), found)
    gen = [p + i + s for p in PREFIXES for i in ITEMS for s in SUFFIXES]
    pairs = [a + j + b for a in PAIR_ITEMS for j in JOINERS for b in PAIR_ITEMS]
    return sorted(found) + gen + pairs


def run(module):
    texts = corpus()
    single = [module._sanitizer().clean(t) for t in texts]
    shared = module._sanitizer()
    together = [shared.clean(t) for t in texts]
    return {'inputs': texts, 'single': single, 'shared': together}


if __name__ == '__main__':
    import sys
    spec = importlib.util.spec_from_file_location('ref_analyzer', sys.argv[1] if len(sys.argv) > 1 else ROOT / 'payload_analyzer.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    data = run(m)
    data['analyzer_version'] = m.ANALYZER_VERSION
    with gzip.open(HERE / 'sanitize_corpus.json.gz', 'wt', encoding='utf-8') as f:
        json.dump(data, f)
    print(len(data['inputs']), 'inputs frozen with', m.ANALYZER_VERSION)
