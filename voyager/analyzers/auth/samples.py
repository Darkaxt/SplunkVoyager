"""Pick sample authentication events from an entity-mapper investigation, a few per sourcetype and per kind
(failed, successful, lockout, other), so the log formats can be seen without browsing every folder.

  python auth_samples.py data\\investigations\\<case>                 -> <case>\\auth_samples.txt
  python auth_samples.py data\\investigations\\<case> --mask-ips -n 4 --all

The entity mapper keeps up to 10 events of each shape-distinct kind per pull and sourcetype as the windows
arrive (<entities>/mapper.db, Stage 4.3); an earlier version's raw folders are read into it first. Only pulls
that look authentication-related are shown unless --all. Events of the same shape (digits ignored) are shown
once. Review the file before
sharing it: --mask-ips replaces IPv4 addresses consistently, user names and host names are left as they are.
"""
import argparse
import ipaddress
import re
import sys
from collections import defaultdict
from pathlib import Path


RELEVANT = re.compile(r"oracle|linux|secure|auth|win|syslog|sshd|weblogic|db", re.I)
KINDS = [
    ("lockout", re.compile(r"ORA-0*28000|\b28000\b|account (is )?locked|locked out|\b4740\b|LOCKED", re.I)),
    ("failed", re.compile(r"ORA-0*1017|invalid username|logon denied|failed password|authentication failure|"
                          r"\b4625\b|\b1017\b|login failed|auth(entication)? fail|FAILED|incorrect password", re.I)),
    ("successful", re.compile(r"\b4624\b|accepted (password|publickey|keyboard)|session opened|\bestablish\b|"
                              r"LOGON|CONNECT|logged in|login succe", re.I)),
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def shape(raw):
    return re.sub(r"\d+", "#", raw)[:300]


# kind_of runs on every pulled event: the patterns on the lower-cased text (no re.I), each tried only when one of
# the literals every one of its alternatives contains is there (same result as KINDS, about half the time)
_LOW = [(k, re.compile(rx.pattern.lower())) for k, rx in KINDS]
_LIT = {"lockout": ("28000", "locked", "4740"),
        "failed": ("1017", "invalid username", "logon denied", "failed", "authentication failure", "4625", "auth",
                   "incorrect password"),
        "successful": ("4624", "accepted ", "session opened", "establish", "logon", "connect", "logged in",
                       "login succe")}


def kind_of(raw):
    low = raw.lower()
    for k, rx in _LOW:
        if any(x in low for x in _LIT[k]) and rx.search(low):
            return k
    return "other"


def masker():
    seen = {}

    def sub(m):
        ip = m.group(1)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return ip
        if ip not in seen:
            n = len(seen) + 1
            seen[ip] = f"10.255.{n // 250}.{n % 250 + 1}"
        return seen[ip]
    return lambda s: IPV4.sub(sub, s)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", help="investigation folder (or its entities folder)")
    ap.add_argument("-n", type=int, default=3, help="samples per sourcetype and kind (default 3)")
    ap.add_argument("--all", action="store_true", help="every sourcetype, not only authentication-looking ones")
    ap.add_argument("--mask-ips", action="store_true", help="replace IPv4 addresses (consistently)")
    ap.add_argument("--max-events", type=int, default=200000, help="ignored since Stage 4.3 (every event is counted)")
    ap.add_argument("-o", "--output")
    a = ap.parse_args(argv)
    from voyager import mapper_store as ms
    root = Path(a.case)
    ed = root / "entities" if (root / "entities").is_dir() else root
    seeds = ed / "seeds"
    if not ms.has_pulls(ed):
        sys.exit(f"No raw folders under {seeds}")
    ms.ingest_legacy(ed, log=lambda m: print(m, file=sys.stderr))
    mask = masker() if a.mask_ips else (lambda s: s)
    picked = defaultdict(lambda: defaultdict(list))      # sourcetype -> kind -> [(host, time, raw)]
    shapes = defaultdict(set)
    counts = defaultdict(lambda: defaultdict(int))
    rows, kinds = ms.auth_samples(ed)
    for name, st, k, n in kinds:
        if a.all or RELEVANT.search(name):
            counts[st][k] += n
    for name, st, k, sh, host, t, raw in rows:
        if not a.all and not RELEVANT.search(name):
            continue
        if len(picked[st][k]) < a.n and (k, sh) not in shapes[st]:
            shapes[st].add((k, sh))
            picked[st][k].append((host, t, raw[:3000]))
    out = Path(a.output) if a.output else (root / "auth_samples.txt")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"Sample events from {seeds} (kinds guessed by keywords; review before sharing)\n")
        for st in sorted(picked):
            fh.write(f"\n{'=' * 100}\nSOURCETYPE {st}   events read: "
                     + ", ".join(f"{k} {n:,}" for k, n in sorted(counts[st].items())) + "\n")
            for k in ("failed", "lockout", "successful", "other"):
                for host, t, raw in picked[st].get(k, []):
                    fh.write(f"\n--- {k} | host {mask(str(host))} | {t}\n{mask(raw)}\n")
    print(f"{sum(len(v) for s in picked.values() for v in s.values())} samples from {len(picked)} sourcetype(s) -> {out}")


if __name__ == "__main__":
    main()
