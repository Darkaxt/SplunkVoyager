"""Module 2, DNS & Network Flows (docs/modules/dns.md): a typed module (4i) over the resolver and flow records the
pull already reads (the network family). It answers, per DNS source and client: which name resolved to which address,
and whether that client then attempted or reached the answered address within the answer's TTL, or was denied by
policy, and how much traffic went each way. A DNS answer, a policy allow or a SYN is never told as more than it is.
Semantics are the pinned upstreams': ocsf/ocsf-schema 8f2d17b events/network/{dns_activity,network_activity}.json
(query/response, answers as owner, type, rdata and TTL; a policy verdict apart from the connection's lifecycle),
zeek/zeek 8cef11e scripts/base/protocols/{conn,dns}/main.zeek (conn_state, the answers and TTLs vectors, ts + rtt as
the answer's time, ts as the connection's first packet), elastic/integrations 3b8ed43 packages/zeek/data_stream/
{dns,connection} and packages/netflow ingest pipelines (grouped dns.answers; orig_ip_bytes/resp_ip_bytes as
source.bytes/destination.bytes on the wire, orig_bytes/resp_bytes the payload)."""
import hashlib
import ipaddress
import json
import re
import sqlite3
import tempfile
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from urllib.parse import unquote

from voyager import common
from voyager.analyzers.base import Analyzer, record_text

# a TTL is followed at most this long (the join window); an answer that logs no TTL is followed this long, and says so
JOIN_WINDOW = 3600.0
UNKNOWN_TTL = 60.0
# policy verdicts (the source's own action word), apart from the lifecycle
POLICY = {"allow": "allow", "allowed": "allow", "accept": "allow", "accepted": "allow", "permit": "allow",
          "pass": "allow", "deny": "deny", "denied": "deny", "drop": "deny", "dropped": "deny", "reject": "deny",
          "rejected": "deny", "block": "deny", "blocked": "deny"}
# Zeek conn_state (conn/main.zeek): established (SF, S1-S3, RSTO, RSTR), a SYN with no reply (S0, SH, RSTOS0), a SYN
# the responder rejected (REJ); any other state does not say what happened
STATE = {"SF": "reached", "S1": "reached", "S2": "reached", "S3": "reached", "RSTO": "reached", "RSTR": "reached",
         "S0": "attempted", "SH": "attempted", "RSTOS0": "attempted", "REJ": "refused"}
OUTCOMES = ("reached", "attempted", "refused", "allowed", "denied", "unclear")
BASES = ("wire", "payload")              # what a volume counts: IP bytes on the wire, or the transport's payload
_NOERROR = ("noerror", "0")
_ALT_ORDER = ("competing", "same", "expired", "other")

# The record shape (#49): structured keys as keys (a JSON key, key=value, an XML element), never a bare word; each
# alternative is checked on its own anywhere in the text, so key order, line breaks and indentation never matter. Every
# alternative starts at a key's own punctuation (a key-closing quote, "=", "<") and checks the spelling behind it, so a
# line of prose is passed over at the speed of a character scan; a dotted prefix (dns.question.type) is allowed. This
# prefilter is a superset: what the module reads is decided by wants() on the reading (the combination of keys below).
_DNS_LEAVES = ("qt", "qtype_name", "rcode_name", "response_code", "dns_question_type", "dns_response_code",
               "question", "question.type")
_SRC_LEAVES = ("src_ip", "src", "source_ip", "srcip", "src_addr", "saddr", "orig_h", "source-address", "source",
               "source.ip")
_FLOW_LEAVES = ("action", "act", "disposition", "deviceaction", "conn_state", "bytes", "bytes_total", "orig_ip_bytes",
                "resp_ip_bytes", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "packets")
# the combination a record needs to be the module's (#61): a question name with a DNS type or response code, or the
# flow's two endpoints with a policy, lifecycle or volume key; a lone generic key never is
_NAME_LEAVES = ("domain", "query", "qname", "question.name")
_KIND_LEAVES = ("qt", "qtype", "qtype_name", "rcode", "rcode_name", "response_code", "dns_question_type",
                "dns_response_code", "question.type")
_DST_LEAVES = ("dest_ip", "dst", "dst_ip", "dest", "destination_ip", "dstip", "dst_addr", "daddr", "resp_h",
               "destination-address", "destination.ip")
_ZEEK_TSV = r"\t[^\t\n]+\t[0-9a-f.:]+\t\d{1,5}\t[0-9a-f.:]+\t\d{1,5}\t(?:udp|tcp|icmp)\t"


def _behind(keys, end):
    return "(?:" + "|".join(f"(?<={re.escape(k + end)})" for k in keys) + ")"


def _element(keys):
    return r"(?:[\w.-]++:)?(?:" + "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True)) + r")[\s/>]"


def _anywhere(keys):
    return rf'[\s\S]*?(?:"(?=\s*:){_behind(keys, chr(34))}|={_behind(keys, "=")}|<{_element(keys)})'


def _shape():
    """One alternative per key syntax: a DNS key alone, or a source-address key with a policy, lifecycle or traffic
    key anywhere before or after it; and the Zeek dns/conn TSV layout (ts, uid, the four endpoint columns and the
    transport), which no family reads."""
    d, s, f = _DNS_LEAVES, _SRC_LEAVES, _FLOW_LEAVES
    out = []
    for lead, behind in (('"(?=\\s*:)', lambda k: _behind(k, chr(34))), ("=", lambda k: _behind(k, "=")),
                         ("<", _element)):
        out.append(f"{lead}(?:{behind(d)}|{behind(s)}(?={_anywhere(f)})|{behind(f)}(?={_anywhere(s)}))")
    out.append(_ZEEK_TSV)
    return "(?i)" + "|".join(out)


def _key(keys, nested=()):
    """A key of `keys` written as a key (JSON, key=value, XML element), with any dotted prefix; `nested`: parent
    objects whose member names it (dns.question.name written as "question": {"name": ...})."""
    alt = "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True))
    out = [rf'"(?:[\w.-]*\.)?(?:{alt})"\s*:', rf"(?<![\w.-])(?:[\w.-]*\.)?(?:{alt})=", rf"<(?:[\w.-]+:)?(?:{alt})[\s/>]"]
    out += [rf'"{re.escape(p)}"\s*:\s*\{{[^{{}}]*?"{re.escape(m)}"\s*:' for p, m in nested]
    return "(?:" + "|".join(out) + ")"


def _own():
    """The module's own records as written (unread_hint: one no family reads is counted as not read): the key
    combination wants() asks of a reading, or the Zeek TSV layout."""
    def has(k):
        return rf"(?=[\s\S]*?{k})"
    dns = has(_key(_NAME_LEAVES, (("question", "name"),))) + has(_key(_KIND_LEAVES, (("question", "type"),)))
    flow = (has(_key(_SRC_LEAVES[:-2] + ("source.ip",), (("source", "ip"),)))
            + has(_key(_DST_LEAVES, (("destination", "ip"),))) + has(_key(_FLOW_LEAVES)))
    return f"(?i)^(?:{dns}|{flow})|{_ZEEK_TSV}"


SHAPE = _shape()
OWN = _own()
_DNS_KEYS = frozenset(_DNS_LEAVES)
_SRC_KEYS = frozenset(_SRC_LEAVES)
_FLOW_KEYS = frozenset(_FLOW_LEAVES)
_FLOW_FIELDS = ("action", "conn_state", "bytes", "src_bytes", "dest_bytes", "src_payload_bytes", "dest_payload_bytes",
                "src_packets", "dest_packets")
_ESCAPED = re.compile(r"(?:[^%]|%[0-9A-Fa-f]{2})*")
_ADDRESS_LIKE = re.compile(r"[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")


def _plural(n, word):
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _address(v):
    """An IP address in one spelling (IPv6 compressed); anything else is None and takes no part in a claim."""
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return None


def _name(v):
    """(canonical, shown) of a DNS name: compared case-insensitively, without the root dot and in its IDNA (ASCII)
    form, shown as the source spelled it (its transport quoting undone, the root dot left out); None for a name
    that does not encode, or whose quoting is not wholly valid (bad%ZZ.example.net: #61)."""
    shown = str(v or "").strip()
    if "%" in shown:
        if not _ESCAPED.fullmatch(shown):
            return None
        try:
            shown = unquote(shown, errors="strict")
        except UnicodeDecodeError:
            return None
    shown = shown.rstrip(".")
    if not shown or any(c.isspace() or c == "%" for c in shown):
        return None
    try:
        canon = shown.lower().encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return canon, shown


def _leaf(key):
    """The key as written in the text: the last part of a JSON path or a dotted key."""
    return str(key or "").rsplit(".", 1)[-1].lower()


def _keyed(r, field, leaves):
    """The reading's `field` came from a structured key the record shape names (never a word read from text): its
    last part as written, or for a nested path (dns.question.type, source.ip) the parent key the text holds."""
    key = str(r["src"].get(field) or "").lower()
    if key.startswith("text:"):
        return False
    return _leaf(key) in leaves or any(key == k or key.endswith("." + k) for k in leaves if "." in k)


def _int(v):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _json(text):
    """The record's JSON object, or None."""
    i = text.find("{")
    if i < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[i:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _path(obj, *names):
    """obj["a"]["b"] or obj["a.b"]: nested or flat keys alike."""
    for i in range(len(names), 0, -1):
        head = ".".join(names[:i])
        if head in obj:
            v = obj[head]
            return v if i == len(names) else (_path(v, *names[i:]) if isinstance(v, dict) else None)
    return None


def _ttl(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        t = float(v)
    except (TypeError, ValueError):
        return None
    return t if t >= 0 else None


def _bound(ttls):
    """(bound, unknown) of a chain or vector's TTLs (#58): every link that logged none counts UNKNOWN_TTL, so the bound
    is the least of the logged TTLs and, when any link logged none, UNKNOWN_TTL; unknown says whether no link ("all")
    or only some ("part") logged one, None when all did. A link at 0 gives no interval."""
    known = [t for t in ttls if t is not None]
    if len(known) == len(ttls):
        return min(known), None
    return min(known + [UNKNOWN_TTL]), "part" if known else "all"


def _record_key(r):
    """The DNS record's identity (#62): a hash of where it was logged (index, source, host) and the text read, so
    copies of one event in several encodings are one and the same text from two sensors is two. The origin is in the
    hash only: no host is kept in a body. Identity keeps the shared text-only key (#65)."""
    text = f"{r['idx']}\x1f{r['st']}\x1f{r['host']}\x1f{record_text(r)}"
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _native(f):
    """The record's own time (Zeek ts: the query's, or the connection's first packet; an ISO timestamp), which wins
    over the envelope's (#59); None when it logs none."""
    v = f.get("time")
    t = common.to_epoch(v) if v not in (None, "") else None
    return t if t is not None and t > 1e8 else None


def effective_flow_time(f, fallback_t):
    """Shared effective event/flow time (native connection time first, else envelope time: #59, #231)."""
    t = _native(f)
    return fallback_t if t is None else t


def answer_end(answered_t: float, ttl) -> float:
    """Shared DNS answer validity end timestamp (capped at JOIN_WINDOW; TTL <= 0 gives no live interval: #231)."""
    val = float(ttl) if isinstance(ttl, (int, float)) else UNKNOWN_TTL
    span = min(val, JOIN_WINDOW)
    return answered_t + span if span > 0 else answered_t


def same_client_has_answer(times, ends, t: float) -> bool:
    """Shared predicate: whether a client's own DNS answers own a flow at `t` (same instant or strictly before end+JOIN_WINDOW: #231)."""
    if not times:
        return False
    lo, hi = bisect_left(times, t), bisect_right(times, t)
    return hi > lo or (lo > 0 and ends[lo - 1] > t - JOIN_WINDOW)


def _answers(obj, question):
    """([(address, TTL bound, unknown, via names or None when the chain is not shown)], malformed) the response maps
    the question to; the bound and unknown as _bound gives them. Grouped answers (owner, type, data, ttl) are followed
    through explicit CNAME owner->target edges to a terminal A/AAAA whose address family matches its type. Any malformed
    element (not an object, an owner or CNAME target that is not a name, an A/AAAA whose data is not an address of its
    family) makes the record malformed (#61), as does a chain that loops, forks or gives an owner both a CNAME and an
    address (#58): nothing is mapped, never a NODATA zero. Zeek's answers and TTLs vectors answer the question with the
    chain not shown when names are among them, bounded by the whole vector; TTLs that do not pair with the answers are
    malformed (#58)."""
    grouped = _path(obj, "dns", "answers")
    if isinstance(grouped, list):
        edges, ends = {}, {}
        for a in grouped:
            owner = _name(a.get("name")) if isinstance(a, dict) else None
            if owner is None:
                return [], True
            kind = str(a.get("type") or "").upper()
            if kind == "CNAME":
                target = _name(a.get("data"))
                if target is None:
                    return [], True
                edges.setdefault(owner[0], []).append((target, _ttl(a.get("ttl"))))
            elif kind in ("A", "AAAA"):
                ip = _address(a.get("data"))
                if ip is None or (ipaddress.ip_address(ip).version == 4) != (kind == "A"):
                    return [], True
                ends.setdefault(owner[0], []).append((ip, _ttl(a.get("ttl"))))
        at, ttls, via, seen = question, [], [], {question}
        while at in edges:
            nxt = edges[at]
            if len(nxt) != 1 or at in ends or nxt[0][0][0] in seen:
                return [], True
            (target, shown), t = nxt[0]
            seen.add(target)
            at, via, ttls = target, via + [shown], ttls + [t]
        return [(ip, *_bound(ttls + [t]), list(via)) for ip, t in ends.get(at, ())], False
    values, ttls = obj.get("answers"), obj.get("TTLs")
    if isinstance(values, list):
        if ttls is None:
            ttls = [None] * len(values)
        elif not isinstance(ttls, list) or len(ttls) != len(values):
            return [], True
        ips = [_address(v) for v in values]
        if any(ip is None and _ADDRESS_LIKE.fullmatch(str(v).strip()) for v, ip in zip(values, ips)):
            return [], True
        whole = _bound([_ttl(t) for t in ttls]) if any(ip is None for ip in ips) else None
        return [(ip, *(whole or _bound([_ttl(t)])), None if whole else []) for ip, t in zip(ips, ttls) if ip], False
    return [], False


def _side(f, wire, payload):
    """(bytes, basis) one way: the wire count, else the payload count; (None, None) when neither is logged."""
    for key, basis in ((wire, "wire"), (payload, "payload")):
        v = _int(f.get(key))
        if v is not None:
            return v, basis
    return None, None


class Dns(Analyzer):
    name = "dns"
    title = "DNS & Network Flows"
    description = "names resolved and the flows that followed"
    listed = False
    consumes = {"network": None}
    keeps = ("dns_answer", "flow")
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without the client, time, answer or address pair the module needs"

    @staticmethod
    def _typed(r):
        """"dns" (a question name with a DNS type or response code, each from its own key; a bare domain is not one),
        "flow" (both endpoints' address keys with a policy, lifecycle or traffic key), or None (#61)."""
        f = r["fields"]
        if "domain" in f and _keyed(r, "domain", _NAME_LEAVES) and any(
                k in f and _keyed(r, k, _DNS_KEYS) for k in ("dns_type", "dns_rcode")):
            return "dns"
        if ("src_ip" in f and _keyed(r, "src_ip", _SRC_KEYS) and "dest_ip" in f and _keyed(r, "dest_ip", _DST_LEAVES)
                and any(k in f and _keyed(r, k, _FLOW_KEYS) for k in _FLOW_FIELDS)):
            return "flow"
        return None

    def wants(self, r):
        return super().wants(r) and self._typed(r) is not None

    def observe(self, con, run, r):
        return self._dns(con, run, r) if self._typed(r) == "dns" else self._flow(con, run, r)

    def _dns(self, con, run, r):
        f = r["fields"]
        client, name = _address(f.get("src_ip")), _name(f.get("domain"))
        t = effective_flow_time(f, r["t"])
        if client is None or name is None or t is None:
            return "lacking"
        rcode = str(f.get("dns_rcode") or "").strip().lower()
        if rcode and rcode not in _NOERROR:
            return False                                      # an error answers with no address
        obj = _json(record_text(r)) or {}
        answers, malformed = _answers(obj, name[0])
        if malformed:
            return "lacking"                                  # a malformed answer is never a NODATA zero (#61)
        if not answers:
            # an empty positive reply (NODATA) is told; a query with no reply logged is not
            return False if rcode or isinstance(_path(obj, "dns", "answers"), list) or "answers" in obj else "lacking"
        if isinstance(obj.get("answers"), list):              # Zeek: ts is the query's; the answer's is ts + rtt
            rtt = _ttl(obj.get("rtt"))
            if rtt is None:
                return "lacking"
            t += rtt
        body = {"client": client, "name": name[0], "shown": name[1], "answered": t,
                "answers": [list(a) for a in answers], "idx": r["idx"], "st": r["st"], "rec": _record_key(r)}
        self.keep(con, run, r, "dns_answer", body, {"principal": client})
        return True

    def _flow(self, con, run, r):
        f = r["fields"]
        client, dest = _address(f.get("src_ip")), _address(f.get("dest_ip"))
        t = effective_flow_time(f, r["t"])
        if client is None or dest is None or t is None:
            return "lacking"
        out, out_basis = _side(f, "src_bytes", "src_payload_bytes")
        inn, in_basis = _side(f, "dest_bytes", "dest_payload_bytes")
        total = _int(f.get("bytes")) if out is None and inn is None else None
        body = {"client": client, "dest": dest, "t": t, "outcome": _outcome(f, inn), "out": out,
                "out_basis": out_basis, "in": inn, "in_basis": in_basis, "total": total, "idx": r["idx"],
                "st": r["st"], "rec": _record_key(r)}
        self.keep(con, run, r, "flow", body, {"principal": client})
        return True

    def _spool_observations(self, db, entities_dir):
        """Stream kept observations into a disk-backed temp SQLite DB, deduplicating plain/decoded copies
        and indexing answers and flows by destination IP so only matched IPs are ever materialized."""
        db.executescript(
            "PRAGMA temp_store=FILE; PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; PRAGMA cache_size=-4000;"
            "CREATE TABLE obs(oid INTEGER PRIMARY KEY, kind TEXT NOT NULL, rec TEXT NOT NULL, t_key TEXT NOT NULL,"
            " t REAL, when_t REAL NOT NULL, body TEXT NOT NULL, UNIQUE(kind, rec, t_key));"
            "CREATE TABLE evt(oid INTEGER NOT NULL, eid BLOB NOT NULL, n INTEGER NOT NULL,"
            " PRIMARY KEY(oid, eid)) WITHOUT ROWID;"
            "CREATE TABLE prf(oid INTEGER NOT NULL, eid TEXT NOT NULL, ref TEXT NOT NULL,"
            " PRIMARY KEY(oid, eid, ref)) WITHOUT ROWID;"
            "CREATE TABLE ans_ip(ip TEXT NOT NULL, oid INTEGER NOT NULL, PRIMARY KEY(ip, oid)) WITHOUT ROWID;"
            "CREATE TABLE flow_ip(ip TEXT NOT NULL, oid INTEGER NOT NULL, PRIMARY KEY(ip, oid)) WITHOUT ROWID;"
        )
        for o in self.observations(entities_dir):
            b = o["body"]
            kind, rec, t = o["kind"], b["rec"], o["t"]
            t_key = "" if t is None else repr(t)
            cur = db.execute(
                "INSERT OR IGNORE INTO obs(kind, rec, t_key, t, when_t, body) VALUES (?,?,?,?,?,?)",
                (kind, rec, t_key, t, _when(o), json.dumps(b, sort_keys=True)),
            )
            if cur.rowcount == 1:
                oid = cur.lastrowid
                if kind == "dns_answer":
                    for ip in {a[0] for a in b["answers"]}:
                        db.execute("INSERT OR IGNORE INTO ans_ip(ip, oid) VALUES (?,?)", (ip, oid))
                elif kind == "flow":
                    db.execute("INSERT OR IGNORE INTO flow_ip(ip, oid) VALUES (?,?)", (b["dest"], oid))
            else:
                oid = db.execute(
                    "SELECT oid FROM obs WHERE kind=? AND rec=? AND t_key=?", (kind, rec, t_key)
                ).fetchone()[0]
            db.execute(
                "INSERT INTO evt(oid, eid, n) VALUES (?,?,1) ON CONFLICT(oid, eid) DO UPDATE SET n = n + 1",
                (oid, o["eid"]),
            )
            db.execute(
                "INSERT OR IGNORE INTO prf(oid, eid, ref) VALUES (?,?,?)",
                (oid, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
            )
        db.commit()

    @staticmethod
    def _load_ip_slice(db, ip):
        """Materialize only the answers and flows for a single destination IP from the temp SQLite spool."""
        answers = []
        for oid, body_s, max_n in db.execute(
            "SELECT o.oid, o.body, (SELECT max(e.n) FROM evt e WHERE e.oid = o.oid) "
            "FROM ans_ip a JOIN obs o ON o.oid = a.oid WHERE a.ip = ?", (ip,)
        ):
            refs = tuple(db.execute("SELECT eid, ref FROM prf WHERE oid = ? ORDER BY eid, ref", (oid,)))
            b = json.loads(body_s)
            matched = [a for a in b["answers"] if a[0] == ip]
            for occ in range(max_n or 1):
                o = {"kind": "dns_answer", "body": b, "refs": refs, "occ": occ}
                for a_ip, ttl, unknown, via in matched:
                    answers.append(_Answer(o, a_ip, ttl, unknown, None if via is None else tuple(via)))
        flows = []
        for oid, obs_t, when_t, body_s, max_n in db.execute(
            "SELECT o.oid, o.t, o.when_t, o.body, (SELECT max(e.n) FROM evt e WHERE e.oid = o.oid) "
            "FROM flow_ip f JOIN obs o ON o.oid = f.oid WHERE f.ip = ? ORDER BY o.when_t, o.body", (ip,)
        ):
            refs = tuple(db.execute("SELECT eid, ref FROM prf WHERE oid = ? ORDER BY eid, ref", (oid,)))
            b = json.loads(body_s)
            for occ in range(max_n or 1):
                flows.append(((when_t, body_s, refs), {"kind": "flow", "t": obs_t, "body": b, "refs": refs, "occ": occ}))
        flows.sort(key=lambda x: x[0])
        return answers, [o for _, o in flows]

    @staticmethod
    def _new_group():
        return {
            "by_name": defaultdict(list),
            "name_outcomes": defaultdict(set),
            "alt_parts": [],
            "t0": None,
            "t1": None,
            "flow_count": 0,
            "used_ans_recs": set(),
            "dest_ips": set(),
            "proof_ans": {},
            "proof_flow": {},
        }

    @staticmethod
    def _add_proof(g, answers, flows):
        for a in answers:
            pa = g["proof_ans"].setdefault((a.idx, a.st), {"recs": set(), "t0": None, "t1": None, "refs": set()})
            rec = a.record()
            if rec not in pa["recs"]:
                pa["recs"].add(rec)
                pa["t0"] = a.t if pa["t0"] is None or a.t < pa["t0"] else pa["t0"]
                pa["t1"] = a.t if pa["t1"] is None or a.t > pa["t1"] else pa["t1"]
            pa["refs"].update(a.refs)
        for o in flows:
            b = o["body"]
            wt = _when(o)
            pf = g["proof_flow"].setdefault((b["idx"], b["st"]), {"count": 0, "t0": None, "t1": None, "refs": set()})
            pf["count"] += 1
            pf["t0"] = wt if pf["t0"] is None or wt < pf["t0"] else pf["t0"]
            pf["t1"] = wt if pf["t1"] is None or wt > pf["t1"] else pf["t1"]
            pf["refs"].update(o["refs"])

    def _sweep_ip_into(self, ip, answers, flows, groups):
        ix = _IpIndex(answers)
        ip_name, ip_alt = defaultdict(list), defaultdict(list)
        for key, item, o in ix.sweep(flows):
            if item[0] == "name":
                ip_name[(key, item[1])].append(o)
            else:
                ip_alt[(key, item[1])].append(o)
        for (key, name), fl in sorted(ip_name.items()):
            client = key[2]
            ft = sorted(_when(o) for o in fl)
            rows = [a for a in ix.by_cn[(client, name)] if _inside(ft, a)]
            g = groups.setdefault(key, self._new_group())
            via = sorted({x for a in rows if a.via for x in a.via})
            hidden = any(a.via is None for a in rows)
            how = ([f"via {_and(via)}"] if via else []) + (["chain not shown"] if hidden else []) + [_ttls(rows)]
            g["by_name"][name].append((ip, min(a.shown for a in rows), f" → {ip} ({', '.join(how)}): {_outcomes(fl)}"))
            g["name_outcomes"][name].update(o["body"]["outcome"] for o in fl)
            g["flow_count"] += len(fl)
            g["dest_ips"].add(ip)
            g["used_ans_recs"].update(a.record() for a in rows)
            t0 = min([ft[0]] + [a.t for a in rows])
            g["t0"] = t0 if g["t0"] is None or t0 < g["t0"] else g["t0"]
            g["t1"] = ft[-1] if g["t1"] is None or ft[-1] > g["t1"] else g["t1"]
            self._add_proof(g, rows, fl)
        for (key, kind), fl in sorted(ip_alt.items(), key=lambda kv: (kv[0][0], _ALT_ORDER.index(kv[0][1]))):
            client = key[2]
            ft = sorted(_when(o) for o in fl)
            rows = ix.alternatives(client, kind, ft)
            g = groups.setdefault(key, self._new_group())
            g["alt_parts"].append((ip, kind, f"{ip}: {_why(kind, rows)}: {_outcomes(fl)}"))
            g["flow_count"] += len(fl)
            g["dest_ips"].add(ip)
            g["t0"] = ft[0] if g["t0"] is None or ft[0] < g["t0"] else g["t0"]
            g["t1"] = ft[-1] if g["t1"] is None or ft[-1] > g["t1"] else g["t1"]
            self._add_proof(g, rows, fl)

    def _seen(self, entities_dir):
        """Legacy helper kept for direct unit-test injection."""
        groups = {}
        for o in self.observations(entities_dir):
            g = groups.setdefault((o["kind"], o["body"]["rec"], o["t"]), {"o": o, "events": Counter(), "refs": set()})
            g["events"][o["eid"]] += 1
            g["refs"].add((o["eid"].hex(), o["ref"].hex() if o["ref"] else ""))
        out = []
        for g in groups.values():
            o = dict(g["o"], refs=tuple(sorted(g["refs"])))
            out += [dict(o, occ=k) for k in range(max(g["events"].values()))]
        return sorted(out, key=lambda o: (_when(o), o["kind"], json.dumps(o["body"], sort_keys=True), o["refs"]))

    def findings(self, entities_dir):
        """Spool observations into a disk-backed temp SQLite DB, then sweep one answered destination IP at a time:
        O(per-IP + findings) memory instead of holding all observations and multi-key indexes resident."""
        groups = {}
        if "_seen" in self.__dict__ or type(self)._seen is not Dns._seen:
            seen = self._seen(entities_dir)
            ans_by_ip, fl_by_ip = defaultdict(list), defaultdict(list)
            for o in seen:
                if o["kind"] == "dns_answer":
                    for a in _Answer.each(o):
                        ans_by_ip[a.ip].append(a)
                elif o["kind"] == "flow":
                    fl_by_ip[o["body"]["dest"]].append(o)
            for ip in sorted(set(ans_by_ip) & set(fl_by_ip)):
                self._sweep_ip_into(ip, ans_by_ip[ip], fl_by_ip[ip], groups)
            return [self._finding(k, g) for k, g in sorted(groups.items())]
        with tempfile.TemporaryDirectory(prefix="sv-dns-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "work.db"))
            try:
                self._spool_observations(db, entities_dir)
                matched_ips = [r[0] for r in db.execute(
                    "SELECT DISTINCT f.ip FROM flow_ip f INNER JOIN ans_ip a ON a.ip = f.ip ORDER BY f.ip"
                )]
                for ip in matched_ips:
                    answers, flows = self._load_ip_slice(db, ip)
                    self._sweep_ip_into(ip, answers, flows, groups)
            finally:
                db.close()
        return [self._finding(k, g) for k, g in sorted(groups.items())]

    def _finding(self, key, g):
        idx, st, client = key
        by_name = g["by_name"]
        shown_of = {name: min(ms for _, ms, _ in v) for name, v in by_name.items()}
        parts = [f"{shown_of[name]}{suffix}" for name, v in sorted(by_name.items()) for _, _, suffix in v]
        parts += [p for _, _, p in sorted(g["alt_parts"], key=lambda x: (x[0], _ALT_ORDER.index(x[1])))]
        if by_name:
            title = _title(client, {shown_of[n]: g["name_outcomes"][n] for n in by_name})
            denied = any("denied" in g["name_outcomes"][n] for n in by_name)
            rule, sev = "dns.resolved_flow", "medium" if denied else "low"
            why = "a client's flow to an address its own DNS answer gave, strictly after the answer and within its TTL"
        else:
            title = f"Flows from {client} to answered addresses not tied to one name"
            rule, sev = "dns.unattributed_flow", "low"
            why = ("flows to addresses DNS answered, without one name this client's own answer gave strictly before "
                   "them and within its TTL")
        return {"rule": rule, "severity": sev, "title": title, "t0": g["t0"], "t1": g["t1"],
                "count": g["flow_count"] + len(g["used_ans_recs"]), "accounts": [],
                "addresses": list(dict.fromkeys([client] + sorted(g["dest_ips"]))),
                "criterion": why, "detail": "; ".join(parts), "idx": idx, "st": st,
                "proof": _proof_from_acc(g["proof_ans"], g["proof_flow"])}

    def analyze(self, events, out_dir, options):
        return ""


def _when(o):
    """An observation's own time: the answer's, or the flow's first packet (#59)."""
    b = o["body"]
    return b["answered"] if o["kind"] == "dns_answer" else b.get("t", o["t"])


class _Answer:
    """One address one kept answer gave one client for one name, with the interval it may be followed in."""
    __slots__ = ("client", "name", "shown", "ip", "ttl", "unknown", "via", "t", "until", "idx", "st", "rec", "occ",
                 "refs")

    def __init__(self, o, ip, ttl, unknown, via):
        b = o["body"]
        self.client, self.name, self.shown, self.ip = b["client"], b["name"], b["shown"], ip
        self.ttl, self.unknown, self.via = ttl, unknown, via
        self.t, self.idx, self.st, self.rec, self.refs = b["answered"], b["idx"], b["st"], b["rec"], o["refs"]
        self.occ = o.get("occ", 0)
        self.until = answer_end(self.t, ttl)

    @classmethod
    def each(cls, o):
        return [cls(o, ip, ttl, unknown, None if via is None else tuple(via))
                for ip, ttl, unknown, via in o["body"]["answers"]]

    def record(self):
        """The answer record this address came from: one per occurrence, whatever its number of addresses (#62)."""
        return (self.idx, self.st, self.rec, self.t, self.occ)

    def order(self):
        return (self.t, self.idx, self.st, self.name, self.ip, self.rec, self.occ)


class _IpIndex:
    """The answers for one destination IP, by client and by (client, name), each in time order."""

    def __init__(self, answers):
        self.answers = sorted(answers, key=_Answer.order)
        self.by_c, self.by_cn = defaultdict(list), defaultdict(list)
        for a in self.answers:
            self.by_c[a.client].append(a)
            self.by_cn[(a.client, a.name)].append(a)
        self.times = {k: [a.t for a in v] for k, v in self.by_c.items()}
        self.ends = {}
        for k, v in self.by_c.items():
            top, out = float("-inf"), []
            for a in v:
                top = max(top, a.until)
                out.append(top)
            self.ends[k] = out

    def sweep(self, flows):
        """(group, item, flow) for each flow to this IP an answer relates to, in one pass over time."""
        answers = self.answers
        ev = [(a.t, 2, i) for i, a in enumerate(answers) if a.until > a.t]
        ev += [(a.until, 0, i) for i, a in enumerate(answers) if a.until > a.t]
        ev += [(_when(o), 1, j) for j, o in enumerate(flows)]
        ev.sort()
        names, live = defaultdict(OrderedDict), OrderedDict()
        for t, step, i in ev:
            if step != 1:
                a = answers[i]
                mine = names[a.client]
                if step == 2:
                    mine.setdefault(a.name, OrderedDict())[i] = None
                    live[i] = None
                else:
                    del mine[a.name][i]
                    if not mine[a.name]:
                        del mine[a.name]
                    del live[i]
                continue
            o = flows[i]
            client = o["body"]["client"]
            mine = names.get(client) or {}
            if len(mine) == 1:
                (name, valid), = mine.items()
                a = answers[next(reversed(valid))]
                yield (a.idx, a.st, client), ("name", name), o
                continue
            lst, times = self.by_c.get(client, ()), self.times.get(client, ())
            lo, hi = bisect_left(times, t), bisect_right(times, t)
            if mine:
                why, a = "competing", lst[lo - 1]
            elif hi > lo:
                why, a = "same", lst[lo]
            elif lo and self.ends[client][lo - 1] > t - JOIN_WINDOW:
                why, a = "expired", lst[lo - 1]
            elif live:
                why, a = "other", answers[next(reversed(live))]
            else:
                continue
            yield (a.idx, a.st, client), ("alt", why), o

    def alternatives(self, client, why, ft):
        """The answers an alternative names for this IP and these sorted flow times `ft`."""
        mine = self.by_c.get(client, ())
        if why == "competing":
            return [a for a in mine if _inside(ft, a)]
        if why == "same":
            at = set(ft)
            return [a for a in mine if a.t in at]
        if why == "expired":
            out = []
            for a in mine:
                i = bisect_right(ft, a.t) if a.until <= a.t else bisect_left(ft, a.until)
                if i < len(ft) and ft[i] < a.until + JOIN_WINDOW:
                    out.append(a)
            return out
        return [a for a in self.answers if a.client != client and _inside(ft, a)]


def _inside(ft, a):
    """Whether one of the sorted times `ft` falls strictly after the answer and before its end."""
    i = bisect_right(ft, a.t)
    return i < len(ft) and ft[i] < a.until


def _shown(rows):
    """The names of these answers, each as the source spelled it (the least spelling of one canonical name)."""
    out = {}
    for a in rows:
        out[a.name] = min(out.get(a.name, a.shown), a.shown)
    return sorted(out.values())


def _why(kind, rows):
    names = _and(_shown(rows))
    if kind == "competing":
        return f"answered for {names} within their TTL"
    if kind == "same":
        return f"answered for {names} at the same instant, not before"
    if kind == "expired":
        return f"the answer for {names} had expired ({_ttls(rows)})"
    return f"answered for {names} to {_and(sorted({a.client for a in rows}))}, not to this client"


_PHRASE = {"reached": "reached {}", "attempted": "tried to reach {}", "refused": "tried to reach {}",
           "allowed": "had a policy allow to {}", "denied": "was denied going to {}", "unclear": "had flow records to {}"}


def _title(client, outcomes_of):
    """The title names each resolved name by its strongest outcome (#57): one name as before; several grouped by
    outcome, each group naming only its own names."""
    best = {n: next(k for k in OUTCOMES if k in outs) for n, outs in outcomes_of.items()}
    if len(best) == 1:
        (n, k), = best.items()
        tail = ", no reply seen" if k == "allowed" else ""
        return f"{client} {_PHRASE[k].format(n)} after resolving it{tail}"
    groups = {}
    for n, k in sorted(best.items()):
        groups.setdefault(_PHRASE[k], []).append(n)
    order = {p: min(OUTCOMES.index(k) for k in OUTCOMES if _PHRASE[k] == p) for p in groups}
    phrases = [p.format(_and(ns)) + (" with no reply seen" if p == _PHRASE["allowed"] else "")
               for p, ns in sorted(groups.items(), key=lambda kv: order[kv[0]])]
    return f"{client} {_and(phrases)} after resolving them"


def _proof_from_acc(proof_ans, proof_flow):
    """Build proof blocks from compact per-source accumulators (no raw text, no host)."""
    out = []
    for (idx, st), g in sorted(proof_ans.items()):
        out.append({"what": "DNS answer records", "source": f"{idx} · {st}" if idx and st else (st or idx),
                    "count": len(g["recs"]), "t0": g["t0"], "t1": g["t1"],
                    "records": [{"eid": e, "ref": r} for e, r in sorted(g["refs"]) if r]})
    for (idx, st), g in sorted(proof_flow.items()):
        out.append({"what": "flow records", "source": f"{idx} · {st}" if idx and st else (st or idx),
                    "count": g["count"], "t0": g["t0"], "t1": g["t1"],
                    "records": [{"eid": e, "ref": r} for e, r in sorted(g["refs"]) if r]})
    return out


def _ttls(answers):
    """The TTLs these answers were followed for; a chain with a link that logged none says so (#58)."""
    assumed = f"{UNKNOWN_TTL:g} s assumed"
    known = sorted({a.ttl for a in answers if a.unknown != "all"})
    if not known:
        return f"TTL not logged, {assumed}"
    span = f"TTL {known[0]:g} s" if len(known) == 1 else f"TTL {known[0]:g}-{known[-1]:g} s"
    if any(a.unknown == "part" for a in answers):
        span += f", TTL not logged for part of the chain, {assumed}"
    return span + (f", or not logged ({assumed})" if any(a.unknown == "all" for a in answers) else "")


def _outcome(f, inn):
    """What the flow record shows: the policy's denial first, then the connection's lifecycle (Zeek conn_state),
    then traffic back from the destination, then the policy's allow; never more than the record says."""
    policy = POLICY.get(str(f.get("action") or "").strip().lower())
    if policy == "deny":
        return "denied"
    state = STATE.get(str(f.get("conn_state") or "").strip().upper())
    if state:
        return state
    if f.get("conn_state"):
        return "unclear"
    back = inn if inn is not None else _int(f.get("dest_packets"))
    if back:
        return "reached"
    return "allowed" if policy == "allow" else "unclear"


def _outcomes(flows):
    """Counts per outcome in a fixed order, with the bytes each way of the flows that reached the address."""
    out = []
    for k in OUTCOMES:
        rows = [o["body"] for o in flows if o["body"]["outcome"] == k]
        if not rows:
            continue
        n = _plural(len(rows), "time")
        if k == "reached":
            out.append(f"reached {n}: {_volume(rows)}")
        else:
            out.append({"attempted": f"attempted {n} with no reply", "refused": f"refused by the destination {n}",
                        "allowed": f"allowed by policy {n}, no reply seen", "denied": f"denied by policy {n}",
                        "unclear": f"{_plural(len(rows), 'flow record')} without an outcome"}[k])
    return "; ".join(out)


def _volume(rows):
    """Bytes each way, one basis at a time (wire, payload), never summed across bases; what is not logged is said,
    with how many of the flows each part covers, and 0 stays a number (#63)."""
    n = len(rows)

    def of(k):
        return "" if k == n else f" ({k:,} of {_plural(n, 'flow')})"
    sided = [b for b in rows if b["out"] is not None or b["in"] is not None]
    totals = [b for b in rows if b["out"] is None and b["in"] is None and b["total"] is not None]
    parts = []
    for key, verb in (("out", "sent"), ("in", "received")):
        by, missing = {}, 0
        for b in sided:
            if b[key] is None:
                missing += 1
            else:
                by.setdefault(b.get(f"{key}_basis") or "wire", []).append(b[key])
        bits = [f"{sum(v):,} {basis} bytes{of(len(v))}" for basis, v in sorted(by.items(),
                                                                                key=lambda kv: BASES.index(kv[0]))]
        if missing:
            bits.append(f"not logged{of(missing)}")
        if bits:
            parts.append(f"{verb} {' and '.join(bits)}")
    if totals:
        parts.append(f"{sum(b['total'] for b in totals):,} bytes in total, direction not logged{of(len(totals))}")
    if n - len(sided) - len(totals):
        parts.append(f"volume not logged{of(n - len(sided) - len(totals))}")
    return ", ".join(parts)


ANALYZER = Dns()
