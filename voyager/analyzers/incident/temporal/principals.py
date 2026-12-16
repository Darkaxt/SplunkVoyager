"""Account identity: one canonical principal per account spelling, and the lockout/reactivation tables
auth/report, logons and the extraction share."""
from __future__ import annotations

import bisect
from functools import lru_cache

from voyager.analyzers.incident.temporal.vocab import _REACTIVATION_KINDS, revocation_kind_from_fields


_LOCAL_DOMAIN_MARKERS = frozenset({".", "local", "localhost", "localmachine", "builtin"})
_LOCAL_BARE_ACCTS = frozenset({"administrator", "root", "localadmin"})
_IGNORED_DOMAINS = frozenset({"-", "", "nt authority"})
_IGNORED_ACCTS = frozenset({
    "-", "", "not named", "anonymous logon", "system", "local service", "network service",
})


def _bare_acct(val: str | None) -> str:
    s = str(val or "").strip().lower()
    if s.startswith("local:") and "\\" in s:
        return s.rsplit("\\", 1)[-1]
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _host_short(val: str | None) -> str:
    s = str(val or "").strip().lower()
    if not s or s in ("-", "(unknown host)", "—"):
        return ""
    if ":" in s and not s.startswith("["):
        h, maybe_port = s.rsplit(":", 1)
        if maybe_port.isdigit():
            s = h
    return s.split(".", 1)[0]


def _parse_account_parts(raw_acct: str | None, domain: str | None = "") -> tuple[str, str, bool]:
    """Return `(bare_or_local, dom_raw, is_already_local_canon)`."""
    s = str(raw_acct or "").strip().lower()
    if not s or s in _IGNORED_ACCTS:
        return "", "", False
    if s.startswith("local:") and "\\" in s:
        return s, "", True
    dom = ""
    bare = s
    if "\\" in s:
        dom, bare = s.split("\\", 1)
    elif "@" in s:
        bare, dom = s.split("@", 1)
    bare = bare.strip()
    dom = dom.strip()
    if not dom and domain:
        d = str(domain).strip().lower()
        if d not in _IGNORED_DOMAINS:
            dom = d
    if not bare or bare in _IGNORED_ACCTS:
        return "", "", False
    return bare, dom, False


class PrincipalResolver:
    """Evidence-backed account identity resolver.

    Invariants:
      - `DOMAIN\\u` and `u@domain` join ONLY when domain/realm match (and never across distinct domains).
      - Accounts carrying the same non-empty SID join to one canonical principal.
      - Explicit alias mappings are honoured.
      - Local accounts (domain equals host/computer short name, `.`/`local`/`builtin`, local-SAM context,
        or bare `administrator`/`root`/`localadmin` with a host) are scoped as `local:<host_short>\\<bare>`.
      - A bare username joins a qualified domain principal ONLY when that bare name is unambiguous in the
        investigation (seen with exactly one non-local domain and zero local hosts).
    """

    def __init__(self, explicit_aliases: list[tuple] | None = None):
        self.explicit_aliases: dict[str, str] = {}
        for row in (explicit_aliases or ()):
            if len(row) >= 4 and str(row[0]).strip().lower() in ("account", "user"):
                cv = str(row[1]).strip().lower()
                av = str(row[3]).strip().lower()
                if cv and av:
                    self.explicit_aliases[av] = cv
        self.known_host_shorts: set[str] = set()
        self.ad_domain_roots: set[str] = set()
        self.realms_by_root: dict[str, set[str]] = {}
        self.domains_for_bare: dict[str, set[str]] = {}
        self.locals_for_bare: dict[str, set[str]] = {}
        self.sid_members: dict[str, set[str]] = {}
        self.sid_canonical: dict[str, str] = {}
        self.sid_canonical_by_member: dict[str, str] = {}
        self.bare_unambiguous: dict[str, str] = {}
        # one entry per distinct input, in first-seen order: every answer is a set or first-seen choice over them, so
        # repeating an input (one per event) changes nothing and used to hold a parsed copy per event
        self._records: dict[tuple[str, str, str, str, str, bool, str], None] = {}
        self._seen: set[tuple] = set()
        self._resolved: dict[tuple, str] = {}
        self._finalized = False

    def register_host(self, host: str | None):
        hs = _host_short(host)
        if hs:
            self.known_host_shorts.add(hs)

    def observe(
        self,
        raw_acct: str | None,
        *,
        domain: str | None = "",
        host: str | None = "",
        sid: str | None = "",
        is_local_sam: bool = False,
        scope: str = "",
    ):
        key = (raw_acct, domain, host, sid, is_local_sam, scope)
        if key in self._seen:
            return
        self._seen.add(key)
        self._finalized = False
        hs = _host_short(host)
        if hs:
            self.known_host_shorts.add(hs)
        bare, dom, already_local = _parse_account_parts(raw_acct, domain)
        if not bare:
            return
        raw_low = str(raw_acct or "").strip().lower()
        sid_l = str(sid or "").strip().lower()
        if sid_l in ("-", "s-1-0-0", "null sid"):
            sid_l = ""
        if not already_local and dom and dom not in _LOCAL_DOMAIN_MARKERS:
            dom_root = dom.split(".", 1)[0]
            if "." in dom:
                self.realms_by_root.setdefault(dom_root, set()).add(dom)
            if (hs and dom_root != hs) or ("." in dom and not (hs and dom_root == hs)):
                self.ad_domain_roots.add(dom_root)
        self._records[(raw_low, bare, dom, hs, sid_l, bool(is_local_sam), scope)] = None

    def _preliminary_canon(self, raw_low: str, bare: str, dom: str, hs: str, is_local_sam: bool) -> tuple[str, bool, str]:
        """Return `(prelim_canon, is_local, loc_host)`."""
        if raw_low in self.explicit_aliases:
            return self.explicit_aliases[raw_low], False, ""
        if bare.startswith("local:") and "\\" in bare:
            loc_h = bare[len("local:"):].split("\\", 1)[0]
            return bare, True, loc_h
        dom_root = dom.split(".", 1)[0] if dom else ""
        is_local = bool(
            is_local_sam
            or dom in _LOCAL_DOMAIN_MARKERS
            or (dom_root and hs and dom_root == hs)
            or (dom_root and dom_root in self.known_host_shorts and dom_root not in self.ad_domain_roots)
            or (not dom and bare in _LOCAL_BARE_ACCTS and hs)
        )
        if is_local:
            loc_host = hs or (dom_root if dom_root and dom_root not in _LOCAL_DOMAIN_MARKERS else "")
            canon = f"local:{loc_host}\\{bare}" if loc_host else f"local:{bare}"
            return canon, True, loc_host
        if dom:
            realms = self.realms_by_root.get(dom_root) or set()
            dom_key = dom if ("." in dom and len(realms) > 1) else dom_root
            return f"{dom_key}\\{bare}", False, ""
        return bare, False, ""

    def finalize(self):
        if self._finalized:
            return
        self._resolved.clear()
        self.domains_for_bare.clear()
        self.locals_for_bare.clear()
        self.sid_members.clear()
        self.sid_canonical.clear()
        self.sid_canonical_by_member.clear()
        self.bare_unambiguous.clear()

        for raw_low, bare, dom, hs, sid_l, is_local_sam, _scope in self._records:
            canon, is_local, loc_host = self._preliminary_canon(raw_low, bare, dom, hs, is_local_sam)
            b_name = _bare_acct(canon)
            if is_local:
                if loc_host and b_name:
                    self.locals_for_bare.setdefault(b_name, set()).add(loc_host)
            elif "\\" in canon and not canon.startswith("local:") and b_name:
                self.domains_for_bare.setdefault(b_name, set()).add(canon)
            if sid_l:
                self.sid_members.setdefault(sid_l, set()).add(canon)
                if raw_low and ("\\" in raw_low or "@" in raw_low or raw_low.startswith("local:")):
                    self.sid_members[sid_l].add(raw_low)

        for sid_l, members in self.sid_members.items():
            # Prefer qualified domain or local principal over bare spelling
            ordered = sorted(
                members,
                key=lambda m: (0 if ("\\" in m and not m.startswith("local:")) else (1 if m.startswith("local:") else 2), m),
            )
            chosen = ordered[0]
            self.sid_canonical[sid_l] = chosen
            # Item C: ONLY qualified spellings join via sid_canonical_by_member; bare names without a SID
            # MUST still obey is_unambiguous_bare (never bypass the ambiguity rule through one SID event!).
            for m in members:
                if "\\" in m or "@" in m or m.startswith("local:"):
                    self.sid_canonical_by_member[m] = chosen

        for bare, doms in self.domains_for_bare.items():
            if len(doms) == 1 and not self.locals_for_bare.get(bare):
                sole = next(iter(doms))
                self.bare_unambiguous[bare] = self.sid_canonical_by_member.get(sole, sole)

        self._finalized = True

    def is_unambiguous_bare(self, bare: str | None) -> bool:
        self.finalize()
        b = _bare_acct(bare)
        if not b or b in _LOCAL_BARE_ACCTS:
            return False
        doms = self.domains_for_bare.get(b) or set()
        locs = self.locals_for_bare.get(b) or set()
        return len(doms) <= 1 and len(locs) == 0

    def resolve(
        self,
        raw_acct: str | None,
        *,
        domain: str | None = "",
        host: str | None = "",
        sid: str | None = "",
        is_local_sam: bool = False,
    ) -> str:
        self.finalize()
        key = (raw_acct, domain, host, sid, is_local_sam)
        got = self._resolved.get(key)
        if got is None:
            got = self._resolved[key] = self._resolve(raw_acct, domain, host, sid, is_local_sam)
        return got

    def _resolve(self, raw_acct, domain, host, sid, is_local_sam) -> str:
        raw_low = str(raw_acct or "").strip().lower()
        if not raw_low or raw_low in _IGNORED_ACCTS:
            return ""
        if raw_low in self.explicit_aliases:
            return self.explicit_aliases[raw_low]
        sid_l = str(sid or "").strip().lower()
        if sid_l and sid_l in self.sid_canonical:
            return self.sid_canonical[sid_l]
        bare, dom, already_local = _parse_account_parts(raw_acct, domain)
        if not bare:
            return ""
        if already_local:
            return self.sid_canonical_by_member.get(bare, bare)
        hs = _host_short(host)
        canon, is_local, _ = self._preliminary_canon(raw_low, bare, dom, hs, is_local_sam)
        if is_local:
            return self.sid_canonical_by_member.get(canon, canon)
        if "\\" in canon:
            return self.sid_canonical_by_member.get(canon, canon)
        if bare in self.bare_unambiguous:
            return self.bare_unambiguous[bare]
        return bare

    def context_free_aliases(self) -> list[tuple[str, str, str, str, str]]:
        """Emit evidence-backed, context-free `(canonical_typ, canonical_val, alias_typ, alias_val, scope)` rows.
        NEVER emits an ambiguous bare name or a host-stripped local account name."""
        self.finalize()
        out: set[tuple[str, str, str, str, str]] = set()
        # Track canonical targets per raw spelling so ambiguous spellings are never emitted globally
        spell_targets: dict[str, set[str]] = {}
        spell_scopes: dict[tuple[str, str], str] = {}
        for raw_low, bare, dom, hs, sid_l, is_local_sam, scope in self._records:
            canon = self.resolve(raw_low, domain=dom, host=hs, sid=sid_l, is_local_sam=is_local_sam)
            if not canon:
                continue
            # Never emit bare spelling of a local account as a global alias
            is_bare_spelling = ("\\" not in raw_low and "@" not in raw_low and not raw_low.startswith("local:"))
            if is_bare_spelling and (canon.startswith("local:") or bare not in self.bare_unambiguous):
                pass
            elif raw_low != canon:
                spell_targets.setdefault(raw_low, set()).add(canon)
                ev_sc = (
                    "sid" if sid_l and sid_l in self.sid_canonical
                    else ("local_sam" if canon.startswith("local:")
                          else ("unambiguous_bare" if is_bare_spelling else (scope or "domain_match")))
                )
                spell_scopes.setdefault((canon, raw_low), ev_sc)
            # Also record domain-matched form when domain came from a separate field (e.g. TargetDomainName)
            if dom and dom not in _LOCAL_DOMAIN_MARKERS and is_bare_spelling and not canon.startswith("local:"):
                dom_root = dom.split(".", 1)[0]
                qual = f"{dom_root}\\{bare}"
                if qual != canon:
                    spell_targets.setdefault(qual, set()).add(canon)
                    spell_scopes.setdefault((canon, qual), scope or "domain_match")
        # Emit unambiguous bare -> single domain principal even when bare wasn't seen alone yet
        for bare, sole in self.bare_unambiguous.items():
            if bare != sole and bare not in spell_targets:
                spell_targets.setdefault(bare, set()).add(sole)
                spell_scopes.setdefault((sole, bare), "unambiguous_bare")
        for alias_val, targets in spell_targets.items():
            if len(targets) == 1:
                canon = next(iter(targets))
                if alias_val != canon:
                    out.add(("account", canon, "account", alias_val, spell_scopes.get((canon, alias_val), "domain_match")))
        return sorted(out)


def auth_event_revocation_kind(e: dict, classify=None) -> str:
    """Classify an auth store event dict using the canonical revocation/reactivation rules."""
    res_l = str(e.get("result") or "").strip().lower()
    code_s = str(e.get("code") or "").strip()
    eid = code_s.split(" ", 1)[0] if code_s else ""
    ev_kind_l = str(e.get("kind") or "logon").strip().lower()
    st_name = str(e.get("sourcetype") or "auth").strip()
    return (classify or _auth_revocation)(st_name, eid, res_l, str(e.get("meaning") or ""), ev_kind_l)


def _cached_auth_revocation():
    cached = lru_cache(maxsize=2048)(_auth_revocation)

    def classify(*fields):
        return (cached if max(map(len, fields)) <= 128 else _auth_revocation)(*fields)

    return classify


def _auth_revocation(st_name, eid, result, meaning, kind):
    return revocation_kind_from_fields(
        "windows_security" if eid.isdigit() else st_name,
        {"event_id": eid, "result": result, "meaning": meaning, "action": kind},
    )


def classify_lockout_at(
    canon_p: str,
    t_ev: float,
    lockouts_by_principal: dict[str, list[float]],
    reacts_by_principal: dict[str, list[tuple[float, str, str]]],
) -> tuple[str, float | None, tuple[float, str, str] | None]:
    """Single canonical per-witness lockout-vs-reactivation classifier shared across Stage C,
    auth/report.analyse, and logons.after_failures:
      - 'normal':     no account_lockout strictly before `t_ev`
      - 'unlocked':   latest account_lockout < `t_ev` has an intervening reactivation in `[t_lk, t_ev]`
      - 'compromise': latest account_lockout < `t_ev` has NO reactivation in `[t_lk, t_ev]`
    """
    lks = lockouts_by_principal.get(canon_p)
    if not lks:
        return "normal", None, None
    idx = bisect.bisect_left(lks, t_ev)
    if idx <= 0:
        return "normal", None, None
    t_lk = lks[idx - 1]
    reacts = reacts_by_principal.get(canon_p)
    if reacts:
        intervening = [r for r in reacts if t_lk <= r[0] <= t_ev]
        if intervening:
            return "unlocked", t_lk, intervening[-1]
    return "compromise", t_lk, None


def build_auth_lockout_context(events) -> dict:
    """Build ONE PrincipalResolver + canonical lockout/reactivation tables over auth store events
    so `auth/report.analyse` and `logons.after_failures` use the exact same identity and unlock
    decision as `temporal.extract_production_evidence` (zero duplicate exact-string matching)."""
    collect = _AuthLockoutCollector()
    for e in events or ():
        collect.observe(e)
    return collect.finish()


class _AuthLockoutCollector:
    def __init__(self):
        self.resolver = PrincipalResolver()
        self.actions = []
        self.classify = _cached_auth_revocation()
        self.hosts = set()

    def observe(self, e):
        ident = _auth_identity(e)
        acct, dom, host, sid = ident
        if host and host not in self.hosts:
            self.hosts.add(host)
            self.resolver.register_host(host)
        if acct:
            self.resolver.observe(acct, domain=dom, host=host, sid=sid, scope=str(e.get("sourcetype") or "auth"))
        if e.get("t") is None:
            return
        if e.get("kind") == "logon" and str(e.get("result") or "").strip().lower() == "locked":
            rev_k = "account_lockout"
        else:
            rev_k = auth_event_revocation_kind(e, self.classify)
        if rev_k == "account_lockout" or rev_k in _REACTIVATION_KINDS:
            self.actions.append((ident, float(e["t"]), rev_k))

    def finish(self):
        resolver = self.resolver
        resolver.finalize()
        lockouts_by_principal: dict[str, list[float]] = {}
        reacts_by_principal: dict[str, list[tuple[float, str, str]]] = {}

        def resolve_event(e: dict) -> str:
            acct, dom, host, sid = _auth_identity(e)
            return resolver.resolve(acct, domain=dom, host=host, sid=sid)

        for (acct, dom, host, sid), ft, rev_k in self.actions:
            canon_p = resolver.resolve(acct, domain=dom, host=host, sid=sid)
            if not canon_p:
                continue
            if rev_k == "account_lockout":
                lockouts_by_principal.setdefault(canon_p, []).append(ft)
            else:
                reacts_by_principal.setdefault(canon_p, []).append((ft, rev_k, ""))
        self.actions.clear()
        for rows in lockouts_by_principal.values():
            rows.sort()
        for rows in reacts_by_principal.values():
            rows.sort(key=lambda x: x[0])
        return {
            "resolver": resolver,
            "resolve_event": resolve_event,
            "lockouts_by_principal": lockouts_by_principal,
            "reacts_by_principal": reacts_by_principal,
        }


def _auth_identity(e):
    return (str(e.get("account") or "").strip(), str(e.get("target") or e.get("domain") or "").strip(),
            str(e.get("target_host") or e.get("host") or "").strip(),
            str(e.get("sid") or e.get("target_sid") or e.get("subject_sid") or "").strip())
