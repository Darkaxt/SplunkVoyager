"""Supported actions, kept at pull time (v91; the owner: the parser is "inline", "to select what we support and analyze
it later"). Every record a family reads into an action SUPPORTED names is kept in normalised form, whether or not
any analysis reads it today: its family, action (the family's event type), the canonical fields that name its host,
process, session and accounts (a command line masked as it is kept, with the investigation-keyed fingerprint of
the command as read, so two commands differing only in a secret stay two), its source and its record reference. It is
kept before the graph keeps only examples, belongs to the pull that read it (dropped with it) and is never pruned
by compaction (an_obs). Analyses read it later (observations(ed, "action", analyzer="actions")): the Kerberos
analysis links explicit-credential events to the launch of their process from it, and closes that process at
its end."""
from voyager.analyzers.base import Analyzer

SUPPORTED = {"windows": {"4688": "", "1": "sysmon", "4689": "", "5": "sysmon"}}
"""What the pull keeps: {family: {action (event type): a word its channel or provider must hold, or ""}}. Windows
4688 and Sysmon 1 are process launches, 4689 and Sysmon 5 process ends. Adding an action here is a new input: records pulled before it was added
were not kept, so a case needs a rebuild of its investigation (a REPORT_SCOPE entry with "rebuild": True), while a
new reading of what is kept only needs the report regenerated. Authentication events are kept whole by the auth
store and unix actions by the linux module; they are not copied here."""

LAUNCHES = {"windows": {"4688": "", "1": "sysmon"}}
"""The process launches among them (SUPPORTED's shape): the evidence a case must hold for its windows to be read again
for this module (REPORT_SCOPE 91 "evidence"); ends alone have nothing to close."""

# the canonical fields kept per action: the ones that name its host, process, session and account (measured: about
# 370 bytes per kept launch with the store's indexes; the action and family are said once, not as fields again)
_LAUNCH = ("computer", "subject_account", "subject_logon_id", "target_logon_id", "process", "command_line")
_END = ("computer", "process_id", "process")
FIELDS = {("windows", "4688"): _LAUNCH + ("new_process_id",), ("windows", "1"): _LAUNCH + ("process_id",),
          ("windows", "4689"): _END, ("windows", "5"): _END}
MASKED = frozenset({"command_line"})


def qualified(word, fields):
    """The record's channel or provider holds `word` (SUPPORTED's test of an action needing one, e.g. Sysmon's 1):
    never another field, so a host or a command naming it is not taken for the provider."""
    return not word or word in f"{fields.get('channel') or ''} {fields.get('provider') or ''}".lower()


class Actions(Analyzer):
    name = "actions"
    title = "Supported actions"
    description = "the actions the families read that the pull keeps for later analyses"
    listed = False
    consumes = {fam: set(acts) for fam, acts in SUPPORTED.items()}
    keeps = ("action",)
    prefilter = r"4688|4689|sysmon"
    # raised whenever SUPPORTED, FIELDS or MASKED change: a window measured under an older selection (an_win.ver) is
    # not covered by this one, so its case needs a rebuild for what is kept now
    selection_version = 2           # 2: process ends kept, and the command's fingerprint
    # what version 2 adds to a body version 1 kept: a top-up compares held v1 bodies without it (mapper_store)
    topup_added = ("command_fp",)

    def observe(self, con, run, r):
        from voyager.analyzers.incident import evidence
        f, act = r["fields"], r["event_type"]
        word = SUPPORTED.get(r["family"], {}).get(act)
        if word is None or r["t"] is None:
            return False
        if not qualified(word, f):
            return False
        kept = {k: evidence.mask(str(f[k])) if k in MASKED else str(f[k])
                for k in FIELDS.get((r["family"], act), ()) if f.get(k) not in (None, "")}
        body = {"family": r["family"], "action": act, "fields": kept,
                "source": " · ".join(x for x in (r["idx"], r["st"]) if x)}
        command = str(f.get("command_line") or "").strip()
        if command and "command_line" in kept:
            body["command_fp"] = self.scoped(con, "command", command)
        if "computer" not in kept and r["host"]:
            body["host"] = r["host"]
        self.keep(con, run, r, "action", body)
        return True

    def coverage(self, entities_dir, found=0):
        """None: what it keeps is told by the analyses that read it."""
        return None


ANALYZER = Actions()
