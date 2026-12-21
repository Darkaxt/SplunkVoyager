"""The attack phases (label, ATT&CK techniques, recommended action) and the phase of each detection rule."""
import re


# (key, label, ATT&CK techniques, recommended action)
PHASES = (
    ("probing", "Probing and reconnaissance", "T1595",
     "Review the probed endpoints and block the probing addresses at the perimeter unless they are expected."),
    ("guessing", "Credential access", "T1110",
     "Block or rate-limit the guessing sources and review the targeted accounts' later logons."),
    ("valid", "Initial access", "T1078",
     "Confirm with each account's owner whether the logon was theirs; if not, disable the account, end its sessions "
     "and review what it did."),
    ("access", "Initial access", "T1190",
     "Check the targeted application for the exploited flaw (input handling, patch level), review what it returned "
     "to the requester, and look for accounts, files and sessions created after the step."),
    ("execution", "Execution", "T1059",
     "Inspect the host for processes, scheduled jobs and files created by the injected commands; block the "
     "addresses they downloaded from."),
    ("persistence", "Persistence", "T1505.003",
     "Search the web roots for unexpected script files; preserve a copy, then remove them."),
    ("created", "Persistence", "T1136",
     "Check who created the account, whether it was expected and whether it signed in afterwards; disable the "
     "accounts that were not expected."),
    ("account", "Account manipulation", "T1098",
     "Check who added whom to which group or role and whether the account then used the new rights; remove the "
     "memberships and roles that were not expected."),
    ("service", "Persistence", "T1543.003",
     "Check each installed service's binary path, who installed it and whether it was expected; stop and remove the "
     "services that were not."),
    ("task", "Persistence", "T1053.005",
     "Check each scheduled task's action (what it runs), its author and its trigger, and whether it was expected; "
     "disable and remove the tasks that were not."),
    ("autostart", "Persistence", "T1053.005, T1543.003, T1546.003, T1547.001",
     "Inspect the host for the scheduled tasks, services, WMI event subscriptions and Run keys the commands created; "
     "remove those that were not expected."),
    ("cron", "Persistence", "T1053.003",
     "Inspect cron entries and scheduled jobs on the host; preserve a copy and remove any that were not expected."),
    ("systemd", "Persistence", "T1543.002",
     "Inspect systemd unit files on the host and disable or remove any services that were not expected."),
    ("ssh_keys", "Account manipulation", "T1098.004",
     "Review SSH authorized_keys entries and recent SSH logons; remove any keys that were not expected."),
    ("profile", "Persistence", "T1546.004",
     "Review shell profile and initialization files on the host; revert any edits that were not expected."),
    ("linux_persist", "Persistence", "",
     "Inspect the touched Linux persistence files (cron jobs, systemd units, SSH authorized_keys, shell profiles) "
     "on the host; preserve a copy and revert any changes that were not expected."),
    ("credentials", "Credential access", "T1552",
     "Rotate every credential and key that appeared in clear, and stop the source from logging them."),
    ("exfil", "Collection and exfiltration", "T1560, T1048",
     "Establish what data left and where it went; block the destinations and review the accounts that ran the "
     "tools."),
    ("c2", "Command and control", "T1071",
     "Isolate the hosts that talked to the flagged destinations and block those destinations."),
    ("network", "Other network alerts", "",
     "Triage the IDS alerts against the hosts' own logs."),
    ("follow", "New sources and spikes", "",
     "Confirm whether they are expected changes or activity caused by the steps above."),
)


PHASE = {p[0]: p for p in PHASES}


RULE_PHASE = {"web.sqli": "access", "web.traversal": "access", "web.xss": "access", "web.injection": "access",
              "web.cmd": "execution", "exec.download": "execution", "web.shell": "persistence", "leak.secret": "credentials",
              "leak.key": "credentials", "leak.kerb_hash": "credentials", "leak.tool": "exfil", "timeline.volume": "follow",    # a byte spike is not data taken out
              "timeline.new": "follow", "timeline.spike": "follow", "timeline.back": "follow", "timeline.busy": "follow",
              "timeline.offhours": "follow", "timeline.http": "follow", "timeline.secret": "follow",
              "timeline.size": "follow",
              # spec R3: detections read through the families
              "win.explicit": "valid", "win.privileges": "valid", "win.account": "created",
              "win.group": "account", "win.rc4": "credentials", "win.kerb.asrep": "credentials",
              "win.kerb.delegation": "access", "win.kerb.ntlmv1": "credentials",
              "win.task": "task",
              "win.service": "service", "win.webshell": "execution", "unix.sudo": "execution",
              "unix.revshell": "execution", "unix.tmpexec": "execution", "leak.token": "credentials",
              "ps.encoded": "execution", "ps.cradle": "execution", "ps.evasion": "execution",
              "ps.creds": "credentials", "ps.lateral": "execution", "ps.persistence": "autostart",
              "ps.discovery": "follow",
              "ocsf.finding": "access",
              "auth.guessing": "guessing", "auth.valid": "valid", "auth.external_ip": "access",
              "kerb.kerberoast": "credentials", "kerb.asrep_roast": "credentials", "kerb.delegation": "access",
              "kerb.ntlmv1_downgrade": "credentials", "kerb.preauth_burst": "guessing", "kerb.privileged_sid": "valid",
              "kerb.hash_dump": "credentials", "kerb.rc4_downgrade": "credentials", "kerb.ticketless": "credentials",
              "kerb.explicit_remote": "valid",
              # module 1, identity: an account used after MFA was pushed until accepted, or its session taken over
              "identity.mfa_after_denials": "valid", "identity.session_new_address": "valid",
              "identity.mfa_denied": "guessing",
              # module 2, dns: a flow after a name was resolved, or one no single name can be tied to, is what followed
              "dns.resolved_flow": "follow", "dns.unattributed_flow": "follow",
              # module 3, secrets: a secret read or changed in a store is credential access; a refused operation
              # probes; a role or group grant and a special-privilege logon read as the Windows rules for the same
              # events do (win.group, win.privileges): a membership or role added is account manipulation
              "secrets.read": "credentials", "secrets.change": "credentials", "secrets.denied": "probing",
              "secrets.grant": "account", "secrets.special": "valid",
              # module 4, linux: observed process execution, privilege transitions, persistence touches and socket attempts
              "linux.exec": "execution", "linux.privilege": "execution",
              "linux.persistence": "linux_persist", "linux.socket_attempt": "follow",
              # module 5, cloud: console sign-ins, role delegations, control-plane and SaaS changes
              "cloud.console_signin": "valid", "cloud.delegation": "valid",
              "cloud.api_change": "account", "cloud.saas_change": "account",
              # module 6, tracing: cross-application transaction chains, failures and ambiguous correlation IDs
              "tracing.chain": "follow", "tracing.failure": "follow", "tracing.ambiguous_id": "follow",
              # module 7, app_audit: application config/record changes, authorization denials, and error bursts
              "app_audit.change": "account", "app_audit.authz_deny": "probing", "app_audit.error_burst": "follow",
              # module 8, directory: LDAP bind anomalies, directory reconnaissance and object changes
              "directory.bind_anomaly": "guessing", "directory.recon": "probing",
              "directory.object_change": "account",
              # module 9, mail: outbound external exfiltration, spoofing, phishing fan-out and relay failures
              "mail.exfil": "exfil", "mail.spoofing": "probing",
              "mail.fanout": "probing", "mail.relay_failure": "follow",
              # module 10, firewall: IPS/threat alerts, port/host scans, deny bursts and direct-IP flows
              "firewall.threat_alert": "network", "firewall.port_scan": "probing",
              "firewall.deny_burst": "follow", "firewall.direct_ip_flow": "follow",
              # K3: a network analysis run's payloads by category and stage, and its credentials in URLs
              "net.probing": "probing", "net.access": "access", "net.execution": "execution",
              "net.creds": "credentials"}


ENTRY = ("valid", "access", "execution")


_CLOUD_ENTRY_RULES = frozenset({"cloud.console_signin", "cloud.delegation"})


_UNVERIFIED_BURST_RULES = frozenset({
    "kerb.kerberoast", "kerb.asrep_roast", "kerb.preauth_burst",
    "kerb.rc4_downgrade", "kerb.ntlmv1_downgrade", "kerb.ticketless",
    "kerb.privileged_sid", "kerb.hash_dump", "kerb.explicit_remote",
    "auth.guessing",
})


SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


_LINUX_PERSIST_CLASSES = (
    ("cron", "cron", "T1053.003"),
    ("systemd unit", "systemd", "T1543.002"),
    ("authorized_keys", "ssh_keys", "T1098.004"),
    ("shell profile", "profile", "T1546.004"),
)


def _linux_persist_classes(f):
    detail = (f.get("detail") or "").lower()
    matched = [(ph, tech) for cls, ph, tech in _LINUX_PERSIST_CLASSES if f"{cls}:" in detail]
    if matched:
        return matched
    title = (f.get("title") or "").lower()
    return [(ph, tech) for cls, ph, tech in _LINUX_PERSIST_CLASSES if cls in title]


def phase_of(f):
    if f["rule"] == "ids.alert":
        text = f"{f.get('signature', '')} {f.get('detail', '')}".lower()
        if re.search(r"scan|recon|probe|enumerat", text):
            return "probing"
        if re.search(r"trojan|malware|botnet|\bc2\b|cnc|command and control|beacon", text):
            return "c2"
        if re.search(r"web ?shell", text):
            return "persistence"
        if re.search(r"exploit|attack|injection|web_server|overflow|rce|remote code execution", text):
            return "access"
        if re.search(r"\bexec\b|command|cmdlet|powershell", text):     # a command sent or its output returned
            return "execution"
        return "network"
    if f["rule"] == "linux.persistence":
        classes = _linux_persist_classes(f)
        if len(classes) == 1:
            return classes[0][0]
        return "linux_persist"
    if f["rule"] in _CLOUD_ENTRY_RULES:
        return "valid" if str(f.get("outcome") or "").strip().lower() == "success" else "follow"
    if f["rule"] == "mail.exfil":
        return "exfil" if str(f.get("outcome") or "").strip().lower() == "success" else "follow"
    return RULE_PHASE.get(f["rule"], "follow")


def _phase(s):
    label, tech = PHASE[s["phase"]][1], PHASE[s["phase"]][2]
    if s["phase"] == "linux_persist":
        tech = ", ".join(t for _, t in _linux_persist_classes(s.get("f") or {}))
    return label + (f" ({tech})" if tech else "")
