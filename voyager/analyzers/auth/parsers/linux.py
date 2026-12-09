"""Linux authentication parsers (from _raw): sshd Accepted / Failed / Invalid user, pam authentication failure,
faillock."""
import re

SSH = [(re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)"), "success"),
       (re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)"), "invalid credentials"),
       (re.compile(r"(Invalid) user (\S+) from (\S+)(?: port (\d+))?"), "invalid credentials")]


def p_linux(raw, ev):
    if "sshd" not in raw and "pam_" not in raw and "faillock" not in raw:
        return []
    out = []
    for rx, res in SSH:
        m = rx.search(raw)
        if m:
            out.append(dict(ev, kind="logon", account=m.group(2), code="sshd", result=res, meaning=f"sshd {m.group(1).lower()}",
                            target="ssh", target_host=ev["host"], src_ip=m.group(3), src_port=m.group(4) or "", src_host="",
                            os_user="", program="sshd", privilege="", auth=m.group(1), via=""))
            return out
    m = re.search(r"authentication failure;.*?rhost=(\S*)\s+user=(\S+)", raw)
    if m:
        return [dict(ev, kind="logon", account=m.group(2), code="pam", result="invalid credentials", meaning="pam authentication failure",
                     target=(re.search(r"\b(\w[\w-]*)(?:\[\d+\])?: pam_", raw) or [None, ""])[1], target_host=ev["host"],
                     src_ip=m.group(1), src_port="", src_host="", os_user="", program="", privilege="", auth="pam", via="")]
    m = re.search(r"(?:Consecutive login failures for user|faillock.*?user) (\S+) account temporarily locked", raw)
    if m:
        return [dict(ev, kind="logon", account=m.group(1), code="faillock", result="locked", meaning="account temporarily locked",
                     target="", target_host=ev["host"], src_ip="", src_port="", src_host="", os_user="", program="", privilege="",
                     auth="pam_faillock", via="")]
    return []



SOURCETYPES = [("linux", p_linux), ("secure", p_linux), ("syslog", p_linux), ("auth", p_linux)]
