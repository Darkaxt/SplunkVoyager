"""Oracle authentication parsers (from _raw): unified audit (oracle:audit:db), OS audit text (oracle:audit:text),
listener (oracle:listener:xml, context: a listener does not see authentication) and alert log (oracle:alert:xml).

  oracle:audit:db       LOGON rows: USERNAME, RETURNCODE, DB_NAME / CDB_NAME / CLUSTER_NAME, USERHOST, client
                        address, OS user, DBLINK_INFO
  oracle:audit:text     CONNECT records (length-prefixed fields): DATABASE USER, STATUS, PRIVILEGE, CLIENT USER,
                        USERHOST, CLIENT ADDRESS
  oracle:listener:xml   connections: source address, client host / user / program, service, result code
  oracle:alert:xml      "logon successful" blocks (context) and outbound "Fatal NI connect error" failures
"""
import re

ORA = {0: "success", 1017: "invalid username/password", 28000: "account locked", 28001: "password expired",
       28002: "success, password will expire", 1045: "user lacks CREATE SESSION privilege", 1005: "null password given",
       1031: "insufficient privileges", 28009: "SYS connection must be as SYSDBA or SYSOPER",
       28040: "no matching authentication protocol", 1040: "invalid character in password", 1004: "default username not supported",
       1035: "only users with RESTRICTED SESSION may log on", 1033: "initialization or shutdown in progress"}
TNS = {0: "connection established", 12514: "listener does not know the requested service", 12505: "listener does not know the SID",
       12541: "no listener", 12545: "target host or object does not exist", 12564: "connection refused",
       12170: "connect timeout", 12519: "no appropriate service handler", 12516: "no handler with a matching protocol stack",
       12518: "listener could not hand off the connection", 12537: "connection closed", 12547: "lost contact",
       12560: "protocol adapter error", 3136: "inbound connection timed out", 12528: "all handlers blocking new connections"}
def ora_result(code):
    if code in (0, 28002):
        return "success"
    if code == 1017:
        return "invalid credentials"
    if code == 28000:
        return "locked"
    if code == 28001:
        return "expired"
    return "other failure"


ADDR_HOST = re.compile(r"\(HOST=([^)]*)\)", re.I)
ADDR_PORT = re.compile(r"\(PORT=(\d+)\)", re.I)


def _client(addr):
    h, p = ADDR_HOST.search(addr or ""), ADDR_PORT.search(addr or "")
    return (h.group(1) if h else ""), (p.group(1) if p else "")


KV = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def p_audit_db(raw, ev):
    if 'ACTION_NAME="LOGON"' not in raw:
        return []
    f = dict(KV.findall(raw))
    try:
        code = int(f.get("RETURNCODE", ""))
    except ValueError:
        return []
    comment = f.get("COMMENT_TEXT", "")
    ip, port = _client(comment.split("Client address:", 1)[1] if "Client address:" in comment else "")
    dbl = re.search(r"SOURCE_DB_NAME=([^,)]+).*?DBLINK_NAME=([^,)]+)", comment)
    auth = re.search(r"Authenticated by: ([^;]+)", comment)
    return [dict(ev, kind="logon", account=f.get("USERNAME", ""), code=str(code), result=ora_result(code),
                 meaning=ORA.get(code, f"ORA-{code:05d}"),
                 target=f.get("DB_NAME", "") + (f" ({f['CDB_NAME']})" if f.get("CDB_NAME") else ""),
                 target_host=f.get("CLUSTER_NAME") or ev["host"], src_ip=ip, src_port=port, src_host=f.get("USERHOST", ""),
                 os_user=f.get("OS_USERNAME", ""), program="", privilege="", auth=auth.group(1).strip() if auth else "",
                 via=(f"db link {dbl.group(2)} from {dbl.group(1)}" if dbl else ""))]


TXT_FIELD = re.compile(r"(?m)^([A-Z][A-Z _]*?)\s*:\[(\d+)\] '")


def text_fields(raw):
    """Oracle OS audit record: NAME:[length] 'value' - the length is used to skip multi-line values exactly."""
    out, pos = {}, 0
    while True:
        m = TXT_FIELD.search(raw, pos)
        if not m:
            return out
        n = int(m.group(2))
        out.setdefault(m.group(1).strip(), raw[m.end():m.end() + n])
        pos = m.end() + n


def p_audit_text(raw, ev):
    if "'CONNECT'" not in raw and "ACTION NUMBER:[3] '100'" not in raw:
        return []
    f = text_fields(raw)
    if f.get("ACTION", "").strip().upper() != "CONNECT" and f.get("ACTION NUMBER") != "100":
        return []
    try:
        code = int(f.get("STATUS", ""))
    except ValueError:
        return []
    ip, port = _client(f.get("CLIENT ADDRESS", ""))
    user = f.get("DATABASE USER", "")
    return [dict(ev, kind="logon", account=("/ (OS authenticated)" if user == "/" else user), code=str(code),
                 result=ora_result(code), meaning=ORA.get(code, f"ORA-{code:05d}"),
                 target=f"DBID {f['DBID']}" if f.get("DBID") else "", target_host=ev["host"], src_ip=ip, src_port=port,
                 src_host=f.get("USERHOST", ""), os_user=f.get("CLIENT USER", ""), program="",
                 privilege=f.get("PRIVILEGE", "") if f.get("PRIVILEGE", "NONE") != "NONE" else "", auth="", via="")]


LSN = re.compile(r"\* \(CONNECT_DATA=(.*?)\) \* \(ADDRESS=\(PROTOCOL=\w+\)\(HOST=([^)]*)\)\(PORT=(\d+)\)\) \* (\w+) \* (\S+) \* (\d+)", re.S)


def _cd(s, k):
    m = re.search(r"\(" + k + r"=([^)]*)\)", s, re.I)
    return m.group(1) if m else ""


def p_listener(raw, ev):
    out = []
    lh = re.search(r"host_id='([^']*)'", raw)
    for m in LSN.finditer(raw):
        cd, code = m.group(1), int(m.group(6))
        out.append(dict(ev, kind="connection", account=_cd(cd, "USER"), code=str(code),
                        result="success" if code == 0 else "other failure", meaning=TNS.get(code, f"TNS-{code:05d}"),
                        target=_cd(cd, "SERVICE_NAME") or _cd(cd, "SID") or m.group(5),
                        target_host=lh.group(1) if lh else ev["host"], src_ip=m.group(2), src_port=m.group(3),
                        src_host=_cd(cd, "HOST"), os_user=_cd(cd, "USER"), program=_cd(cd, "PROGRAM"), privilege="",
                        auth="", via=m.group(4)))
    return out


ALERT_LOGON = re.compile(r"(\S+?)\(\d+\):Session \([\d,]+\): (\S+) logon (successful|failed|denied): DB Logon User: ([^,]+), "
                         r"Remote Machine: ([^,]+), Program: (.*?), OS User: (\S+)")
ALERT_IP = re.compile(r"Session \(([\d,]+)\): \S+ logon \w+: Client IP Address: (\S+)")
NI = re.compile(r"Fatal NI connect error (\d+), connecting to:\s*(\(.*?)(?:\n\s*\n|\n\s+VERSION|\Z)", re.S)


def p_alert(raw, ev):
    out = []
    ips = {m.group(1): m.group(2) for m in ALERT_IP.finditer(raw)}
    for m in ALERT_LOGON.finditer(raw):
        sess = re.search(r"Session \(([\d,]+)\)", raw[m.start():m.end()])
        ok = m.group(3) == "successful"
        out.append(dict(ev, kind="alert logon", account=m.group(4).strip(), code="", result="success" if ok else "other failure",
                        meaning=f"{m.group(2)} logon {m.group(3)}", target=m.group(1), target_host=ev["host"],
                        src_ip=ips.get(sess.group(1) if sess else "", ""), src_port="", src_host=m.group(5).strip(),
                        os_user=m.group(7), program=m.group(6).strip(), privilege="", auth="", via=""))
    for m in NI.finditer(raw):
        desc, code = m.group(2), int(m.group(1))
        cid = re.search(r"CID=\(PROGRAM=[^)]*\)\(HOST=([^)]*)\)", desc, re.I)
        cid_host = cid.group(1) if cid else ""
        dest = [h for h in re.findall(r"\(HOST=([^)]*)\)", desc, re.I) if h.lower() != cid_host.lower()]
        out.append(dict(ev, kind="outbound failure", account=_cd(desc, "USER"), code=str(code), result="other failure",
                        meaning=TNS.get(code, f"TNS-{code:05d}"), target=_cd(desc, "SERVICE_NAME") or _cd(desc, "SID"),
                        target_host=", ".join(dict.fromkeys(dest)), src_ip="", src_port="", src_host=ev["host"],
                        os_user=_cd(desc, "USER"), program=_cd(desc, "PROGRAM"), privilege="", auth="", via=""))
    return out



SOURCETYPES = [("oracle:audit:db", p_audit_db), ("oracle:audit:text", p_audit_text), ("oracle:listener", p_listener),
               ("oracle:alert", p_alert)]
