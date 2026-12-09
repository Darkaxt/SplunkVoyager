"""Windows Security logon parsers (from _raw): 4624, 4625, 4648, 4740, 4771, 4776 (key=value or XML rendering)."""
import re

WIN = {"0xc000006a": "bad password", "0xc0000064": "user name does not exist", "0xc000006d": "bad user name or authentication information",
       "0xc0000234": "account locked out", "0xc0000072": "account disabled", "0xc0000193": "account expired",
       "0xc0000071": "password expired", "0xc0000224": "password must change", "0xc000006f": "outside logon hours",
       "0xc0000070": "workstation restriction", "0xc000015b": "logon type not granted", "0x0": "success"}

WIN_KV = re.compile(r"(?:Data Name=['\"](\w+)['\"]>([^<]*)<|<(EventID|Computer)>([^<]*)<|\b(\w+)=(?:'([^']*)'|\"([^\"]*)\"|(\S+)))")


def p_windows(raw, ev):
    if not re.search(r"(EventID[=>]['\"]?)(4624|4625|4648|4740|4771|4776)\b", raw):
        return []
    f = {}
    for m in WIN_KV.finditer(raw):
        k = m.group(1) or m.group(3) or m.group(5)
        v = m.group(2) if m.group(1) else m.group(4) if m.group(3) else next((x for x in m.group(6, 7, 8) if x is not None), "")
        f.setdefault(k, v)
    eid = f.get("EventID", "")
    status = (f.get("SubStatus") if f.get("SubStatus", "0x0").lower() not in ("0x0", "") else f.get("Status", "")) or ""
    status = status.lower()
    if eid == "4624":
        res, meaning = "success", f"logon type {f.get('LogonType', '?')}"
    elif eid == "4740":
        res, meaning = "locked", "account locked out"
    elif eid == "4648":
        res, meaning = "success", "logon with explicit credentials"
    elif eid in ("4776", "4771") and status in ("0x0", ""):
        res, meaning = "success", "credential validation"
    else:
        res = {"0xc0000234": "locked", "0xc0000071": "expired", "0xc0000193": "expired"}.get(status, "invalid credentials"
              if status in ("0xc000006a", "0xc0000064", "0xc000006d", "0x18", "0x17") or eid == "4625" else "other failure")
        meaning = WIN.get(status, status or "failure")
    ip = f.get("IpAddress", "")
    return [dict(ev, kind="logon", account=f.get("TargetUserName", ""), code=f"{eid} {status}".strip(), result=res,
                 meaning=meaning, target=f.get("TargetDomainName", ""), target_host=f.get("Computer") or ev["host"],
                 src_ip="" if ip in ("-", "::1", "127.0.0.1") else ip, src_port=f.get("IpPort", ""),
                 src_host=(f.get("WorkstationName", "") if f.get("WorkstationName", "-") != "-" else "")
                 or (f.get("CallerComputerName", "") if f.get("CallerComputerName", "-") != "-" else ""),
                 os_user=f.get("SubjectUserName", ""), program=f.get("ProcessName", ""), privilege="",
                 auth=f.get("AuthenticationPackageName", "") or f.get("LogonProcessName", ""), via="")]



SOURCETYPES = [("wineventlog", p_windows), ("xmlwineventlog", p_windows)]
