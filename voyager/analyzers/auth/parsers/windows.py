"""Windows Security logon & Kerberos ticket parsers (from _raw):
4624, 4625, 4648, 4740, 4768, 4769, 4770, 4771, 4776 (key=value or XML rendering)."""
import re

WIN = {"0xc000006a": "bad password", "0xc0000064": "user name does not exist", "0xc000006d": "bad user name or authentication information",
       "0xc0000234": "account locked out", "0xc0000072": "account disabled", "0xc0000193": "account expired",
       "0xc0000071": "password expired", "0xc0000224": "password must change", "0xc000006f": "outside logon hours",
       "0xc0000070": "workstation restriction", "0xc000015b": "logon type not granted", "0x0": "success",
       # Kerberos KDC / AP status codes (4768 / 4769 / 4771)
       "0x6": "Kerberos unknown principal", "0x7": "Kerberos unknown service SPN",
       "0xc": "Kerberos KDC policy rejected", "0xe": "Kerberos encryption type unsupported",
       "0x12": "Kerberos account disabled/locked/expired", "0x17": "Kerberos password expired",
       "0x18": "Kerberos pre-auth failed (bad password)", "0x19": "Kerberos pre-auth required",
       "0x1f": "Kerberos integrity check failed", "0x20": "Kerberos ticket expired",
       "0x24": "Kerberos ticket/authenticator mismatch", "0x25": "Kerberos clock skew too great",
       "0x29": "Kerberos decrypt/key error", "0x3c": "Kerberos generic error",
       "0x44": "Kerberos wrong realm"}

WIN_KV = re.compile(r"(?:Data Name=['\"](\w+)['\"]>([^<]*)<|<(EventID|Computer)>([^<]*)<|\b(\w+)=(?:'([^']*)'|\"([^\"]*)\"|(\S+)))")


def _norm_hex(code):
    s = str(code or "").strip().lower()
    if not s:
        return ""
    if s.startswith("0x"):
        try:
            return hex(int(s, 16))
        except ValueError:
            return s
    return s


def _clean_ip(ip):
    s = str(ip or "").strip()
    if s.lower().startswith("::ffff:") and "." in s:
        s = s[7:]
    return "" if s in ("", "-", "::1", "127.0.0.1") else s


def p_windows(raw, ev):
    if not re.search(r"(EventID[=>]['\"]?)(4624|4625|4648|4740|4768|4769|4770|4771|4776)\b", raw):
        return []
    f = {}
    for m in WIN_KV.finditer(raw):
        k = m.group(1) or m.group(3) or m.group(5)
        v = m.group(2) if m.group(1) else m.group(4) if m.group(3) else next((x for x in m.group(6, 7, 8) if x is not None), "")
        f.setdefault(k, v)
    eid = f.get("EventID", "")
    raw_st = (f.get("SubStatus") if f.get("SubStatus", "0x0").lower() not in ("0x0", "") else (f.get("Status") or f.get("FailureCode") or "")) or ""
    status = _norm_hex(raw_st)
    kind = "logon"
    via = ""
    auth_pkg = f.get("AuthenticationPackageName", "") or f.get("LogonProcessName", "")
    if eid in ("4768", "4769", "4770"):
        # Kerberos TGT / TGS / Renewal events: kept whole in auth_block as kind="kerberos"
        # so logon counts stay exact while the Kerberos analyzer has full DC ticket telemetry.
        kind = "kerberos"
        auth_pkg = "Kerberos"
        svc = f.get("ServiceName", "")
        enc = _norm_hex(f.get("TicketEncryptionType", ""))
        via = f"{svc} ({enc})" if (svc and enc) else (svc or enc)
        if status in ("0x0", ""):
            res = "success"
            meaning = {"4768": "Kerberos TGT granted", "4769": "Kerberos service ticket granted",
                       "4770": "Kerberos ticket renewed"}[eid]
        else:
            res = {"0x12": "locked", "0x17": "expired"}.get(
                status, "invalid credentials" if status in ("0x18", "0x6") else "other failure")
            meaning = WIN.get(status, status or "Kerberos failure")
    elif eid == "4624":
        res, meaning = "success", f"logon type {f.get('LogonType', '?')}"
    elif eid == "4740":
        res, meaning = "locked", "account locked out"
    elif eid == "4648":
        res, meaning = "success", "logon with explicit credentials"
        tsrv = f.get("TargetServerName", "")
        if tsrv and tsrv != "-":
            via = f"explicit -> {tsrv}"
    elif eid in ("4776", "4771") and status in ("0x0", ""):
        res, meaning = "success", "credential validation"
        if eid == "4771":
            auth_pkg = auth_pkg or "Kerberos"
    else:
        if eid == "4771":
            auth_pkg = auth_pkg or "Kerberos"
        res = {"0xc0000234": "locked", "0x12": "locked", "0xc0000071": "expired",
               "0xc0000193": "expired", "0x17": "expired"}.get(
            status, "invalid credentials"
            if status in ("0xc000006a", "0xc0000064", "0xc000006d", "0x18", "0x6") or eid == "4625"
            else "other failure")
        meaning = WIN.get(status, status or "failure")
    ip = _clean_ip(f.get("IpAddress", "") or f.get("ClientAddress", ""))
    return [dict(ev, kind=kind, account=f.get("TargetUserName", ""), code=f"{eid} {status}".strip(), result=res,
                 meaning=meaning, target=f.get("TargetDomainName", ""), target_host=f.get("Computer") or ev["host"],
                 src_ip=ip, src_port=f.get("IpPort", ""),
                 src_host=(f.get("WorkstationName", "") if f.get("WorkstationName", "-") != "-" else "")
                 or (f.get("CallerComputerName", "") if f.get("CallerComputerName", "-") != "-" else ""),
                 os_user=f.get("SubjectUserName", ""), program=f.get("ProcessName", ""), privilege="",
                 auth=auth_pkg, via=via)]



SOURCETYPES = [("wineventlog", p_windows), ("xmlwineventlog", p_windows)]
