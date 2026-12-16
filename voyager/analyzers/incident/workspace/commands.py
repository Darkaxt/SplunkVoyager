"""Commands and the network targets they name, linked to the requests and ids seen elsewhere."""
import re

from voyager.analyzers.incident.win_match import _short_proc
from voyager.analyzers.incident.workspace.interpret import _interpret_json_event


_CMD_URL_RE = re.compile(r"https?://([^\s\"'<>|;)]+)", re.I)
_CMD_BIN_RE = re.compile(r"^(?:[\w./\\-]*/)?(curl|wget|fetch|http|python[23]?|perl|ruby|php|bash|sh|nc|ncat|ssh|scp|sftp|powershell|pwsh|invoke-webrequest|iwr)\b", re.I)
_CMD_METHOD_RE = re.compile(r"(?:^|\s)-X\s*([A-Z]{3,10})\b|\b(GET|POST|PUT|DELETE|PATCH|HEAD)\b")


def _extract_cmd_targets(cmd):
    """Extract binary, target hostnames/IPs, URL paths, and HTTP method from a rebuilt shell command."""
    s = str(cmd or "").strip()
    if not s:
        return None
    m_bin = _CMD_BIN_RE.match(s)
    binary = m_bin.group(1).lower() if m_bin else _short_proc(s.split()[0]).lower()
    hosts, paths, urls = set(), set(), []
    for m in _CMD_URL_RE.finditer(s):
        full = m.group(0).rstrip(".,;\"'")
        rest = m.group(1).rstrip(".,;\"'")
        host_port, sep, path_part = rest.partition("/")
        host_only = host_port.split("@")[-1].split(":")[0].strip().lower()
        if host_only and len(host_only) >= 3:
            hosts.add(host_only)
        if sep and path_part:
            p_clean = "/" + path_part.split("?", 1)[0].split("#", 1)[0].strip()
            if len(p_clean) >= 4:
                paths.add(p_clean.lower())
        if full not in urls:
            urls.append(full)
    m_meth = _CMD_METHOD_RE.search(s)
    method = (m_meth.group(1) or m_meth.group(2) or "").upper() if m_meth else ""
    return {"binary": binary, "cmd": s, "hosts": hosts, "paths": paths, "urls": urls, "method": method}


def _correlate_commands_and_ids(out_eps):
    """Directly link process-execution command episodes (e.g. auditd curl/wget) with Suricata/IDS alert
    episodes via shared URL path, destination hostname/IP, user-agent + tight time overlap, or shared host/IP
    within 15 minutes. Mutates episodes in-place with `ids_matches` and `cmd_matches` and returns matched link
    descriptors for `_build_relations()` and `_structured_answers()`."""
    from voyager.analyzers.anomalies import rules as _rules

    cmd_eps = []
    ids_eps = []
    for ep in out_eps:
        # Collect rebuilt commands from interpreted events & episode kinds
        cmds = []
        seen_cmd = set()
        for ev in (ep.get("events") or []):
            t_ev = ev[0] if len(ev) > 0 else ep.get("t")
            h_ev = ev[1] if len(ev) > 1 else ""
            raw_ev = ev[2] if len(ev) > 2 else ""
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            c_txt = str(flds.get("ps_decoded") or flds.get("decoded_command") or flds.get("command") or "").strip()
            if c_txt and c_txt not in seen_cmd:
                seen_cmd.add(c_txt)
                info = _extract_cmd_targets(c_txt)
                if info:
                    info.update(t=t_ev, host=h_ev, user=flds.get("user") or "", parent=flds.get("parent") or "")
                    cmds.append(info)
        for k in (ep.get("kinds") if isinstance(ep.get("kinds"), list) else ()):
            kf = k.get("fields") or {}
            c_txt = str(kf.get("command") or "").strip()
            if k.get("raw") and ('"EXECVE"' in str(k["raw"]) or '"SYSCALL"' in str(k["raw"])):
                j_res = _interpret_json_event(str(k["raw"]))
                if j_res and j_res[1].get("command"):
                    c_txt = j_res[1]["command"]
            if c_txt and c_txt not in seen_cmd:
                seen_cmd.add(c_txt)
                info = _extract_cmd_targets(c_txt)
                if info:
                    info.update(t=k.get("t") or ep.get("t"), host=(ep.get("hosts") or [""])[0],
                                user=kf.get("user") or "", parent=kf.get("parent") or "")
                    cmds.append(info)
        if cmds:
            ep_hosts = {str(h).lower() for h in (ep.get("hosts") or ()) if h}
            ep_ents = {str(x.get("value") or "").lower() for x in (ep.get("ents") or ()) if x.get("value")}
            cmd_eps.append({"ep": ep, "cmds": cmds, "hosts": ep_hosts, "ents": ep_ents})

        # Collect Suricata / IDS alert metadata from episode detections & raw events
        is_ids = any(d.get("rule") == "ids.alert" for d in (ep.get("det_items") or ())) or (
            "suricata" in str(ep.get("source") or "").lower() or "ids" in str(ep.get("cats") or ())
        )
        if is_ids:
            sigs, src_ips, dst_ips, http_hosts, http_paths, uas = [], set(), set(), set(), set(), set()
            for ev in (ep.get("events") or []):
                raw_ev = ev[2] if len(ev) > 2 else ""
                a = _rules.ids_alert(raw_ev)
                if a:
                    if a.get("signature") and a["signature"] not in sigs:
                        sigs.append(a["signature"])
                    if a.get("src"):
                        src_ips.add(a["src"].lower())
                    if a.get("dst"):
                        dst_ips.add(a["dst"].lower())
                    if a.get("http_host"):
                        http_hosts.add(a["http_host"].lower())
                    if a.get("http_url"):
                        p_clean = a["http_url"].split("?", 1)[0].split("#", 1)[0].strip().lower()
                        if len(p_clean) >= 4:
                            http_paths.add(p_clean)
                    if a.get("user_agent"):
                        uas.add(a["user_agent"].lower())
            # Also collect entities attached to the IDS episode (IPs, domains, hosts, URLs)
            for x in (ep.get("ents") or ()):
                vl = str(x.get("value") or "").strip().lower()
                if not vl:
                    continue
                if x.get("typ") == "ip":
                    dst_ips.add(vl)
                elif x.get("typ") in ("domain", "host"):
                    http_hosts.add(vl)
                elif x.get("typ") == "url":
                    if "/" in vl:
                        http_paths.add("/" + vl.split("/", 1)[1].split("?", 1)[0])
            ep_hosts = {str(h).lower() for h in (ep.get("hosts") or ()) if h}
            if not sigs:
                sigs = [ep.get("headline") or ep.get("what") or "IDS alert"]
            ids_eps.append({
                "ep": ep, "sigs": sigs, "src_ips": src_ips, "dst_ips": dst_ips,
                "http_hosts": http_hosts, "http_paths": http_paths, "uas": uas, "hosts": ep_hosts,
            })

    def _window_delta(ep_a, ep_b):
        a0, a1 = ep_a.get("t"), ep_a.get("t1") if ep_a.get("t1") is not None else ep_a.get("t")
        b0, b1 = ep_b.get("t"), ep_b.get("t1") if ep_b.get("t1") is not None else ep_b.get("t")
        if a0 is None or b0 is None:
            return None
        if a1 < b0:
            return int(b0 - a1)
        if b1 < a0:
            return int(a0 - b1)
        return 0

    links_out = []
    for ce in cmd_eps:
        ep_c = ce["ep"]
        for ie in ids_eps:
            ep_i = ie["ep"]
            if ep_c["id"] == ep_i["id"]:
                continue
            delta = _window_delta(ep_c, ep_i)
            best = None
            for c in ce["cmds"]:
                reasons = []
                score = 0
                target_hit = ""
                # 1. Exact URI path match (strongest signal)
                shared_paths = sorted(p for p in c["paths"] if p in ie["http_paths"]
                                      or any(ip_p in p or p in ip_p for ip_p in ie["http_paths"] if len(ip_p) >= 6))
                if shared_paths:
                    score += 5
                    target_hit = shared_paths[0]
                    reasons.append(f"URL path {shared_paths[0]}")
                # 2. Target hostname / domain / IP in command URL matches Suricata http.hostname / tls.sni / dst_ip
                ids_all_targets = ie["http_hosts"] | ie["dst_ips"] | ie["src_ips"] | ie["hosts"]
                shared_hosts = sorted(h for h in c["hosts"] if h in ids_all_targets
                                      or any(h.split(".")[0] == ih.split(".")[0] and len(h.split(".")[0]) >= 4
                                             for ih in ids_all_targets if not re.fullmatch(r"[\d.]+", h)))
                if shared_hosts:
                    score += 4
                    target_hit = target_hit or shared_hosts[0]
                    reasons.append(f"target {shared_hosts[0]}")
                # 3. User-Agent matches command binary (e.g. curl/7.x) within 15 minutes
                ua_match = any(c["binary"] in ua for ua in ie["uas"] if len(c["binary"]) >= 3)
                if ua_match and (delta is None or delta <= 900):
                    score += 3
                    reasons.append(f"UA matches {c['binary']}")
                # 4. Shared source/sensor host or IP entity between command episode and IDS episode within 15 min
                shared_ep_ent = sorted((ce["hosts"] | ce["ents"]) & (ie["hosts"] | ie["src_ips"] | ie["dst_ips"]))
                if shared_ep_ent and (delta is None or delta <= 900):
                    score += 2
                    target_hit = target_hit or shared_ep_ent[0]
                    reasons.append(f"shared {shared_ep_ent[0]}")
                if score >= 3 and (delta is None or delta <= 3600 or score >= 5):
                    cand = (score, -(delta or 0), c, ", ".join(reasons), target_hit or (c["urls"][0] if c["urls"] else c["binary"]))
                    if best is None or cand[:2] > best[:2]:
                        best = cand
            if best is None:
                continue
            _, _, c_win, via_txt, tgt_s = best
            ep_c.setdefault("ids_matches", []).append({
                "ep": ep_i["id"], "signature": ie["sigs"][0], "via": via_txt,
                "delta_s": delta, "target": tgt_s, "binary": c_win["binary"],
            })
            ep_i.setdefault("cmd_matches", []).append({
                "ep": ep_c["id"], "binary": c_win["binary"], "cmd": c_win["cmd"],
                "user": c_win.get("user") or "", "parent": c_win.get("parent") or "",
                "via": via_txt, "delta_s": delta, "target": tgt_s,
            })
            links_out.append({
                "cmd_ep": ep_c["id"], "ids_ep": ep_i["id"],
                "binary": c_win["binary"], "cmd": c_win["cmd"],
                "signature": ie["sigs"][0], "via": via_txt, "target": tgt_s,
                "src_host": c_win.get("host") or (ep_c.get("hosts") or [""])[0],
                "dst": next(iter(c_win["hosts"]), "") or next(iter(ie["http_hosts"] | ie["dst_ips"]), ""),
                "t0": min(x for x in (ep_c.get("t"), ep_i.get("t")) if x is not None) if (ep_c.get("t") or ep_i.get("t")) else None,
                "t1": max(x for x in (ep_c.get("t1") or ep_c.get("t"), ep_i.get("t1") or ep_i.get("t")) if x is not None) if (ep_c.get("t") or ep_i.get("t")) else None,
                "sev": "high" if ("high" in (ep_c.get("sev"), ep_i.get("sev"))) else "medium",
            })
    return links_out
