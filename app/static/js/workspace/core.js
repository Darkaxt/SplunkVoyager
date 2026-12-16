/* SplunkVoyager Investigation Workstation — OGI-inspired pure-JS + HTML5 Canvas 2D Maltego UI.
 * Zero third-party runtime dependencies, zero raw markup string sinks (all DOM built via safe helpers),
 * works identically live against Flask and embedded inside the single-file offline HTML export.
 */
"use strict";

  const NS = "http://www.w3.org/2000/svg";
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") n.className = v;
        else if (k === "text") n.textContent = String(v);
        else if (k === "style" && typeof v === "object") Object.assign(n.style, v);
        else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
        else if (k === "value" && ("value" in n)) n.value = v;
        else if (k === "checked" && ("checked" in n)) n.checked = Boolean(v);
        else if (k === "disabled" && ("disabled" in n)) n.disabled = Boolean(v);
        else if (k === "hidden") n.hidden = Boolean(v);
        else if (k === "draggable") n.draggable = Boolean(v);
        else n.setAttribute(k, String(v));
      }
    }
    for (const c of kids) {
      if (c === undefined || c === null || c === false) continue;
      n.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    }
    return n;
  }

  function svgEl(tag, attrs, ...kids) {
    const n = document.createElementNS(NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) n.setAttribute(k, String(v));
      }
    }
    for (const c of kids) {
      if (c) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return n;
  }

  function clearEl(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

  function utc(t, sec) {
    if (t === null || t === undefined || Number.isNaN(Number(t))) return "—";
    const d = new Date(Number(t) * 1000);
    const iso = d.toISOString();
    return iso.slice(0, 10) + " " + iso.slice(11, sec ? 19 : 16) + "Z";
  }

  function utcSpan(t0, t1, sec) {
    const a = (t0 !== null && t0 !== undefined && !Number.isNaN(Number(t0))) ? Number(t0) : null;
    const b = (t1 !== null && t1 !== undefined && !Number.isNaN(Number(t1))) ? Number(t1) : null;
    if (a === null && b === null) return "—";
    if (a === null) return utc(b, sec);
    if (b === null || Math.abs(b - a) < 1) return utc(a, sec);
    const s0 = utc(a, sec), s1 = utc(b, sec);
    if (s0 === s1) return s0;
    if (s0.slice(0, 10) === s1.slice(0, 10)) return s0 + " → " + s1.slice(11);
    return s0 + "\n→ " + s1;
  }

  function spanBounds(items) {
    let lo = null, hi = null;
    for (const r of (items || [])) {
      if (!r) continue;
      for (const v of [r.t0, r.t1, r.t_logon, r.t]) {
        if (v !== null && v !== undefined && !Number.isNaN(Number(v))) {
          const n = Number(v);
          if (lo === null || n < lo) lo = n;
          if (hi === null || n > hi) hi = n;
        }
      }
    }
    return [lo, hi];
  }

  function fmtNum(n) {
    const v = Number(n || 0);
    if (v >= 1e6) return (v / 1e6).toFixed(1) + "M";
    if (v >= 1e3) return (v / 1e3).toFixed(1) + "k";
    return String(v);
  }

  function trunc(s, n) {
    const str = String(s || "");
    return str.length > n ? str.slice(0, n - 1) + "…" : str;
  }

  function truncMid(s, n) {
    const str = String(s || "");
    if (str.length <= n) return str;
    const sep = str.indexOf(" · ");
    if (sep > 0 && sep < str.length - 3) {
      const idx = str.slice(0, sep), st = str.slice(sep + 3);
      const half = Math.floor((n - 3) / 2);
      return trunc(idx, Math.max(8, half)) + " · " + trunc(st, Math.max(10, n - 3 - Math.min(idx.length, Math.max(8, half))));
    }
    const head = Math.ceil((n - 1) * 0.55);
    const tail = n - 1 - head;
    return str.slice(0, head) + "…" + str.slice(str.length - tail);
  }

  const WIN_EV_NAMES = {
    "4624": "Windows logon succeeded", "4625": "Windows logon failed", "4634": "Windows logoff",
    "4648": "Explicit credential logon", "4672": "Special privileges assigned at logon",
    "4688": "Process created", "4697": "Service installed", "4698": "Scheduled task created",
    "4720": "User account created", "4728": "Added to global security group",
    "4732": "Added to local security group", "4756": "Added to universal security group",
    "4768": "Kerberos TGT requested", "4769": "Kerberos service ticket requested",
    "4776": "NTLM credential validation", "7045": "Windows service installed",
    "1": "Sysmon process created", "3": "Sysmon network connection",
  };

  const LINUX_SYSCALLS = {
    "2": "open", "42": "connect", "49": "bind", "56": "clone", "59": "execve", "62": "kill",
    "82": "rename", "87": "unlink", "90": "chmod", "92": "chown", "101": "ptrace",
    "257": "openat", "263": "unlinkat", "322": "execveat",
  };

  function decodeAuditHex(val) {
    const s = String(val || "").trim().replace(/^["']|["']$/g, "");
    if (s.length >= 4 && s.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(s)) {
      try {
        let out = "";
        for (let i = 0; i < s.length; i += 2) {
          const code = parseInt(s.slice(i, i + 2), 16);
          out += code >= 32 && code < 127 ? String.fromCharCode(code) : " ";
        }
        const cleaned = out.replace(/\s+/g, " ").trim();
        if (cleaned) return cleaned;
      } catch (_) {}
    }
    return s;
  }

  function clientInterpretEvent(raw, ep) {
    const s = String(raw || "").trim();
    if (!s) return { summary: (ep && (ep.summary || ep.headline)) || "", fields: {} };
    const fields = {};
    const grab = (rx) => { const m = rx.exec(s); return m ? m[1].trim() : ""; };

    // Structured JSON logs (Suricata EVE, Linux auditd JSON, Cloud API / OCSF JSON — complete or multi-line)
    const jIdx = s.indexOf("{");
    if (jIdx >= 0) {
      const blob = s.slice(jIdx);
      let obj = null;
      const parseRelaxed = (txt) => {
        try { const p = JSON.parse(txt); return (p && typeof p === "object" && !Array.isArray(p)) ? p : null; } catch (_) {}
        // Escape raw literal control chars (\n, \r, \t) inside JSON string values (e.g. multi-line curl -d "{...}")
        let fixed = "", inStr = false, esc = false;
        for (let i = 0; i < txt.length; i++) {
          const ch = txt[i];
          if (esc) { fixed += ch; esc = false; continue; }
          if (ch === "\\" && inStr) { fixed += ch; esc = true; continue; }
          if (ch === '"') { inStr = !inStr; fixed += ch; continue; }
          if (inStr && ch === "\n") { fixed += "\\n"; continue; }
          if (inStr && ch === "\r") { fixed += "\\r"; continue; }
          if (inStr && ch === "\t") { fixed += "\\t"; continue; }
          fixed += ch;
        }
        try { const p = JSON.parse(fixed); return (p && typeof p === "object" && !Array.isArray(p)) ? p : null; } catch (_) { return null; }
      };
      obj = parseRelaxed(blob);

      // 0. Suricata EVE Alert JSON
      if (obj && obj.event_type === "alert") {
        const a = (obj.alert && typeof obj.alert === "object") ? obj.alert : {};
        const hp = (obj.http && typeof obj.http === "object") ? obj.http : {};
        const tls = (obj.tls && typeof obj.tls === "object") ? obj.tls : {};
        const dns = (obj.dns && typeof obj.dns === "object") ? obj.dns : {};
        const sig = String(a.signature || "(no signature)");
        const cat = String(a.category || "");
        const srcIp = String(obj.src_ip || ""), dstIp = String(obj.dest_ip || "");
        const hHost = String(hp.hostname || tls.sni || dns.rrname || "");
        const hUrl = String(hp.url || ""), hMeth = String(hp.http_method || ""), ua = String(hp.http_user_agent || "");
        const parts = ["Suricata: " + sig + (cat ? (" (" + cat + ")") : "")];
        if (srcIp || dstIp) parts.push((srcIp || "?") + " → " + (dstIp || "?") + (obj.dest_port ? (":" + obj.dest_port) : ""));
        if (hHost || hUrl) parts.push((hMeth ? hMeth + " " : "") + hHost + hUrl);
        if (ua) parts.push("UA=" + trunc(ua, 80));
        for (const [k, v] of [["signature", trunc(sig, 120)], ["category", cat], ["src_ip", srcIp], ["dst_ip", dstIp],
          ["http_host", hHost], ["http_url", hUrl], ["method", hMeth], ["user_agent", ua]]) {
          if (v) fields[k] = v;
        }
        return { summary: parts.join(" · "), fields };
      }

      const isAudit = (obj && (obj.SYSCALL || obj.EXECVE || obj.PROCTITLE || obj.CWD)) ||
        (!obj && (blob.includes('"SYSCALL"') || blob.includes('"EXECVE"') || blob.includes('"PROCTITLE"')));
      if (isAudit) {
        const unwrapDict = (v) => (v && typeof v === "object" && !Array.isArray(v)) ? v : (Array.isArray(v) && v[0] && typeof v[0] === "object" ? v[0] : {});
        const isPtrArgv = (arr) => arr.length > 0 && arr.every((x) => /^0x[0-9a-fA-F]{4,}$/.test(String(x || "").trim()));
        const fmtArgv = (arr) => {
          const clean = arr.filter((x) => x !== null && x !== undefined).map((x) => String(x));
          if (isPtrArgv(clean)) return "";
          return clean.map((x) => {
            const t = decodeAuditHex(x);
            return /\s/.test(t) && !/^["'].*["']$/.test(t) ? ('"' + t.replace(/"/g, '\\"') + '"') : t;
          }).filter(Boolean).join(" ");
        };
        const extractAuditCmd = (rec) => {
          if (!rec) return "";
          if (typeof rec === "string") return decodeAuditHex(rec);
          if (Array.isArray(rec)) {
            if (rec.length && rec.every((x) => typeof x === "string" || typeof x === "number")) return fmtArgv(rec);
            for (const it of rec) { const g = extractAuditCmd(it); if (g) return g; }
            return "";
          }
          if (typeof rec !== "object") return "";
          for (const k of ["ARGV", "argv", "args", "ARGS"]) {
            if (Array.isArray(rec[k]) && rec[k].length) { const g = fmtArgv(rec[k]); if (g) return g; }
            else if (typeof rec[k] === "string" && rec[k].trim()) return decodeAuditHex(rec[k]);
          }
          for (const k of ["ARGV_STR", "argv_str", "cmdline", "CMDLINE", "proctitle", "PROCTITLE", "command", "cmd"]) {
            if (typeof rec[k] === "string" && rec[k].trim()) return decodeAuditHex(rec[k]);
          }
          const aKeys = Object.keys(rec).filter((k) => /^a\d+(?:\[\d+\])?$/.test(k));
          if (aKeys.length) {
            const byA = new Map();
            aKeys.sort((a, b) => {
              const ma = /^a(\d+)(?:\[(\d+)\])?$/.exec(a), mb = /^a(\d+)(?:\[(\d+)\])?$/.exec(b);
              return (Number(ma[1]) - Number(mb[1])) || (Number(ma[2] || 0) - Number(mb[2] || 0));
            });
            for (const k of aKeys) {
              const idxA = Number(/^a(\d+)/.exec(k)[1]);
              byA.set(idxA, (byA.get(idxA) || "") + decodeAuditHex(rec[k]));
            }
            return fmtArgv([...byA.entries()].sort((x, y) => x[0] - y[0]).map((x) => x[1]));
          }
          return "";
        };
        const grabSectionArgv = (secName) => {
          const mSec = new RegExp('"' + secName + '"\\s*:\\s*\\{').exec(blob);
          if (!mSec) return "";
          const tail = blob.slice(mSec.index + mSec[0].length);
          const mArr = /"(?:ARGV|argv|args)"\s*:\s*\[/.exec(tail);
          if (!mArr) return "";
          let pos = mArr.index + mArr[0].length;
          const toks = [];
          while (pos < tail.length) {
            while (pos < tail.length && /[\s,]/.test(tail[pos])) pos++;
            if (pos >= tail.length || tail[pos] === "]" || tail[pos] !== '"') break;
            pos++;
            let buf = "";
            while (pos < tail.length) {
              const ch = tail[pos];
              if (ch === "\\" && pos + 1 < tail.length) {
                const nxt = tail[pos + 1];
                buf += ({ n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\", "/": "/" }[nxt] || nxt);
                pos += 2;
                continue;
              }
              if (ch === '"') { pos++; break; }
              buf += ch;
              pos++;
            }
            toks.push(buf);
          }
          return fmtArgv(toks);
        };
        const sc = unwrapDict(obj && obj.SYSCALL);
        const cw = unwrapDict(obj && obj.CWD);
        const grabJson = (k) => { const m = new RegExp('"' + k + '"\\s*:\\s*"?([^",}\\]]+)"?').exec(blob); return m ? m[1].trim() : ""; };
        const scNum = String(sc.syscall ?? grabJson("syscall") ?? "");
        const scName = LINUX_SYSCALLS[scNum] || (scNum ? "syscall " + scNum : "syscall");
        const exe = String(sc.exe || grabJson("exe") || "").replace(/^["']|["']$/g, "");
        const comm = String(sc.comm || grabJson("comm") || "").replace(/^["']|["']$/g, "");
        // ALWAYS prefer EXECVE -> PROCTITLE; NEVER read SYSCALL.ARGV pointer registers!
        let cmd = extractAuditCmd(obj && obj.EXECVE) || extractAuditCmd(obj && obj.PROCTITLE);
        if (!cmd && !obj) {
          cmd = grabSectionArgv("EXECVE") || grabSectionArgv("PROCTITLE");
          if (!cmd) {
            const aHits = [];
            const reA = /"a(\d+)"\s*:\s*"([^"]*)"/g;
            let ma;
            while ((ma = reA.exec(blob)) !== null) aHits.push([Number(ma[1]), decodeAuditHex(ma[2])]);
            if (aHits.length) cmd = fmtArgv(aHits.sort((x, y) => x[0] - y[0]).map((x) => x[1]));
            else if (grabJson("proctitle")) cmd = decodeAuditHex(grabJson("proctitle"));
          }
        }
        let userName = "";
        for (const uk of ["AUID", "UID", "EUID", "acct"]) {
          const uv = String(sc[uk] || "").trim();
          if (uv && !["unset", "none", "unknown", "-1", "4294967295"].includes(uv.toLowerCase())) { userName = uv; break; }
        }
        const spawn = (sc.SPAWNED_BY && typeof sc.SPAWNED_BY === "object") ? sc.SPAWNED_BY : {};
        const parentComm = String(spawn.comm || "").replace(/^["']|["']$/g, "");
        const uid = String(sc.uid ?? grabJson("uid") ?? "");
        const auid = String(sc.auid ?? grabJson("auid") ?? "");
        const pid = String(sc.pid ?? grabJson("pid") ?? "");
        const ppid = String(sc.ppid ?? grabJson("ppid") ?? "");
        const cwd = String(cw.cwd || grabJson("cwd") || "").replace(/^["']|["']$/g, "");
        const ok = String(sc.success ?? grabJson("success") ?? "");
        const parts = [(scName === "execve" || scName === "execveat" || cmd) ? ("Process executed (" + scName + ")") : ("Linux audit (" + scName + ")")];
        if (cmd) parts.push(cmd.slice(0, 4000));
        else if (exe) parts.push(exe);
        else if (comm) parts.push(comm);
        if (exe && (!cmd || !cmd.slice(0, 80).includes(exe.split("/").pop()))) parts.push("exe=" + exe.split("/").pop());
        if (userName) parts.push("user=" + userName);
        else if (uid || (auid && auid !== "4294967295" && auid !== "-1")) {
          const uTxt = (uid ? "uid=" + uid : "") + (auid && auid !== "4294967295" && auid !== "-1" && auid !== uid ? " (auid=" + auid + ")" : "");
          if (uTxt.trim()) parts.push(uTxt.trim());
        }
        if (parentComm) parts.push("parent=" + parentComm);
        if (cwd) parts.push("cwd=" + trunc(cwd, 100));
        for (const [k, v] of [["command", cmd.slice(0, 4000)], ["user", userName], ["parent", parentComm],
          ["syscall", scName], ["exe", trunc(exe, 120)], ["comm", comm], ["uid", uid],
          ["auid", (auid === "4294967295" || auid === "-1") ? "" : auid], ["pid", pid], ["ppid", ppid], ["cwd", cwd], ["success", ok]]) {
          if (v) fields[k] = v;
        }
        return { summary: parts.join(" · "), fields };
      }
      // 2. Cloud API / OCSF audit JSON (complete OR truncated)
      const isCloudJson = (obj && (obj.eventName || obj.eventSource || obj.userIdentity || (obj.api && obj.api.operation) || obj.category_name)) ||
        (!obj && (blob.includes('"eventName"') || blob.includes('"eventSource"') || blob.includes('"userIdentity"') ||
          blob.includes('"ExecuteCommand"') || blob.includes('"category_name"') || blob.includes('"api"')));
      if (isCloudJson) {
        const maskCloudSecrets = (txt) => String(txt || "")
          .replace(/\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, (_, k) => k.slice(0, 4) + "****")
          .replace(/((?:[A-Za-z0-9]+[_-]){0,3}(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|authorization)["']?\s*[=:]\s*["']?)([^\s"'&,;\\]+)/gi, "$1****");
        const grabStr = (k) => { const m = new RegExp('"' + k + '"\\s*:\\s*"([^"]+)"').exec(blob); return m ? m[1] : ""; };
        const apiObj = (obj && obj.api && typeof obj.api === "object") ? obj.api : {};
        const svcObj = (apiObj.service && typeof apiObj.service === "object") ? apiObj.service : {};
        const reqObj = (apiObj.request && typeof apiObj.request === "object") ? apiObj.request : {};
        const evName = String((obj && obj.eventName) || apiObj.operation || grabStr("operation") || grabStr("eventName") || "");
        const evSrcRaw = String((obj && obj.eventSource) || svcObj.name || grabStr("eventSource") || "");
        const evSrc = evSrcRaw ? evSrcRaw.split(".")[0] : "";
        const ui = (obj && obj.userIdentity && typeof obj.userIdentity === "object") ? obj.userIdentity : {};
        const actor = (obj && obj.actor && typeof obj.actor === "object") ? obj.actor : {};
        const actUser = (actor.user && typeof actor.user === "object") ? actor.user : {};
        const unmap = (obj && obj.unmapped && typeof obj.unmapped === "object") ? obj.unmapped : {};
        let user = String(ui.userName || actUser.name || ui.principalId || "");
        if (!user) {
          const iss = unmap["userIdentity.sessionContext.sessionIssuer.userName"] || grabStr("userIdentity\\.sessionContext\\.sessionIssuer\\.userName");
          const sess = (actor.session && actor.session.uid) || "";
          user = String(iss || sess || "");
        }
        if (user.includes("::") && user.includes("/")) user = user.split("/").pop();
        const srcIp = String((obj && obj.sourceIPAddress) || (obj && obj.src_endpoint && obj.src_endpoint.ip) || grabStr("ip") || grabStr("sourceIPAddress") || "");
        const regEntry = obj ? Object.entries(obj).find(([k, v]) => /region$/i.test(k) && typeof v === "string" && v) : null;
        const region = String((regEntry && regEntry[1]) || (obj && obj.cloud && obj.cloud.region) || grabStr("[A-Za-z]*[Rr]egion") || "");

        let reqData = (obj && obj.requestParameters) || reqObj.data || null;
        if (typeof reqData === "string" && reqData.trim().startsWith("{")) {
          const parsedReq = parseRelaxed(reqData);
          if (parsedReq) reqData = parsedReq;
        }
        let cmd = "", container = "", cluster = "";
        if (reqData && typeof reqData === "object") {
          cmd = String(reqData.command || reqData.cmd || "");
          container = String(reqData.container || reqData.containerName || "");
          cluster = String(reqData.cluster || reqData.task || "");
        }
        if (!cmd) {
          const mCmd = /\\?"command\\?"\s*:\s*\\?"((?:[^"\\]|\\\\|\\[^"])*)/i.exec(blob);
          if (mCmd) {
            cmd = mCmd[1].replace(/\\+"/g, '"').replace(/\\\\/g, "\\").replace(/\\n/g, " ").replace(/\\t/g, " ").trim();
          }
        }
        if (!container) {
          const mCtr = /\\?"container\\?"\s*:\s*\\?"((?:[^"\\]|\\\\|\\[^"])+)/i.exec(blob);
          if (mCtr) container = mCtr[1].trim();
        }
        if (!cluster) {
          const mCl = /\\?"cluster\\?"\s*:\s*\\?"((?:[^"\\]|\\\\|\\[^"])+)/i.exec(blob);
          if (mCl) cluster = mCl[1].trim();
        }
        if (cmd) cmd = maskCloudSecrets(cmd);

        if (evName || evSrc || cmd || user) {
          const parts = ["Cloud API " + (evName || "Event") + (evSrc ? " (" + evSrc + ")" : "")];
          if (container) { fields.container = container; parts.push("container=" + container); }
          if (cluster) { fields.cluster = trunc(cluster, 80); parts.push("cluster=" + trunc(cluster, 50)); }
          if (cmd) { fields.command = cmd.slice(0, 4000); parts.push("cmd=" + trunc(cmd, 140)); }
          if (user) { fields.user = user; parts.push("user " + trunc(user, 70)); }
          if (srcIp) { fields.src_ip = srcIp; parts.push("from " + srcIp); }
          if (region) { fields.region = region; parts.push(region); }
          return { summary: parts.join(" · "), fields };
        }
      }
    }

    // Windows XmlWinEventLog / EventID key-value logs
    const eid = grab(/\b(?:EventID|EventCode)[="']+\s*(\d{1,5})\b/i);
    if (eid) {
      fields.event_id = eid;
      const subj = grab(/\bSubjectUserName[="']+\s*([^"'\s,;<>]+)/i);
      const tgt = grab(/\bTargetUserName[="']+\s*([^"'\s,;<>]+)/i);
      const proc = grab(/\b(?:NewProcessName|ProcessName|Image)[="']+\s*([^"'\r\n]+)/i);
      const ip = grab(/\b(?:IpAddress|SourceNetworkAddress|ClientAddress)[="']+\s*([0-9a-fA-F.:]+)/i);
      const targetSrv = grab(/\bTargetServerName[="']+\s*([^"'\s,;<>]+)/i);
      const title = WIN_EV_NAMES[eid] || ("Windows Event " + eid);
      const parts = [title + " (Event " + eid + ")"];
      if (subj && subj !== "-") fields.subject_account = subj;
      if (tgt && tgt !== "-") fields.target_account = tgt;
      if (subj && tgt && subj !== "-" && tgt !== "-" && subj.toLowerCase() !== tgt.toLowerCase()) parts.push(subj + " → " + tgt);
      else if (tgt && tgt !== "-") parts.push("account " + tgt);
      else if (subj && subj !== "-") parts.push("account " + subj);
      if (targetSrv && targetSrv !== "-" && targetSrv !== "localhost") { fields.target_server = targetSrv; parts.push("on " + targetSrv); }
      if (proc && proc !== "-") {
        const shortP = proc.replace(/\\/g, "/").split("/").pop();
        fields.process = shortP;
        parts.push("via " + shortP);
      }
      if (ip && ip !== "-" && ip !== "::1") { fields.src_ip = ip; parts.push("from " + ip); }
      return { summary: parts.join(" · "), fields };
    }

    // HTTP request line
    const hm = /\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP\/\d(?:\.\d+)?"?\s*(\d{3})?/.exec(s);
    if (hm) {
      fields.method = hm[1];
      if (hm[3]) fields.status = hm[3];
      return { summary: hm[1] + " " + trunc(hm[2], 140) + (hm[3] ? (" · HTTP " + hm[3]) : ""), fields };
    }

    const head = ep && (ep.headline || ep.what);
    return { summary: head ? (head + " · " + trunc(s.replace(/\s+/g, " "), 140)) : trunc(s.replace(/\s+/g, " "), 180), fields };
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(String(text || "")).catch(() => {});
    }
  }

