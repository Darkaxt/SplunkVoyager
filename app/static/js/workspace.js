/* SplunkVoyager Investigation Workstation — OGI-inspired pure-JS + HTML5 Canvas 2D Maltego UI.
 * Zero third-party runtime dependencies, zero raw markup string sinks (all DOM built via safe helpers),
 * works identically live against Flask and embedded inside the single-file offline HTML export.
 */
(function () {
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

  // ── Palette / Visual Taxonomy ──────────────────────────────────────────────
  const TYPE_COLOR = {
    key: "#22d3ee",
    source: "#38bdf8",
    ip: "#f59e0b",
    account: "#ec4899",
    host: "#60a5fa",
    domain: "#06b6d4",
    url: "#818cf8",
    email: "#a78bfa",
    cred: "#a855f7",
    http: "#f43f5e",
    keyword: "#34d399",
    high: "#ef4444",
    medium: "#f97316",
    low: "#64748b",
  };

  const PALETTE_GROUPS = [
    {
      title: "Identity & Access",
      items: [
        { kind: "account", label: "Account / User", color: TYPE_COLOR.account, hint: "e.g. jdoe or DOMAIN\\svc_web" },
        { kind: "email", label: "Email Address", color: TYPE_COLOR.email, hint: "e.g. analyst@corp.local" },
        { kind: "cred", label: "Password / Secret", color: TYPE_COLOR.cred, hint: "Literal leaked secret string" },
      ],
    },
    {
      title: "Infrastructure",
      items: [
        { kind: "ip", label: "IP Address", color: TYPE_COLOR.ip, hint: "e.g. 203.0.113.9" },
        { kind: "host", label: "Host / Server", color: TYPE_COLOR.host, hint: "e.g. app-02 or dc01" },
        { kind: "domain", label: "Domain", color: TYPE_COLOR.domain, hint: "e.g. evil.example" },
        { kind: "url", label: "URL / Endpoint", color: TYPE_COLOR.url, hint: "e.g. /admin/upload.php" },
      ],
    },
    {
      title: "Forensics",
      items: [
        { kind: "keyword", label: "Command / Keyword", color: TYPE_COLOR.keyword, hint: "Process name, hash, or token" },
      ],
    },
  ];

  // ── Application State ──────────────────────────────────────────────────────
  const META = JSON.parse(($("#ws-data") || { textContent: "{}" }).textContent || "{}");
  const OFFLINE = Boolean(META.offline);
  const SLUG = META.slug || "";
  const STORAGE_KEY = "voyager-ws-pos-v3-" + (SLUG || META.name || "offline");

  const CAT_LABELS = {
    user_cred: "Hard User ↔ Password",
    ids_cmd: "Command ↔ Suricata Alerts",
    http: "HTTP Payload Attacks",
    detection: "Detections",
    exfil: "Exfiltration / C2",
    cred: "Credential Disclosures",
    logon: "Notable Logons",
    change: "Behavior Changes",
    source: "Log Source Links",
  };

  const S = {
    snap: null,
    creds: [],
    nodes: [],
    nodeMap: new Map(),
    edges: [],
    edgeMap: new Map(),
    epMap: new Map(),
    adj: new Map(),
    pos: new Map(),
    pinned: new Set(),
    hidden: new Set(),
    selected: new Set(),
    primaryId: null,
    selectedEdgeId: null,
    selectedEpId: null,
    focusW: null,
    hoverId: null,
    hoverEdgeId: null,
    renderedEdges: [],
    layout: "force",
    focusMode: 0, // 0=off, 1=1-hop, 2=2-hop
    showBase: false,
    showAllNodes: false,
    showLogSourceEdges: false,
    chainOnly: false,
    expandedNodes: new Set(),
    foldedCount: 0,
    search: "",
    layers: { key: true, entity: true, source: true },
    cats: { user_cred: true, ids_cmd: true, http: true, detection: true, exfil: true, cred: true, logon: true, change: true, source: true },
    sevs: { high: true, medium: true, low: true },
    showEdgeLabels: true,
    showSourceAreas: true,
    showCompromiseChains: true,
    chainAnchorOverride: null,
    selectedChainTarget: null,
    fadeUnselected: true,
    activeTab: "timeline",
    evFilter: { q: "", sev: "all" },
    httpFilter: { q: "", stage: "all", cat: "all" },
    psFilter: { q: "", sev: "all", mode: "all" },
    kerbFilter: { q: "", sev: "all" },
    credFilter: { q: "", mode: "all" },
    entSubTab: "indicators",
    logonFilter: "",
    expandedAccounts: new Set(),
    cam: { x: 0, y: 0, z: 1 },
    hasCamera: false,
    userMovedCam: false,
    lastDataSig: "",
    // Timeline NLE state
    tl: { t0: 0, t1: 1, z0: 0, z1: 1, playhead: null, mode: "cum", width: 21600, speed: 20, playing: false, raf: null },
    // Undo / Redo stack
    undo: [],
    redo: [],
    pollTimer: null,
    marquee: null,
    drag: null,
  };

  function pushUndo(action) {
    S.undo.push(action);
    if (S.undo.length > 40) S.undo.shift();
    S.redo.length = 0;
    syncUndoBtns();
  }

  function syncUndoBtns() {
    const u = $("#ws-undo"), r = $("#ws-redo");
    if (u) u.disabled = S.undo.length === 0;
    if (r) r.disabled = S.redo.length === 0;
  }

  function doUndo() {
    const a = S.undo.pop();
    if (!a) return;
    if (a.type === "move") {
      const cur = new Map();
      for (const [id, p] of a.before) {
        cur.set(id, { ...(S.pos.get(id) || p) });
        S.pos.set(id, { ...p });
      }
      S.redo.push({ type: "move", before: a.before, after: cur });
      savePositions();
    } else if (a.type === "hide") {
      a.ids.forEach((id) => S.hidden.delete(id));
      S.redo.push(a);
      syncHiddenBtn();
    }
    syncUndoBtns();
    renderCanvas();
  }

  function doRedo() {
    const a = S.redo.pop();
    if (!a) return;
    if (a.type === "move") {
      for (const [id, p] of a.after) S.pos.set(id, { ...p });
      S.undo.push({ type: "move", before: a.before, after: a.after });
      savePositions();
    } else if (a.type === "hide") {
      a.ids.forEach((id) => S.hidden.add(id));
      S.undo.push(a);
      syncHiddenBtn();
    }
    syncUndoBtns();
    renderCanvas();
  }

  function loadPositions() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const obj = JSON.parse(raw);
      for (const [k, v] of Object.entries(obj)) {
        if (v && typeof v.x === "number" && typeof v.y === "number") S.pos.set(k, { x: v.x, y: v.y });
      }
    } catch (_) { /* ignore storage errors */ }
  }

  function savePositions() {
    try {
      const obj = {};
      for (const [k, v] of S.pos.entries()) obj[k] = { x: Math.round(v.x), y: Math.round(v.y) };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(obj));
    } catch (_) { /* ignore storage errors */ }
  }

  // ── Graph Construction (Key Entities <-> Log Sources <-> Entities <-> Episodes <-> HTTP/Creds) ──
  function synthSources(snap) {
    if (Array.isArray(snap.sources_graph) && snap.sources_graph.length) return snap.sources_graph;
    const by = new Map();
    const ensure = (name) => {
      if (!name) return null;
      if (!by.has(name)) {
        const parts = name.split(" · ");
        by.set(name, {
          id: "S" + (by.size + 1), name, index: parts.length > 1 ? parts[0] : "",
          sourcetype: parts.length > 1 ? parts[1] : name, events: 0, peak: 0,
          key_entities: [], entities: [], episodes: [], sev: "low", http_matches: 0, first_t: null, last_t: null,
        });
      }
      return by.get(name);
    };
    for (const [src, pts] of Object.entries(snap.series || {})) {
      const d = ensure(src);
      for (const [t, n] of pts || []) {
        d.events += Number(n || 0);
        if (n > d.peak) d.peak = n;
        if (n > 0) {
          d.first_t = d.first_t === null ? t : Math.min(d.first_t, t);
          d.last_t = d.last_t === null ? t : Math.max(d.last_t, t);
        }
      }
    }
    const rank = { high: 0, medium: 1, low: 2 };
    for (const e of snap.episodes || []) {
      const d = ensure(e.source);
      if (!d) continue;
      if (!d.episodes.includes(e.id)) d.episodes.push(e.id);
      if ((rank[e.sev] ?? 2) < (rank[d.sev] ?? 2)) d.sev = e.sev;
      for (const k of e.key_entities || []) if (!d.key_entities.includes(k)) d.key_entities.push(k);
    }
    return Array.from(by.values());
  }

  // ── Semantic Relation Synthesizer (backward-compat fallback for pre-v22 snapshots) ──
  function synthRelations(snap) {
    if (Array.isArray(snap.relations) && snap.relations.length) return snap.relations;
    const rels = [];
    const keys = snap.keys || [];
    let idx = 1;
    const pushRel = (ft, fv, tt, tv, label, cat, sev, opts) => {
      if (!fv || !tv || String(fv).toLowerCase() === String(tv).toLowerCase()) return;
      rels.push({
        id: "SR" + (idx++),
        from_typ: ft, from_val: String(fv), to_typ: tt, to_val: String(tv),
        label: String(label || cat), cat, sev: sev || "low",
        hard: Boolean(opts && opts.hard),
        relevant: opts && opts.relevant !== undefined ? Boolean(opts.relevant) : true,
        episodes: (opts && opts.episodes) || [],
        sources: (opts && opts.sources) || [],
        count: (opts && opts.count) || 1,
        t0: (opts && opts.t0) ?? null,
        t1: (opts && opts.t1) ?? null,
        summary: (opts && opts.summary) || "",
      });
    };

    for (const c of snap.cred_nodes || []) {
      const isClear = c.verdict === "in clear" || c.verdict === "clear";
      if (isClear && c.account && c.account !== "not named") {
        for (const h of c.hosts || []) {
          pushRel("host", h, "account", c.account, "Credential in clear", "cred",
            "high", { relevant: true, episodes: c.episodes, sources: c.sources, count: c.events, t0: c.t0, t1: c.t1 });
        }
      }
    }
    for (const it of ((snap.http_analysis || {}).items || [])) {
      const lbl = (it.category_label || it.category || "HTTP attack") + " (" + (it.stage || "probing") + ")";
      const relFlag = it.stage !== "probing";
      if (it.site && it.site !== "(unknown host)") {
        const ips = (it.source_ips || []).length ? it.source_ips : keys.slice(0, 1);
        for (const ip of ips.slice(0, 4)) {
          pushRel("ip", ip, "host", it.site, lbl, "http", it.sev || "medium",
            { relevant: relFlag, episodes: it.episodes || [], sources: it.log_sources || [it.log_source].filter(Boolean), count: it.requests, t0: it.t0, t1: it.t1, summary: it.summary });
        }
      }
    }
    for (const ep of snap.episodes || []) {
      const isBase = ep.state === "base" || ep.marked;
      const isRel = !isBase && (ep.state === "chain" || (ep.group !== null && ep.group !== undefined) || ep.sev === "high" || (ep.creds && ep.creds.length > 0));
      const lbl = (ep.detections && ep.detections[0]) || ep.headline || ep.what || "Activity";
      const epKeys = ep.key_entities || keys.slice(0, 1);
      const hosts = ep.hosts || [];
      let emitted = 0;
      for (const k of epKeys.slice(0, 2)) {
        for (const h of hosts.slice(0, 3)) {
          pushRel("keyword", k, "host", h, lbl, ep.kind === "change" ? "change" : "detection", ep.sev,
            { relevant: isRel, episodes: [ep.id], sources: ep.source ? [ep.source] : [], count: ep.count, t0: ep.t, t1: ep.t1, summary: ep.summary });
          emitted++;
        }
      }
      if (!emitted && ep.source && epKeys[0]) {
        pushRel("keyword", epKeys[0], "source", ep.source, lbl, ep.kind === "change" ? "change" : "detection", ep.sev,
          { relevant: isRel, episodes: [ep.id], sources: [ep.source], count: ep.count, t0: ep.t, t1: ep.t1, summary: ep.summary });
      }
    }
    return rels;
  }

  function buildGraph(isRefresh) {
    const snap = S.snap;
    if (!snap) return;
    const nodes = [];
    const nodeMap = new Map();
    const edges = [];
    const edgeMap = new Map();
    const epMap = new Map();
    const sevRank = { high: 0, medium: 1, low: 2 };

    for (const ep of snap.episodes || []) epMap.set(ep.id, ep);

    const addNode = (n) => {
      if (nodeMap.has(n.id)) return nodeMap.get(n.id);
      n.deg = 0;
      nodes.push(n);
      nodeMap.set(n.id, n);
      return n;
    };

    // Index existing snapshot entities, credentials & log sources
    const entMetaByLow = new Map();
    const keyIdOf = new Map();
    const entIdByLow = new Map();
    const srcMetaByName = new Map();
    const credMetaByRef = new Map();

    for (const src of synthSources(snap)) srcMetaByName.set(src.name, src);
    for (const c of snap.cred_nodes || []) credMetaByRef.set(c.ref, c);

    const isKPlaceholder = (v) => /^(?:password(?:\s+of\s+.+?)?\s*\(?K\d+\)?|K\d+(?:\s*[·:-].*)?)$/i.test(String(v || "").trim());

    // 1. Mapped Key Entities (always concrete nodes; never K## placeholders)
    for (const ent of snap.entities || []) {
      const low = String(ent.value || "").toLowerCase();
      if (!low || isKPlaceholder(ent.value)) continue;
      if (!entMetaByLow.has(low) || ent.key) entMetaByLow.set(low, ent);
      if (ent.key) {
        const id = "key:" + low;
        const subKind = ent.kind || ent.typ || "keyword";
        const isCredKey = subKind === "cred";
        addNode({
          id,
          layer: "key",
          kind: subKind,
          icon: subKind,
          label: ent.value,
          sublabel: isCredKey ? "Key · Password" : ("Key · " + subKind),
          color: isCredKey ? "#c084fc" : TYPE_COLOR.key,
          sev: ent.sev || "low",
          relevant: true,
          t0: ent.first_t,
          t1: ent.last_t,
          weight: 8,
          data: ent,
        });
        keyIdOf.set(low, id);
      }
    }

    const mergeNodeMeta = (n, sev, t0, t1, relFlag) => {
      if (sev && (sevRank[sev] ?? 2) < (sevRank[n.sev] ?? 2)) n.sev = sev;
      if (t0 !== null && t0 !== undefined) n.t0 = (n.t0 === null || n.t0 === undefined) ? t0 : Math.min(n.t0, t0);
      const endT = t1 !== null && t1 !== undefined ? t1 : t0;
      if (endT !== null && endT !== undefined) n.t1 = (n.t1 === null || n.t1 === undefined) ? endT : Math.max(n.t1, endT);
      if (relFlag) n.relevant = true;
    };

    const ensureNode = (typ, val, sev, t0, t1, relFlag) => {
      const raw = String(val || "").trim();
      if (!raw) return null;
      const low = raw.toLowerCase();

      if (typ === "cred_key" || (typ !== "source" && typ !== "cred" && keyIdOf.has(low))) {
        const kid = keyIdOf.get(low);
        if (kid) {
          mergeNodeMeta(nodeMap.get(kid), sev, t0, t1, true);
          return kid;
        }
      }

      if (typ === "cred" || isKPlaceholder(raw)) {
        // Never draw abstract K## credential placeholders on the graph (kept exclusively in Credentials tab)
        return null;
      }

      if (typ === "source") {
        const id = "src:" + raw;
        if (!nodeMap.has(id)) {
          const sm = srcMetaByName.get(raw) || { name: raw, events: 0, peak: 0, episodes: [], http_matches: 0, sev: sev || "low", first_t: t0, last_t: t1 };
          addNode({
            id,
            layer: "source",
            kind: "source",
            icon: "source",
            label: sm.name,
            sublabel: (sm.events ? fmtNum(sm.events) + " ev" : "Log source") + (sm.http_matches ? (" · " + sm.http_matches + " HTTP") : ""),
            color: TYPE_COLOR.source,
            sev: sm.sev || sev || "low",
            relevant: Boolean(relFlag),
            t0: sm.first_t ?? t0,
            t1: sm.last_t ?? t1,
            weight: 4,
            data: sm,
          });
        } else {
          mergeNodeMeta(nodeMap.get(id), sev, t0, t1, relFlag);
        }
        return id;
      }

      // Concrete entity (ip, account, host, domain, url, email, keyword)
      if (entIdByLow.has(low)) {
        const eid = entIdByLow.get(low);
        mergeNodeMeta(nodeMap.get(eid), sev, t0, t1, relFlag);
        return eid;
      }
      const meta = entMetaByLow.get(low) || { typ: typ || "keyword", kind: typ || "keyword", value: raw, key: false, episodes: [], sources: [], count: 0, sev: sev || "low", first_t: t0, last_t: t1 };
      const subKind = (typ && typ !== "keyword" && typ !== "v") ? typ : (meta.kind || meta.typ || "keyword");
      const id = "ent:" + subKind + ":" + low;
      addNode({
        id,
        layer: "entity",
        kind: subKind,
        icon: subKind,
        label: meta.value || raw,
        sublabel: subKind,
        color: TYPE_COLOR[subKind] || TYPE_COLOR.keyword,
        sev: meta.sev || sev || "low",
        relevant: Boolean(relFlag),
        t0: meta.first_t ?? t0,
        t1: meta.last_t ?? t1,
        weight: 3,
        data: meta,
      });
      entIdByLow.set(low, id);
      return id;
    };

    // 2. Semantic Relations -> Direct Severity-Colored Links between Concrete Entities
    const relations = synthRelations(snap);
    for (const r of relations) {
      if (r.from_typ === "cred" || r.to_typ === "cred") continue;
      const from = ensureNode(r.from_typ, r.from_val, r.sev, r.t0, r.t1, r.relevant || r.hard);
      const to = ensureNode(r.to_typ, r.to_val, r.sev, r.t0, r.t1, r.relevant || r.hard);
      if (!from || !to || from === to) continue;

      const eps = Array.isArray(r.episodes) ? r.episodes : [];
      const epObjs = eps.map((eid) => epMap.get(eid)).filter(Boolean);
      const isBase = epObjs.length > 0 && epObjs.every((e) => e.state === "base" || e.marked);
      const inChain = epObjs.some((e) => e.state === "chain");
      const cleanLbl = String(r.label || r.cat || "linked").replace(/\s*\(K\d+\)\s*$/i, "").trim() || "password";

      const edge = {
        id: r.id || ("E:" + from + "->" + to + ":" + edges.length),
        from,
        to,
        label: cleanLbl,
        cat: r.cat || "detection",
        sev: r.sev || "low",
        hard: Boolean(r.hard),
        relevant: Boolean(r.relevant || r.hard) && !isBase,
        isBase,
        inChain,
        episodes: eps,
        sources: Array.isArray(r.sources) ? r.sources : [],
        count: Number(r.count || 1),
        t0: r.t0 ?? null,
        t1: r.t1 ?? r.t0 ?? null,
        summary: r.summary || "",
        data: r,
      };
      edges.push(edge);
      edgeMap.set(edge.id, edge);
      nodeMap.get(from).deg += 1;
      nodeMap.get(to).deg += 1;
    }

    // 3. Optional Log Source Topology links (off by default; toggled via Filters -> "Show all log-source links")
    if (S.showLogSourceEdges) {
      for (const src of synthSources(snap)) {
        const sid = ensureNode("source", src.name, src.sev, src.first_t, src.last_t, false);
        if (!sid) continue;
        for (const kv of src.key_entities || []) {
          const kid = keyIdOf.get(String(kv).toLowerCase());
          if (!kid || kid === sid) continue;
          const id = "src-edge:" + kid + "->" + sid;
          if (edgeMap.has(id)) continue;
          const edge = {
            id, from: kid, to: sid, label: "seen in (" + fmtNum(src.events) + " ev)",
            cat: "source", sev: src.sev || "low", hard: false, relevant: true, isBase: false, inChain: false,
            episodes: src.episodes || [], sources: [src.name], count: src.events || 1,
            t0: src.first_t, t1: src.last_t, summary: kv + " observed in " + src.name, data: src,
          };
          edges.push(edge);
          edgeMap.set(id, edge);
          nodeMap.get(kid).deg += 1;
          nodeMap.get(sid).deg += 1;
        }
      }
    }

    // Assign each node its primary log source (for Log Source Areas shading & gentle cohesion)
    const srcWeights = new Map();
    const bumpSrc = (nid, srcs, w) => {
      if (!nid || !Array.isArray(srcs) || !srcs.length) return;
      let m = srcWeights.get(nid);
      if (!m) { m = new Map(); srcWeights.set(nid, m); }
      const wt = Math.max(1, Math.min(10, Number(w || 1)));
      for (const s of srcs) {
        const ss = String(s || "").trim();
        if (ss) m.set(ss, (m.get(ss) || 0) + wt);
      }
    };
    for (const n of nodes) {
      if (n.layer === "source") bumpSrc(n.id, [n.label], 5);
      else if (n.data && Array.isArray(n.data.sources)) bumpSrc(n.id, n.data.sources, 1);
    }
    for (const e of edges) {
      if (e.sources && e.sources.length) {
        bumpSrc(e.from, e.sources, e.count || 1);
        bumpSrc(e.to, e.sources, e.count || 1);
      }
    }
    for (const n of nodes) {
      const m = srcWeights.get(n.id);
      if (m && m.size) {
        let bestS = "", bestW = -1;
        for (const [s, w] of m.entries()) {
          if (w > bestW || (w === bestW && s < bestS)) { bestS = s; bestW = w; }
        }
        n.primarySource = bestS;
      } else {
        n.primarySource = "";
      }
    }

    // Build adjacency map
    const adj = new Map();
    for (const n of nodes) adj.set(n.id, new Set());
    for (const e of edges) {
      adj.get(e.from).add(e.to);
      adj.get(e.to).add(e.from);
    }

    // Degree-scaled radii
    const maxDeg = Math.max(1, ...nodes.map((n) => n.deg));
    for (const n of nodes) {
      const base = n.layer === "key" ? 21 : (n.layer === "source" ? 16 : 14);
      const degBoost = (n.deg / maxDeg) * 9;
      n.r = Math.round(Math.min(30, base + degBoost));
    }

    S.nodes = nodes;
    S.nodeMap = nodeMap;
    S.edges = edges;
    S.edgeMap = edgeMap;
    S.epMap = epMap;
    S.adj = adj;

    if (S.selectedEdgeId && !edgeMap.has(S.selectedEdgeId)) S.selectedEdgeId = null;

    const { vis } = getVisibleSet({ ignoreTime: true });
    const missing = Array.from(vis).filter((id) => !S.pos.has(id));
    if (missing.length) {
      if (isRefresh && S.pos.size > 0 && missing.length < vis.size) {
        // Place only newly arrived nodes near their connected neighbor (or in a tight ring) without moving existing nodes
        let cx = 0, cy = 0, cnt = 0;
        for (const p of S.pos.values()) { cx += p.x; cy += p.y; cnt++; }
        if (cnt) { cx /= cnt; cy /= cnt; }
        missing.forEach((id, idx) => {
          const nbs = Array.from(adj.get(id) || []).filter((nb) => S.pos.has(nb));
          if (nbs.length) {
            let ax = 0, ay = 0;
            for (const nb of nbs) { const p = S.pos.get(nb); ax += p.x; ay += p.y; }
            ax /= nbs.length; ay /= nbs.length;
            const a = idx * 2.39996;
            S.pos.set(id, { x: ax + Math.cos(a) * 110, y: ay + Math.sin(a) * 110 });
          } else {
            const a = idx * 2.39996;
            const r = 130 + Math.sqrt(idx + 1) * 45;
            S.pos.set(id, { x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r });
          }
        });
        savePositions();
      } else {
        runLayout(S.layout, false, true);
      }
    }
  }

  // ── Visibility, Edge Bundling & Focus Filtering ────────────────────────────
  function itemInTime(item) {
    const ph = S.tl.playhead;
    if (ph === null) return true;
    const t0 = item.t0;
    if (t0 === null || t0 === undefined) return false;
    const t1 = (item.t1 !== null && item.t1 !== undefined) ? item.t1 : t0;
    if (S.tl.mode === "cum") return t0 <= ph;
    const w0 = ph - S.tl.width;
    return t1 >= w0 && t0 <= ph;
  }

  function prepareParallelEdges(rawEdges) {
    const sevRank = { high: 0, medium: 1, low: 2 };
    const groups = new Map();
    for (const e of rawEdges) {
      const a = e.from < e.to ? e.from : e.to;
      const b = e.from < e.to ? e.to : e.from;
      const pk = a + "|" + b;
      if (!groups.has(pk)) groups.set(pk, []);
      groups.get(pk).push(e);
    }
    const out = [];
    for (const grp of groups.values()) {
      grp.sort((x, y) =>
        (x.hard ? 0 : 1) - (y.hard ? 0 : 1) ||
        (sevRank[x.sev] ?? 2) - (sevRank[y.sev] ?? 2) ||
        (y.count || 0) - (x.count || 0) ||
        x.label.localeCompare(y.label)
      );
      let list = grp;
      if (grp.length > 3) {
        const rest = grp.slice(2);
        const topRest = rest[0];
        const mergedEps = Array.from(new Set(rest.flatMap((x) => x.episodes || [])));
        const mergedSrcs = Array.from(new Set(rest.flatMap((x) => x.sources || [])));
        const totalCount = rest.reduce((acc, x) => acc + (x.count || 1), 0);
        const bundled = {
          ...topRest,
          label: trunc(topRest.label, 22) + " (+" + (rest.length - 1) + " more)",
          episodes: mergedEps,
          sources: mergedSrcs,
          count: totalCount,
          bundled: rest,
        };
        list = [grp[0], grp[1], bundled];
      }
      const offsets = list.length === 1 ? [0] : (list.length === 2 ? [-28, 28] : [-38, 0, 38]);
      list.forEach((e, i) => {
        const sign = e.from < e.to ? 1 : -1;
        out.push({ ...e, curveOffset: offsets[i] * sign });
      });
    }
    return out;
  }

  function getVisibleSet(opts) {
    const ignoreTime = Boolean(opts && opts.ignoreTime);
    const hasPlayhead = !ignoreTime && S.tl.playhead !== null;
    const q = S.search.trim().toLowerCase();
    const eligibleEdges = [];
    for (const e of S.edges) {
      const u = S.nodeMap.get(e.from), v = S.nodeMap.get(e.to);
      if (!u || !v) continue;
      if (S.hidden.has(e.from) || S.hidden.has(e.to)) continue;
      if (!S.layers[u.layer] || !S.layers[v.layer]) continue;
      if (S.cats[e.cat] === false) continue;
      if (!e.hard && !S.sevs[e.sev || "low"]) continue;
      if (e.isBase && !S.showBase) continue;
      if (S.chainOnly && !e.inChain && !e.hard) continue;
      if (!ignoreTime && !itemInTime(e)) continue;
      eligibleEdges.push(e);
    }

    let keptEdges;
    if (S.showAllNodes || q) {
      keptEdges = eligibleEdges;
      S.foldedCount = 0;
    } else {
      const rel = eligibleEdges.filter((e) =>
        e.relevant || e.hard ||
        S.expandedNodes.has(e.from) || S.expandedNodes.has(e.to) ||
        S.selected.has(e.from) || S.selected.has(e.to) ||
        S.selectedEdgeId === e.id ||
        (S.selectedEpId && (e.episodes || []).includes(S.selectedEpId))
      );
      keptEdges = rel.length ? rel : eligibleEdges;
      S.foldedCount = Math.max(0, eligibleEdges.length - keptEdges.length);
    }

    const vis = new Set();
    for (const e of keptEdges) {
      vis.add(e.from);
      vis.add(e.to);
    }
    for (const n of S.nodes) {
      if (S.hidden.has(n.id) || !S.layers[n.layer]) continue;
      if (n.layer === "key") {
        // Never show a node before timeline progress has made it relevant
        if (!hasPlayhead || (n.deg === 0 && itemInTime(n))) vis.add(n.id);
      } else if (S.showAllNodes && (!hasPlayhead || (n.deg === 0 && itemInTime(n)))) {
        vis.add(n.id);
      }
    }

    const visEdges = prepareParallelEdges(keptEdges.filter((e) => vis.has(e.from) && vis.has(e.to)));

    let focusSet = null;
    let focusEdges = null;
    if (S.focusMode > 0 && S.selected.size > 0) {
      focusSet = new Set(S.selected);
      let frontier = new Set(S.selected);
      for (let hop = 0; hop < S.focusMode; hop++) {
        const next = new Set();
        for (const id of frontier) {
          for (const e of visEdges) {
            const nb = e.from === id ? e.to : (e.to === id ? e.from : null);
            if (nb && vis.has(nb) && !focusSet.has(nb)) {
              focusSet.add(nb);
              next.add(nb);
            }
          }
        }
        frontier = next;
      }
    } else if (q) {
      focusSet = new Set();
      focusEdges = new Set();
      for (const id of vis) {
        const n = S.nodeMap.get(id);
        const hay = (n.label + " " + (n.sublabel || "") + " " + n.kind).toLowerCase();
        if (hay.includes(q)) focusSet.add(id);
      }
      for (const e of visEdges) {
        const hay = (e.label + " " + (e.summary || "") + " " + (e.episodes || []).join(" ") + " " + (e.sources || []).join(" ")).toLowerCase();
        if (hay.includes(q)) {
          focusEdges.add(e.id);
          focusSet.add(e.from);
          focusSet.add(e.to);
        }
      }
    }
    return { vis, visEdges, focusSet, focusEdges };
  }

  // ── Pure-JS Graph Layout Engine (5 OGI-inspired presets) ───────────────────
  function runLayout(preset, animateFit, ignoreTime) {
    S.layout = preset || "force";
    const sel = $("#ws-layout");
    if (sel && sel.value !== S.layout) sel.value = S.layout;

    const { vis, visEdges } = getVisibleSet({ ignoreTime: Boolean(ignoreTime) });
    const active = S.nodes.filter((n) => vis.has(n.id));
    if (!active.length) return;

    const GOLDEN = Math.PI * (3 - Math.sqrt(5));
    const setP = (id, x, y) => {
      if (S.pinned.has(id) && S.pos.has(id)) return;
      S.pos.set(id, { x, y });
    };

    if (S.layout === "sources") {
      // Balanced Concentric Entity + Log Source Hub
      const gKey = active.filter((n) => n.layer === "key");
      const gSrc = active.filter((n) => n.layer === "source");
      const gEnt = active.filter((n) => n.layer === "entity");
      const gCred = active.filter((n) => n.layer === "cred");

      const placeRing = (group, baseR, maxPerRing) => {
        if (!group.length) return baseR;
        const per = maxPerRing || 36;
        const subRings = Math.max(1, Math.ceil(group.length / per));
        let maxR = baseR;
        for (let sr = 0; sr < subRings; sr++) {
          const slice = group.slice(sr * per, (sr + 1) * per);
          const r = baseR + sr * 96;
          maxR = Math.max(maxR, r);
          const offset = (sr % 2) * (Math.PI / Math.max(1, slice.length));
          slice.forEach((n, i) => {
            const a = (i / slice.length) * Math.PI * 2 - Math.PI / 2 + offset;
            setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
          });
        }
        return maxR;
      };

      const r0 = gKey.length <= 1 ? 0 : Math.max(70, Math.min(140, gKey.length * 32));
      placeRing(gKey, r0, 14);
      let rNext = r0 + 210;
      if (gEnt.length) rNext = placeRing(gEnt, rNext, 24) + 190;
      if (gCred.length) rNext = placeRing(gCred, rNext, 24) + 170;
      if (gSrc.length) placeRing(gSrc, rNext, 24);
    } else if (S.layout === "flow") {
      // Chronological left-to-right Attack Flow (Layered)
      const byTime = [...active].sort((a, b) => (a.t0 || 0) - (b.t0 || 0));
      const cols = Math.max(3, Math.min(8, Math.ceil(Math.sqrt(byTime.length)) + 1));
      const buckets = Array.from({ length: cols }, () => []);
      byTime.forEach((n, i) => {
        const c = n.layer === "key" ? 0 : Math.min(cols - 1, Math.floor((i / Math.max(1, byTime.length)) * cols));
        buckets[c].push(n);
      });
      buckets.forEach((col, ci) => {
        const x = (ci - (cols - 1) / 2) * 270;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 110;
          setP(n.id, x, y);
        });
      });
    } else if (S.layout === "concentric") {
      const sorted = [...active].sort((a, b) => b.deg - a.deg);
      sorted.forEach((n, i) => {
        if (i === 0) { setP(n.id, 0, 0); return; }
        const ring = Math.ceil((Math.sqrt(1 + 4 * i / 3) - 1) / 2);
        const r = ring * 165;
        const a = i * GOLDEN;
        setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
      });
    } else if (S.layout === "types") {
      const kindOrder = ["key", "ip", "account", "cred", "host", "domain", "url", "source", "keyword"];
      const cols = kindOrder.map((k) => active.filter((n) => (k === "key" ? n.layer === "key" : (n.layer !== "key" && (n.kind === k || n.layer === k)))))
        .filter((g) => g.length);
      cols.forEach((col, ci) => {
        const x = (ci - (cols.length - 1) / 2) * 280;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 96;
          setP(n.id, x, y);
        });
      });
    } else {
      // Component-aware compact Force-directed layout:
      // lays out each connected component tightly so nodes never scatter across empty space,
      // then packs components in a balanced 2D shelf with any isolated nodes neatly aligned underneath.
      const actEdges = visEdges.length ? visEdges : S.edges.filter((e) => vis.has(e.from) && vis.has(e.to));
      const compAdj = new Map();
      for (const n of active) compAdj.set(n.id, new Set());
      for (const e of actEdges) {
        if (compAdj.has(e.from) && compAdj.has(e.to)) {
          compAdj.get(e.from).add(e.to);
          compAdj.get(e.to).add(e.from);
        }
      }
      const seenComp = new Set();
      const components = [];
      const isolated = [];
      for (const n of active) {
        if (seenComp.has(n.id)) continue;
        if (!compAdj.get(n.id).size) {
          seenComp.add(n.id);
          isolated.push(n);
          continue;
        }
        const comp = [];
        const qComp = [n.id];
        seenComp.add(n.id);
        while (qComp.length) {
          const cur = qComp.shift();
          comp.push(S.nodeMap.get(cur));
          for (const nb of compAdj.get(cur)) {
            if (!seenComp.has(nb)) { seenComp.add(nb); qComp.push(nb); }
          }
        }
        components.push(comp);
      }
      components.sort((a, b) => b.length - a.length);

      const packed = [];
      for (const comp of components) {
        const M = comp.length;
        const compIds = new Set(comp.map((n) => n.id));
        const cEdges = actEdges.filter((e) => compIds.has(e.from) && compIds.has(e.to));
        const local = new Map();
        comp.forEach((n, i) => {
          const r = M <= 2 ? (i === 0 ? -75 : 75) : (55 * Math.sqrt(i + 1));
          const a = M <= 2 ? 0 : (i * GOLDEN);
          local.set(n.id, { x: M <= 2 ? r : Math.cos(a) * r, y: M <= 2 ? 0 : Math.sin(a) * r });
        });

        const k = Math.max(105, Math.min(170, 105 + Math.sqrt(M) * 14));
        const maxR = Math.max(220, Math.sqrt(M) * k * 1.15);
        const iters = M <= 2 ? 40 : (M > 140 ? 100 : 180);
        const disp = new Map();

        for (let it = 0; it < iters; it++) {
          const temp = (1 - it / iters) * (k * 0.65);
          for (const n of comp) disp.set(n.id, { x: 0, y: 0 });
          for (let i = 0; i < M; i++) {
            const u = comp[i], pu = local.get(u.id), du = disp.get(u.id);
            for (let j = i + 1; j < M; j++) {
              const v = comp[j], pv = local.get(v.id), dv = disp.get(v.id);
              const dx = pu.x - pv.x, dy = pu.y - pv.y;
              const dist = Math.hypot(dx, dy) || 0.01;
              const minD = (u.r + v.r) * 2.8;
              const f = (k * k) / dist * (dist < minD ? 2.0 : 0.72);
              const fx = (dx / dist) * f, fy = (dy / dist) * f;
              du.x += fx; du.y += fy;
              dv.x -= fx; dv.y -= fy;
              // Gentle same-source cohesion so entities from the same log source form tidy zones
              if (u.primarySource && u.primarySource === v.primarySource && dist > k * 0.9) {
                const pull = (dist - k * 0.9) * 0.12;
                du.x -= (dx / dist) * pull; du.y -= (dy / dist) * pull;
                dv.x += (dx / dist) * pull; dv.y += (dy / dist) * pull;
              }
            }
          }
          for (const e of cEdges) {
            const pu = local.get(e.from), pv = local.get(e.to);
            if (!pu || !pv) continue;
            const du = disp.get(e.from), dv = disp.get(e.to);
            const dx = pu.x - pv.x, dy = pu.y - pv.y;
            const dist = Math.hypot(dx, dy) || 0.01;
            const ideal = e.hard ? k * 0.62 : k * 0.88;
            const f = (dist * dist) / ideal;
            const strength = e.hard ? 0.65 : 0.42;
            const fx = (dx / dist) * f * strength, fy = (dy / dist) * f * strength;
            du.x -= fx; du.y -= fy;
            dv.x += fx; dv.y += fy;
          }
          for (const n of comp) {
            const p = local.get(n.id), d = disp.get(n.id);
            const grav = n.layer === "key" ? 0.16 : 0.10;
            d.x -= p.x * grav;
            d.y -= p.y * grav;
            const mag = Math.hypot(d.x, d.y) || 0.01;
            const step = Math.min(mag, temp);
            p.x += (d.x / mag) * step;
            p.y += (d.y / mag) * step;
            const rad = Math.hypot(p.x, p.y);
            if (rad > maxR) { p.x = (p.x / rad) * maxR; p.y = (p.y / rad) * maxR; }
          }
        }

        // Normalize component bounding box & orient horizontally
        let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
        for (const n of comp) {
          const p = local.get(n.id);
          minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x);
          minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
        }
        if ((maxY - minY) > (maxX - minX) * 1.15) {
          minX = Infinity; maxX = -Infinity; minY = Infinity; maxY = -Infinity;
          for (const n of comp) {
            const p = local.get(n.id);
            const ox = p.x; p.x = p.y; p.y = -ox;
            minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x);
            minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
          }
        }
        const bw = Math.max(120, (maxX - minX) + 120);
        const bh = Math.max(100, (maxY - minY) + 100);
        for (const n of comp) {
          const p = local.get(n.id);
          p.x -= minX - 60;
          p.y -= minY - 50;
        }
        packed.push({ comp, local, w: bw, h: bh });
      }

      // Pack multi-node components tightly beside the main component (no wasted empty corners)
      const gap = 64;
      const totalArea = packed.reduce((acc, b) => acc + b.w * b.h, 0);
      const rowTarget = Math.max(760, Math.sqrt(totalArea) * 1.48);
      let rx = 0, ry = 0, rowH = 0;
      for (const box of packed) {
        if (rx > 0 && rx + box.w > rowTarget) {
          rx = 0;
          ry += rowH + gap;
          rowH = 0;
        }
        for (const n of box.comp) {
          const p = box.local.get(n.id);
          setP(n.id, rx + p.x, ry + p.y);
        }
        rx += box.w + gap;
        rowH = Math.max(rowH, box.h);
      }

      // Place any isolated (degree-0) nodes neatly in a tight grid underneath (never blasted into space)
      if (isolated.length) {
        const cols = Math.min(6, Math.max(2, Math.ceil(Math.sqrt(isolated.length * 1.5))));
        const startY = packed.length ? (ry + rowH + gap) : 0;
        isolated.forEach((n, i) => {
          const ci = i % cols, ri = Math.floor(i / cols);
          setP(n.id, ci * 150, startY + ri * 105);
        });
      }

      // Center whole active graph around (0, 0)
      let gMinX = Infinity, gMaxX = -Infinity, gMinY = Infinity, gMaxY = -Infinity;
      for (const n of active) {
        const p = S.pos.get(n.id);
        if (!p) continue;
        gMinX = Math.min(gMinX, p.x); gMaxX = Math.max(gMaxX, p.x);
        gMinY = Math.min(gMinY, p.y); gMaxY = Math.max(gMaxY, p.y);
      }
      const gcx = (gMinX + gMaxX) / 2, gcy = (gMinY + gMaxY) / 2;
      for (const n of active) {
        if (S.pinned.has(n.id)) continue;
        const p = S.pos.get(n.id);
        if (p) { p.x -= gcx; p.y -= gcy; }
      }
    }

    savePositions();
    if (animateFit !== false) fitGraph();
    else renderCanvas();
  }

  // ── Canvas 2D Camera & Geometry ────────────────────────────────────────────
  function canvasSize() {
    const c = $("#ws-graph");
    if (!c) return { w: 800, h: 500 };
    const r = c.parentElement.getBoundingClientRect();
    return { w: Math.max(100, r.width), h: Math.max(100, r.height) };
  }

  function worldToScreen(wx, wy) {
    const { w, h } = canvasSize();
    return { x: (wx - S.cam.x) * S.cam.z + w / 2, y: (wy - S.cam.y) * S.cam.z + h / 2 };
  }

  function screenToWorld(sx, sy) {
    const { w, h } = canvasSize();
    return { x: (sx - w / 2) / S.cam.z + S.cam.x, y: (sy - h / 2) / S.cam.z + S.cam.y };
  }

  function fitGraph() {
    const { vis } = getVisibleSet();
    const list = S.nodes.filter((n) => vis.has(n.id));
    if (!list.length) {
      S.cam = { x: 0, y: 0, z: 1 };
      renderCanvas();
      return;
    }
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const n of list) {
      const p = S.pos.get(n.id);
      if (!p) continue;
      x0 = Math.min(x0, p.x - n.r - 68);
      x1 = Math.max(x1, p.x + n.r + 68);
      y0 = Math.min(y0, p.y - n.r - 48);
      y1 = Math.max(y1, p.y + n.r + 68);
    }
    const { w, h } = canvasSize();
    const bw = Math.max(140, x1 - x0), bh = Math.max(140, y1 - y0);
    S.cam.x = (x0 + x1) / 2;
    S.cam.y = (y0 + y1) / 2;
    S.cam.z = Math.max(0.02, Math.min(1.5, Math.min((w - 72) / bw, (h - 72) / bh)));
    S.hasCamera = true;
    renderCanvas();
  }

  function panToNode(id) {
    const p = S.pos.get(id);
    if (!p) return;
    S.cam.x = p.x;
    S.cam.y = p.y;
    if (S.cam.z < 0.75) S.cam.z = 0.95;
    renderCanvas();
  }

  // ── Canvas 2D Vector Icons ─────────────────────────────────────────────────
  function drawIcon(ctx, icon, x, y, r) {
    const s = r * 0.52;
    ctx.save();
    ctx.translate(x, y);
    ctx.strokeStyle = "#0b0e17";
    ctx.fillStyle = "#0b0e17";
    ctx.lineWidth = Math.max(1.3, s * 0.19);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";

    if (icon === "source") {
      // Stacked database/log cylinder
      ctx.beginPath();
      ctx.ellipse(0, -s * 0.55, s * 0.72, s * 0.28, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.72, -s * 0.55); ctx.lineTo(-s * 0.72, s * 0.55);
      ctx.ellipse(0, s * 0.55, s * 0.72, s * 0.28, 0, Math.PI, 0, true);
      ctx.lineTo(s * 0.72, -s * 0.55);
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(0, 0, s * 0.72, s * 0.24, 0, 0, Math.PI);
      ctx.stroke();
    } else if (icon === "account" || icon === "email") {
      ctx.beginPath(); ctx.arc(0, -s * 0.35, s * 0.34, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.arc(0, s * 0.75, s * 0.68, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke();
    } else if (icon === "ip" || icon === "host") {
      ctx.strokeRect(-s * 0.72, -s * 0.62, s * 1.44, s * 0.54);
      ctx.strokeRect(-s * 0.72, s * 0.08, s * 1.44, s * 0.54);
      ctx.beginPath(); ctx.arc(-s * 0.38, -s * 0.35, s * 0.1, 0, Math.PI * 2); ctx.fill();
      ctx.beginPath(); ctx.arc(-s * 0.38, s * 0.35, s * 0.1, 0, Math.PI * 2); ctx.fill();
    } else if (icon === "domain" || icon === "url") {
      ctx.beginPath(); ctx.arc(0, 0, s * 0.75, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.ellipse(0, 0, s * 0.36, s * 0.75, 0, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(-s * 0.75, 0); ctx.lineTo(s * 0.75, 0); ctx.stroke();
    } else if (icon === "cred") {
      ctx.beginPath(); ctx.arc(-s * 0.32, 0, s * 0.34, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(s * 0.02, 0); ctx.lineTo(s * 0.76, 0);
      ctx.moveTo(s * 0.45, 0); ctx.lineTo(s * 0.45, s * 0.3);
      ctx.moveTo(s * 0.72, 0); ctx.lineTo(s * 0.72, s * 0.25); ctx.stroke();
    } else if (icon === "http") {
      // Shield with slash
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.78); ctx.lineTo(s * 0.68, -s * 0.44);
      ctx.lineTo(s * 0.58, s * 0.28); ctx.lineTo(0, s * 0.8);
      ctx.lineTo(-s * 0.58, s * 0.28); ctx.lineTo(-s * 0.68, -s * 0.44);
      ctx.closePath(); ctx.stroke();
    } else if (icon === "alert") {
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.72); ctx.lineTo(s * 0.76, s * 0.62); ctx.lineTo(-s * 0.76, s * 0.62); ctx.closePath();
      ctx.stroke();
      ctx.beginPath(); ctx.moveTo(0, -s * 0.22); ctx.lineTo(0, s * 0.2); ctx.stroke();
      ctx.beginPath(); ctx.arc(0, s * 0.42, s * 0.09, 0, Math.PI * 2); ctx.fill();
    } else if (icon === "spike") {
      ctx.beginPath();
      ctx.moveTo(-s * 0.75, s * 0.35); ctx.lineTo(-s * 0.28, s * 0.35);
      ctx.lineTo(0, -s * 0.65); ctx.lineTo(s * 0.28, s * 0.45); ctx.lineTo(s * 0.75, 0);
      ctx.stroke();
    } else {
      // Terminal / keyword >_
      ctx.beginPath();
      ctx.moveTo(-s * 0.55, -s * 0.38); ctx.lineTo(-s * 0.1, 0); ctx.lineTo(-s * 0.55, s * 0.38);
      ctx.moveTo(s * 0.08, s * 0.38); ctx.lineTo(s * 0.62, s * 0.38);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawHoverPill(ctx, text, x, y, r) {
    if (!text) return;
    ctx.save();
    ctx.font = "600 12px system-ui, -apple-system, sans-serif";
    const tw = ctx.measureText(text).width;
    const px = 9, py = 4, rad = 6;
    const bx = x + r + 8, by = y - 11;
    const bw = tw + px * 2, bh = 22;
    ctx.fillStyle = "rgba(17, 21, 36, 0.96)";
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect ? ctx.roundRect(bx, by, bw, bh, rad) : ctx.rect(bx, by, bw, bh);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#f8fafc";
    ctx.textBaseline = "middle";
    ctx.fillText(text, bx + px, by + bh / 2);
    ctx.restore();
  }

  function edgeColor(e) {
    if (e.hard || e.cat === "user_cred") return "#c084fc";
    if (e.sev === "high") return "#ef4444";
    if (e.sev === "medium") return "#f97316";
    return "#64748b";
  }

  function panToEdge(edgeId) {
    const e = S.edgeMap.get(edgeId) || (S.renderedEdges.find((x) => x.e.id === edgeId) || {}).e;
    if (!e) return;
    const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
    if (!pu || !pv) return;
    S.cam.x = (pu.x + pv.x) / 2;
    S.cam.y = (pu.y + pv.y) / 2;
    if (S.cam.z < 0.72) S.cam.z = 0.92;
    renderCanvas();
  }

  const SRC_AREA_PAL = [
    [56, 189, 248],  // sky
    [167, 139, 250], // violet
    [52, 211, 153],  // emerald
    [251, 191, 36],  // amber
    [244, 114, 182], // pink
    [129, 140, 248], // indigo
    [34, 211, 238],  // cyan
    [251, 146, 60],  // orange
  ];

  function srcAreaRgb(srcName) {
    const s = String(srcName || "");
    let h = 0;
    for (let i = 0; i < s.length; i++) h = ((h * 33) + s.charCodeAt(i)) >>> 0;
    return SRC_AREA_PAL[h % SRC_AREA_PAL.length];
  }

  function convexHullPts(pts) {
    const sorted = pts.slice().sort((a, b) => (a.x - b.x) || (a.y - b.y));
    if (sorted.length <= 2) return sorted;
    const cross = (o, a, b) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
    const lo = [], hi = [];
    for (let i = 0; i < sorted.length; i++) {
      while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], sorted[i]) <= 0) lo.pop();
      lo.push(sorted[i]);
    }
    for (let j = sorted.length - 1; j >= 0; j--) {
      while (hi.length >= 2 && cross(hi[hi.length - 2], hi[hi.length - 1], sorted[j]) <= 0) hi.pop();
      hi.push(sorted[j]);
    }
    lo.pop(); hi.pop();
    return lo.concat(hi);
  }

  function drawSourceAreas(ctx, vis, focusSet) {
    if (!S.showSourceAreas) return;
    const bySrc = new Map();
    for (const n of S.nodes) {
      if (!vis.has(n.id) || (focusSet && !focusSet.has(n.id))) continue;
      const src = (n.primarySource || "").trim();
      if (!src) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      if (!bySrc.has(src)) bySrc.set(src, []);
      bySrc.get(src).push({ n, p, sp: worldToScreen(p.x, p.y) });
    }
    const maxWorldDist = 360;
    const clusters = [];
    const covered = new Set();
    const entries = Array.from(bySrc.entries()).sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
    for (const [src, items] of entries) {
      let rem = items.slice();
      while (rem.length) {
        const cl = [rem.shift()];
        let changed = true;
        while (changed) {
          changed = false;
          const still = [];
          for (const cand of rem) {
            if (cl.some((m) => Math.hypot(cand.p.x - m.p.x, cand.p.y - m.p.y) <= maxWorldDist)) {
              cl.push(cand); changed = true;
            } else still.push(cand);
          }
          rem = still;
        }
        if (cl.length >= 2) { clusters.push({ src, items: cl }); covered.add(src); }
      }
      if (!covered.has(src) && items.length === 1) clusters.push({ src, items });
    }

    const pad = Math.max(24, Math.min(54, 38 * S.cam.z));
    ctx.save();
    for (const { src, items } of clusters) {
      const [r, g, b] = srcAreaRgb(src);
      const spts = items.map((x) => x.sp);
      let lx = 0, ly = 0;
      ctx.beginPath();
      if (spts.length === 1) {
        const p = spts[0];
        ctx.arc(p.x, p.y, pad, 0, Math.PI * 2);
        lx = p.x - pad + 4; ly = p.y - pad - 10;
      } else if (spts.length === 2) {
        const p1 = spts[0], p2 = spts[1];
        const dx = p2.x - p1.x, dy = p2.y - p1.y, dist = Math.hypot(dx, dy);
        if (dist < 1) {
          ctx.arc(p1.x, p1.y, pad, 0, Math.PI * 2);
        } else {
          const ang = Math.atan2(dy, dx);
          ctx.arc(p1.x, p1.y, pad, ang + Math.PI / 2, ang + Math.PI * 1.5);
          ctx.arc(p2.x, p2.y, pad, ang - Math.PI / 2, ang + Math.PI / 2);
          ctx.closePath();
        }
        lx = Math.min(p1.x, p2.x) - pad * 0.5; ly = Math.min(p1.y, p2.y) - pad - 10;
      } else {
        const hull = convexHullPts(spts);
        if (hull.length < 3) continue;
        let cx = 0, cy = 0;
        for (const p of hull) { cx += p.x; cy += p.y; }
        cx /= hull.length; cy /= hull.length;
        const exp = hull.map((p) => {
          const ddx = p.x - cx, ddy = p.y - cy, dl = Math.max(1, Math.hypot(ddx, ddy));
          return { x: p.x + (ddx / dl) * pad, y: p.y + (ddy / dl) * pad };
        });
        const k = exp.length;
        const mids = exp.map((p, i) => {
          const nx = exp[(i + 1) % k];
          return { x: (p.x + nx.x) / 2, y: (p.y + nx.y) / 2 };
        });
        ctx.moveTo(mids[k - 1].x, mids[k - 1].y);
        let minX = Infinity, minY = Infinity;
        for (let i = 0; i < k; i++) {
          ctx.quadraticCurveTo(exp[i].x, exp[i].y, mids[i].x, mids[i].y);
          if (exp[i].x < minX) minX = exp[i].x;
          if (exp[i].y < minY) minY = exp[i].y;
        }
        ctx.closePath();
        lx = minX + 10; ly = minY - 8;
      }
      ctx.fillStyle = "rgba(" + r + "," + g + "," + b + ",0.09)";
      ctx.fill();
      ctx.strokeStyle = "rgba(" + r + "," + g + "," + b + ",0.46)";
      ctx.lineWidth = 1.25;
      ctx.setLineDash([6, 4]);
      ctx.stroke();
      ctx.setLineDash([]);

      // Source label pill at top-left of area
      const lbl = truncMid(src, 34);
      ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      const tw = ctx.measureText(lbl).width;
      const pw = tw + 12, ph = 16;
      const bx = lx, by = ly - ph / 2;
      ctx.fillStyle = "rgba(11, 14, 23, 0.90)";
      ctx.strokeStyle = "rgba(" + r + "," + g + "," + b + ",0.72)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, pw, ph, 4) : ctx.rect(bx, by, pw, ph);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "rgb(" + r + "," + g + "," + b + ")";
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 6, by + ph / 2);
    }
    ctx.restore();
  }

  // ── Time-Consistent Compromise Chain Computation & Canvas Overlay (Release 18.24) ──
  function getActiveChains() {
    if (S.chainAnchorOverride) return computeClientChains(S.chainAnchorOverride);
    const serverChains = S.snap && S.snap.assessment && S.snap.assessment.chains;
    if (serverChains && serverChains.anchor) return serverChains;
    return null;
  }

  function computeClientChains(anchorNodeId) {
    const anchorN = S.nodeMap.get(anchorNodeId);
    if (!anchorN) return null;
    const SKEW = 300, MAX_HOPS = 4;
    const adj = new Map();
    const byLow = new Map();
    for (const n of S.nodes) {
      if (n.layer === "source" || n.kind === "cred") continue;
      adj.set(n.id, []);
      byLow.set(String(n.label || "").toLowerCase(), n.id);
    }
    const edgeWeight = (e) => {
      if (e.hard || e.cat === "user_cred") return 0.95;
      if (e.cat === "ids_cmd") return 0.90;
      if (e.cat === "http") return /exploitation|extraction/i.test(e.label || "") ? 0.90 : (/enumeration/i.test(e.label || "") ? 0.65 : 0.35);
      if (e.cat === "exfil") return 0.88;
      if (e.cat === "logon") return e.sev === "high" ? 0.90 : (e.sev === "medium" ? 0.68 : 0.48);
      if (e.cat === "cred") return e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.70 : 0.30);
      if (e.cat === "detection") return e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.65 : 0.38);
      return 0.35;
    };
    const pushBidir = (u, v, label, w, t0, t1, episodes) => {
      if (!adj.has(u) || !adj.has(v) || u === v) return;
      const et0 = (t0 !== null && t0 !== undefined) ? Number(t0) : null;
      const et1 = (t1 !== null && t1 !== undefined) ? Math.max(et0 ?? Number(t1), Number(t1)) : et0;
      const eps = Array.isArray(episodes) ? episodes : [];
      adj.get(u).push({ to: v, label, weight: w, t0: et0, t1: et1, episodes: eps });
      adj.get(v).push({ to: u, label, weight: w, t0: et0, t1: et1, episodes: eps });
    };
    for (const e of S.edges) {
      pushBidir(e.from, e.to, e.label || e.cat || "linked", edgeWeight(e), e.t0, e.t1, e.episodes);
    }
    for (const p of ((S.snap && S.snap.logons && S.snap.logons.accounts) || [])) {
      const aId = byLow.get(String(p.account || "").toLowerCase());
      if (!aId) continue;
      for (const t of (p.targets || [])) {
        const hId = byLow.get(String(t.host || t.target || "").toLowerCase());
        if (hId) pushBidir(aId, hId, t.after_lock ? "Logon after lockout" : ("Logged onto (" + (t.ok || 0) + " OK)"), t.after_lock ? 0.92 : 0.72, t.t0, t.t1, []);
      }
    }
    const acctDeg = new Map();
    for (const [id, list] of adj.entries()) {
      const s = new Set();
      for (const h of list) { const tn = S.nodeMap.get(h.to); if (tn && tn.kind === "account") s.add(h.to); }
      acctDeg.set(id, s.size);
    }
    const tempFac = (tp, tn) => {
      if (tp === null || tn === null) return 0.90;
      const dt = Math.max(0, tn - tp);
      if (dt <= 900) return 1.05;
      if (dt <= 7200) return 1.00;
      if (dt <= 86400) return 0.85;
      if (dt <= 259200) return 0.70;
      return 0.55;
    };

    const anchorT0 = (anchorN.t0 !== null && anchorN.t0 !== undefined) ? Number(anchorN.t0) : null;
    const best = new Map([[anchorNodeId, { s: 1.0, t: anchorT0, path: [] }]]);
    const frontier = new Map([[anchorNodeId, [{ s: 1.0, t: anchorT0 }]]]);
    const q = [{ s: 1.0, hops: 0, tMin: anchorT0, tMax: anchorT0, u: anchorNodeId, path: [] }];

    while (q.length) {
      q.sort((a, b) => b.s - a.s || a.hops - b.hops);
      const cur = q.shift();
      if (cur.hops >= MAX_HOPS) continue;
      const seenP = new Set([anchorNodeId, ...cur.path.map((x) => x.to_id)]);
      for (const e of (adj.get(cur.u) || [])) {
        if (seenP.has(e.to)) continue;
        if (cur.tMin !== null && e.t1 !== null && e.t1 < cur.tMin - SKEW) continue;
        const nextTMin = e.t0 === null ? cur.tMin : (cur.tMin !== null ? Math.max(cur.tMin, e.t0) : e.t0);
        const nextTMax = e.t0 === null ? cur.tMax : Math.max(nextTMin, e.t1 !== null ? e.t1 : e.t0);
        let tf;
        if (e.t0 === null) tf = 0.90;
        else if (cur.tMin === null) tf = 1.0;
        else if (cur.tMax !== null && e.t0 <= cur.tMax + SKEW) tf = 1.05;
        else tf = tempFac(cur.tMax !== null ? cur.tMax : cur.tMin, nextTMin);
        const decay = cur.hops === 0 ? 1.0 : 0.88;
        const hubPen = (cur.u !== anchorNodeId && (acctDeg.get(cur.u) || 0) > 6) ? 0.72 : 1.0;
        const effW = Math.min(0.98, e.weight * tf * hubPen);
        const nextS = Math.round(cur.s * effW * decay * 10000) / 10000;
        if (nextS < 0.12) continue;
        const fl = frontier.get(e.to) || [];
        if (fl.some((st) => st.s >= nextS - 1e-6 && (st.t === null || (nextTMin !== null && st.t <= nextTMin)))) continue;
        fl.push({ s: nextS, t: nextTMin });
        frontier.set(e.to, fl.slice(0, 12));
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        const hop = {
          from_id: cur.u, from: un ? un.label : cur.u, from_typ: un ? un.kind : "",
          to_id: e.to, to: vn ? vn.label : e.to, to_typ: vn ? vn.kind : "",
          label: e.label, weight: Math.round(effW * 100) / 100, t0: e.t0, t1: e.t1, episodes: e.episodes,
        };
        const np = [...cur.path, hop];
        const pb = best.get(e.to);
        if (!pb || nextS > pb.s || (Math.abs(nextS - pb.s) < 1e-6 && np.length < pb.path.length)) {
          best.set(e.to, { s: nextS, t: nextTMin, path: np });
        }
        q.push({ s: nextS, hops: cur.hops + 1, tMin: nextTMin, tMax: nextTMax, u: e.to, path: np });
      }
    }
    const undir = new Set([anchorNodeId]);
    const uq = [anchorNodeId];
    while (uq.length) {
      const cu = uq.shift();
      for (const e of (adj.get(cu) || [])) if (!undir.has(e.to)) { undir.add(e.to); uq.push(e.to); }
    }

    const targets = new Map();
    for (const b of (((S.snap && S.snap.assessment) || {}).blast_radius || [])) {
      const nid = byLow.get(String(b.asset || "").toLowerCase());
      if (nid && nid !== anchorNodeId) targets.set(nid, { label: b.asset, kind: b.kind || "Asset" });
    }
    for (const n of S.nodes) {
      if (n.id !== anchorNodeId && (n.kind === "account" || n.sev === "high") && adj.has(n.id) && !targets.has(n.id)) {
        targets.set(n.id, { label: n.label, kind: n.kind === "account" ? "Account" : "Host" });
      }
    }
    const paths = [];
    for (const [tid, info] of targets.entries()) {
      const g = best.get(tid);
      if (g) {
        const lk = g.s >= 0.65 ? "high" : "possible";
        const stText = lk === "high" ? "shown by the logs" : "possible";
        paths.push({
          target_id: tid, target: info.label, target_kind: info.kind, cred_refs: [],
          status: lk === "high" ? "confirmed" : "plausible", status_text: stText,
          likelihood: lk, likelihood_label: stText,
          hop_count: g.path.length, t_start: g.path[0] ? g.path[0].t0 : anchorT0, t_end: g.t,
          hops: g.path, blocked_reason: "",
        });
      } else {
        const blocked = undir.has(tid) ? ("not possible: happened before (" + anchorN.label + ")") : ("not linked (" + anchorN.label + ")");
        const stText = undir.has(tid) ? "not possible: happened before" : "not linked";
        paths.push({
          target_id: tid, target: info.label, target_kind: info.kind, cred_refs: [],
          status: undir.has(tid) ? "impossible_before" : "unlinked", status_text: stText,
          likelihood: "unlinked", likelihood_label: stText,
          hop_count: 0, t_start: null, t_end: null, hops: [], blocked_reason: blocked,
        });
      }
    }
    paths.sort((a, b) => (a.status === "confirmed" ? 0 : (a.status === "plausible" ? 1 : 2)) - (b.status === "confirmed" ? 0 : (b.status === "plausible" ? 1 : 2)) || a.hop_count - b.hop_count || a.target.localeCompare(b.target));
    const baseCands = (((S.snap && S.snap.assessment && S.snap.assessment.chains) || {}).candidates || []).slice();
    if (!baseCands.some((c) => c.id === anchorNodeId)) {
      baseCands.unshift({ id: anchorNodeId, label: anchorN.label, typ: anchorN.kind, t0: anchorT0 });
    }
    return { anchor: { id: anchorNodeId, label: anchorN.label, typ: anchorN.kind, t0: anchorT0 }, candidates: baseCands, paths };
  }

  function resolveChainNodePos(nid, label) {
    if (nid && S.pos.has(nid)) return { id: nid, p: S.pos.get(nid), n: S.nodeMap.get(nid) };
    const low = String(label || "").toLowerCase();
    for (const n of S.nodes) {
      if (String(n.label || "").toLowerCase() === low && S.pos.has(n.id)) return { id: n.id, p: S.pos.get(n.id), n };
    }
    return null;
  }

  function findPathToMainAnchor(nodeId) {
    const tgtN = S.nodeMap.get(nodeId);
    if (!tgtN) return null;
    const chains = getActiveChains();
    let anchor = chains && chains.anchor ? chains.anchor : null;
    if (!anchor) {
      const kNode = S.nodes.find((n) => n.layer === "key" && n.kind !== "cred") || S.nodes[0];
      if (kNode) anchor = { id: kNode.id, label: kNode.label, typ: kNode.kind, t0: kNode.t0 };
    }
    if (!anchor) return null;
    const ancRes = resolveChainNodePos(anchor.id, anchor.label);
    const ancId = ancRes ? ancRes.id : anchor.id;
    const ancNode = (ancRes && ancRes.n) || S.nodeMap.get(ancId);
    if (nodeId === ancId || String(tgtN.label || "").toLowerCase() === String(anchor.label || "").toLowerCase()) {
      return { anchor: { ...anchor, id: ancId }, kind: "anchor", pct: 100, hop_count: 0, hops: [], label: "Main Anchor" };
    }

    // 1. Check precomputed time-consistent compromise chains first
    const tLow = String(tgtN.label || "").toLowerCase();
    const hit = ((chains && chains.paths) || []).find(
      (p) => (p.target_id === nodeId || String(p.target || "").toLowerCase() === tLow) && Array.isArray(p.hops) && p.hops.length > 0
    );
    if (hit) {
      return {
        anchor: { ...anchor, id: ancId }, kind: "chain", hop_count: hit.hop_count,
        hops: hit.hops, label: hit.status_text || hit.likelihood_label || (hit.hop_count + " hop" + (hit.hop_count === 1 ? "" : "s")),
        target_id: nodeId, target: tgtN.label,
      };
    }

    // 2. Compute path on the active graph (S.edges): prefer forward time-consistent path, else shortest BFS structural path
    const adj = new Map();
    for (const n of S.nodes) adj.set(n.id, []);
    for (const e of S.edges) {
      if (!adj.has(e.from) || !adj.has(e.to) || e.from === e.to) continue;
      const et0 = (e.t0 !== null && e.t0 !== undefined) ? Number(e.t0) : null;
      const et1 = (e.t1 !== null && e.t1 !== undefined) ? Math.max(et0 ?? Number(e.t1), Number(e.t1)) : et0;
      const w = (e.hard || e.cat === "user_cred") ? 0.95 : (e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.68 : 0.45));
      adj.get(e.from).push({ to: e.to, edgeId: e.id, label: e.label || e.cat || "linked", weight: w, t0: et0, t1: et1, episodes: e.episodes || [] });
      adj.get(e.to).push({ to: e.from, edgeId: e.id, label: e.label || e.cat || "linked", weight: w, t0: et0, t1: et1, episodes: e.episodes || [] });
    }
    if (!adj.has(ancId) || !adj.has(nodeId)) return null;

    // 2a. Time-consistent forward search (up to 6 hops)
    const SKEW = 300;
    const ancT0 = (anchor.t0 !== null && anchor.t0 !== undefined) ? Number(anchor.t0) : ((ancNode && ancNode.t0 !== null && ancNode.t0 !== undefined) ? Number(ancNode.t0) : null);
    const pq = [{ s: 1.0, hops: 0, tMin: ancT0, tMax: ancT0, u: ancId, path: [] }];
    const bestS = new Map([[ancId, 1.0]]);
    let bestHit = null;
    while (pq.length) {
      pq.sort((a, b) => b.s - a.s || a.hops - b.hops);
      const cur = pq.shift();
      if (cur.u === nodeId) { bestHit = cur; break; }
      if (cur.hops >= 6) continue;
      const seen = new Set([ancId, ...cur.path.map((h) => h.to_id)]);
      for (const e of (adj.get(cur.u) || [])) {
        if (seen.has(e.to)) continue;
        if (cur.tMin !== null && e.t1 !== null && e.t1 < cur.tMin - SKEW) continue;
        const nextTMin = e.t0 === null ? cur.tMin : (cur.tMin !== null ? Math.max(cur.tMin, e.t0) : e.t0);
        const nextTMax = e.t0 === null ? cur.tMax : Math.max(nextTMin, e.t1 !== null ? e.t1 : e.t0);
        const nextS = Math.round(cur.s * e.weight * (cur.hops === 0 ? 1.0 : 0.88) * 1000) / 1000;
        if (bestS.has(e.to) && bestS.get(e.to) >= nextS) continue;
        bestS.set(e.to, nextS);
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        pq.push({
          s: nextS, hops: cur.hops + 1, tMin: nextTMin, tMax: nextTMax, u: e.to,
          path: [...cur.path, {
            from_id: cur.u, from: un ? un.label : cur.u, to_id: e.to, to: vn ? vn.label : e.to,
            label: e.label, weight: e.weight, t0: e.t0, t1: e.t1, episodes: e.episodes, edgeId: e.edgeId,
          }],
        });
      }
    }
    if (bestHit && bestHit.path.length) {
      const pct = Math.round(Math.min(0.99, bestHit.s) * 100);
      return {
        anchor: { ...anchor, id: ancId }, kind: "chain", pct, hop_count: bestHit.path.length,
        hops: bestHit.path, label: pct + "% · " + bestHit.path.length + " hop" + (bestHit.path.length === 1 ? "" : "s"),
        target_id: nodeId, target: tgtN.label,
      };
    }

    // 2b. Shortest undirected BFS path (structural / out-of-time-order connection to Main Anchor)
    const seenB = new Set([ancId]);
    const qB = [{ u: ancId, path: [] }];
    while (qB.length) {
      const cur = qB.shift();
      if (cur.u === nodeId && cur.path.length) {
        const hasTimes = ancT0 !== null && cur.path.some((h) => h.t1 !== null);
        return {
          anchor: { ...anchor, id: ancId }, kind: "structural", pct: 0, hop_count: cur.path.length,
          hops: cur.path, outOfTimeOrder: hasTimes,
          label: cur.path.length + " hop" + (cur.path.length === 1 ? "" : "s") + (hasTimes ? " · out of time order" : ""),
          target_id: nodeId, target: tgtN.label,
        };
      }
      if (cur.path.length >= 6) continue;
      for (const e of (adj.get(cur.u) || [])) {
        if (seenB.has(e.to)) continue;
        seenB.add(e.to);
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        qB.push({
          u: e.to,
          path: [...cur.path, {
            from_id: cur.u, from: un ? un.label : cur.u, to_id: e.to, to: vn ? vn.label : e.to,
            label: e.label, weight: e.weight, t0: e.t0, t1: e.t1, episodes: e.episodes, edgeId: e.edgeId,
          }],
        });
      }
    }
    return { anchor: { ...anchor, id: ancId }, kind: "unlinked", pct: 0, hop_count: 0, hops: [], label: "No path from " + anchor.label };
  }

  function drawCompromiseChains(ctx, vis, selPath) {
    const hasSelPath = Boolean(selPath && selPath.hops && selPath.hops.length);
    if (!S.showCompromiseChains && !hasSelPath) return;
    const chains = getActiveChains();
    const anchor = (selPath && selPath.anchor) || (chains && chains.anchor);
    if (!anchor) return;

    let activePaths = [];
    if (hasSelPath) {
      activePaths = [selPath];
    } else if (S.showCompromiseChains && chains) {
      const reached = (chains.paths || []).filter((p) => p.pct > 0 && Array.isArray(p.hops) && p.hops.length > 0);
      activePaths = S.selectedChainTarget
        ? reached.filter((p) => p.target_id === S.selectedChainTarget || p.target.toLowerCase() === String(S.selectedChainTarget).toLowerCase())
        : reached.filter((p) => p.pct >= 35).slice(0, 8);
    }
    if (!activePaths.length && !S.selectedChainTarget) return;

    ctx.save();
    const anc = resolveChainNodePos(anchor.id, anchor.label);
    if (anc && vis.has(anc.id)) {
      const sp = worldToScreen(anc.p.x, anc.p.y);
      const r = Math.max(8, (anc.n ? anc.n.r : 16) * S.cam.z) + 9;
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, r, 0, Math.PI * 2);
      ctx.strokeStyle = "#f43f5e";
      ctx.lineWidth = 2.2;
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.setLineDash([]);
      const lbl = "★ MAIN ANCHOR";
      ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      const tw = ctx.measureText(lbl).width + 10;
      const bx = sp.x - tw / 2, by = sp.y - r - 18;
      ctx.fillStyle = "rgba(136, 19, 55, 0.94)";
      ctx.strokeStyle = "#fb7185";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, tw, 15, 4) : ctx.rect(bx, by, tw, 15);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#ffe4e6";
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 5, by + 7.5);
    }

    const drawnHops = new Set();
    for (const p of activePaths) {
      const isStruct = p.kind === "structural";
      const isHi = !isStruct && (p.pct || 0) >= 65;
      const col = isStruct ? "#38bdf8" : (isHi ? "#f43f5e" : "#f59e0b");
      const glow = isStruct ? "rgba(56, 189, 248, 0.34)" : (isHi ? "rgba(244, 63, 94, 0.36)" : "rgba(245, 158, 11, 0.30)");
      p.hops.forEach((h, idx) => {
        const u = resolveChainNodePos(h.from_id, h.from);
        const v = resolveChainNodePos(h.to_id, h.to);
        if (!u || !v || !vis.has(u.id) || !vis.has(v.id)) return;
        const hk = u.id + "->" + v.id;
        if (drawnHops.has(hk)) return;
        drawnHops.add(hk);
        const a = worldToScreen(u.p.x, u.p.y), b = worldToScreen(v.p.x, v.p.y);
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const ru = ((u.n ? u.n.r : 14) * S.cam.z) + 4, rv = ((v.n ? v.n.r : 14) * S.cam.z) + 7;
        if (d <= ru + rv) return;
        const nx = -dy / d, ny = dx / d;
        const off = 22 * Math.min(1.2, Math.max(0.7, S.cam.z));
        const cx = (a.x + b.x) / 2 + nx * off, cy = (a.y + b.y) / 2 + ny * off;
        const sx = a.x + ((cx - a.x) / (Math.hypot(cx - a.x, cy - a.y) || 1)) * ru;
        const sy = a.y + ((cy - a.y) / (Math.hypot(cx - a.x, cy - a.y) || 1)) * ru;
        const ex = b.x - ((b.x - cx) / (Math.hypot(b.x - cx, b.y - cy) || 1)) * rv;
        const ey = b.y - ((b.y - cy) / (Math.hypot(b.x - cx, b.y - cy) || 1)) * rv;

        ctx.beginPath();
        ctx.moveTo(sx, sy); ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = glow; ctx.lineWidth = hasSelPath ? 8 : 7; ctx.setLineDash([]); ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(sx, sy); ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = col; ctx.lineWidth = hasSelPath ? 3.0 : 2.6; ctx.setLineDash([7, 4]); ctx.stroke();
        ctx.setLineDash([]);

        const ang = Math.atan2(ey - cy, ex - cx);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.moveTo(ex, ey);
        ctx.lineTo(ex - 9 * Math.cos(ang - 0.42), ey - 9 * Math.sin(ang - 0.42));
        ctx.lineTo(ex - 9 * Math.cos(ang + 0.42), ey - 9 * Math.sin(ang + 0.42));
        ctx.closePath();
        ctx.fill();

        const mx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
        const my = 0.25 * sy + 0.5 * cy + 0.25 * ey;
        ctx.beginPath();
        ctx.arc(mx, my, 8, 0, Math.PI * 2);
        ctx.fillStyle = col; ctx.fill();
        ctx.strokeStyle = "#0b0e17"; ctx.lineWidth = 1.4; ctx.stroke();
        ctx.fillStyle = "#ffffff";
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(String(idx + 1), mx, my + 0.5);
        ctx.textAlign = "left";
      });

      const tgt = resolveChainNodePos(p.target_id, p.target);
      if (tgt && vis.has(tgt.id)) {
        const sp = worldToScreen(tgt.p.x, tgt.p.y);
        const r = Math.max(7, (tgt.n ? tgt.n.r : 14) * S.cam.z);
        const pill = isStruct
          ? ("↔ " + p.hop_count + "h" + (p.outOfTimeOrder ? " · out of order" : ""))
          : ("⛓ " + p.pct + "% · " + p.hop_count + "h");
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        const tw = ctx.measureText(pill).width + 10;
        const bx = sp.x - tw / 2, by = sp.y - r - 20;
        ctx.fillStyle = isStruct ? "rgba(12, 74, 110, 0.94)" : (isHi ? "rgba(136, 19, 55, 0.94)" : "rgba(120, 53, 15, 0.94)");
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.1;
        ctx.beginPath();
        ctx.roundRect ? ctx.roundRect(bx, by, tw, 15, 4) : ctx.rect(bx, by, tw, 15);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#ffffff";
        ctx.textBaseline = "middle";
        ctx.fillText(pill, bx + 5, by + 7.5);
      }
    }
    ctx.restore();
  }

  // ── Main Canvas 2D Render Loop (Curved Severity Links + Concrete Entity Nodes) ──
  function renderCanvas() {
    const canvas = $("#ws-graph");
    if (!canvas) return;
    const { w, h } = canvasSize();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle background dot grid
    const step = Math.max(24, 48 * S.cam.z);
    if (step >= 18) {
      const ox = ((w / 2 - S.cam.x * S.cam.z) % step + step) % step;
      const oy = ((h / 2 - S.cam.y * S.cam.z) % step + step) % step;
      ctx.fillStyle = "rgba(148, 163, 184, 0.11)";
      for (let gx = ox; gx < w; gx += step) {
        for (let gy = oy; gy < h; gy += step) {
          ctx.fillRect(gx, gy, 1.3, 1.3);
        }
      }
    }

    const { vis, visEdges, focusSet, focusEdges } = getVisibleSet();
    const hasEdgeSel = Boolean(S.selectedEdgeId || S.selectedEpId);
    const selHighlight = (S.selected.size > 0 || hasEdgeSel) && S.fadeUnselected;

    // Determine highlighted nodes & edges (including full path back to the Main Anchor when a node is clicked!)
    const hlNodes = new Set(S.selected);
    const hlEdges = new Set();
    const selPath = (S.primaryId && S.selected.size === 1) ? findPathToMainAnchor(S.primaryId) : null;
    if (S.selected.size > 0) {
      for (const e of visEdges) {
        if (S.selected.has(e.from) || S.selected.has(e.to)) {
          hlEdges.add(e.id);
          hlNodes.add(e.from);
          hlNodes.add(e.to);
        }
      }
    }
    if (selPath && selPath.hops && selPath.hops.length) {
      const hopPairs = new Set();
      for (const h of selPath.hops) {
        const u = resolveChainNodePos(h.from_id, h.from);
        const v = resolveChainNodePos(h.to_id, h.to);
        if (u) hlNodes.add(u.id);
        if (v) hlNodes.add(v.id);
        if (u && v) {
          hopPairs.add(u.id + "|" + v.id);
          hopPairs.add(v.id + "|" + u.id);
        }
      }
      for (const e of visEdges) {
        if (hopPairs.has(e.from + "|" + e.to)) hlEdges.add(e.id);
      }
    }
    if (S.selectedEdgeId) {
      hlEdges.add(S.selectedEdgeId);
      const se = visEdges.find((x) => x.id === S.selectedEdgeId) || S.edgeMap.get(S.selectedEdgeId);
      if (se) { hlNodes.add(se.from); hlNodes.add(se.to); }
    }
    if (S.selectedEpId) {
      for (const e of visEdges) {
        if ((e.episodes || []).includes(S.selectedEpId)) {
          hlEdges.add(e.id);
          hlNodes.add(e.from);
          hlNodes.add(e.to);
        }
      }
    }

    const activeIds = new Set();
    for (const id of vis) {
      if (focusSet && !focusSet.has(id)) continue;
      activeIds.add(id);
    }

    const stats = $("#ws-graph-stats");
    if (stats) {
      let txt = activeIds.size + " entities · " + visEdges.length + " links";
      if (S.selectedEdgeId) txt += " · 1 link selected";
      else if (S.selected.size) txt += " · " + S.selected.size + " selected";
      stats.textContent = txt;
    }
    renderDensityBar(activeIds.size, visEdges.length);
    const resetBtn = $("#ws-reset-view");
    if (resetBtn) resetBtn.hidden = !(S.focusMode > 0 || S.search || S.tl.playhead !== null || S.hidden.size > 0 || S.chainOnly || S.expandedNodes.size > 0);

    // 0. Draw Log Source Areas behind edges & nodes
    drawSourceAreas(ctx, vis, focusSet);

    // 1. Draw Curved Severity-Colored Semantic Links & Record Geometry for Hit-Testing
    const dense = visEdges.length > 90;
    const rendered = [];
    const edgeLabelQueue = [];
    let hoveredEdgeGeom = null;

    ctx.save();
    for (const e of visEdges) {
      const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
      if (!pu || !pv) continue;
      const a = worldToScreen(pu.x, pu.y), b = worldToScreen(pv.x, pv.y);
      const u = S.nodeMap.get(e.from), v = S.nodeMap.get(e.to);

      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ru = u.r * S.cam.z + 3, rv = v.r * S.cam.z + 6;
      if (dist <= ru + rv) continue;

      const ux = dx / dist, uy = dy / dist;
      const nx = -uy, ny = ux;
      const curveScale = Math.min(1.45, Math.max(0.65, S.cam.z));
      const off = (e.curveOffset || 0) * curveScale;
      const cx = (a.x + b.x) / 2 + nx * off;
      const cy = (a.y + b.y) / 2 + ny * off;

      // Clip curve endpoints cleanly to source & target node rims along curve tangents
      const t0x = cx - a.x, t0y = cy - a.y;
      const t0d = Math.hypot(t0x, t0y) || 1;
      const sx = a.x + (t0x / t0d) * ru, sy = a.y + (t0y / t0d) * ru;

      const t1x = b.x - cx, t1y = b.y - cy;
      const t1d = Math.hypot(t1x, t1y) || 1;
      const ex = b.x - (t1x / t1d) * rv, ey = b.y - (t1y / t1d) * rv;

      // Quadratic Bezier midpoint at t = 0.5
      const mx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
      const my = 0.25 * sy + 0.5 * cy + 0.25 * ey;

      const inFocus = (!focusSet || (focusSet.has(e.from) && focusSet.has(e.to))) && (!focusEdges || focusEdges.has(e.id));
      const isSelEdge = S.selectedEdgeId === e.id || (S.selectedEpId && (e.episodes || []).includes(S.selectedEpId));
      const isHovEdge = S.hoverEdgeId === e.id;
      const touched = isSelEdge || isHovEdge || hlEdges.has(e.id) || S.hoverId === e.from || S.hoverId === e.to;

      let alpha = e.hard ? 0.94 : (e.sev === "high" ? 0.86 : (e.sev === "medium" ? 0.78 : (dense ? 0.26 : 0.52)));
      if (!inFocus) alpha = 0.05;
      else if (selHighlight && !touched) alpha = dense ? 0.06 : 0.12;
      else if (touched) alpha = 1;

      const strokeCol = edgeColor(e);
      const baseW = e.hard ? 2.8 : (e.sev === "high" ? 2.2 : (e.sev === "medium" ? 1.85 : 1.35));
      const lw = (isSelEdge || isHovEdge) ? baseW + 1.1 : (touched ? baseW + 0.5 : baseW);

      // Glow halo for hard User↔Password links or selected/hovered links
      if ((isSelEdge || isHovEdge || e.hard) && alpha > 0.3) {
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = (isSelEdge || isHovEdge) ? "rgba(34, 211, 238, 0.38)" : "rgba(192, 132, 252, 0.26)";
        ctx.lineWidth = lw + 4.5;
        ctx.setLineDash([]);
        ctx.stroke();
        ctx.restore();
      }

      ctx.strokeStyle = strokeCol;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = lw;
      if (!e.hard && (e.cat === "change" || e.cat === "source")) ctx.setLineDash([5, 4]);
      else ctx.setLineDash([]);

      ctx.beginPath();
      ctx.moveTo(sx, sy);
      ctx.quadraticCurveTo(cx, cy, ex, ey);
      ctx.stroke();

      // Arrowhead aligned to end tangent
      const ang = Math.atan2(ey - cy, ex - cx);
      const al = Math.max(6, Math.min(10, (e.hard ? 8.5 : 7.5) * Math.max(0.8, S.cam.z)));
      ctx.fillStyle = strokeCol;
      ctx.beginPath();
      ctx.moveTo(ex, ey);
      ctx.lineTo(ex - al * Math.cos(ang - 0.42), ey - al * Math.sin(ang - 0.42));
      ctx.lineTo(ex - al * Math.cos(ang + 0.42), ey - al * Math.sin(ang + 0.42));
      ctx.closePath();
      ctx.fill();

      const geom = { e, sx, sy, cx, cy, ex, ey, mx, my, box: null };
      rendered.push(geom);
      if (isHovEdge) hoveredEdgeGeom = geom;

      if (S.showEdgeLabels && e.label && alpha > 0.25 && (touched || !dense || e.hard || e.sev === "high" || S.cam.z >= 0.72)) {
        const prio = isSelEdge ? 0 : (isHovEdge ? 1 : (e.hard ? 2 : (e.sev === "high" ? 3 : (e.sev === "medium" ? 4 : 5))));
        edgeLabelQueue.push({ geom, isSelEdge, isHovEdge, prio, strokeCol });
      }
    }
    ctx.restore();
    S.renderedEdges = rendered;

    // 1b. Draw Time-Consistent Compromise Chain Overlay (or Selected Node -> Main Anchor Path!)
    drawCompromiseChains(ctx, vis, selPath);

    // 2. Draw Concrete Entity Nodes + Record Node Boxes so Labels Never Cover Nodes
    let hoveredNode = null;
    const nodeLabelQueue = [];
    const nodeBoxes = [];
    for (const n of S.nodes) {
      if (!vis.has(n.id)) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      const sp = worldToScreen(p.x, p.y);
      const r = Math.max(5, n.r * S.cam.z);
      if (sp.x < -80 || sp.x > w + 80 || sp.y < -80 || sp.y > h + 80) continue;
      nodeBoxes.push({ x0: sp.x - r - 3, y0: sp.y - r - 3, x1: sp.x + r + 3, y1: sp.y + r + 3 });

      const isSel = S.selected.has(n.id);
      const isHov = S.hoverId === n.id;
      const inFocus = !focusSet || focusSet.has(n.id);
      const dim = !inFocus || (selHighlight && !hlNodes.has(n.id));
      if (isHov) hoveredNode = { n, sp, r };

      ctx.save();
      ctx.globalAlpha = dim ? 0.14 : 1;

      if (!dim && (n.sev === "high" || n.layer === "key" || isSel || (hasEdgeSel && hlNodes.has(n.id)))) {
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, r + (isSel ? 6 : 4), 0, Math.PI * 2);
        ctx.fillStyle = isSel ? "rgba(34, 211, 238, 0.28)" :
          (n.kind === "cred" ? "rgba(192, 132, 252, 0.25)" :
            (n.layer === "key" ? "rgba(34, 211, 238, 0.18)" : "rgba(239, 68, 68, 0.22)"));
        ctx.fill();
      }

      ctx.beginPath();
      if (n.layer === "source") {
        for (let k = 0; k < 6; k++) {
          const a = (Math.PI / 3) * k - Math.PI / 6;
          const hx = sp.x + Math.cos(a) * (r * 1.08), hy = sp.y + Math.sin(a) * (r * 1.08);
          if (k === 0) ctx.moveTo(hx, hy); else ctx.lineTo(hx, hy);
        }
        ctx.closePath();
      } else {
        ctx.arc(sp.x, sp.y, r, 0, Math.PI * 2);
      }
      ctx.fillStyle = n.color;
      ctx.fill();

      ctx.lineWidth = isSel ? 2.6 : (isHov ? 2.2 : 1.5);
      ctx.strokeStyle = isSel ? "#ffffff" : (isHov ? "#e2e8f0" : "#0b0e17");
      ctx.stroke();

      if (r >= 9) drawIcon(ctx, n.icon, sp.x, sp.y, r);

      if (S.pinned.has(n.id)) {
        ctx.beginPath();
        ctx.arc(sp.x + r * 0.72, sp.y - r * 0.72, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = "#f8fafc";
        ctx.fill();
        ctx.strokeStyle = "#0b0e17";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      if (!isHov && !dim) {
        const prio = isSel ? 0 : (n.layer === "key" ? 1 : (n.sev === "high" ? 2 : 3));
        nodeLabelQueue.push({ n, sp, r, isSel, prio });
      }
      ctx.restore();
    }

    // 2b. Collision-Free Node Labels (always highest readability)
    nodeLabelQueue.sort((a, b) => a.prio - b.prio || b.n.deg - a.n.deg);
    const placed = [];
    const overlaps = (box, arr) => arr.some((b) => !(box.x1 < b.x0 || box.x0 > b.x1 || box.y1 < b.y0 || box.y0 > b.y1));
    for (const item of nodeLabelQueue) {
      const { n, sp, r, isSel } = item;
      ctx.font = (n.layer === "key" || isSel ? "600 " : "500 ") + "12px system-ui, -apple-system, sans-serif";
      const lbl = truncMid(n.label, 30);
      const tw = ctx.measureText(lbl).width;
      // Place centered beneath node so edge labels between nodes have clean horizontal room
      const bx = sp.x - tw / 2 - 5, by = sp.y + r + 5;
      const bw = tw + 10, bh = 17;
      const box = { x0: bx, y0: by, x1: bx + bw, y1: by + bh };
      if (!isSel && overlaps(box, placed)) continue;
      placed.push(box);
      ctx.fillStyle = "rgba(11, 14, 23, 0.88)";
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, bw, bh, 4) : ctx.rect(bx, by, bw, bh);
      ctx.fill();
      ctx.fillStyle = isSel ? "#ffffff" : (n.kind === "cred" ? "#e9d5ff" : (n.layer === "key" ? "#67e8f9" : "#e2e8f0"));
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 5, by + bh / 2);
    }

    // 2c. Crisp Horizontal Severity Pill Labels on Links (collision-checked against nodes & labels)
    edgeLabelQueue.sort((a, b) => a.prio - b.prio || (b.geom.e.count || 0) - (a.geom.e.count || 0));
    for (const item of edgeLabelQueue) {
      const { geom, isSelEdge, isHovEdge, strokeCol } = item;
      const e = geom.e;
      const rawLbl = (e.hard ? "🔑 " : "") + trunc(e.label, isSelEdge || isHovEdge ? 42 : 28);
      ctx.font = (isSelEdge || e.hard ? "600 " : "500 ") + "10.5px system-ui, -apple-system, sans-serif";
      const tw = ctx.measureText(rawLbl).width;
      const pw = tw + 12, ph = 18;
      const bx = geom.mx - pw / 2, by = geom.my - ph / 2;
      const box = { x0: bx, y0: by, x1: bx + pw, y1: by + ph };
      if (!isSelEdge && !isHovEdge && (overlaps(box, placed) || overlaps(box, nodeBoxes))) {
        continue;
      }
      placed.push(box);
      geom.box = box;

      ctx.save();
      ctx.fillStyle = isSelEdge ? "rgba(14, 116, 144, 0.95)" : (e.hard ? "rgba(46, 16, 101, 0.92)" : "rgba(15, 20, 34, 0.92)");
      ctx.strokeStyle = (isSelEdge || isHovEdge) ? "#22d3ee" : strokeCol;
      ctx.lineWidth = (isSelEdge || isHovEdge || e.hard) ? 1.4 : 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, pw, ph, 9) : ctx.rect(bx, by, pw, ph);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = isSelEdge ? "#ffffff" : (e.hard ? "#f3e8ff" : "#f1f5f9");
      ctx.textBaseline = "middle";
      ctx.fillText(rawLbl, bx + 6, by + ph / 2);
      ctx.restore();
    }

    // 3. Draw Hover Pill on top of everything
    if (hoveredNode) {
      drawHoverPill(ctx, hoveredNode.n.label + (hoveredNode.n.sublabel ? " · " + hoveredNode.n.sublabel : ""),
        hoveredNode.sp.x, hoveredNode.sp.y, hoveredNode.r);
    } else if (hoveredEdgeGeom) {
      const e = hoveredEdgeGeom.e;
      const epsTxt = (e.episodes || []).length ? (" · " + e.episodes.join(", ")) : "";
      drawHoverPill(ctx, (e.hard ? "🔑 HARD LINK · " : "") + e.label + " (" + (e.sev || "low").toUpperCase() + epsTxt + ")",
        hoveredEdgeGeom.mx, hoveredEdgeGeom.my, 8);
    }

    // 4. Draw Marquee Box Select
    if (S.marquee) {
      const m = S.marquee;
      const x = Math.min(m.x0, m.x1), y = Math.min(m.y0, m.y1);
      const mw = Math.abs(m.x1 - m.x0), mh = Math.abs(m.y1 - m.y0);
      ctx.save();
      ctx.fillStyle = "rgba(34, 211, 238, 0.12)";
      ctx.strokeStyle = "#22d3ee";
      ctx.lineWidth = 1.2;
      ctx.fillRect(x, y, mw, mh);
      ctx.strokeRect(x, y, mw, mh);
      ctx.restore();
    }
  }

  function hitNode(sx, sy) {
    const { vis } = getVisibleSet();
    for (let i = S.nodes.length - 1; i >= 0; i--) {
      const n = S.nodes[i];
      if (!vis.has(n.id)) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      const sp = worldToScreen(p.x, p.y);
      const r = Math.max(7, n.r * S.cam.z + 3);
      if (Math.hypot(sx - sp.x, sy - sp.y) <= r) return n;
    }
    return null;
  }

  function hitEdge(sx, sy) {
    // Check label pills first (most intuitive click target), then Bezier curves within 9px
    for (let i = S.renderedEdges.length - 1; i >= 0; i--) {
      const g = S.renderedEdges[i];
      if (g.box && sx >= g.box.x0 - 2 && sx <= g.box.x1 + 2 && sy >= g.box.y0 - 2 && sy <= g.box.y1 + 2) {
        return g.e;
      }
    }
    let best = null, bestD = 9;
    for (const g of S.renderedEdges) {
      for (let s = 1; s < 16; s++) {
        const t = s / 16, mt = 1 - t;
        const px = mt * mt * g.sx + 2 * mt * t * g.cx + t * t * g.ex;
        const py = mt * mt * g.sy + 2 * mt * t * g.cy + t * t * g.ey;
        const d = Math.hypot(sx - px, sy - py);
        if (d < bestD) { bestD = d; best = g.e; }
      }
    }
    return best;
  }

  // ── Selection & Cross-Pane Sync ────────────────────────────────────────────
  function selectNode(id, additive) {
    S.selectedEdgeId = null;
    S.selectedEpId = null;
    if (!additive) S.selected.clear();
    if (id && S.nodeMap.has(id)) {
      if (additive && S.selected.has(id)) S.selected.delete(id);
      else S.selected.add(id);
      S.primaryId = S.selected.has(id) ? id : (Array.from(S.selected)[0] || null);
    } else {
      S.primaryId = null;
    }
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
  }

  function selectEdge(edgeId, keepEp) {
    S.selected.clear();
    S.primaryId = null;
    S.selectedEdgeId = edgeId || null;
    if (!keepEp) {
      const e = S.edgeMap.get(edgeId) || (S.renderedEdges.find((x) => x.e.id === edgeId) || {}).e;
      S.selectedEpId = (e && e.episodes && e.episodes.length === 1) ? e.episodes[0] : null;
    }
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  function selectEpisode(epId) {
    S.selected.clear();
    S.primaryId = null;
    S.selectedEpId = epId || null;
    const match = S.edges.find((e) => (e.episodes || []).includes(epId));
    S.selectedEdgeId = match ? match.id : null;
    if (match) panToEdge(match.id);
    else renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  function clearSelection() {
    S.focusW = null;
    S.selected.clear();
    S.primaryId = null;
    S.selectedEdgeId = null;
    S.selectedEpId = null;
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  // ── Canvas Pointer / Wheel / ContextMenu Interactions ──────────────────────
  function wireCanvas() {
    const canvas = $("#ws-graph");
    if (!canvas) return;
    const relPos = (ev) => {
      const r = canvas.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    };

    canvas.addEventListener("mousedown", (ev) => {
      hideMenu();
      hideDropPop();
      if (ev.button !== 0) return;
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        const additive = ev.ctrlKey || ev.metaKey || ev.shiftKey;
        if (!S.selected.has(hit.id)) selectNode(hit.id, additive);
        const moving = S.selected.size > 0 ? Array.from(S.selected) : [hit.id];
        const before = new Map();
        moving.forEach((id) => before.set(id, { ...(S.pos.get(id) || { x: 0, y: 0 }) }));
        S.drag = { type: "node", hitId: hit.id, start: pt, w0: screenToWorld(pt.x, pt.y), before, moved: false };
      } else if (ev.shiftKey) {
        S.marquee = { x0: pt.x, y0: pt.y, x1: pt.x, y1: pt.y };
      } else {
        const eHit = hitEdge(pt.x, pt.y);
        S.drag = { type: "pan", start: pt, cam0: { ...S.cam }, moved: false, edgeHit: eHit ? eHit.id : null };
        canvas.classList.add("panning");
      }
    });

    window.addEventListener("mousemove", (ev) => {
      const pt = relPos(ev);
      if (S.marquee) {
        S.marquee.x1 = pt.x;
        S.marquee.y1 = pt.y;
        renderCanvas();
        return;
      }
      if (S.drag) {
        const d = S.drag;
        if (Math.hypot(pt.x - d.start.x, pt.y - d.start.y) > 3) d.moved = true;
        if (d.type === "pan") {
          S.userMovedCam = true;
          S.cam.x = d.cam0.x - (pt.x - d.start.x) / S.cam.z;
          S.cam.y = d.cam0.y - (pt.y - d.start.y) / S.cam.z;
          renderCanvas();
        } else if (d.type === "node" && d.moved) {
          S.userMovedCam = true;
          const w1 = screenToWorld(pt.x, pt.y);
          const dx = w1.x - d.w0.x, dy = w1.y - d.w0.y;
          for (const [id, p0] of d.before) S.pos.set(id, { x: p0.x + dx, y: p0.y + dy });
          renderCanvas();
        }
        return;
      }
      if (ev.target === canvas) {
        const hit = hitNode(pt.x, pt.y);
        const hid = hit ? hit.id : null;
        const ehid = hid ? null : ((hitEdge(pt.x, pt.y) || {}).id || null);
        if (hid !== S.hoverId || ehid !== S.hoverEdgeId) {
          S.hoverId = hid;
          S.hoverEdgeId = ehid;
          canvas.classList.toggle("pointer", Boolean(hid || ehid));
          renderCanvas();
        }
      }
    });

    window.addEventListener("mouseup", (ev) => {
      if (S.marquee) {
        const m = S.marquee;
        S.marquee = null;
        const x0 = Math.min(m.x0, m.x1), x1 = Math.max(m.x0, m.x1);
        const y0 = Math.min(m.y0, m.y1), y1 = Math.max(m.y0, m.y1);
        const { vis } = getVisibleSet();
        if (!ev.ctrlKey && !ev.metaKey) S.selected.clear();
        S.selectedEdgeId = null;
        S.selectedEpId = null;
        for (const n of S.nodes) {
          if (!vis.has(n.id)) continue;
          const p = S.pos.get(n.id);
          if (!p) continue;
          const sp = worldToScreen(p.x, p.y);
          if (sp.x >= x0 && sp.x <= x1 && sp.y >= y0 && sp.y <= y1) S.selected.add(n.id);
        }
        S.primaryId = Array.from(S.selected)[0] || null;
        renderCanvas();
        renderInspector();
        renderDock();
        return;
      }
      if (!S.drag) return;
      const d = S.drag;
      S.drag = null;
      canvas.classList.remove("panning");
      if (d.type === "node" && d.moved) {
        const after = new Map();
        for (const [id] of d.before) {
          after.set(id, { ...(S.pos.get(id) || { x: 0, y: 0 }) });
          S.pinned.add(id);
        }
        pushUndo({ type: "move", before: d.before, after });
        savePositions();
        renderCanvas();
      } else if (d.type === "pan" && !d.moved) {
        if (d.edgeHit) selectEdge(d.edgeHit, false);
        else clearSelection();
      }
    });

    canvas.addEventListener("dblclick", (ev) => {
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        selectNode(hit.id, false);
        S.focusMode = S.focusMode === 1 ? 0 : 1;
        syncFocusBtn();
        renderCanvas();
      } else {
        fitGraph();
      }
    });

    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      S.userMovedCam = true;
      const pt = relPos(ev);
      const before = screenToWorld(pt.x, pt.y);
      const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
      S.cam.z = Math.max(0.02, Math.min(4.0, S.cam.z * factor));
      const after = screenToWorld(pt.x, pt.y);
      S.cam.x += before.x - after.x;
      S.cam.y += before.y - after.y;
      renderCanvas();
    }, { passive: false });

    canvas.addEventListener("contextmenu", (ev) => {
      ev.preventDefault();
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        if (!S.selected.has(hit.id)) selectNode(hit.id, false);
        showNodeMenu(ev.clientX, ev.clientY, hit);
      } else {
        showStageMenu(ev.clientX, ev.clientY);
      }
    });

    // Drag & Drop from Entity Palette onto Canvas
    const stage = $("#ws-canvas");
    const hint = $("#ws-drop-hint");
    stage.addEventListener("dragover", (ev) => {
      if (OFFLINE) return;
      ev.preventDefault();
      stage.classList.add("drag-over");
      if (hint) hint.hidden = false;
    });
    stage.addEventListener("dragleave", (ev) => {
      if (!stage.contains(ev.relatedTarget)) {
        stage.classList.remove("drag-over");
        if (hint) hint.hidden = true;
      }
    });
    stage.addEventListener("drop", (ev) => {
      if (OFFLINE) return;
      ev.preventDefault();
      stage.classList.remove("drag-over");
      if (hint) hint.hidden = true;
      const kind = ev.dataTransfer.getData("text/x-voyager-kind") || "keyword";
      const label = ev.dataTransfer.getData("text/x-voyager-label") || "Entity";
      const ph = ev.dataTransfer.getData("text/x-voyager-hint") || "Enter value to expand in Splunk";
      const r = stage.getBoundingClientRect();
      openDropPop(ev.clientX - r.left, ev.clientY - r.top, kind, label, ph);
    });

    window.addEventListener("resize", () => { renderCanvas(); renderTimeline(); });
  }

  // ── Drop & Expand Popover + Live Splunk Expansion ──────────────────────────
  function openDropPop(x, y, kind, label, placeholder) {
    if (OFFLINE) return;
    const pop = $("#ws-drop-pop");
    if (!pop) return;
    clearEl(pop);
    const stage = $("#ws-canvas").getBoundingClientRect();
    const left = Math.max(12, Math.min(stage.width - 310, x));
    const top = Math.max(12, Math.min(stage.height - 135, y));
    pop.style.left = left + "px";
    pop.style.top = top + "px";

    const inp = el("input", { type: "text", placeholder: placeholder || ("Enter " + label + "…"), spellcheck: "false" });
    const go = () => {
      const val = inp.value.trim();
      if (!val) return;
      hideDropPop();
      expandEntityInSplunk(val);
    };
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") go();
      if (ev.key === "Escape") hideDropPop();
    });
    pop.appendChild(el("div", { class: "ins-type" },
      el("span", { class: "pal-dot", style: { background: TYPE_COLOR[kind] || TYPE_COLOR.accent } }),
      "Drop & Expand · " + label));
    pop.appendChild(inp);
    pop.appendChild(el("div", { class: "ws-drop-actions" },
      el("button", { text: "Cancel", onclick: hideDropPop }),
      el("button", { class: "primary", text: "Search & Map in Splunk", onclick: go })));
    pop.hidden = false;
    inp.focus();
  }

  function hideDropPop() {
    const pop = $("#ws-drop-pop");
    if (pop) pop.hidden = true;
  }

  async function expandEntityInSplunk(value) {
    if (OFFLINE || !SLUG) return;
    const v = String(value || "").trim();
    if (!v) return;
    if (S.snap && S.snap.keepalive === false && S.snap.keepalive_url && window.Voyager && window.Voyager.openKeepalive) {
      window.Voyager.openKeepalive(S.snap.keepalive_url, { auto: true });
    }
    setStatus("Queueing Splunk search for " + v + "…", true);
    try {
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/entities/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values: [v] }),
      });
      const d = await r.json();
      if (!r.ok) {
        setStatus(d.message || "Could not queue Splunk search", false);
        return;
      }
      setStatus("Expanding " + v + " in Splunk…", true);
      startPolling();
    } catch (e) {
      setStatus("Request failed: " + e.message, false);
    }
  }

  async function removeEntityFromInvestigation(value) {
    if (OFFLINE || !SLUG) return;
    const v = String(value || "").trim();
    if (!v) return;
    const url = "/api/inv/" + encodeURIComponent(SLUG) + "/entities";
    try {
      const r1 = await fetch(url, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values: [v] }),
      });
      const d1 = await r1.json();
      if (r1.status === 409 && d1 && d1.confirm) {
        const vc = window.Voyager && window.Voyager.vConfirm;
        if (!vc) { setStatus(d1.message || "Confirmation dialog unavailable", false); return; }
        const res = await vc(d1.confirm);
        if (!res) return;
        const extra = (res && typeof res === "object") ? res : {};
        const tok = (res && typeof res === "object") ? res.confirm : res;
        const payload = { values: [v], ...extra, confirm: d1.confirm.type ? tok : d1.confirm.token };
        const r2 = await fetch(url, {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const d2 = await r2.json();
        if (!r2.ok) { setStatus(d2.message || "Could not remove entity", false); return; }
        setStatus((payload.blacklist ? "Cleared & blacklisted " : "Cleared ") + v + "…", true);
        startPolling();
        return;
      }
      if (!r1.ok) { setStatus((d1 && d1.message) || "Could not remove entity", false); return; }
      setStatus("Removed " + v + "…", true);
      startPolling();
    } catch (e) {
      setStatus("Request failed: " + e.message, false);
    }
  }

  async function toggleBaselineMark(ep) {
    if (!ep) return;
    const next = !ep.marked;
    if (OFFLINE) {
      ep.marked = next;
      afterMarksChanged();
      return;
    }
    try {
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/baseline", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: ep.key, on: next }),
      });
      if (r.ok) {
        ep.marked = next;
        afterMarksChanged();
      }
    } catch (_) { /* ignore */ }
  }

  function afterMarksChanged() {
    buildGraph();
    syncMarkedBtn();
    renderCanvas();
    renderInspector();
    renderDock();
    renderTimeline();
  }

  // ── Right-Click Context Menus (Maltego style) ──────────────────────────────
  function showNodeMenu(x, y, n) {
    const m = $("#ws-menu");
    if (!m) return;
    clearEl(m);
    const addBtn = (text, fn) => m.appendChild(el("button", { text, onclick: () => { hideMenu(); fn(); } }));
    const sep = () => m.appendChild(el("div", { class: "m-sep" }));

    m.appendChild(el("div", { class: "m-hdr", text: n.label }));
    if (S.foldedCount > 0 || S.expandedNodes.has(n.id)) {
      const nbs = (S.adj.get(n.id) || new Set()).size;
      const isExp = S.expandedNodes.has(n.id);
      addBtn(isExp ? "Collapse connected nodes" : ("+ Expand connected nodes (" + nbs + ")"), () => {
        if (isExp) S.expandedNodes.delete(n.id); else S.expandedNodes.add(n.id);
        runLayout(S.layout, true);
      });
    }
    if (!OFFLINE && (n.layer === "entity" || n.layer === "key")) {
      addBtn("⚡ Search & Expand in Splunk", () => expandEntityInSplunk(n.data.value || n.label));
      if (n.layer === "key") {
        addBtn("✕ Remove from investigation…", () => removeEntityFromInvestigation(n.data.value || n.label));
      }
      sep();
    }
    if (n.layer === "episode") {
      addBtn(n.data.marked ? "↺ Restore from Baseline" : "⊘ Mark Episode as Baseline", () => toggleBaselineMark(n.data));
      addBtn("⏱ Zoom Timeline to Episode", () => zoomTimelineToEpisode(n.data));
      sep();
    }
    addBtn("◎ Focus 1-hop Neighbors", () => { S.focusMode = 1; syncFocusBtn(); renderCanvas(); });
    addBtn("◎ Focus 2-hop Neighbors", () => { S.focusMode = 2; syncFocusBtn(); renderCanvas(); });
    if (S.focusMode > 0) addBtn("✕ Reset Focus", () => { S.focusMode = 0; syncFocusBtn(); renderCanvas(); });
    if (n.layer !== "source" && n.kind !== "cred") {
      addBtn("⛓ Set as Main Anchor (Recompute Chains)", () => {
        S.chainAnchorOverride = n.id;
        S.selectedChainTarget = null;
        S.showCompromiseChains = true;
        renderCanvas();
        renderDock();
      });
    }
    sep();
    const isPin = S.pinned.has(n.id);
    addBtn(isPin ? "Unpin Position" : "Pin Position", () => {
      if (isPin) S.pinned.delete(n.id); else S.pinned.add(n.id);
      renderCanvas();
    });
    addBtn("Hide Node(s)", () => {
      const ids = S.selected.size ? Array.from(S.selected) : [n.id];
      ids.forEach((id) => S.hidden.add(id));
      pushUndo({ type: "hide", ids });
      clearSelection();
      syncHiddenBtn();
    });
    addBtn("Copy Value", () => copyText((n.data && n.data.value) || n.label));

    positionMenu(m, x, y);
  }

  function showStageMenu(x, y) {
    const m = $("#ws-menu");
    if (!m) return;
    clearEl(m);
    const addBtn = (text, fn) => m.appendChild(el("button", { text, onclick: () => { hideMenu(); fn(); } }));
    addBtn("⊡ Fit Graph to Screen", fitGraph);
    addBtn("↻ Re-run Current Layout", () => runLayout(S.layout, true));
    if (S.focusMode > 0) addBtn("✕ Reset Focus", () => { S.focusMode = 0; syncFocusBtn(); renderCanvas(); });
    if (S.hidden.size > 0) addBtn("Show Hidden Nodes (" + S.hidden.size + ")", restoreHidden);
    positionMenu(m, x, y);
  }

  function positionMenu(m, x, y) {
    m.hidden = false;
    const r = m.getBoundingClientRect();
    m.style.left = Math.min(window.innerWidth - r.width - 8, Math.max(8, x)) + "px";
    m.style.top = Math.min(window.innerHeight - r.height - 8, Math.max(8, y)) + "px";
  }

  function hideMenu() {
    const m = $("#ws-menu");
    if (m) m.hidden = true;
  }

  function restoreHidden() {
    S.hidden.clear();
    syncHiddenBtn();
    renderCanvas();
  }

  function syncHiddenBtn() {
    const b = $("#ws-hidden-btn");
    if (!b) return;
    b.hidden = S.hidden.size === 0;
    b.textContent = "Hidden (" + S.hidden.size + ")";
  }

  function syncFocusBtn() {
    const b = $("#ws-focus");
    if (!b) return;
    const lbl = S.focusMode === 0 ? "◎ Focus" : ("◎ " + S.focusMode + "-hop");
    b.textContent = lbl;
    b.classList.toggle("on", S.focusMode > 0);
  }

  function syncMarkedBtn() {
    const b = $("#ws-marked");
    if (!b || !S.snap) return;
    const n = (S.snap.episodes || []).filter((e) => e.marked).length;
    b.textContent = "Marked (" + n + ")";
    b.classList.toggle("on", n > 0);
  }

  function setStatus(msg, busy) {
    const elS = $("#ws-status");
    if (!elS) return;
    elS.textContent = msg || "";
    elS.classList.toggle("busy", Boolean(busy));
  }

  // ── Left Sidebar: Entity Palette + Log Sources ─────────────────────────────
  let palSearch = "";
  function renderPalette() {
    const host = $("#ws-palette");
    if (!host) return;
    clearEl(host);

    const searchInp = el("input", {
      type: "search", class: "pal-search", placeholder: "Search types or sources…",
      value: palSearch, spellcheck: "false",
      oninput: (ev) => { palSearch = ev.target.value; renderPaletteList(body); },
    });
    const body = el("div", { class: "pal-body" });
    host.appendChild(el("div", { class: "pal-head" },
      el("div", { class: "pal-title" }, "Entities & Sources", el("span", { text: OFFLINE ? "Offline" : "Drag to drop" })),
      searchInp));
    host.appendChild(body);
    renderPaletteList(body);
  }

  function renderPaletteList(body) {
    clearEl(body);
    const q = palSearch.trim().toLowerCase();

    // 1. Draggable Entity Types (live mode)
    if (!OFFLINE) {
      for (const grp of PALETTE_GROUPS) {
        const items = grp.items.filter((it) => !q || it.label.toLowerCase().includes(q) || it.kind.includes(q));
        if (!items.length) continue;
        const gEl = el("div", { class: "pal-group" }, el("div", { class: "pal-gtitle", text: grp.title }));
        for (const it of items) {
          const row = el("div", {
            class: "pal-item", draggable: true, title: "Drag onto canvas or click to search in Splunk",
            onclick: () => openDropPop(60, 60, it.kind, it.label, it.hint),
          },
            el("span", { class: "pal-dot", style: { background: it.color } }),
            el("span", { text: it.label }));
          row.addEventListener("dragstart", (ev) => {
            ev.dataTransfer.setData("text/x-voyager-kind", it.kind);
            ev.dataTransfer.setData("text/x-voyager-label", it.label);
            ev.dataTransfer.setData("text/x-voyager-hint", it.hint);
          });
          gEl.appendChild(row);
        }
        body.appendChild(gEl);
      }
    }

    // 2. Log Sources (index · sourcetype)
    const sources = S.snap ? synthSources(S.snap) : [];
    const filtSrc = sources.filter((s) => !q || s.name.toLowerCase().includes(q));
    if (filtSrc.length) {
      const gEl = el("div", { class: "pal-group" },
        el("div", { class: "pal-gtitle", text: "Log Sources (" + filtSrc.length + ")" }));
      for (const s of filtSrc) {
        const nid = "src:" + s.name;
        const active = S.selected.has(nid);
        const sevCol = s.sev === "high" ? TYPE_COLOR.high : (s.sev === "medium" ? TYPE_COLOR.medium : TYPE_COLOR.source);
        const row = el("div", {
          class: "pal-src" + (active ? " on" : ""),
          title: s.name + " · " + s.events + " events · " + (s.episodes || []).length + " episodes",
          onclick: () => {
            if (S.nodeMap.has(nid)) {
              selectNode(nid, false);
              panToNode(nid);
            } else {
              // Highlight first episode/link from this log source
              const epId = (s.episodes || [])[0];
              if (epId) selectEpisode(epId);
              else {
                S.showLogSourceEdges = true;
                buildGraph();
                runLayout(S.layout, true);
                if (S.nodeMap.has(nid)) { selectNode(nid, false); panToNode(nid); }
              }
            }
          },
        },
          el("span", { class: "pal-sev", style: { background: sevCol } }),
          el("span", { class: "pal-src-name", text: s.name }),
          el("span", { class: "pal-badge", text: fmtNum(s.events) }));
        gEl.appendChild(row);
      }
      body.appendChild(gEl);
    }

    // 3. Mapped Key Entities
    const keys = S.nodes.filter((n) => n.layer === "key" && (!q || n.label.toLowerCase().includes(q)));
    if (keys.length) {
      const gEl = el("div", { class: "pal-group" },
        el("div", { class: "pal-gtitle", text: "Key Entities (" + keys.length + ")" }));
      for (const k of keys) {
        const active = S.selected.has(k.id);
        gEl.appendChild(el("div", {
          class: "pal-src" + (active ? " on" : ""),
          title: k.label + " (" + k.sublabel + ")",
          onclick: () => { selectNode(k.id, false); panToNode(k.id); },
        },
          el("span", { class: "pal-dot", style: { background: k.color } }),
          el("span", { class: "pal-src-name", text: k.label }),
          el("span", { class: "pal-badge", text: String(k.deg) })));
      }
      body.appendChild(gEl);
    }
  }

  // ── Floating Graph Filters Popover (OGI-style) ─────────────────────────────
  function renderDensityBar(shownNodes, shownEdges) {
    let bar = $("#ws-density");
    const stage = $("#ws-canvas");
    if (!stage) return;
    if (!bar) {
      bar = el("div", { class: "ws-density", id: "ws-density", hidden: true });
      stage.appendChild(bar);
    }
    if (S.foldedCount <= 0 && !S.showAllNodes && !S.chainOnly && !S.showLogSourceEdges) {
      bar.hidden = true;
      return;
    }
    clearEl(bar);
    const msg = S.foldedCount > 0
      ? ("Relevant graph: " + shownNodes + " entities · " + (shownEdges || 0) + " links (" + S.foldedCount + " low-signal hidden)")
      : ("Showing all " + shownNodes + " entities · " + (shownEdges || 0) + " links");
    bar.appendChild(el("span", { text: msg }));
    bar.appendChild(el("button", {
      class: S.showAllNodes ? "on" : "",
      text: S.showAllNodes ? "Relevant only" : "Show all",
      onclick: () => { S.showAllNodes = !S.showAllNodes; runLayout(S.layout, true); },
    }));
    bar.appendChild(el("button", {
      class: S.chainOnly ? "on" : "",
      text: S.chainOnly ? "All links" : "Chain only",
      onclick: () => { S.chainOnly = !S.chainOnly; runLayout(S.layout, true); },
    }));
    bar.hidden = false;
  }

  function renderFiltersPop() {
    const pop = $("#ws-filters-pop");
    if (!pop) return;
    clearEl(pop);

    pop.appendChild(el("div", { class: "flt-sec", text: "Link Severity" }));
    for (const sev of ["high", "medium", "low"]) {
      const cnt = S.edges.filter((e) => !e.hard && e.sev === sev).length;
      const cb = el("input", {
        type: "checkbox", checked: S.sevs[sev],
        onchange: (ev) => { S.sevs[sev] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: TYPE_COLOR[sev] } }),
        el("span", { text: sev.toUpperCase() }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Link Types" }));
    const catDefs = [
      ["user_cred", "Hard User ↔ Password", "#c084fc"],
      ["ids_cmd", "Command ↔ Suricata Alerts", TYPE_COLOR.high],
      ["http", "HTTP Payload Attacks", TYPE_COLOR.high],
      ["detection", "Detections", TYPE_COLOR.medium],
      ["exfil", "Exfiltration / C2", TYPE_COLOR.high],
      ["cred", "Credential Disclosures", TYPE_COLOR.cred],
      ["logon", "Notable Logons", TYPE_COLOR.account],
      ["change", "Behavior Changes", TYPE_COLOR.low],
    ];
    for (const [cat, label, col] of catDefs) {
      const cnt = S.edges.filter((e) => e.cat === cat).length;
      if (!cnt && cat !== "user_cred") continue;
      const cb = el("input", {
        type: "checkbox", checked: S.cats[cat] !== false,
        onchange: (ev) => { S.cats[cat] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: col } }),
        el("span", { text: label }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Entity Nodes" }));
    const layerDefs = [
      ["key", "Key Entities", TYPE_COLOR.key],
      ["entity", "Affected Entities", TYPE_COLOR.ip],
      ["source", "Log Source Anomalies", TYPE_COLOR.source],
    ];
    for (const [key, label, col] of layerDefs) {
      const cnt = S.nodes.filter((n) => n.layer === key).length;
      const cb = el("input", {
        type: "checkbox", checked: S.layers[key],
        onchange: (ev) => { S.layers[key] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: col } }),
        el("span", { text: label }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Display" }));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", {
        type: "checkbox", checked: S.showLogSourceEdges,
        onchange: (ev) => { S.showLogSourceEdges = ev.target.checked; buildGraph(); runLayout(S.layout, true); },
      }),
      el("span", { text: "Show all log-source links" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showAllNodes, onchange: (ev) => { S.showAllNodes = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Include low-signal links" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.chainOnly, onchange: (ev) => { S.chainOnly = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Attack chain links only" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showEdgeLabels, onchange: (ev) => { S.showEdgeLabels = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Link labels" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showSourceAreas, onchange: (ev) => { S.showSourceAreas = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Log source areas" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showCompromiseChains, onchange: (ev) => { S.showCompromiseChains = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Compromise chains" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.fadeUnselected, onchange: (ev) => { S.fadeUnselected = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Fade unselected" })));
  }

  // ── Right Sidebar: Context Inspector (Link Inspector + Node Inspector + Overview) ─
  function buildGroupedCorrNodes(idsMatches, cmdMatches) {
    const out = [];
    if (idsMatches && idsMatches.length) {
      const by = new Map();
      for (const m of idsMatches) {
        const k = (m.via || "") + "|" + (m.signature || "");
        if (!by.has(k)) by.set(k, { via: m.via || "", sig: m.signature || "", eps: [] });
        if (!by.get(k).eps.includes(m.ep)) by.get(k).eps.push(m.ep);
      }
      for (const g of by.values()) {
        if (g.eps.length === 1) {
          out.push(el("button", {
            class: "badge b-high", style: { cursor: "pointer" },
            text: "⚡ Suricata " + g.eps[0] + " (" + g.via + ")",
            title: g.sig,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(g.eps[0]); },
          }));
        } else {
          const wrap = el("span", {
            class: "ev-chips", style: { display: "inline-flex", alignItems: "center", gap: "4px", marginTop: 0 },
          },
            el("span", { class: "badge b-high", text: "⚡ " + g.eps.length + "× Suricata (" + g.via + ")" }));
          for (const eid of g.eps) {
            wrap.appendChild(el("button", {
              class: "ev-raw-btn", style: { marginTop: 0, color: "#fca5a5" }, text: eid,
              onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
            }));
          }
          out.push(wrap);
        }
      }
    }
    if (cmdMatches && cmdMatches.length) {
      const by = new Map();
      for (const m of cmdMatches) {
        const k = (m.binary || "cmd") + "|" + (m.via || "");
        if (!by.has(k)) by.set(k, { binary: m.binary || "cmd", via: m.via || "", cmd: m.cmd || "", eps: [] });
        if (!by.get(k).eps.includes(m.ep)) by.get(k).eps.push(m.ep);
      }
      for (const g of by.values()) {
        if (g.eps.length === 1) {
          out.push(el("button", {
            class: "badge b-chain", style: { cursor: "pointer" },
            text: "⚡ Command " + g.eps[0] + " (" + g.binary + " · " + g.via + ")",
            title: g.cmd,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(g.eps[0]); },
          }));
        } else {
          const wrap = el("span", {
            class: "ev-chips", style: { display: "inline-flex", alignItems: "center", gap: "4px", marginTop: 0 },
          },
            el("span", { class: "badge b-chain", text: "⚡ " + g.eps.length + "× " + g.binary + " (" + g.via + ")" }));
          for (const eid of g.eps) {
            wrap.appendChild(el("button", {
              class: "ev-raw-btn", style: { marginTop: 0, color: "#93c5fd" }, text: eid,
              onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
            }));
          }
          out.push(wrap);
        }
      }
    }
    return out;
  }

  function renderEpisodeCardForInspector(ep) {
    const corrNodes = buildGroupedCorrNodes(ep.ids_matches, ep.cmd_matches);
    const corrBar = corrNodes.length ? el("div", { class: "ev-chips", style: { marginBottom: "5px" } }, ...corrNodes) : null;
    return el("div", { class: "ins-ep-card sev-" + (ep.sev || "low") },
      el("div", { class: "ins-ep-card-top" },
        el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
        ep.state === "chain" ? el("span", { class: "badge b-chain", text: "CHAIN" }) : null,
        ep.source ? el("span", { class: "badge b-src", text: truncMid(ep.source, 26) }) : null),
      el("div", { class: "dk-card-title", style: { fontSize: "12px", marginBottom: "3px" }, text: ep.headline || ep.what }),
      ep.summary ? el("div", { class: "ins-k", style: { lineHeight: "1.4", marginBottom: "5px" }, text: ep.summary }) : null,
      corrBar,
      el("div", { class: "ins-actions" },
        el("button", {
          text: ep.marked ? "↺ Restore" : "⊘ Baseline",
          onclick: () => toggleBaselineMark(ep),
        }),
        el("button", { text: "⏱ Zoom Timeline", onclick: () => zoomTimelineToEpisode(ep) })));
  }

  function renderEdgeInspector(host, e) {
    const u = S.nodeMap.get(e.from);
    const v = S.nodeMap.get(e.to);
    const col = edgeColor(e);
    const epObjs = (e.episodes || []).map((id) => S.epMap.get(id)).filter(Boolean);
    if (S.selectedEpId && !epObjs.some((x) => x.id === S.selectedEpId)) {
      const selEp = S.epMap.get(S.selectedEpId);
      if (selEp) epObjs.unshift(selEp);
    }

    const headBadges = el("div", { class: "ins-type" },
      el("span", { class: "pal-dot", style: { background: col } }),
      e.hard ? el("span", { class: "badge b-hard", text: "🔑 HARD LINK" }) : el("span", { class: "badge b-" + (e.sev || "low"), text: (e.sev || "low").toUpperCase() }),
      el("span", { text: CAT_LABELS[e.cat] || e.cat.toUpperCase() }));

    const flow = el("div", { class: "ins-edge-flow" },
      u ? el("button", {
        class: "ins-node-chip", title: "Jump to source entity " + u.label,
        onclick: () => { selectNode(u.id, false); panToNode(u.id); },
      }, el("span", { class: "pal-dot", style: { background: u.color } }), truncMid(u.label, 22)) : null,
      el("span", { class: "ins-edge-arrow", text: e.hard ? "══▶" : "──▶" }),
      v ? el("button", {
        class: "ins-node-chip", title: "Jump to target entity " + v.label,
        onclick: () => { selectNode(v.id, false); panToNode(v.id); },
      }, el("span", { class: "pal-dot", style: { background: v.color } }), truncMid(v.label, 22)) : null);

    host.appendChild(el("div", { class: "ins-head" },
      headBadges,
      el("div", { class: "ins-val", text: e.label }),
      flow));

    const body = el("div", { class: "ins-body" });
    body.appendChild(el("div", { class: "ins-sec", text: "Link Properties" }));
    const kv = el("div", { class: "ins-kv" });
    addKv(kv, "Severity", e.hard ? "HARD IDENTITY (" + (e.sev || "high").toUpperCase() + ")" : (e.sev || "low").toUpperCase());
    addKv(kv, "Events / Reqs", fmtNum(e.count || 1));
    addKv(kv, "First seen", utc(e.t0, true));
    addKv(kv, "Last seen", utc(e.t1, true));
    addKv(kv, "Log sources", (e.sources || []).join(", ") || "—");
    body.appendChild(kv);

    if (e.summary) {
      body.appendChild(el("div", { class: "ins-sec", text: "Summary" }));
      body.appendChild(el("div", { class: "dk-ans-txt", text: e.summary }));
    }

    // If this edge is a bundled parallel link, list every constituent link clearly
    if (Array.isArray(e.bundled) && e.bundled.length > 1) {
      body.appendChild(el("div", { class: "ins-sec", text: "Bundled Events (" + e.bundled.length + ")" }));
      for (const sub of e.bundled) {
        body.appendChild(el("div", {
          class: "ins-conn",
          onclick: () => selectEdge(sub.id, false),
        },
          el("span", { class: "ins-conn-rel" },
            el("span", { class: "pal-dot", style: { background: edgeColor(sub) } }),
            (sub.sev || "low").toUpperCase() + " · " + fmtNum(sub.count) + " ev"),
          el("span", { class: "ins-conn-tgt", text: sub.label })));
      }
    }

    // Linked Episodes with Baseline & Zoom Timeline actions
    if (epObjs.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Episodes (" + epObjs.length + ")" }));
      for (const ep of epObjs) body.appendChild(renderEpisodeCardForInspector(ep));
    }

    // Matching HTTP Payloads when this is an HTTP link or shares episodes/endpoints
    const httpItems = ((S.snap.http_analysis || {}).items || []).filter((it) => {
      if (e.cat === "http") {
        const siteMatch = v && it.site && it.site.toLowerCase() === v.label.toLowerCase();
        const ipMatch = u && (it.source_ips || []).some((ip) => ip.toLowerCase() === u.label.toLowerCase());
        if (siteMatch && (ipMatch || !(it.source_ips || []).length)) return true;
      }
      return (e.episodes || []).some((eid) => (it.episodes || []).includes(eid));
    });
    if (httpItems.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Decoded HTTP Payloads (" + httpItems.length + ")" }));
      for (const p of httpItems.slice(0, 6)) {
        body.appendChild(el("div", { class: "code-snip", style: { marginBottom: "5px" }, text: (p.param ? p.param + "=" : "") + p.decoded }));
      }
      body.appendChild(el("button", {
        class: "dk-btn", text: "Open in HTTP & Network tab →",
        onclick: () => switchTab("http"),
      }));
    }

    // Interpreted Events from linked episodes
    const evRows = [];
    for (const ep of epObjs) {
      for (const evRow of (ep.events || []).slice(0, 6)) {
        const t = evRow[0], h = evRow[1], raw = evRow[2];
        let summary = evRow[3], fields = evRow[4];
        if (!summary) {
          const ci = clientInterpretEvent(raw, ep);
          summary = ci.summary;
          fields = ci.fields;
        }
        evRows.push({ ep, t: t || ep.t, host: h, summary, fields: fields || {}, raw });
      }
    }
    if (evRows.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Interpreted Events (" + evRows.length + ")" }));
      for (const r of evRows.slice(0, 8)) {
        const box = el("div", { class: "ins-ev-row" },
          el("div", { class: "mono", style: { fontSize: "10px", color: "#8b97b4", marginBottom: "2px" }, text: utc(r.t, true) + (r.host ? (" · " + r.host) : "") }),
          el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: r.summary }));
        if (r.raw) {
          const rawBox = el("div", { class: "code-snip ev-raw-box", hidden: true, text: r.raw });
          const rawBtn = el("button", {
            class: "ev-raw-btn", text: "Raw log ▸",
            onclick: () => { rawBox.hidden = !rawBox.hidden; rawBtn.textContent = rawBox.hidden ? "Raw log ▸" : "Hide raw ▾"; },
          });
          box.appendChild(rawBtn);
          box.appendChild(rawBox);
        }
        body.appendChild(box);
      }
      body.appendChild(el("button", {
        class: "dk-btn", text: "Open all in Key Events →",
        onclick: () => switchTab("events"),
      }));
    }

    host.appendChild(body);
  }

  function renderInspector() {
    const host = $("#ws-inspector");
    if (!host) return;
    clearEl(host);
    const snap = S.snap;
    if (!snap) return;

    // 1. Selected Link Inspector
    if (S.selectedEdgeId) {
      const ren = S.renderedEdges.find((x) => x.e.id === S.selectedEdgeId);
      const edge = (ren && ren.e) || S.edgeMap.get(S.selectedEdgeId);
      if (edge) {
        renderEdgeInspector(host, edge);
        return;
      }
    }

    // 2. Selected Episode without a visible edge (e.g. baseline/filtered episode clicked from Timeline/Chain)
    if (S.selectedEpId && !S.primaryId) {
      const ep = S.epMap.get(S.selectedEpId);
      if (ep) {
        host.appendChild(el("div", { class: "ins-head" },
          el("div", { class: "ins-type" },
            el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
            el("span", { text: ep.source || "Episode" })),
          el("div", { class: "ins-val", text: ep.headline || ep.what })));
        const body = el("div", { class: "ins-body" });
        body.appendChild(renderEpisodeCardForInspector(ep));
        host.appendChild(body);
        return;
      }
    }

    const n = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    if (!n) {
      // Investigation Summary when nothing selected
      const k = snap.kpis || {};
      host.appendChild(el("div", { class: "ins-head" },
        el("div", { class: "ins-type" }, el("span", { class: "pal-dot", style: { background: TYPE_COLOR.key } }), "Investigation Overview"),
        el("div", { class: "ins-val", text: snap.title || META.name || "Investigation" })));

      const body = el("div", { class: "ins-body" });
      const grid = el("div", { class: "ins-kpi-grid" },
        kpiCard(k.episodes_signal || 0, "Signal Episodes", (k.high_sev_count || 0) > 0 ? "hi" : "ac"),
        kpiCard(k.high_sev_count || 0, "High Severity", (k.high_sev_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.sources_read || 0, "Log Sources", "ac"),
        kpiCard(k.http_matches_count || 0, "HTTP Payloads", (k.http_matches_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.clear_creds_count || 0, "Clear Creds", (k.clear_creds_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.logons_total || 0, "Logon Events", ""));
      body.appendChild(grid);

      const startAns = (snap.answers || []).find((a) => a.key === "how_it_started");
      if (startAns && (startAns.headline || (startAns.bullets || []).length)) {
        body.appendChild(el("div", { class: "ins-sec", text: "How It Started" }));
        body.appendChild(renderAnswerCard(startAns, true));
      } else if (snap.how_it_started) {
        body.appendChild(el("div", { class: "ins-sec", text: "How It Started" }));
        body.appendChild(el("div", { class: "dk-ans-txt", text: snap.how_it_started }));
      }
      body.appendChild(el("div", { class: "ins-sec", text: "Period" }));
      const kv = el("div", { class: "ins-kv" });
      addKv(kv, "From", utc((snap.period || [])[0]));
      addKv(kv, "To", utc((snap.period || [])[1]));
      addKv(kv, "Keys", (snap.keys || []).join(", ") || "—");
      addKv(kv, "Baseline", (k.episodes_baseline || 0) + " hidden");
      body.appendChild(kv);

      body.appendChild(el("div", { class: "ins-sec", text: "Link Legend" }));
      const leg = el("div", { class: "ins-kv" });
      addKv(leg, "Red link", "High-severity detection / exploit / exfil");
      addKv(leg, "Amber link", "Medium-severity detection / logon anomaly");
      addKv(leg, "Violet link", "Hard identity link (User ══▶ Password)");
      addKv(leg, "Slate link", "Low-severity context / behavior change");
      body.appendChild(leg);

      body.appendChild(el("div", { class: "ins-sec", text: "Tips" }));
      body.appendChild(el("div", { class: "ins-k", text: "Click any colored link to inspect its events, episodes, HTTP payloads, and baseline actions. Click any entity node to inspect its connections or right-click to expand in Splunk." }));
      host.appendChild(body);
      return;
    }

    // 3. Selected Entity Node Inspector
    const actions = el("div", { class: "ins-actions" });
    if (!OFFLINE && (n.layer === "entity" || n.layer === "key")) {
      actions.appendChild(el("button", { class: "primary", text: "⚡ Expand in Splunk", onclick: () => expandEntityInSplunk(n.data.value || n.label) }));
      if (n.layer === "key") {
        actions.appendChild(el("button", { text: "✕ Remove…", onclick: () => removeEntityFromInvestigation(n.data.value || n.label) }));
      }
    }
    actions.appendChild(el("button", {
      text: S.focusMode === 1 ? "✕ Unfocus" : "◎ 1-hop",
      onclick: () => { S.focusMode = S.focusMode === 1 ? 0 : 1; syncFocusBtn(); renderCanvas(); },
    }));
    actions.appendChild(el("button", { text: "Copy", onclick: () => copyText((n.data && n.data.value) || n.label) }));

    host.appendChild(el("div", { class: "ins-head" },
      el("div", { class: "ins-type" },
        el("span", { class: "pal-dot", style: { background: n.color } }),
        n.layer.toUpperCase() + (n.kind !== n.layer ? (" · " + n.kind) : "")),
      el("div", { class: "ins-val", text: n.label }),
      actions));

    const body = el("div", { class: "ins-body" });
    body.appendChild(el("div", { class: "ins-sec", text: "Properties" }));
    const kv = el("div", { class: "ins-kv" });
    addKv(kv, "Severity", (n.sev || "low").toUpperCase());
    addKv(kv, "First seen", utc(n.t0, true));
    addKv(kv, "Last seen", utc(n.t1, true));

    if (n.layer === "source") {
      addKv(kv, "Events", fmtNum(n.data.events));
      addKv(kv, "Peak / bin", fmtNum(n.data.peak));
      addKv(kv, "Episodes", String((n.data.episodes || []).length));
      addKv(kv, "HTTP hits", String(n.data.http_matches || 0));
    } else if (n.layer === "cred") {
      addKv(kv, "Ref", n.data.ref);
      addKv(kv, "Verdict", n.data.verdict);
      addKv(kv, "Account", n.data.account);
      addKv(kv, "Channels", (n.data.channels || []).join(", ") || "—");
      addKv(kv, "Hosts", (n.data.hosts || []).join(", ") || "—");
    } else {
      addKv(kv, "Count", fmtNum(n.data.count || 0));
      addKv(kv, "Episodes", String((n.data.episodes || []).length));
      addKv(kv, "Sources", (n.data.sources || []).join(", ") || "—");
    }
    body.appendChild(kv);

    // Path from Main Entity / Anchor (highlighted live on the graph when this node is selected)
    const nodePath = findPathToMainAnchor(n.id);
    if (nodePath && nodePath.anchor && nodePath.kind !== "anchor") {
      body.appendChild(el("div", { class: "ins-sec", text: "Path from Main Entity (" + nodePath.anchor.label + ")" }));
      const pBadge = nodePath.kind === "chain"
        ? el("span", { class: "badge " + (nodePath.pct >= 65 ? "b-high" : (nodePath.pct >= 35 ? "b-medium" : "b-low")), text: "⛓ " + nodePath.label })
        : (nodePath.kind === "structural"
          ? el("span", { class: "badge b-leak", text: "↔ " + nodePath.label })
          : el("span", { class: "badge b-low", text: nodePath.label }));
      body.appendChild(el("div", { style: { marginBottom: "6px" } }, pBadge));
      if (nodePath.hops && nodePath.hops.length) {
        nodePath.hops.forEach((h, idx) => {
          const nextNode = resolveChainNodePos(h.to_id, h.to);
          body.appendChild(el("div", {
            class: "ins-conn",
            onclick: () => { if (nextNode) { selectNode(nextNode.id, false); panToNode(nextNode.id); } },
          },
            el("div", { class: "ins-conn-rel", text: (idx + 1) + ". " + h.label + (h.t0 ? (" · " + utc(h.t0).slice(5, 16)) : "") }),
            el("div", { class: "ins-conn-tgt", text: h.from + " → " + h.to })));
        });
      }
    }

    // Logon & Cross-Log Access Profile when inspecting an account node
    const acctProfs = (snap.logons && Array.isArray(snap.logons.accounts)) ? snap.logons.accounts : [];
    const nLow = String((n.data && n.data.value) || n.label || "").toLowerCase();
    const acctProf = acctProfs.find((p) => String(p.account || "").toLowerCase() === nLow);
    if (acctProf) {
      body.appendChild(el("div", { class: "ins-sec", text: "Account Logon & Access Profile" }));
      const akv = el("div", { class: "ins-kv" });
      addKv(akv, "Logons", fmtNum(acctProf.ok) + " OK · " + fmtNum(acctProf.bad) + " failed" +
        (acctProf.locked ? (" · " + acctProf.locked + " locked") : ""));
      const tgts = (acctProf.targets || []).slice(0, 4).map((t) => t.label + " (" + fmtNum(t.ok) + " OK)");
      if (tgts.length) addKv(akv, "Targets (" + (acctProf.targets || []).length + ")", tgts.join(", "));
      const srcs = (acctProf.top_sources || []).slice(0, 3).map(([s, c]) => s + " (" + fmtNum(c) + ")");
      if (srcs.length) addKv(akv, "From", srcs.join(", "));
      const progs = (acctProf.top_programs || []).slice(0, 3).map(([p]) => p);
      if (progs.length) addKv(akv, "Programs", progs.join(", "));
      const acts = (acctProf.actions || []).slice(0, 3).map((a) => (a.action || a.fam || a.sig) + " (" + fmtNum(a.count) + ")");
      if (acts.length) addKv(akv, "Top actions", acts.join(", "));
      const hs = acctProf.hourly_summary || {};
      if (hs.peak_total) addKv(akv, "Rate", "avg " + fmtNum(hs.avg_per_hour) + "/hr · peak " + fmtNum(hs.peak_total) + "/hr @ " + utc(hs.peak_hour));
      body.appendChild(akv);
      body.appendChild(el("button", {
        class: "ev-raw-btn", style: { marginTop: "6px", color: "#67e8f9" },
        text: "Inspect Full Account Activity →",
        onclick: () => openAccountDrilldown(acctProf.account),
      }));
    }

    // Connections list: shows severity-colored semantic links (click to inspect link details!)
    const conns = S.edges.filter((e) => e.from === n.id || e.to === n.id);
    body.appendChild(el("div", { class: "ins-sec", text: "Event Links (" + conns.length + ")" }));
    if (!conns.length) {
      body.appendChild(el("div", { class: "ins-k", text: "No visible event links." }));
    } else {
      for (const e of conns.slice(0, 60)) {
        const out = e.from === n.id;
        const other = S.nodeMap.get(out ? e.to : e.from);
        if (!other) continue;
        body.appendChild(el("div", {
          class: "ins-conn",
          title: "Click to inspect this link's events & episodes",
          onclick: () => { selectEdge(e.id, false); panToEdge(e.id); },
        },
          el("span", { class: "ins-conn-rel" },
            el("span", { class: "pal-dot", style: { background: edgeColor(e) } }),
            (e.hard ? "🔑 " : "") + (out ? (e.label + " →") : ("← " + e.label))),
          el("span", { class: "ins-conn-tgt", text: other.label })));
      }
    }
    host.appendChild(body);
  }

  function kpiCard(num, label, cls) {
    return el("div", { class: "ins-kpi" },
      el("div", { class: "ins-kpi-n" + (cls ? " " + cls : ""), text: String(num) }),
      el("div", { class: "ins-kpi-l", text: label }));
  }

  function addKv(grid, k, v) {
    grid.appendChild(el("div", { class: "ins-k", text: k }));
    grid.appendChild(el("div", { class: "ins-v", text: String(v || "—") }));
  }

  // ── Multi-Tab Bottom Investigation Dock ────────────────────────────────────
  function switchTab(tab) {
    S.activeTab = tab;
    $$("#ws-dock-tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
    const tl = $("#ws-timeline"), rep = $("#ws-report");
    if (tl) tl.hidden = tab !== "timeline";
    if (rep) rep.hidden = tab === "timeline";
    if (tab === "timeline") renderTimeline();
    else renderDock();
  }

  function updateTabBadges() {
    const snap = S.snap;
    if (!snap) return;
    const sigEps = (snap.episodes || []).filter((e) => e.state !== "base" && !e.marked).length;
    const httpItems = (snap.http_analysis || {}).items || [];
    const httpCnt = ((snap.http_analysis || {}).stats || {}).matched_payloads || httpItems.length || 0;
    const hasHttp = httpCnt > 0 || httpItems.length > 0;
    const winAn = snap.windows_analysis || {};
    const winSt = winAn.stats || {};
    const psGroups = winAn.powershell_groups || [];
    const psChains = winAn.logon_chains || [];
    const psAppLocker = winAn.applocker || [];
    const psCnt = (winSt.ps_groups || psGroups.length || 0) ||
      ((winSt.logon_sessions_joined || psChains.length || 0) + (winSt.applocker_blocked || psAppLocker.length || 0));
    const hasPs = psCnt > 0 || psGroups.length > 0 || psChains.length > 0 || psAppLocker.length > 0;
    const psAlert = (winSt.ps_high || 0) > 0 || (winSt.decoded_payloads || 0) > 0 || (winSt.applocker_blocked || 0) > 0;

    const ka = snap.kerberos_analysis || {};
    const kerbSt = ka.stats || {};
    const kerbFindings = ka.findings || [];
    const kerbFindCnt = (kerbSt.findings_high || 0) + (kerbSt.findings_medium || 0) +
      kerbFindings.filter((f) => String(f.severity || "").toLowerCase() === "low").length;
    const hasKerb = Boolean((kerbSt.total_auth_events || 0) > 0 || kerbFindings.length ||
      (ka.spn_targets && ka.spn_targets.length) || (ka.explicit_targets && ka.explicit_targets.length) ||
      (ka.kerb_failures && ka.kerb_failures.length));
    const kerbCnt = kerbFindCnt || (kerbSt.kerberos_ticket_events || kerbSt.total_auth_events || 0);
    const kerbAlert = (kerbSt.findings_high || 0) > 0 || (kerbSt.rc4_tickets || 0) > 0;

    const credCnt = (S.creds || []).length;
    const clearCredCnt = (S.creds || []).filter((c) => c.verdict === "in clear" || c.verdict === "clear").length;
    const hasCreds = credCnt > 0;
    const entCnt = (snap.indicators || []).length + ((snap.logons || {}).rows || []).length;
    const evCnt = (snap.episodes || []).reduce((acc, e) => acc + Math.max(1, (e.events || []).length), 0);

    const setTab = (name, label, cnt, alert, visible = true) => {
      const b = $("#ws-dock-tabs button[data-tab='" + name + "']");
      if (!b) return;
      b.hidden = !visible;
      b.style.display = visible ? "" : "none";
      clearEl(b);
      b.appendChild(document.createTextNode(label));
      if (cnt !== null && cnt !== undefined) {
        b.appendChild(el("span", { class: "tab-cnt" + (alert && cnt > 0 ? " alert" : ""), text: String(cnt) }));
      }
    };
    setTab("timeline", "Timeline", Object.keys(snap.series || {}).length || null, false);
    setTab("chain", "Attack Chain", sigEps, sigEps > 0);
    setTab("events", "Key Events", evCnt, false);
    setTab("http", "HTTP & Network", httpCnt, httpCnt > 0, hasHttp);
    setTab("powershell", "PowerShell & Win", psCnt, psAlert, hasPs);
    setTab("kerberos", "Kerberos & Auth", kerbCnt, kerbAlert, hasKerb);
    setTab("creds", "Credentials", credCnt, clearCredCnt > 0, hasCreds);
    setTab("entities", "Entities", entCnt, false);
    if ((!hasHttp && S.activeTab === "http") || (!hasPs && S.activeTab === "powershell") ||
        (!hasKerb && S.activeTab === "kerberos") || (!hasCreds && S.activeTab === "creds")) {
      switchTab("timeline");
    }
  }

  function renderDock() {
    const host = $("#ws-report");
    if (!host || !S.snap || S.activeTab === "timeline") return;
    clearEl(host);
    if (S.activeTab === "chain") renderAttackChain(host);
    else if (S.activeTab === "events") renderKeyEvents(host);
    else if (S.activeTab === "http") renderHttpTab(host);
    else if (S.activeTab === "powershell") renderPowershellTab(host);
    else if (S.activeTab === "kerberos") renderKerberosTab(host);
    else if (S.activeTab === "creds") renderCredsTab(host);
    else if (S.activeTab === "entities") renderEntitiesTab(host);
  }

  function filteredEpisodes() {
    const snap = S.snap;
    if (!snap) return [];
    const selN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    return (snap.episodes || []).filter((e) => {
      if (!S.showBase && (e.state === "base" || e.marked)) return false;
      if (S.tl.playhead !== null && !itemInTime({ t0: e.t, t1: e.t1 || e.t, layer: "entity" })) return false;
      if (selN && selN.layer === "source" && e.source !== selN.data.name) return false;
      return true;
    });
  }

  function hasVisibleCreds() {
    return (S.creds || []).length > 0;
  }

  function hasClearCreds() {
    return (S.creds || []).some((c) => c.verdict === "in clear" || c.verdict === "clear");
  }

  function shouldHideAnswerCard(a) {
    if (!a || a.key !== "credentials_in_clear") return false;
    if (!hasVisibleCreds()) return true;
    return !hasClearCreds() && /^0\s+clear\s+credential/i.test(String(a.headline || "").trim());
  }

  function renderAnswerCard(a, compact) {
    const card = el("div", { class: "dk-ans sev-" + (a.sev || "info") });
    if (!compact) card.appendChild(el("div", { class: "dk-ans-lbl", text: a.label }));
    const hasStruct = Boolean(a.headline || (a.metrics && a.metrics.length) || (a.bullets && a.bullets.length));
    if (!hasStruct) {
      card.appendChild(el("div", { class: "dk-ans-txt", text: a.text || "" }));
      return card;
    }
    if (a.headline) card.appendChild(el("div", { class: "dk-ans-head", text: a.headline }));
    if (a.metrics && a.metrics.length) {
      const mBar = el("div", { class: "dk-ans-metrics" });
      for (const m of a.metrics) mBar.appendChild(el("span", { class: "ev-chip", text: m }));
      card.appendChild(mBar);
    }
    if (a.bullets && a.bullets.length) {
      const ul = el("ul", { class: "dk-ans-list" });
      for (const b of a.bullets) {
        ul.appendChild(el("li", null,
          b.k ? el("b", { text: b.k + ": " }) : null,
          el("span", { text: b.v || "" })));
      }
      card.appendChild(ul);
    }
    const allEps = [...(a.episodes || []), ...(a.extra_episodes || [])];
    const credsVisible = hasVisibleCreds();
    const showCredJump = (a.key === "credentials_in_clear" || a.key === "assessment") && credsVisible;
    const hasQuickJump = a.key === "logons" || showCredJump;
    if (allEps.length || hasQuickJump) {
      const epBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } });
      if (a.key === "logons") {
        epBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0, color: "#67e8f9" }, text: "Inspect Account Activity & Logons →",
          onclick: (ev) => { ev.stopPropagation(); openAccountDrilldown(); },
        }));
      } else if (showCredJump) {
        epBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0, color: "#e9d5ff" }, text: "Open Credentials Triage →",
          onclick: (ev) => { ev.stopPropagation(); switchTab("creds"); },
        }));
      }
      const maxShow = compact ? 4 : 6;
      const shown = allEps.slice(0, maxShow);
      const rest = allEps.slice(maxShow);
      const mkChip = (eid) => el("button", {
        class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
        title: "Jump to " + eid + " on the graph",
        onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
      });
      for (const eid of shown) epBar.appendChild(mkChip(eid));
      if (rest.length) {
        const moreBtn = el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "+" + rest.length + " more ▸",
          onclick: (ev) => {
            ev.stopPropagation();
            moreBtn.remove();
            for (const eid of rest) epBar.appendChild(mkChip(eid));
          },
        });
        epBar.appendChild(moreBtn);
      }
      card.appendChild(epBar);
    }
    return card;
  }

  function tierBadgeInfo(tier) {
    if (tier === "compromise") return { cls: "b-high", text: "Likely Compromise" };
    if (tier === "at_risk") return { cls: "b-medium", text: "At Risk — Verify" };
    if (tier === "log_leak") return { cls: "b-leak", text: "Log Leak (Hygiene)" };
    return { cls: "b-low", text: "Verification Only" };
  }

  function chainBadgeInfo(lk, label) {
    if (lk === "anchor") return { cls: "b-chain", text: "★ Main Anchor" };
    if (lk === "independent") return { cls: "b-medium", text: "⚡ " + (label || "Independent abuse") };
    if (lk === "high") return { cls: "b-high", text: "⛓ " + (label || "High") };
    if (lk === "moderate") return { cls: "b-medium", text: "⛓ " + (label || "Plausible") };
    if (lk === "possible") return { cls: "b-low", text: "⛓ " + (label || "Possible") };
    if (lk === "weak") return { cls: "b-low", text: "⛓ " + (label || "Weak") };
    return { cls: "b-low", text: label || "Unlinked" };
  }

  function formatChainTrail(hops) {
    if (!Array.isArray(hops) || !hops.length) return "";
    const parts = [hops[0].from];
    for (const h of hops) {
      const tTxt = h.t0 ? (" @" + utc(h.t0).slice(5, 16)) : "";
      parts.push("→ [" + trunc(h.label, 22) + tTxt + "] → " + h.to);
    }
    return parts.join(" ");
  }

  function renderAssessmentPanel(host, snap) {
    const assess = snap && snap.assessment;
    if (!assess || !(assess.summary && assess.summary.has_findings)) return;
    const sm = assess.summary;
    const br = assess.blast_radius || [];
    const gaps = assess.blind_spots || [];
    const chains = getActiveChains();
    const chainByTarget = new Map();
    if (chains && Array.isArray(chains.paths)) {
      for (const cp of chains.paths) chainByTarget.set(String(cp.target || "").toLowerCase(), cp);
    }
    const anchorLbl = chains && chains.anchor ? chains.anchor.label : "";

    const panel = el("div", { class: "assess-panel" });
    const hdr = el("div", { class: "assess-hdr" },
      el("div", { class: "dk-sec-title", style: { margin: 0 }, text: "Compromise vs. Log Leaks — Exposure, Time-Consistent Chains & Blast Radius" }));

    if (chains && chains.anchor && (chains.candidates || []).length) {
      const sel = el("select", {
        title: "Choose the Main Anchor account/entity to compute forward-in-time compromise chains from",
        onchange: (ev) => {
          const val = ev.target.value;
          const defId = (snap.assessment.chains && snap.assessment.chains.anchor) ? snap.assessment.chains.anchor.id : null;
          S.chainAnchorOverride = (val && val !== defId) ? val : null;
          S.selectedChainTarget = null;
          renderCanvas();
          renderDock();
        },
      });
      for (const c of chains.candidates) {
        const opt = el("option", { value: c.id, text: c.label + (c.typ ? (" (" + c.typ + ")") : "") });
        if (c.id === chains.anchor.id) opt.selected = true;
        sel.appendChild(opt);
      }
      const ctl = el("div", { class: "assess-anchor-ctl" }, el("span", { text: "Main Anchor:" }), sel);
      if (S.selectedChainTarget) {
        ctl.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "Show all chains",
          onclick: () => { S.selectedChainTarget = null; renderCanvas(); renderDock(); },
        }));
      }
      hdr.appendChild(ctl);
    }
    panel.appendChild(hdr);

    const credsAvail = hasVisibleCreds();
    const jumpCreds = (mode) => {
      if (!credsAvail) return;
      S.credFilter.mode = mode;
      switchTab("creds");
    };
    const mkTile = (cls, color, val, label, mode) => {
      if (credsAvail) {
        return el("button", {
          class: "assess-tile " + cls,
          onclick: () => jumpCreds(mode),
          title: "Filter Credentials tab to " + label,
        }, el("b", { style: { color }, text: String(val || 0) }), el("span", { text: label }));
      }
      return el("div", { class: "assess-tile " + cls, style: { cursor: "default" } },
        el("b", { style: { color }, text: String(val || 0) }),
        el("span", { text: label }));
    };
    const strip = el("div", { class: "assess-strip" },
      mkTile("t-comp", "#fca5a5", sm.compromise_count, "Likely Compromise", "compromise"),
      mkTile("t-risk", "#fdba74", sm.at_risk_count, "At Risk — Verify", "at_risk"),
      mkTile("t-leak", "#7dd3fc", sm.log_leak_count, "Log Leaks (Hygiene Only)", "log_leak"));
    panel.appendChild(strip);

    if (br.length) {
      panel.appendChild(el("div", { class: "acct-sec-title", style: { marginTop: "2px" }, text: "What Could Have Been Compromised (Blast Radius — " + br.length + " asset" + (br.length === 1 ? "" : "s") + ")" }));
      const tbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Asset" }),
          el("th", { text: "Assessment" }),
          el("th", { text: anchorLbl ? ("Chain from " + trunc(anchorLbl, 18)) : "Compromise Chain" }),
          el("th", { text: "Exposure & Evidence" }),
          el("th", { text: "Episodes" }))));
      const tb = el("tbody");
      for (const b of br.slice(0, 15)) {
        const bi = tierBadgeInfo(b.tier);
        const assetLow = String(b.asset || "").toLowerCase();
        const isAnchor = chains && chains.anchor && chains.anchor.label.toLowerCase() === assetLow;
        const dynChain = chainByTarget.get(assetLow);
        const cLk = isAnchor ? "anchor" : (dynChain ? dynChain.likelihood : (b.chain_likelihood || "unlinked"));
        const cLbl = isAnchor ? "Main Anchor" : (dynChain ? dynChain.likelihood_label : (b.chain_label || "Unlinked"));
        const cHops = isAnchor ? [] : (dynChain ? dynChain.hops : (b.chain_hops || []));
        const ci = chainBadgeInfo(cLk, cLbl);
        const trail = formatChainTrail(cHops);
        const isChainSel = S.selectedChainTarget && (S.selectedChainTarget === (dynChain && dynChain.target_id) || String(S.selectedChainTarget).toLowerCase() === assetLow);
        const chainCell = el("td", null,
          el("span", { class: "badge " + ci.cls, text: ci.text }),
          trail ? el("div", { class: "chain-trail", text: trail }) : null);
        const nodeHit = S.nodes.find((n) => n.label.toLowerCase() === assetLow);
        const evCell = el("td");
        if (b.exposure_vector) {
          evCell.appendChild(el("div", { class: "ins-k", style: { marginBottom: "2px" }, text: b.exposure_vector }));
        }
        if ((b.reasons || []).length) {
          evCell.appendChild(el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: b.reasons.join(" · ") }));
        }
        if (b.post_use) {
          evCell.appendChild(el("div", { class: "assess-reason", style: { color: "#fdba74" }, text: "Post-exposure: " + b.post_use }));
        }
        if ((b.touched || []).length) {
          const tc = el("div", { class: "ev-chips", style: { marginTop: "4px" } });
          for (const t of b.touched.slice(0, 5)) tc.appendChild(el("span", { class: "ev-chip", text: t }));
          evCell.appendChild(tc);
        }
        const epCell = el("td");
        const ec = el("div", { class: "ev-chips" });
        const epList = b.episodes || [];
        for (const eid of epList.slice(0, 6)) {
          ec.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
          }));
        }
        if (epList.length > 6) {
          ec.appendChild(el("span", { class: "ins-k", text: `+${epList.length - 6} more` }));
        }
        if (!ec.childNodes.length) ec.appendChild(el("span", { class: "ins-k", text: "—" }));
        epCell.appendChild(ec);

        tb.appendChild(el("tr", {
          class: isChainSel ? "chain-row-on" : "",
          style: { cursor: "pointer" },
          title: cHops.length ? "Click to highlight this time-consistent chain on the graph" : "Click to inspect on graph",
          onclick: () => {
            if (cHops.length) {
              const tid = (dynChain && dynChain.target_id) || assetLow;
              S.selectedChainTarget = (S.selectedChainTarget === tid) ? null : tid;
              S.showCompromiseChains = true;
              renderCanvas();
              renderDock();
              if (nodeHit) panToNode(nodeHit.id);
            } else if (nodeHit) {
              selectNode(nodeHit.id, false); panToNode(nodeHit.id);
            } else if (b.kind === "Account") {
              openAccountDrilldown(b.asset);
            }
          },
        },
          el("td", null,
            el("div", { class: "mono", style: { fontWeight: 600 }, text: b.asset }),
            el("div", { class: "ins-k", text: b.kind })),
          el("td", null, el("span", { class: "badge " + bi.cls, text: bi.text })),
          chainCell,
          evCell,
          epCell));
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }

    if (gaps.length) {
      const ul = el("ul");
      for (const g of gaps) ul.appendChild(el("li", { text: g }));
      panel.appendChild(el("div", { class: "assess-gaps" }, el("strong", { text: "Verification Blind Spots (cannot fully confirm/rule out without these):" }), ul));
    }
    host.appendChild(panel);
  }

  function renderAttackChain(host) {
    const snap = S.snap;
    const answers = (snap.answers || []).filter((a) => !shouldHideAnswerCard(a));
    if (answers.length) {
      const g = el("div", { class: "dk-grid-ans" });
      for (const a of answers) g.appendChild(renderAnswerCard(a, false));
      host.appendChild(g);
    }
    renderAssessmentPanel(host, snap);
    renderClaims(host, snap);

    const eps = filteredEpisodes();
    host.appendChild(el("div", { class: "dk-sec-title", text: "Attack Chain & Signal Episodes (" + eps.length + ")" }));
    if (!eps.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No signal episodes match the current filters or playhead window." }));
    } else {
      for (const ep of eps) {
        const on = S.selectedEpId === ep.id;
        const card = el("div", {
          class: "dk-card sev-" + (ep.sev || "low") + (on ? " on" : "") + (ep.marked ? " marked" : ""),
          onclick: () => selectEpisode(ep.id),
        },
          el("div", { class: "dk-card-top" },
            el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
            ep.state === "chain" ? el("span", { class: "badge b-chain", text: "CHAIN" }) : null,
            el("span", { class: "badge b-src", text: ep.source || "—" }),
            el("span", { class: "dk-card-title", text: ep.headline || ep.what }),
            el("span", { style: { marginLeft: "auto" } }),
            el("button", {
              class: "dk-btn", text: ep.marked ? "Restore" : "Baseline",
              onclick: (ev) => { ev.stopPropagation(); toggleBaselineMark(ep); },
            })),
          el("div", { class: "dk-card-sum", text: ep.summary || ep.why || "" }),
          el("div", { class: "dk-card-meta" },
            el("span", { class: "mono", text: utc(ep.t, true) + (ep.t1 && ep.t1 !== ep.t ? " → " + utc(ep.t1, true) : "") }),
            ep.hosts && ep.hosts.length ? el("span", { text: "Hosts: " + ep.hosts.join(", ") }) : null,
            ep.link ? el("span", { text: "Linked to " + ep.link.to + " via " + (ep.link.via ? ep.link.via.value : "") }) : null,
            ep.creds && ep.creds.length && hasVisibleCreds() ? el("button", {
              class: "badge b-cred", style: { cursor: "pointer" },
              text: "Creds (" + ep.creds.length + ") →",
              title: "Open Credentials tab (" + ep.creds.join(", ") + ")",
              onclick: (ev) => { ev.stopPropagation(); switchTab("creds"); },
            }) : null,
            ...buildGroupedCorrNodes(ep.ids_matches, ep.cmd_matches)));
        host.appendChild(card);
      }
    }

    const actions = snap.actions || [];
    if (actions.length) {
      host.appendChild(el("div", { class: "dk-sec-title", text: "Recommended Actions" }));
      for (const a of actions) {
        host.appendChild(el("div", { class: "dk-ans" },
          el("div", { class: "dk-ans-lbl", text: a.label + (a.tech ? " · " + a.tech : "") + (a.episodes.length ? " (" + a.episodes.join(", ") + ")" : "") }),
          el("div", { class: "dk-ans-txt", text: a.text })));
      }
    }
  }

  // E(f): what the report claims, each with the exact observed witnesses that support or oppose it
  function witnessChip(w, e) {
    const why = [e.role, e.reason].filter((x) => x).join(": ");
    return el("button", {
      class: "dk-wit" + (S.focusW === w.id ? " on" : "") + (w.proof === "stored" ? "" : " noproof"),
      "data-w": w.id,
      title: (w.summary || w.kind || "") + (why ? " (" + why + ")" : "") +
        (w.proof === "stored" ? " - proof " + w.ref : " - proof not stored"),
      onclick: (ev) => { ev.stopPropagation(); focusWitness(w.id); },
    }, w.id + " · " + utc(w.t, true) + " · " + (w.source || "—") + " · " + (w.summary || w.kind || "") +
      (why ? " · " + why : "") + (w.proof === "stored" ? "" : " · proof not stored"));
  }

  function renderClaims(host, snap) {
    const claims = snap.claims || [];
    if (!claims.length) return;
    const wm = new Map((snap.witnesses || []).map((w) => [w.id, w]));
    const gm = new Map((snap.gaps || []).map((g) => [g.id, g]));
    host.appendChild(el("div", { class: "dk-sec-title", text: "Claims and their evidence (" + claims.length + ")" }));
    const status = { "shown": "SHOWN", "not shown": "NOT SHOWN", "against": "CONTRADICTED", "possible": "POSSIBLE",
      "not examined": "NOT EXAMINED" };
    for (const c of claims) {
      const side = (lbl, edges) => {
        const ws = (edges || []).map((e) => [wm.get(e.w), e]).filter((x) => x[0]);
        return ws.length ? el("div", { class: "dk-claim-side" }, el("span", { class: "dk-ans-lbl", text: lbl }),
          ...ws.map(([w, e]) => witnessChip(w, e))) : null;
      };
      host.appendChild(el("div", { class: "dk-claim st-" + c.status.replaceAll(" ", "-"), "data-c": c.id },
        el("div", { class: "dk-card-top" },
          el("span", { class: "badge b-claim", text: c.id + " · " + (status[c.status] || c.status) }),
          el("span", { class: "dk-card-title", text: c.text })),
        side("Supports:", c.support),
        side("Against:", c.oppose),
        (c.contradictions || []).length ? el("div", { class: "dk-claim-side" },
          el("span", { class: "dk-ans-lbl", text: "Contradicted by:" }),
          ...c.contradictions.map((t) => el("span", { class: "dk-wit noproof", text: t + " · no witness kept" })))
          : null,
        // E(g): what would settle it, most decisive first; nothing is pulled from here
        gapSide((c.gaps || []).map((id) => gm.get(id)).filter((g) => g))));
    }
  }

  // one chip per state, in rank order; its gaps (source, window, cost) are listed only when it is opened
  function gapSide(gs) {
    if (!gs.length) return null;
    const groups = new Map();
    for (const g of gs) {
      if (!groups.has(g.state)) groups.set(g.state, []);
      groups.get(g.state).push(g);
    }
    const line = (g) => el("div", { class: "dk-gap-line", title: g.cost,
      text: g.id + " · " + g.need + (g.source ? " · " + g.source : "") + " · " +
        (g.window && g.window[0] != null ? utcSpan(g.window[0], g.window[1], false).replace("\n", " ") : "—") +
        " · " + g.cost });
    const side = el("div", { class: "dk-claim-side" }, el("span", { class: "dk-ans-lbl", text: "Would settle it:" }));
    for (const [state, list] of groups) {
      const box = el("div", { class: "dk-gap-list", hidden: true });
      const chip = el("button", {
        type: "button", class: "dk-wit noproof dk-gap gs-" + state.replaceAll(" ", "-"),
        text: state + " · " + list.length,
        onclick: () => {
          if (!box.childElementCount) list.forEach((g) => box.appendChild(line(g)));
          box.hidden = !box.hidden;
        },
      });
      side.appendChild(chip);
      side.appendChild(box);
    }
    return side;
  }

  function focusWitness(wid) {
    const w = (S.snap.witnesses || []).find((x) => x.id === wid);
    if (!w) return;
    S.focusW = wid;
    const ep = (w.eps || []).find((e) => S.epMap.has(e));
    if (ep) selectEpisode(ep);                           // the canvas pans to it, the dock marks it
    else {                                               // no episode: nothing stale stays selected
      S.selected.clear();
      S.primaryId = null;
      S.selectedEpId = null;
      S.selectedEdgeId = null;
      renderInspector();
      syncTlSelection();
    }
    if (w.t < S.tl.z0 || w.t > S.tl.z1) {                // outside the zoom: pan to it, same span
      const span = S.tl.z1 - S.tl.z0;
      S.tl.z0 = Math.max(S.tl.t0, Math.min(w.t - span / 2, S.tl.t1 - span));
      S.tl.z1 = Math.min(S.tl.t1, S.tl.z0 + span);
    }
    setPlayhead(w.t);
    for (const n of $$(".dk-wit")) n.classList.toggle("on", n.getAttribute("data-w") === wid);
  }

  function renderKeyEvents(host) {
    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Search interpreted events, users, hosts, sources…", value: S.evFilter.q,
        oninput: (ev) => { S.evFilter.q = ev.target.value; renderDock(); },
      }));
    for (const sev of ["all", "high", "medium", "low"]) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.evFilter.sev === sev ? " on" : ""),
        text: sev === "all" ? "All severities" : sev.toUpperCase(),
        onclick: () => { S.evFilter.sev = sev; renderDock(); },
      }));
    }
    host.appendChild(tb);

    const q = S.evFilter.q.trim().toLowerCase();
    const rows = [];
    for (const ep of filteredEpisodes()) {
      if (S.evFilter.sev !== "all" && ep.sev !== S.evFilter.sev) continue;
      if (ep.events && ep.events.length) {
        for (const evRow of ep.events.slice(0, 60)) {
          const t = evRow[0], h = evRow[1], raw = evRow[2];
          let summary = evRow[3], fields = evRow[4] ? { ...evRow[4] } : {};
          const isPtrCmd = fields.command && /^(?:0x[0-9a-fA-F]{4,}\s*)+$/.test(String(fields.command).trim());
          const needsReinterp = !summary || isPtrCmd || (raw && (summary.includes('{"') || (!fields.command && (raw.includes('"EXECVE"') || raw.includes('"PROCTITLE"') || raw.includes('"SYSCALL"') || raw.includes('"event_type":"alert"') || raw.includes('"event_type": "alert"') || raw.includes('ExecuteCommand') || raw.includes('"category_name"') || (raw.includes('"api"') && raw.includes('command'))))));
          if (needsReinterp) {
            const ci = clientInterpretEvent(raw, ep);
            if (ci.summary) summary = ci.summary;
            fields = { ...fields, ...(ci.fields || {}) };
            if (isPtrCmd && !(ci.fields && ci.fields.command)) delete fields.command;
          }
          const fieldTxt = fields ? Object.entries(fields).map(([k, v]) => k + "=" + v).join(" ") : "";
          const hay = (ep.id + " " + ep.source + " " + h + " " + ep.headline + " " + summary + " " + fieldTxt + " " + raw).toLowerCase();
          if (q && !hay.includes(q)) continue;
          rows.push({ ep, t: t || ep.t, host: h || (ep.hosts || [])[0] || "—", summary, fields: fields || {}, raw });
        }
      } else {
        const hay = (ep.id + " " + ep.source + " " + (ep.hosts || []).join(" ") + " " + ep.headline + " " + ep.summary).toLowerCase();
        if (q && !hay.includes(q)) continue;
        rows.push({ ep, t: ep.t, host: (ep.hosts || [])[0] || "—", summary: ep.summary || ep.headline, fields: {}, raw: "" });
      }
    }
    rows.sort((a, b) => (a.t || 0) - (b.t || 0));

    // Aggregate identical repeated events (same episode, host, interpreted summary, and command)
    const aggMap = new Map();
    const aggRows = [];
    for (const r of rows) {
      const cmdK = (r.fields && r.fields.command) ? String(r.fields.command).trim() : "";
      const ak = r.ep.id + "|" + r.host + "|" + r.summary + "|" + cmdK;
      const cur = aggMap.get(ak);
      if (!cur) {
        const item = { ...r, t0: r.t, t1: r.t, count: 1 };
        aggMap.set(ak, item);
        aggRows.push(item);
      } else {
        cur.count += 1;
        if (r.t && (!cur.t0 || r.t < cur.t0)) cur.t0 = r.t;
        if (r.t && r.t > (cur.t1 || 0)) cur.t1 = r.t;
      }
    }

    if (!aggRows.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No key events match the current filter." }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Time (UTC)" }), el("th", { text: "Ep" }), el("th", { text: "Sev" }),
        el("th", { text: "Log Source" }), el("th", { text: "Host" }), el("th", { text: "Interpreted Event" }))));
    const tbody = el("tbody");
    for (const r of aggRows.slice(0, 300)) {
      const cell = el("td");
      cell.appendChild(el("div", { class: "ev-interp", text: r.summary }));
      if (r.fields && r.fields.command) {
        cell.appendChild(el("div", {
          class: "code-snip",
          style: { maxHeight: "none", marginTop: "4px", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "#93c5fd" },
          text: r.fields.command,
        }));
      }
      const fEntries = Object.entries(r.fields || {}).filter(([k]) => k !== "command").slice(0, 9);
      const corrNodes = buildGroupedCorrNodes(r.ep.ids_matches, r.ep.cmd_matches);
      if (fEntries.length || corrNodes.length) {
        const chips = el("div", { class: "ev-chips" }, ...corrNodes);
        for (const [k, v] of fEntries) {
          chips.appendChild(el("span", { class: "ev-chip" }, el("b", { text: k + "=" }), String(v)));
        }
        cell.appendChild(chips);
      }
      if (r.raw) {
        const rawBox = el("div", { class: "code-snip ev-raw-box", hidden: true, text: r.raw });
        const rawBtn = el("button", {
          class: "ev-raw-btn", text: "Raw log ▸",
          onclick: (ev) => {
            ev.stopPropagation();
            rawBox.hidden = !rawBox.hidden;
            rawBtn.textContent = rawBox.hidden ? "Raw log ▸" : "Hide raw ▾";
          },
        });
        cell.appendChild(rawBtn);
        cell.appendChild(rawBox);
      }
      const timeCell = el("td", { class: "mono", style: { whiteSpace: "nowrap" } },
        el("div", { text: utc(r.t0, true) }),
        r.count > 1 && r.t1 && r.t1 !== r.t0 ? el("div", { class: "ins-k", text: "→ " + utc(r.t1, true) }) : null);
      const sevCell = el("td", null,
        el("span", { class: "badge b-" + (r.ep.sev || "low"), text: (r.ep.sev || "low").toUpperCase() }),
        r.count > 1 ? el("span", { class: "badge b-chain", style: { marginLeft: "4px" }, text: fmtNum(r.count) + "×" }) : null);
      tbody.appendChild(el("tr", {
        class: S.selectedEpId === r.ep.id ? "on" : "",
        onclick: () => selectEpisode(r.ep.id),
      },
        timeCell,
        el("td", { class: "mono", text: r.ep.id }),
        sevCell,
        el("td", { class: "mono", text: r.ep.source || "—" }),
        el("td", { class: "mono", text: r.host }),
        cell));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

  function renderHttpTab(host) {
    const ha = S.snap.http_analysis || { stats: {}, items: [] };
    const st = ha.stats || {};
    const items = ha.items || [];

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter HTTP payloads, URIs, params, IPs…", value: S.httpFilter.q,
        oninput: (ev) => { S.httpFilter.q = ev.target.value; renderDock(); },
      }));
    for (const stage of ["all", "exploitation", "extraction", "enumeration", "probing"]) {
      const cnt = stage === "all" ? items.length : ((st.stages || {})[stage] || 0);
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.httpFilter.stage === stage ? " on" : ""),
        text: (stage === "all" ? "All" : stage) + " (" + cnt + ")",
        onclick: () => { S.httpFilter.stage = stage; renderDock(); },
      }));
    }
    const cats = Object.keys(st.categories || {});
    if (cats.length > 1) {
      const sel = el("select", {
        class: "ws-sel",
        onchange: (ev) => { S.httpFilter.cat = ev.target.value; renderDock(); },
      }, el("option", { value: "all", text: "All attack types" }),
        ...cats.map((c) => el("option", { value: c, text: c + " (" + st.categories[c] + ")" })));
      sel.value = S.httpFilter.cat;
      tb.appendChild(sel);
    }
    host.appendChild(tb);

    const [hLo, hHi] = (st.t0 != null || st.t1 != null) ? [st.t0, st.t1] : spanBounds(items);
    const hWinTxt = (hLo != null || hHi != null) ? (" · Window: " + utcSpan(hLo, hHi, false).replace(/\n/g, " ")) : "";
    const metaLine = "Scanned " + fmtNum(st.total_http_events || 0) + " HTTP log events · " +
      (st.from_http_logs || 0) + " matched via Payload Analyzer (HTTP logs) · " +
      (st.from_network_runs || 0) + " from dedicated Network runs" + hWinTxt;
    host.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: metaLine }));

    const q = S.httpFilter.q.trim().toLowerCase();
    const selN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    const rows = items.filter((it) => {
      if (S.httpFilter.stage !== "all" && it.stage !== S.httpFilter.stage) return false;
      if (S.httpFilter.cat !== "all" && it.category_label !== S.httpFilter.cat) return false;
      if (selN && selN.layer === "source" && !(it.log_sources || [it.log_source]).includes(selN.data.name)) return false;
      if (q) {
        const hay = (it.category_label + " " + it.stage + " " + it.site + " " + it.uri_path + " " +
          it.param + " " + it.decoded + " " + (it.source_ips || []).join(" ") + " " + it.log_source).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!rows.length) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: items.length
          ? "No HTTP payloads match the active filter."
          : "No HTTP attack payloads matched by Payload Analyzer in this investigation's HTTP logs or network runs.",
      }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Stage" }), el("th", { text: "Category" }), el("th", { text: "Window (UTC)" }),
        el("th", { text: "Origin" }), el("th", { text: "Target" }), el("th", { text: "Param & Decoded Payload" }),
        el("th", { text: "Source IPs" }), el("th", { text: "Status" }), el("th", { text: "Reqs" }))));
    const tbody = el("tbody");
    for (const it of rows.slice(0, 250)) {
      const matchEdge = S.edges.find((e) => e.cat === "http" &&
        ((it.episodes || []).some((eid) => (e.episodes || []).includes(eid)) ||
          (it.site && (S.nodeMap.get(e.to) || {}).label && S.nodeMap.get(e.to).label.toLowerCase() === it.site.toLowerCase())));
      tbody.appendChild(el("tr", {
        class: matchEdge && S.selectedEdgeId === matchEdge.id ? "on" : "",
        onclick: () => {
          if (matchEdge) { selectEdge(matchEdge.id, false); panToEdge(matchEdge.id); }
          else if ((it.episodes || [])[0]) selectEpisode(it.episodes[0]);
        },
      },
        el("td", null, el("span", { class: "badge b-" + (it.sev || "low"), text: it.stage.toUpperCase() })),
        el("td", null, el("span", { class: "badge b-http", text: it.category_label })),
        el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(it.t0, it.t1, false) }),
        el("td", { class: "mono", text: it.origin === "network_run" ? "Network Run" : (it.log_source || "HTTP Logs") }),
        el("td", { class: "mono", text: (it.site || "") + (it.uri_path || "") }),
        el("td", null, el("div", { class: "code-snip", text: (it.param ? it.param + " = " : "") + it.decoded })),
        el("td", { class: "mono", text: (it.source_ips || []).join(", ") || "—" }),
        el("td", { class: "mono", text: (it.statuses || []).join(", ") || "—" }),
        el("td", { class: "mono", text: String(it.requests || 1) })));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

  function renderPowershellTab(host) {
    const wa = S.snap.windows_analysis || { stats: {}, powershell_groups: [], logon_chains: [], applocker: [] };
    const st = wa.stats || {};
    const groups = wa.powershell_groups || [];
    const chains = wa.logon_chains || [];
    const alRows = wa.applocker || [];

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter PowerShell payloads, decoded commands, hosts, accounts, IOCs…",
        value: S.psFilter.q,
        oninput: (ev) => { S.psFilter.q = ev.target.value; renderDock(); },
      }));
    for (const sv of ["all", "high", "medium", "low", "info"]) {
      const cnt = sv === "all" ? groups.length : groups.filter((g) => (g.severity || "info") === sv).length;
      if (sv !== "all" && cnt === 0) continue;
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.psFilter.sev === sv ? " on" : ""),
        text: (sv === "all" ? "All" : sv.toUpperCase()) + " (" + cnt + ")",
        onclick: () => { S.psFilter.sev = sv; renderDock(); },
      }));
    }
    for (const [m, lbl] of [["all", "All payloads"], ["decoded", "Decoded only"], ["rare", "Rare (≤3×)"], ["remote", "Post-remote logon"]]) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.psFilter.mode === m ? " on" : ""),
        text: lbl,
        onclick: () => { S.psFilter.mode = m; renderDock(); },
      }));
    }
    host.appendChild(tb);

    const [psLo, psHi] = (st.t0 != null || st.t1 != null) ? [st.t0, st.t1] : spanBounds([...groups, ...chains, ...alRows]);
    const psWinTxt = (psLo != null || psHi != null) ? (" · Window: " + utcSpan(psLo, psHi, false).replace(/\n/g, " ")) : "";
    const metaLine = "Scanned " + fmtNum(st.total_windows_events || 0) + " Windows events · " +
      fmtNum(st.ps_events || 0) + " PowerShell events collapsed into " + fmtNum(st.ps_groups || 0) + " distinct templates · " +
      fmtNum(st.decoded_payloads || 0) + " decoded · " +
      fmtNum(st.logon_sessions_joined || 0) + " LogonId → PS chains (" + fmtNum(st.remote_ps_sessions || 0) + " remote) · " +
      fmtNum(st.applocker_blocked || 0) + " AppLocker blocked/audit" + psWinTxt;
    host.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: metaLine }));

    const q = S.psFilter.q.trim().toLowerCase();
    const filtered = groups.filter((g) => {
      if (S.psFilter.sev !== "all" && (g.severity || "info") !== S.psFilter.sev) return false;
      if (S.psFilter.mode === "decoded" && !(g.decoded && g.decoded.length)) return false;
      if (S.psFilter.mode === "rare" && !g.rare) return false;
      if (S.psFilter.mode === "remote" && !g.remote_logon) return false;
      if (q) {
        const hay = [
          g.summary, g.sample_cmd, g.effective_text, g.script_path,
          ...(g.categories || []), ...(g.hosts || []), ...(g.accounts || []),
          ...(g.parents || []), ...((g.iocs || {}).urls || []), ...((g.iocs || {}).ips || []),
          ...((g.iocs || {}).hosts || []), ...(g.applocker_files || []),
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length && !chains.length && !alRows.length) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: groups.length
          ? "No PowerShell payloads match the active filter."
          : "No PowerShell executions, correlated logon chains, or AppLocker script records found in this investigation.",
      }));
      return;
    }

    if (filtered.length) {
      host.appendChild(el("h4", { class: "dk-subhead", text: "PowerShell Payloads (Grouped by Template · Signal First)" }));
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Runs" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Intent & Summary" }), el("th", { text: "Decoded / Effective Payload" }),
          el("th", { text: "Accounts & Hosts" }), el("th", { text: "Logon & AppLocker Context" }))));
      const tbody = el("tbody");
      for (const g of filtered) {
        const catsWrap = el("div", { class: "ev-chips", style: { marginBottom: "4px" } });
        for (const c of (g.categories || [])) {
          catsWrap.appendChild(el("span", { class: "badge b-http", text: c.replace(/_/g, " ") }));
        }
        if (g.decoded && g.decoded.length) {
          catsWrap.appendChild(el("span", { class: "badge b-high", text: "DECODED (" + g.decoded.length + ")" }));
        }
        if (g.applocker_blocked) {
          catsWrap.appendChild(el("span", { class: "badge b-medium", text: "APPLOCKER BLOCK" }));
        }
        if (g.remote_logon) {
          catsWrap.appendChild(el("span", { class: "badge b-src", text: "REMOTE LOGON" }));
        }
        const intentCell = el("td", null, catsWrap, el("div", { text: g.summary || "PowerShell execution" }));
        const payloadBox = el("td", null);
        if (g.decoded && g.decoded.length) {
          for (const d of g.decoded) {
            payloadBox.appendChild(el("div", { class: "ins-k", text: "Decoded (" + (d.encoding || "b64") + "):" }));
            payloadBox.appendChild(el("div", { class: "code-snip", text: (d.decoded || "").slice(0, 800) }));
          }
          const rawDet = el("details", { style: { marginTop: "4px" } },
            el("summary", { class: "ins-k", text: "Raw command line" }),
            el("div", { class: "code-snip", text: (g.sample_cmd || "").slice(0, 800) }));
          payloadBox.appendChild(rawDet);
        } else {
          payloadBox.appendChild(el("div", { class: "code-snip", text: (g.effective_text || g.sample_cmd || "").slice(0, 800) }));
        }
        const iocList = [...((g.iocs || {}).urls || []), ...((g.iocs || {}).ips || []), ...((g.iocs || {}).hosts || [])];
        if (iocList.length) {
          payloadBox.appendChild(el("div", { class: "ins-k", style: { marginTop: "4px" }, text: "IOCs: " + iocList.join(" · ") }));
        }

        const ctxLines = [];
        for (const ls of (g.logon_sessions || [])) {
          ctxLines.push((ls.account || "?") + (ls.src_ip ? " ← " + ls.src_ip : "") +
            (ls.logon_type_label ? " (" + ls.logon_type_label + ")" : "") +
            (ls.elevated ? " [Admin]" : ""));
        }
        for (const af of (g.applocker_files || [])) {
          ctxLines.push("AppLocker: " + af);
        }
        if ((g.parents || []).length) {
          ctxLines.push("Parent: " + g.parents.join(", "));
        }
        const tr = el("tr", {
          onclick: () => { if ((g.episodes || [])[0]) selectEpisode(g.episodes[0]); },
        },
          el("td", null, el("span", { class: "badge b-" + (g.severity || "low"), text: (g.severity || "info").toUpperCase() })),
          el("td", { class: "mono", text: String(g.count || 1) + (g.rare ? "× rare" : "×") }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(g.t0, g.t1, true) }),
          intentCell,
          payloadBox,
          el("td", { class: "mono", text: ((g.accounts || []).join(", ") || "—") + "\n" + ((g.hosts || []).join(", ") || "—") }),
          el("td", { class: "mono", text: ctxLines.join("\n") || "—" }));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    }

    if (chains.length) {
      host.appendChild(el("h4", { class: "dk-subhead", style: { marginTop: "14px" }, text: "Logon → Execution Chains (Joined by LogonId)" }));
      const ctbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Logon Session" }), el("th", { text: "Origin" }),
          el("th", { text: "Commands / Scripts Executed in Session" }))));
      const ctbody = el("tbody");
      for (const ch of chains) {
        const execWrap = el("td", null);
        for (const ex of (ch.executions || [])) {
          const exTime = ex.t != null ? (utc(ex.t, true) + " · ") : "";
          execWrap.appendChild(el("div", {
            class: "code-snip", style: { marginBottom: "4px" },
            text: exTime + "[" + (ex.severity || "info").toUpperCase() + "] " +
              (ex.parent ? ex.parent + " → " : "") + (ex.process || "powershell") +
              (ex.summary ? " · " + ex.summary : "") + "\n" + (ex.effective_text || ex.command || "").slice(0, 400),
          }));
        }
        const logonLine = (ch.account || "—") + " @ " + (ch.host || "—") +
          "\nLogonId " + (ch.logon_id || "—") + (ch.elevated ? " · Elevated" : "") +
          (ch.t_logon != null ? ("\nLogon: " + utc(ch.t_logon, true)) : "");
        ctbody.appendChild(el("tr", {
          onclick: () => { if ((ch.episodes || [])[0]) selectEpisode(ch.episodes[0]); },
        },
          el("td", null, el("span", { class: "badge b-" + (ch.max_sev || "low"), text: (ch.max_sev || "info").toUpperCase() })),
          el("td", { class: "mono", text: logonLine }),
          el("td", { class: "mono", text: (ch.src_ip || "local") + (ch.logon_type_label ? "\n" + ch.logon_type_label : "") + (ch.workstation ? "\n" + ch.workstation : "") }),
          execWrap));
      }
      ctbl.appendChild(ctbody);
      host.appendChild(ctbl);
    }

    if (alRows.length) {
      host.appendChild(el("h4", { class: "dk-subhead", style: { marginTop: "14px" }, text: "AppLocker Script & Blocked Executions" }));
      const atbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Verdict" }), el("th", { text: "Policy" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "File Path" }), el("th", { text: "Rule" }), el("th", { text: "SHA-256" }),
          el("th", { text: "Count" }))));
      const atbody = el("tbody");
      for (const r of alRows) {
        const bCls = r.verdict === "blocked" ? "b-high" : (r.verdict === "would_block" ? "b-medium" : "b-low");
        atbody.appendChild(el("tr", null,
          el("td", null, el("span", { class: "badge " + bCls, text: (r.verdict || "").toUpperCase() })),
          el("td", { class: "mono", text: r.policy || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, true) }),
          el("td", { class: "mono", text: r.file_path || "—" }),
          el("td", { text: r.rule || "—" }),
          el("td", { class: "mono", text: r.file_hash ? r.file_hash.slice(0, 16) + "…" : "—" }),
          el("td", { class: "mono", text: String(r.count || 1) })));
      }
      atbl.appendChild(atbody);
      host.appendChild(atbl);
    }
  }

  function renderKerberosTab(host) {
    const ka = S.snap.kerberos_analysis || {
      stats: {}, blind_spots: [], findings: [], encryption_breakdown: [],
      spn_targets: [], explicit_targets: [], kerb_failures: [],
      auth_packages: [], logon_types: [], account_summary: [],
    };
    const hasKerb = Boolean((ka.stats && ka.stats.total_auth_events) || (ka.findings && ka.findings.length) ||
      (ka.spn_targets && ka.spn_targets.length) || (ka.explicit_targets && ka.explicit_targets.length) ||
      (ka.kerb_failures && ka.kerb_failures.length));

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter Kerberos accounts, SPNs, hosts, source IPs, rules…",
        value: S.kerbFilter.q,
        oninput: (ev) => { S.kerbFilter.q = ev.target.value; renderDock(); },
      }));
    const allFindings = ka.findings || [];
    for (const sv of ["all", "high", "medium", "low"]) {
      const cnt = sv === "all" ? allFindings.length : allFindings.filter((f) => String(f.severity || "medium").toLowerCase() === sv).length;
      if (sv !== "all" && cnt === 0) continue;
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.kerbFilter.sev === sv ? " on" : ""),
        text: (sv === "all" ? "All findings" : sv.toUpperCase()) + " (" + cnt + ")",
        onclick: () => { S.kerbFilter.sev = sv; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (!hasKerb) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: "No Kerberos or Windows authentication telemetry found in this investigation.",
      }));
      return;
    }
    renderKerberosSection(host, ka, S.kerbFilter.q.trim().toLowerCase(), S.kerbFilter.sev);
  }

  function renderKerberosSection(host, ka, q, sevFilter = "all") {
    const kst = ka.stats || {};
    const wrap = el("div", { id: "ws-kerb-section" });
    wrap.appendChild(el("h4", { class: "dk-subhead", text: "Kerberos & Windows Authentication Deep Analysis" }));
    const [kLo, kHi] = (kst.t0 != null || kst.t1 != null)
      ? [kst.t0, kst.t1]
      : spanBounds([...(ka.findings || []), ...(ka.spn_targets || []), ...(ka.explicit_targets || []),
                    ...(ka.kerb_failures || []), ...(ka.account_summary || [])]);
    const kWinTxt = (kLo != null || kHi != null) ? (" · Window: " + utcSpan(kLo, kHi, false).replace(/\n/g, " ")) : "";
    const summaryLine = "Analyzed " + fmtNum(kst.total_auth_events || 0) + " Windows auth events · " +
      "TGT (4768): " + fmtNum(kst.tgt_requests || 0) + " · " +
      "TGS (4769): " + fmtNum(kst.tgs_requests || 0) + " · " +
      "Renewals (4770): " + fmtNum(kst.ticket_renewals || 0) + " · " +
      "Pre-Auth Fail (4771): " + fmtNum(kst.preauth_failures || 0) + " · " +
      "RC4: " + fmtNum(kst.rc4_tickets || 0) + " · AES: " + fmtNum(kst.aes_tickets || 0) + " · " +
      "Kerberos logons: " + fmtNum(kst.kerb_logons || 0) + " · NTLM: " + fmtNum(kst.ntlm_logons || 0) + " · " +
      "Explicit 4648: " + fmtNum(kst.explicit_4648 || 0) + " · Elevated: " + fmtNum(kst.elevated_logons || 0) + kWinTxt;
    wrap.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: summaryLine }));

    for (const bs of (ka.blind_spots || [])) {
      wrap.appendChild(el("div", {
        style: {
          marginBottom: "8px", padding: "8px 10px", borderRadius: "6px",
          background: "rgba(251, 191, 36, 0.10)", border: "1px solid rgba(251, 191, 36, 0.35)",
          fontSize: "12px", color: "#fde68a",
        },
        text: "Visibility note: " + bs,
      }));
    }

    const matchQ = (parts) => !q || parts.filter(Boolean).join(" ").toLowerCase().includes(q);

    // 1. Kerberos & Auth Attack Findings
    const findings = (ka.findings || []).filter((f) => (
      (sevFilter === "all" || String(f.severity || "medium").toLowerCase() === sevFilter) &&
      matchQ([f.rule, f.title, f.summary, ...(f.accounts || []), ...(f.hosts || []), ...(f.src_ips || []), ...(f.services || [])])
    ));
    if (findings.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", text: "Kerberos & Auth Findings (" + findings.length + ")" }));
      const ftbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Finding" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Count" }), el("th", { text: "Summary" }), el("th", { text: "Accounts & Source IPs" }),
          el("th", { text: "Services / Targets" }))));
      const ftbody = el("tbody");
      for (const f of findings) {
        const sv = String(f.severity || "medium").toLowerCase();
        const findCell = el("td", { style: { fontWeight: 600 } },
          el("div", { text: f.title || f.rule || "" }),
          el("div", { class: "ev-chips", style: { marginTop: "3px" } },
            el("span", { class: "badge b-src", text: f.rule || "" }),
            f.attack_id ? el("span", { class: "badge b-http", text: f.attack_id }) : null,
            ...(f.priv_rids || []).map((pr) => el("span", { class: "badge b-high", text: pr }))));
        ftbody.appendChild(el("tr", null,
          el("td", null, el("span", { class: "badge b-" + (sv === "high" ? "high" : (sv === "medium" ? "med" : "low")), text: sv.toUpperCase() })),
          findCell,
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(f.t0, f.t1, true) }),
          el("td", { class: "mono", text: fmtNum(f.count || 0) }),
          el("td", { text: f.summary || "" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: ((f.accounts || []).join(", ") || "—") + "\n" + ((f.src_ips || []).join(", ") || "—") }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: ((f.services || []).join(", ") || (f.hosts || []).join(", ") || "—") })));
      }
      ftbl.appendChild(ftbody);
      wrap.appendChild(ftbl);
    }

    // 2. Auth Packages & Logon Types (4624/4625 breakdown)
    const pkgs = ka.auth_packages || [];
    const ltypes = ka.logon_types || [];
    if (pkgs.length || ltypes.length) {
      const grid = el("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "12px", marginTop: "10px" } });
      if (pkgs.length) {
        const pBox = el("div", null, el("h5", { class: "dk-subhead", text: "Authentication Packages (4624 / 4625)" }));
        const ptbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null, el("th", { text: "Package" }), el("th", { text: "OK" }), el("th", { text: "Fail" }), el("th", { text: "Share" }))));
        const ptb = el("tbody");
        for (const r of pkgs) {
          ptb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontWeight: 600 }, text: r.package || "—" }),
            el("td", { class: "mono", text: fmtNum(r.ok || 0) }),
            el("td", { class: "mono", text: fmtNum(r.fail || 0) }),
            el("td", { class: "mono", text: (r.pct !== undefined ? r.pct + "%" : "—") })));
        }
        ptbl.appendChild(ptb);
        pBox.appendChild(ptbl);
        grid.appendChild(pBox);
      }
      if (ltypes.length) {
        const lBox = el("div", null, el("h5", { class: "dk-subhead", text: "Logon Types & Elevation" }));
        const ltbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null,
            el("th", { text: "Type" }), el("th", { text: "OK" }), el("th", { text: "Fail" }),
            el("th", { text: "Kerberos" }), el("th", { text: "NTLM" }), el("th", { text: "Elevated" }))));
        const ltb = el("tbody");
        for (const r of ltypes) {
          ltb.appendChild(el("tr", null,
            el("td", { class: "mono", text: (r.code || "?") + " · " + (r.label || "Other") }),
            el("td", { class: "mono", text: fmtNum(r.ok || 0) }),
            el("td", { class: "mono", text: fmtNum(r.fail || 0) }),
            el("td", { class: "mono", text: fmtNum(r.kerberos || 0) }),
            el("td", { class: "mono", text: fmtNum(r.ntlm || 0) }),
            el("td", { class: "mono", text: fmtNum(r.elevated || 0) })));
        }
        ltbl.appendChild(ltb);
        lBox.appendChild(ltbl);
        grid.appendChild(lBox);
      }
      wrap.appendChild(grid);
    }

    // 3. Encryption Type Breakdown (4768/4769)
    const encs = ka.encryption_breakdown || [];
    if (encs.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Kerberos Ticket Encryption Profile (4768 / 4769)" }));
      const etbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Code" }), el("th", { text: "Algorithm" }), el("th", { text: "Risk" }),
          el("th", { text: "TGT (4768)" }), el("th", { text: "TGS (4769)" }), el("th", { text: "Total" }))));
      const etb = el("tbody");
      for (const r of encs) {
        const rk = String(r.risk || "unknown");
        const bCls = rk === "critical" || rk === "weak" ? "b-high" : (rk === "strong" ? "b-low" : "b-src");
        etb.appendChild(el("tr", null,
          el("td", { class: "mono", text: r.code || "—" }),
          el("td", { class: "mono", text: r.label || "—" }),
          el("td", null, el("span", { class: "badge " + bCls, text: rk.toUpperCase() })),
          el("td", { class: "mono", text: fmtNum(r.tgt || 0) }),
          el("td", { class: "mono", text: fmtNum(r.tgs || 0) }),
          el("td", { class: "mono", text: fmtNum(r.total || 0) })));
      }
      etbl.appendChild(etb);
      wrap.appendChild(etbl);
    }

    // 4. Service Tickets / SPNs Accessed (4769)
    const spns = (ka.spn_targets || []).filter((r) => matchQ([
      r.service, r.account, ...(r.src_ips || []), ...(r.dcs || []), ...(r.transmitted_services || []),
    ]));
    if (spns.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Kerberos Service Tickets / SPNs Accessed (4769 · " + spns.length + ")" }));
      const stbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Service / SPN" }), el("th", { text: "Account" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Count" }), el("th", { text: "Encryption" }), el("th", { text: "Source IPs" }),
          el("th", { text: "DCs / Delegation" }))));
      const stb = el("tbody");
      for (const r of spns) {
        const encCell = el("td", { class: "mono" });
        if (r.rc4_count > 0) encCell.appendChild(el("span", { class: "badge b-high", style: { marginRight: "4px" }, text: "RC4 " + r.rc4_count }));
        if (r.aes_count > 0) encCell.appendChild(el("span", { class: "badge b-low", style: { marginRight: "4px" }, text: "AES " + r.aes_count }));
        if (!r.rc4_count && !r.aes_count) encCell.appendChild(document.createTextNode((r.enc_types || []).join(", ") || "—"));
        const dcInfo = [(r.dcs || []).join(", "), (r.transmitted_services || []).length ? ("Delegated: " + r.transmitted_services.join(", ")) : ""].filter(Boolean).join("\n") || "—";
        stb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: r.service || "—" }),
          el("td", { class: "mono", text: r.account || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) }),
          encCell,
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.src_ips || []).join(", ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: dcInfo })));
      }
      stbl.appendChild(stb);
      wrap.appendChild(stbl);
    }

    // 5. Explicit Credential Targets (4648)
    const exps = (ka.explicit_targets || []).filter((r) => matchQ([
      r.target_server, r.target_info, r.subject_account, r.target_account, r.process, ...(r.hosts || []), ...(r.src_ips || []),
    ]));
    if (exps.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Explicit Credential Destinations (Event 4648 · " + exps.length + ")" }));
      const xtbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Target Server / SPN" }), el("th", { text: "Process" }),
          el("th", { text: "Subject → Target Account" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Hosts & Source IPs" }), el("th", { text: "Count" }))));
      const xtb = el("tbody");
      for (const r of exps) {
        const tgt = r.target_server + (r.target_info && r.target_info !== r.target_server ? ("\n" + r.target_info) : "");
        xtb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: tgt || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.process || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.subject_account || "—") + " → " + (r.target_account || "—") }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [(r.hosts || []).join(", "), (r.src_ips || []).join(", ")].filter(Boolean).join("\n") || "—" }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) })));
      }
      xtbl.appendChild(xtb);
      wrap.appendChild(xtbl);
    }

    // 6. Decoded Kerberos Failures (4771 / 4768 / 4769)
    const fails = (ka.kerb_failures || []).filter((r) => matchQ([
      r.event_id, r.status_code, r.status_name, r.meaning, r.account, ...(r.src_ips || []), ...(r.dcs || []), ...(r.services || []),
    ]));
    if (fails.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Decoded Kerberos Failures (4771 / 4768 / 4769 · " + fails.length + ")" }));
      const ktbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Event" }), el("th", { text: "Status & Meaning" }), el("th", { text: "Account" }),
          el("th", { text: "Window (UTC)" }), el("th", { text: "Source IPs" }),
          el("th", { text: "DCs / Services" }), el("th", { text: "Count" }))));
      const ktb = el("tbody");
      for (const r of fails) {
        ktb.appendChild(el("tr", null,
          el("td", { class: "mono", text: r.event_id || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.status_code || "") + " · " + (r.status_name || "") + "\n" + (r.meaning || "") }),
          el("td", { class: "mono", text: r.account || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.src_ips || []).join(", ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [(r.dcs || []).join(", "), (r.services || []).join(", ")].filter(Boolean).join("\n") || "—" }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) })));
      }
      ktbl.appendChild(ktb);
      wrap.appendChild(ktbl);
    }

    host.appendChild(wrap);
  }

  function inferCredType(c) {
    if (c && c.cred_type) return c.cred_type;
    const v = String((c && c.verdict) || "").toLowerCase();
    const val = String((c && c.value) || "");
    const fl = ((c && c.fields) || []).join(" ").toLowerCase();
    if (v === "private key" || val.startsWith("-----BEGIN")) return "Private Key";
    if (v === "key id" || /^(?:AKIA|ASIA)[0-9A-Z]{16}$/.test(val)) return "API Key ID";
    if (v === "hashed") return "Password Hash";
    if (v === "redacted") return "Redacted";
    if (v === "placeholder") return "Placeholder";
    if (/^(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)/.test(val) || /x-amz-(?:signature|expires|security-token)/i.test(val) ||
        fl.includes("security_token") || fl.includes("session_token")) return "Session Token";
    if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(val)) return "JWT";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) return "UUID / ID";
    if (/api[_-]?key|access[_-]?key|client[_-]?secret/.test(fl)) return "API Key";
    if (v === "token" || fl.includes("authorization") || fl.includes("bearer") || fl.includes("token")) return "Token";
    return "Password";
  }

  function credTypeBadgeClass(t) {
    if (t === "Password" || t === "Private Key") return "b-high";
    if (t === "API Key" || t === "API Key ID") return "b-medium";
    if (t === "Session Token" || t === "JWT" || t === "Token") return "b-src";
    return "b-low";
  }

  function qualityBadgeInfo(code, label) {
    if (code === "strong") return { cls: "b-hard", text: label || "Strong" };
    if (code === "moderate") return { cls: "b-medium", text: label || "Moderate" };
    if (code === "weak") return { cls: "b-low", text: label || "Weak" };
    if (code === "identifier_like") return { cls: "b-base", text: label || "Word+Digits" };
    return null;
  }

  function renderCredsTab(host) {
    const all = S.creds || [];
    const assessByRef = new Map();
    for (const a of (((S.snap && S.snap.assessment) || {}).credentials || [])) {
      if (a && a.ref) assessByRef.set(a.ref, a);
    }
    const getTier = (c) => (c.tier || (assessByRef.get(c.ref) || {}).tier || "");
    const getAssess = (c) => (c.tier ? c : (assessByRef.get(c.ref) || {}));
    const getQuality = (c) => (c.quality || (assessByRef.get(c.ref) || {}).quality || "");
    const isClearRow = (c) => c.verdict === "in clear" || c.verdict === "clear";
    const hasUser = (c) => Boolean(c.account && String(c.account).trim() && String(c.account).toLowerCase() !== "not named");
    const isPasswordRow = (c) => inferCredType(c) === "Password" && isClearRow(c);
    const isWordDigitsRow = (c) => isPasswordRow(c) && getQuality(c) === "identifier_like";
    const isRealPasswordRow = (c) => isPasswordRow(c) && getQuality(c) !== "identifier_like";
    const isTokenRow = (c) => ["Session Token", "JWT", "Token", "API Key", "API Key ID", "UUID / ID"].includes(inferCredType(c));
    const compCnt = all.filter((c) => getTier(c) === "compromise").length;
    const riskCnt = all.filter((c) => getTier(c) === "at_risk").length;
    const leakCnt = all.filter((c) => getTier(c) === "log_leak").length;
    const pwCnt = all.filter(isPasswordRow).length;
    const realPwCnt = all.filter(isRealPasswordRow).length;
    const wdCnt = all.filter(isWordDigitsRow).length;
    const clearCnt = all.filter(isClearRow).length;
    const userCnt = all.filter(hasUser).length;
    const tokCnt = all.filter(isTokenRow).length;
    const otherCnt = all.length - clearCnt;

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Search type, quality, assessment, user, password, ref (K#), host, source…", value: S.credFilter.q,
        oninput: (ev) => { S.credFilter.q = ev.target.value; renderDock(); },
      }));
    const modes = [
      ["all", "All (" + all.length + ")"],
      ...(compCnt ? [["compromise", "Likely Compromise (" + compCnt + ")"]] : []),
      ...(riskCnt ? [["at_risk", "At Risk (" + riskCnt + ")"]] : []),
      ...(leakCnt ? [["log_leak", "Log Leaks (" + leakCnt + ")"]] : []),
      ["passwords", "Passwords (" + pwCnt + ")"],
      ...(wdCnt ? [["real_pw", "Real Passwords (" + realPwCnt + ")"], ["word_digits", "Word+Digits (" + wdCnt + ")"]] : []),
      ["named", "User ↔ Password (" + userCnt + ")"],
      ["clear", "In clear (" + clearCnt + ")"],
      ["tokens", "Tokens & Keys (" + tokCnt + ")"],
      ["other", "Other (" + otherCnt + ")"],
    ];
    for (const [m, label] of modes) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.credFilter.mode === m ? " on" : ""),
        text: label,
        onclick: () => { S.credFilter.mode = m; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (!all.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No credentials found in this investigation." }));
      return;
    }

    const q = S.credFilter.q.trim().toLowerCase();
    const rows = all.filter((c) => {
      const ct = inferCredType(c);
      const tier = getTier(c);
      const a = getAssess(c);
      if (S.credFilter.mode === "compromise" && tier !== "compromise") return false;
      if (S.credFilter.mode === "at_risk" && tier !== "at_risk") return false;
      if (S.credFilter.mode === "log_leak" && tier !== "log_leak") return false;
      if (S.credFilter.mode === "passwords" && !isPasswordRow(c)) return false;
      if (S.credFilter.mode === "real_pw" && !isRealPasswordRow(c)) return false;
      if (S.credFilter.mode === "word_digits" && !isWordDigitsRow(c)) return false;
      if (S.credFilter.mode === "clear" && !isClearRow(c)) return false;
      if (S.credFilter.mode === "named" && !hasUser(c)) return false;
      if (S.credFilter.mode === "tokens" && !isTokenRow(c)) return false;
      if (S.credFilter.mode === "other" && isClearRow(c)) return false;
      if (q) {
        const hay = [c.ref, ct, c.quality, c.quality_label, c.quality_detail, a.quality, a.quality_label,
          tier, a.tier_label, a.exposure_vector, (a.risk_reasons || []).join(" "),
          c.account, c.value, c.verdict, c.why, (c.hosts || []).join(" "),
          (c.sources || []).join(" "), (c.channels || []).join(" "), (c.steps || []).join(" ")].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!rows.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No credential rows match the active filter." }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Ref" }),
        el("th", { text: "Type" }),
        el("th", { text: "Assessment" }),
        el("th", { text: "User / Account" }),
        el("th", { text: "Password / Secret" }),
        el("th", { text: "Verdict" }),
        el("th", { text: "Window (UTC)" }),
        el("th", { text: "Where Seen" }),
        el("th", { text: "Action" }))));
    const tbody = el("tbody");

    for (const c of rows) {
      const cType = inferCredType(c);
      const isClear = isClearRow(c);
      const named = hasUser(c);
      const accLow = named ? String(c.account).toLowerCase() : "";
      const accNode = named ? S.nodes.find((n) => n.label.toLowerCase() === accLow) : null;
      const keyNid = c.value ? ("key:" + String(c.value).toLowerCase()) : "";
      const isMapped = Boolean(keyNid && S.nodeMap.has(keyNid));
      const hardEdge = isMapped
        ? S.edges.find((e) => e.hard && (e.to === keyNid || e.from === keyNid))
        : null;
      const canExpand = !OFFLINE && isClear && c.value && !isMapped;

      const userCell = el("td");
      if (named) {
        if (accNode) {
          userCell.appendChild(el("button", {
            class: "ins-node-chip", title: "Jump to account " + c.account + " on graph",
            onclick: (ev) => { ev.stopPropagation(); selectNode(accNode.id, false); panToNode(accNode.id); },
          }, el("span", { class: "pal-dot", style: { background: accNode.color } }), c.account));
        } else {
          userCell.appendChild(el("span", { class: "mono", style: { fontWeight: 600, color: "#f9a8d4" }, text: c.account }));
        }
      } else {
        userCell.appendChild(el("span", { class: "ins-k", text: "not named" }));
      }

      const valCell = el("td");
      if (c.value) {
        const valRow = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } },
          el("span", { class: "code-snip", style: { padding: "2px 6px", maxHeight: "none" }, text: c.value }),
          el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: "Copy",
            onclick: (ev) => { ev.stopPropagation(); copyText(c.value); },
          }));
        valCell.appendChild(valRow);
      } else {
        valCell.appendChild(el("span", { class: "ins-k", text: "—" }));
      }

      const whereCell = el("td");
      const metaBits = [];
      if ((c.hosts || []).length) metaBits.push((c.hosts || []).join(", "));
      if ((c.channels || []).length) metaBits.push((c.channels || []).join(" · "));
      if ((c.sources || []).length) metaBits.push((c.sources || []).join(", "));
      whereCell.appendChild(el("div", { class: "mono", style: { fontSize: "11px" }, text: metaBits.join(" · ") || "—" }));
      const chipBar = el("div", { class: "ev-chips" });
      for (const eid of (c.steps || []).slice(0, 6)) {
        chipBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
          title: "Highlight " + eid + " on the graph",
          onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
        }));
      }
      const samples = Array.isArray(c.samples) ? c.samples : [];
      let logBox = null;
      if (samples.length) {
        logBox = el("div", { hidden: true, style: { marginTop: "6px", display: "flex", flexDirection: "column", gap: "4px" } });
        logBox.style.display = "none";
        for (const smp of samples) {
          const [st, sh, ssrc, sraw] = smp;
          const hdr = [utc(st, true), sh, ssrc].filter(Boolean).join(" · ");
          logBox.appendChild(el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
            el("div", { class: "ins-k", style: { marginBottom: "2px" }, text: hdr }),
            el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: sraw })));
        }
        const logBtn = el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + samples.length + ") ▸",
          title: "Inspect sample log lines where this value appeared",
          onclick: (ev) => {
            ev.stopPropagation();
            const open = logBox.hidden;
            logBox.hidden = !open;
            logBox.style.display = open ? "flex" : "none";
            logBtn.textContent = open ? ("Hide logs ▾") : ("Logs (" + samples.length + ") ▸");
          },
        });
        chipBar.appendChild(logBtn);
      }
      if (chipBar.childNodes.length) whereCell.appendChild(chipBar);
      if (logBox) whereCell.appendChild(logBox);

      const actCell = el("td");
      if (isMapped) {
        const actWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "5px" } },
          el("button", {
            class: "badge b-hard", style: { cursor: "pointer" }, text: "🔑 Mapped",
            title: "Jump to mapped password entity on the graph",
            onclick: (ev) => {
              ev.stopPropagation();
              if (hardEdge) { selectEdge(hardEdge.id, false); panToEdge(hardEdge.id); }
              else { selectNode(keyNid, false); panToNode(keyNid); }
            },
          }));
        if (!OFFLINE) {
          actWrap.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0, color: "#fca5a5" }, text: "✕",
            title: "Remove (or blacklist) this mapped value from the investigation",
            onclick: (ev) => { ev.stopPropagation(); removeEntityFromInvestigation(c.value); },
          }));
        }
        actCell.appendChild(actWrap);
      } else if (canExpand) {
        actCell.appendChild(el("button", {
          class: "dk-btn", text: "⚡ Expand",
          title: "Search & map this leaked password across Splunk",
          onclick: (ev) => { ev.stopPropagation(); expandEntityInSplunk(c.value); },
        }));
      } else {
        actCell.appendChild(el("span", { class: "ins-k", text: c.why || "—" }));
      }

      const aInfo = getAssess(c);
      const aTier = getTier(c) || (isClear ? "at_risk" : "non_secret");
      const bi = tierBadgeInfo(aTier);
      const reasonTxt = (aInfo.risk_reasons && aInfo.risk_reasons[0]) || (aInfo.mitigating && aInfo.mitigating[0]) || "";
      const cLk = aInfo.chain_likelihood || "";
      const cLbl = aInfo.chain_label || "";
      const cTrail = formatChainTrail(aInfo.chain_hops || []);
      const ci = cLk && cLk !== "none" ? chainBadgeInfo(cLk, cLbl) : null;
      const assessCell = el("td", { title: (aInfo.who_could_see ? ("Who could see: " + aInfo.who_could_see) : "") },
        el("div", { style: { display: "flex", flexWrap: "wrap", gap: "4px", alignItems: "center" } },
          el("span", { class: "badge " + bi.cls, text: bi.text }),
          ci ? el("span", { class: "badge " + ci.cls, text: ci.text }) : null),
        cTrail ? el("div", { class: "chain-trail", text: cTrail }) : null,
        aInfo.exposure_vector ? el("div", { class: "assess-reason", text: aInfo.exposure_vector }) : null,
        reasonTxt ? el("div", { class: "assess-reason", style: { color: aTier === "compromise" ? "#fca5a5" : undefined }, text: reasonTxt }) : null);

      const qCode = c.quality || aInfo.quality || "";
      const qLabel = c.quality_label || aInfo.quality_label || "";
      const qDetail = c.quality_detail || aInfo.quality_detail || "";
      const qi = qualityBadgeInfo(qCode, qLabel);
      const typeCell = el("td", null,
        el("div", { style: { display: "flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" } },
          el("span", { class: "badge " + credTypeBadgeClass(cType), text: cType }),
          qi ? el("span", { class: "badge " + qi.cls, text: qi.text, title: qDetail }) : null));

      const cSampleTimes = samples.map((s) => s && s[0]).filter((v) => v != null);
      const cT0 = c.t0 != null ? c.t0 : (cSampleTimes.length ? Math.min(...cSampleTimes) : null);
      const cT1 = c.t1 != null ? c.t1 : (cSampleTimes.length ? Math.max(...cSampleTimes) : null);
      tbody.appendChild(el("tr", {
        onclick: () => {
          if (hardEdge) { selectEdge(hardEdge.id, false); panToEdge(hardEdge.id); }
          else if (isMapped) { selectNode(keyNid, false); panToNode(keyNid); }
          else if (accNode) { selectNode(accNode.id, false); panToNode(accNode.id); }
          else if ((c.steps || [])[0]) selectEpisode(c.steps[0]);
        },
      },
        el("td", { class: "mono", text: c.ref }),
        typeCell,
        assessCell,
        userCell,
        valCell,
        el("td", null, el("span", { class: "badge " + (isClear ? "b-high" : "b-low"), text: c.verdict })),
        el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(cT0, cT1, false) }),
        whereCell,
        actCell));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

  function openAccountDrilldown(acctName) {
    S.entSubTab = "logons";
    const profs = (S.snap && S.snap.logons && Array.isArray(S.snap.logons.accounts)) ? S.snap.logons.accounts : [];
    const target = acctName || ((profs[0] || {}).account || "");
    if (target) S.expandedAccounts.add(String(target).toLowerCase());
    switchTab("entities");
  }

  function renderAccountDrilldown(p) {
    const box = el("div", { class: "acct-drill" });

    // KPI summary strip
    const hs = p.hourly_summary || {};
    const kpiBar = el("div", { class: "acct-kpis" },
      el("span", { class: "ev-chip" }, el("b", { text: "OK: " }), fmtNum(p.ok)),
      el("span", { class: "ev-chip" }, el("b", { text: "Failed: " }), fmtNum(p.bad)),
      p.locked ? el("span", { class: "badge " + (p.after_lock ? "b-high" : "b-med"), text: p.locked + " locked" + (p.after_lock ? " · OK after" : "") }) : null,
      el("span", { class: "ev-chip" }, el("b", { text: "Targets: " }), String((p.targets || []).length)),
      hs.active_hours ? el("span", { class: "ev-chip" }, el("b", { text: "Rate: " }), "avg " + fmtNum(hs.avg_per_hour) + "/hr · peak " + fmtNum(hs.peak_total) + "/hr @ " + utc(hs.peak_hour)) : null,
      p.first_t ? el("span", { class: "ev-chip" }, el("b", { text: "Span: " }), utc(p.first_t) + " → " + utc(p.last_t)) : null);
    for (const r of (p.compromise_reasons || [])) {
      kpiBar.appendChild(el("span", { class: "badge b-high", text: r }));
    }
    box.appendChild(kpiBar);

    // 1. What this account checked / accessed across ALL logs (actions, sources, co-occurring entities)
    const actions = p.actions || [];
    const actSrcs = p.activity_sources || [];
    const coEnts = p.co_entities || [];
    if (actions.length || actSrcs.length || coEnts.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "What " + p.account + " Checked / Accessed Across Logs" }));
      if (actions.length) {
        const atbl = el("table", { class: "dk-table acct-subtbl" },
          el("thead", null, el("tr", null,
            el("th", { text: "Log Source" }), el("th", { text: "Action / Event" }),
            el("th", { text: "Objects / Targets" }), el("th", { text: "Count" }), el("th", { text: "Sample" }))));
        const atb = el("tbody");
        for (const a of actions) {
          const objCell = el("td");
          if (a.summary) objCell.appendChild(el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: a.summary }));
          if ((a.objects || []).length) {
            const cBar = el("div", { class: "ev-chips" });
            for (const o of a.objects) cBar.appendChild(el("span", { class: "ev-chip", text: o }));
            objCell.appendChild(cBar);
          }
          if (!a.summary && !(a.objects || []).length) objCell.appendChild(el("span", { class: "ins-k", text: a.sig || "—" }));
          const smpCell = el("td");
          if (a.sample_raw) {
            const rBox = el("div", { class: "code-snip", hidden: true, style: { maxHeight: "none", marginTop: "4px", whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: a.sample_raw });
            const rBtn = el("button", {
              class: "ev-raw-btn", style: { marginTop: 0 }, text: "Raw ▸",
              onclick: (ev) => { ev.stopPropagation(); rBox.hidden = !rBox.hidden; rBtn.textContent = rBox.hidden ? "Raw ▸" : "Hide ▾"; },
            });
            smpCell.appendChild(rBtn);
            objCell.appendChild(rBox);
          } else {
            smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
          }
          atb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: a.source }),
            el("td", null,
              el("span", { class: "badge b-src", text: a.action || a.fam || "event" }),
              a.role ? el("div", { class: "ins-k", text: "role: " + a.role }) : null),
            objCell,
            el("td", { class: "mono", text: fmtNum(a.count) }),
            smpCell));
        }
        atbl.appendChild(atb);
        box.appendChild(atbl);
      }
      if (actSrcs.length) {
        const stbl = el("table", { class: "dk-table acct-subtbl" },
          el("thead", null, el("tr", null,
            el("th", { text: "Log Source Mentioning Account" }), el("th", { text: "Events" }),
            el("th", { text: "Span (UTC)" }), el("th", { text: "Sample Logs" }))));
        const stb = el("tbody");
        for (const s of actSrcs) {
          const smpCell = el("td");
          const smps = s.samples || [];
          if (smps.length) {
            const sBox = el("div", { hidden: true, style: { marginTop: "5px", display: "flex", flexDirection: "column", gap: "4px" } });
            sBox.style.display = "none";
            for (const [st_t, sum, raw] of smps) {
              sBox.appendChild(el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
                el("div", { class: "ins-k", text: utc(st_t, true) + (sum ? (" · " + sum) : "") }),
                el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: raw })));
            }
            const sBtn = el("button", {
              class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + smps.length + ") ▸",
              onclick: (ev) => {
                ev.stopPropagation();
                const open = sBox.hidden;
                sBox.hidden = !open;
                sBox.style.display = open ? "flex" : "none";
                sBtn.textContent = open ? "Hide ▾" : ("Logs (" + smps.length + ") ▸");
              },
            });
            smpCell.appendChild(sBtn);
            smpCell.appendChild(sBox);
          } else {
            smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
          }
          stb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: s.source }),
            el("td", { class: "mono", text: fmtNum(s.events) }),
            el("td", { class: "mono", style: { fontSize: "11px" }, text: s.t0 ? (utc(s.t0) + " → " + utc(s.t1)) : "—" }),
            smpCell));
        }
        stbl.appendChild(stb);
        box.appendChild(stbl);
      }
      if (coEnts.length) {
        const coBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } },
          el("span", { class: "ins-k", style: { alignSelf: "center", marginRight: "4px" }, text: "Co-occurring entities:" }));
        for (const ce of coEnts) {
          const low = String(ce.value || "").toLowerCase();
          const matchN = S.nodes.find((n) => n.label.toLowerCase() === low);
          coBar.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 },
            text: ce.typ + ": " + trunc(ce.value, 44) + " (" + fmtNum(ce.count) + ")",
            title: matchN ? "Jump to " + ce.value + " on graph" : ce.value,
            onclick: (ev) => { ev.stopPropagation(); if (matchN) { selectNode(matchN.id, false); panToNode(matchN.id); } else copyText(ce.value); },
          }));
        }
        box.appendChild(coBar);
      }
    }

    // 2. Targets & Services logged into (with expandable grouped logon patterns + raw samples)
    const tgts = p.targets || [];
    if (tgts.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "Targets & Services Logged Into (" + tgts.length + ")" }));
      const ttbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Target / Host" }), el("th", { text: "OK" }), el("th", { text: "Fail" }),
          el("th", { text: "Lock" }), el("th", { text: "Sources" }), el("th", { text: "Program / OS User" }),
          el("th", { text: "Auth / Via / Codes" }), el("th", { text: "Samples" }))));
      const ttb = el("tbody");
      for (const t of tgts) {
        const detailBits = [t.auth, t.via, t.privileges ? ("priv: " + t.privileges) : "", t.codes ? ("fail: " + t.codes) : ""].filter(Boolean);
        const progBits = [t.programs, t.os_users ? ("OS: " + t.os_users) : ""].filter(Boolean);
        const grps = t.groups || [];
        const smpCell = el("td");
        let grpRow = null;
        if (grps.length) {
          const gBox = el("div", { class: "acct-grp-list" });
          for (const g of grps) {
            const gHdr = [
              (g.result || "logon").toUpperCase() + (g.code ? (" [" + g.code + (g.meaning ? " " + g.meaning : "") + "]") : ""),
              fmtNum(g.count) + "x",
              g.src_ip || g.src_host ? ("from " + [g.src_ip, g.src_host].filter(Boolean).join(" / ")) : "",
              g.program ? ("prog=" + g.program) : "",
              g.os_user ? ("os=" + g.os_user) : "",
              g.auth ? ("auth=" + g.auth) : "",
              g.via ? ("via=" + g.via) : "",
              g.privilege ? ("priv=" + g.privilege) : "",
              g.sourcetype || "",
              g.first ? (utc(g.first) + (g.last && g.last !== g.first ? (" → " + utc(g.last)) : "")) : "",
            ].filter(Boolean).join(" · ");
            const gEl = el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
              el("div", { class: "ins-k", style: { color: g.result === "success" ? "#86efac" : "#fca5a5", marginBottom: "2px" }, text: gHdr }),
              g.raw ? el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: g.raw }) : null);
            gBox.appendChild(gEl);
          }
          grpRow = el("tr", { hidden: true }, el("td", { colspan: "8", style: { padding: "6px 10px", background: "rgba(15,23,42,.55)" } }, gBox));
          const gBtn = el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + grps.length + ") ▸",
            onclick: (ev) => {
              ev.stopPropagation();
              grpRow.hidden = !grpRow.hidden;
              gBtn.textContent = grpRow.hidden ? ("Logs (" + grps.length + ") ▸") : "Hide ▾";
            },
          });
          smpCell.appendChild(gBtn);
        } else {
          smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
        }
        ttb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: t.label }),
          el("td", { class: "mono", text: fmtNum(t.ok) }),
          el("td", { class: "mono" }, t.bad ? el("span", { class: "badge b-high", text: fmtNum(t.bad) }) : "0"),
          el("td", { class: "mono" }, t.locked ? el("span", { class: "badge " + (t.after_lock ? "b-high" : "b-med"), text: String(t.locked) + (t.after_lock ? " · OK after" : "") }) : "0"),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: t.sources || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: progBits.join(" · ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: detailBits.join(" · ") || "—" }),
          smpCell));
        if (grpRow) ttb.appendChild(grpRow);
      }
      ttbl.appendChild(ttb);
      box.appendChild(ttbl);
    }

    // 3. Correlated listener connections & Peak activity hours
    const conns = p.connections || [];
    if (conns.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "Listener / Service Connections (" + conns.length + ")" }));
      const ctbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Service" }), el("th", { text: "Listener" }), el("th", { text: "Program" }),
          el("th", { text: "Source" }), el("th", { text: "Count" }), el("th", { text: "Results" }))));
      const ctb = el("tbody");
      for (const c of conns) {
        ctb.appendChild(el("tr", null,
          el("td", { class: "mono", text: c.service || "—" }),
          el("td", { class: "mono", text: c.listener || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: c.program || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [c.src_ip, c.src_host].filter(Boolean).join(" / ") || "—" }),
          el("td", { class: "mono", text: fmtNum(c.count) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: c.results || "—" })));
      }
      ctbl.appendChild(ctb);
      box.appendChild(ctbl);
    }
    if (hs.top_hours && hs.top_hours.length) {
      const hBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } },
        el("span", { class: "ins-k", style: { alignSelf: "center", marginRight: "4px" }, text: "Busiest hours (UTC):" }));
      for (const [h, ok, bad, lk] of hs.top_hours) {
        hBar.appendChild(el("span", { class: "ev-chip" },
          el("b", { text: utc(h) + ": " }),
          fmtNum(ok) + " OK" + (bad ? (", " + fmtNum(bad) + " fail") : "") + (lk ? (", " + lk + " lock") : "")));
      }
      box.appendChild(hBar);
    }
    return box;
  }

  function renderEntitiesTab(host) {
    const snap = S.snap;
    if (S.entSubTab === "creds") S.entSubTab = "indicators";
    const tb = el("div", { class: "dk-toolbar" });
    const acctProfs = (snap.logons && Array.isArray(snap.logons.accounts)) ? snap.logons.accounts : [];
    const logonCount = acctProfs.length || ((snap.logons || {}).rows || []).length;
    const subs = [
      ["indicators", "Signal Indicators (" + (snap.indicators || []).length + ")"],
      ["logons", "Accounts & Logons (" + logonCount + ")"],
    ];
    for (const [k, label] of subs) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.entSubTab === k ? " on" : ""),
        text: label,
        onclick: () => { S.entSubTab = k; renderDock(); },
      }));
    }
    if (S.entSubTab === "logons") {
      tb.appendChild(el("input", {
        type: "search", placeholder: "Filter accounts, targets, hosts, sources, actions…", value: S.logonFilter,
        style: { marginLeft: "auto", maxWidth: "280px" },
        oninput: (ev) => { S.logonFilter = ev.target.value; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (S.entSubTab === "logons") {
      const lg = snap.logons || {};
      if (lg.summary) host.appendChild(el("div", { class: "dk-ans-txt", style: { marginBottom: "8px" }, text: lg.summary }));
      if (acctProfs.length) {
        const q = S.logonFilter.trim().toLowerCase();
        const profs = acctProfs.filter((p) => {
          if (!q) return true;
          const hay = [
            p.account, (p.compromise_reasons || []).join(" "),
            (p.targets || []).map((t) => t.label + " " + t.sources + " " + t.codes).join(" "),
            (p.top_sources || []).map(([s]) => s).join(" "),
            (p.top_programs || []).map(([s]) => s).join(" "),
            (p.actions || []).map((a) => a.source + " " + a.action + " " + (a.objects || []).join(" ")).join(" "),
            (p.activity_sources || []).map((s) => s.source).join(" "),
          ].join(" ").toLowerCase();
          return hay.includes(q);
        });
        if (!profs.length) {
          host.appendChild(el("div", { class: "dk-empty", text: "No accounts match the filter." }));
          return;
        }
        // Auto-expand the primary compromised/top account when there are few accounts and nothing toggled yet
        if (!S.expandedAccounts.size && profs.length <= 3 && profs[0]) {
          S.expandedAccounts.add(String(profs[0].account).toLowerCase());
        }
        const tbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null,
            el("th", { text: "Account" }), el("th", { text: "Targets Accessed" }),
            el("th", { text: "OK" }), el("th", { text: "Fail" }), el("th", { text: "Lock" }),
            el("th", { text: "Top Sources" }), el("th", { text: "Programs / Auth" }),
            el("th", { text: "Cross-Log Activity" }))));
        const tbody = el("tbody");
        for (const p of profs) {
          const low = String(p.account || "").toLowerCase();
          const isOpen = S.expandedAccounts.has(low);
          const tList = (p.targets || []).slice(0, 3).map((t) => t.label).join(", ") +
            ((p.targets || []).length > 3 ? (" (+" + ((p.targets || []).length - 3) + " more)") : "");
          const srcList = (p.top_sources || []).slice(0, 2).map(([s, n]) => s + " (" + fmtNum(n) + ")").join(", ") || "—";
          const paList = [...(p.top_programs || []).slice(0, 2).map(([s]) => s),
                          ...(p.top_auth || []).slice(0, 1).map(([s]) => s),
                          ...(p.top_via || []).slice(0, 1).map(([s]) => s)].filter(Boolean).join(" · ") || "—";
          const actList = (p.actions || []).slice(0, 2).map((a) => (a.action || a.fam || a.sig) + " (" + fmtNum(a.count) + ")").join(", ")
            || (p.activity_sources || []).slice(0, 2).map((s) => s.source + " (" + fmtNum(s.events) + ")").join(", ")
            || "Click to inspect logons";
          const accCell = el("td", { class: "mono", style: { fontWeight: 600, cursor: "pointer" } },
            el("span", { style: { marginRight: "5px", color: "#67e8f9" }, text: isOpen ? "▾" : "▸" }),
            el("span", { text: p.account }),
            p.is_compromised ? el("span", { class: "badge b-high", style: { marginLeft: "6px" }, text: "⚠" }) : null);
          const paCell = el("td", { class: "mono", style: { fontSize: "11px" } }, el("span", { text: paList }));
          const hasKerbData = Boolean(((S.snap.kerberos_analysis || {}).stats || {}).total_auth_events);
          if (hasKerbData && (paList.toLowerCase().includes("kerberos") || (p.top_auth || []).some(([s]) => String(s || "").toLowerCase().includes("kerberos")))) {
            paCell.appendChild(el("button", {
              class: "dk-pill",
              style: { marginLeft: "6px", padding: "1px 6px", fontSize: "10px" },
              text: "Kerberos analysis →",
              onclick: (ev) => {
                ev.stopPropagation();
                S.kerbFilter.q = String(p.account || "");
                S.kerbFilter.sev = "all";
                switchTab("kerberos");
              },
            }));
          }
          tbody.appendChild(el("tr", {
            style: { cursor: "pointer" },
            onclick: () => {
              if (S.expandedAccounts.has(low)) S.expandedAccounts.delete(low);
              else S.expandedAccounts.add(low);
              renderDock();
            },
          },
            accCell,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: tList || "—" }),
            el("td", { class: "mono", text: fmtNum(p.ok) }),
            el("td", { class: "mono" }, p.bad ? el("span", { class: "badge b-high", text: fmtNum(p.bad) }) : "0"),
            el("td", { class: "mono" }, p.locked ? el("span", { class: "badge " + (p.after_lock ? "b-high" : "b-med"), text: String(p.locked) + (p.after_lock ? " · OK after" : "") }) : "0"),
            el("td", { class: "mono", style: { fontSize: "11px" }, text: srcList }),
            paCell,
            el("td", { class: "mono", style: { fontSize: "11px", color: "#93c5fd" }, text: actList })));
          if (isOpen) {
            tbody.appendChild(el("tr", { class: "acct-drill-row" },
              el("td", { colspan: "8", style: { padding: "0" } }, renderAccountDrilldown(p))));
          }
        }
        tbl.appendChild(tbody);
        host.appendChild(tbl);
        return;
      }

      // Fallback for pre-Release 18.16 snapshots without snap.logons.accounts
      const rows = [...(lg.rows || [])].sort((a, b) =>
        (b.after_lock ? 1 : 0) - (a.after_lock ? 1 : 0) ||
        (Number(b.locked || 0) - Number(a.locked || 0)) ||
        (Number(b.bad || 0) - Number(a.bad || 0)) ||
        (Number(b.ok || 0) - Number(a.ok || 0)));
      if (!rows.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No logon summary rows recorded." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Account" }), el("th", { text: "Host" }), el("th", { text: "OK" }),
          el("th", { text: "Fail" }), el("th", { text: "Lock" }), el("th", { text: "Via" }),
          el("th", { text: "Failure Codes" }), el("th", { text: "Sources" }))));
      const tbody = el("tbody");
      for (const r of rows) {
        const matchEdge = S.edges.find((e) => e.cat === "logon" &&
          (S.nodeMap.get(e.from) || {}).label && S.nodeMap.get(e.from).label.toLowerCase() === String(r.account || "").toLowerCase() &&
          (S.nodeMap.get(e.to) || {}).label && S.nodeMap.get(e.to).label.toLowerCase() === String(r.host || "").toLowerCase());
        const lockCell = el("td", { class: "mono" });
        if (Number(r.locked || 0) > 0) {
          lockCell.appendChild(el("span", {
            class: "badge " + (r.after_lock ? "b-high" : "b-med"),
            text: String(r.locked) + (r.after_lock ? " · OK after" : ""),
          }));
        } else {
          lockCell.textContent = "0";
        }
        const failCell = el("td", { class: "mono" });
        if (Number(r.bad || 0) > 0) {
          failCell.appendChild(el("span", { class: "badge b-high", text: fmtNum(r.bad) }));
        } else {
          failCell.textContent = "0";
        }
        tbody.appendChild(el("tr", {
          onclick: () => { if (matchEdge) { selectEdge(matchEdge.id, false); panToEdge(matchEdge.id); } },
        },
          el("td", { class: "mono", style: { fontWeight: r.locked ? 600 : 400 }, text: r.account }),
          el("td", { class: "mono", text: r.host }),
          el("td", { class: "mono", text: fmtNum(r.ok) }),
          failCell,
          lockCell,
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.via || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.codes || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.sources || "—" })));
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    } else {
      const inds = snap.indicators || [];
      if (!inds.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No signal indicators extracted." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Type" }), el("th", { text: "Values" }),
          el("th", { text: "Episodes" }), el("th", { text: "First seen" }), el("th", { text: "Action" }))));
      const tbody = el("tbody");
      for (const r of inds) {
        const firstVal = (r.values || [])[0] || "";
        tbody.appendChild(el("tr", {
          onclick: () => {
            const low = firstVal.toLowerCase();
            const matchN = S.nodes.find((n) => n.label.toLowerCase() === low);
            if (matchN) { selectNode(matchN.id, false); panToNode(matchN.id); }
            else if ((r.episodes || [])[0]) selectEpisode(r.episodes[0]);
          },
        },
          el("td", null, el("span", { class: "badge b-src", text: r.typ })),
          el("td", { class: "mono", text: (r.values || []).join(", ") }),
          el("td", { class: "mono", text: (r.episodes || []).join(", ") }),
          el("td", { class: "mono", text: utc(r.first) }),
          el("td", null, !OFFLINE && firstVal ? el("button", {
            class: "dk-btn", text: "⚡ Expand",
            onclick: (ev) => { ev.stopPropagation(); expandEntityInSplunk(firstVal); },
          }) : null)));
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    }
  }

  // ── Multi-Lane NLE Video-Editor Timeline (SVG inside Timeline Tab) ─────────
  function initTimelineRange(preserveView) {
    const snap = S.snap;
    if (!snap) return;
    const prevT0 = S.tl.t0, prevT1 = S.tl.t1;
    const hadCustomZoom = preserveView && (S.tl.z0 > prevT0 || S.tl.z1 < prevT1);
    let a = (snap.period || [])[0], b = (snap.period || [])[1];
    for (const pts of Object.values(snap.series || {})) {
      for (const [t] of pts || []) {
        if (a === null || a === undefined || t < a) a = t;
        if (b === null || b === undefined || t > b) b = t;
      }
    }
    for (const e of snap.episodes || []) {
      if (e.t !== null && e.t !== undefined) {
        if (a === null || a === undefined || e.t < a) a = e.t;
        const e1 = e.t1 || e.t;
        if (b === null || b === undefined || e1 > b) b = e1;
      }
    }
    if (a === null || a === undefined) { a = 0; b = 3600; }
    if (b <= a) b = a + 3600;
    S.tl.t0 = a;
    S.tl.t1 = b;
    if (!hadCustomZoom) {
      S.tl.z0 = a;
      S.tl.z1 = b;
    } else {
      S.tl.z0 = Math.max(a, Math.min(b - 1, S.tl.z0));
      S.tl.z1 = Math.max(S.tl.z0 + 1, Math.min(b, S.tl.z1));
    }
  }

  function renderTimeline() {
    const svg = $("#tl-svg");
    const wrap = $("#tl-wrap");
    if (!svg || !wrap || !S.snap || S.activeTab !== "timeline") return;
    clearEl(svg);

    const W = Math.max(480, wrap.clientWidth || 720);
    const LBL_W = 240, PAD_R = 16, AXIS_H = 22, LANE_H = 30;
    const epsBySrc = new Map();
    const sevRank = { high: 0, medium: 1, low: 2 };
    for (const e of S.snap.episodes || []) {
      if (!S.showBase && (e.state === "base" || e.marked)) continue;
      if (!epsBySrc.has(e.source)) epsBySrc.set(e.source, []);
      epsBySrc.get(e.source).push(e);
    }
    const sources = Object.keys(S.snap.series || {});
    for (const e of S.snap.episodes || []) {
      if (e.source && !sources.includes(e.source)) sources.push(e.source);
    }
    // Sort tracks by signal priority: High-severity episodes first, then Medium, then episode count, then volume
    sources.sort((a, b) => {
      const ea = epsBySrc.get(a) || [], eb = epsBySrc.get(b) || [];
      const sa = ea.length ? Math.min(...ea.map((x) => sevRank[x.sev] ?? 2)) : 3;
      const sb = eb.length ? Math.min(...eb.map((x) => sevRank[x.sev] ?? 2)) : 3;
      if (sa !== sb) return sa - sb;
      if (eb.length !== ea.length) return eb.length - ea.length;
      const va = ((S.snap.series || {})[a] || []).reduce((acc, p) => acc + p[1], 0);
      const vb = ((S.snap.series || {})[b] || []).reduce((acc, p) => acc + p[1], 0);
      return vb - va || a.localeCompare(b);
    });
    const H = AXIS_H + Math.max(1, sources.length) * LANE_H + 10;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("height", String(H));

    const z0 = S.tl.z0, z1 = Math.max(z0 + 1, S.tl.z1);
    const xOf = (t) => LBL_W + ((t - z0) / (z1 - z0)) * (W - LBL_W - PAD_R);
    const tOf = (x) => z0 + Math.max(0, Math.min(1, (x - LBL_W) / Math.max(1, W - LBL_W - PAD_R))) * (z1 - z0);

    // Axis ticks
    svg.appendChild(svgEl("rect", { x: 0, y: 0, width: W, height: AXIS_H, fill: "#111524" }));
    const ticks = 6;
    for (let i = 0; i <= ticks; i++) {
      const t = z0 + (i / ticks) * (z1 - z0);
      const x = xOf(t);
      svg.appendChild(svgEl("line", { x1: x, y1: AXIS_H, x2: x, y2: H, stroke: "#1c243b", "stroke-width": 1 }));
      svg.appendChild(svgEl("text", { x: x + 3, y: 14, fill: "#8b97b4", "font-size": 10, "font-family": "ui-monospace, monospace" }, utc(t).slice(5)));
    }

    const tip = $("#tl-tip");
    const showTip = (ev, txt) => {
      if (!tip) return;
      tip.textContent = txt;
      tip.hidden = false;
      const r = wrap.getBoundingClientRect();
      tip.style.left = Math.min(r.width - 300, Math.max(8, ev.clientX - r.left + 12)) + "px";
      tip.style.top = Math.max(4, ev.clientY - r.top - 26) + "px";
    };
    const hideTip = () => { if (tip) tip.hidden = true; };

    sources.forEach((src, i) => {
      const y = AXIS_H + i * LANE_H;
      const srcNid = "src:" + src;
      const srcSel = S.selected.has(srcNid);
      const trackEps = epsBySrc.get(src) || [];
      const topSev = trackEps.length ? Math.min(...trackEps.map((x) => sevRank[x.sev] ?? 2)) : 3;
      svg.appendChild(svgEl("rect", {
        x: 0, y, width: W, height: LANE_H,
        fill: srcSel ? "rgba(34,211,238,0.09)" : (i % 2 ? "#0f1422" : "#0b0e17"),
      }));
      svg.appendChild(svgEl("line", { x1: 0, y1: y + LANE_H, x2: W, y2: y + LANE_H, stroke: "#1a2136" }));
      svg.appendChild(svgEl("circle", {
        cx: 10, cy: y + LANE_H / 2, r: 3.2,
        fill: topSev === 0 ? TYPE_COLOR.high : (topSev === 1 ? TYPE_COLOR.medium : TYPE_COLOR.source),
      }));

      const lbl = svgEl("text", {
        x: 19, y: y + LANE_H / 2 + 3.5, fill: srcSel ? "#22d3ee" : "#cbd5e1",
        "font-size": 10.5, "font-family": "ui-monospace, monospace", style: "cursor:pointer",
      }, truncMid(src, 31));
      lbl.addEventListener("mouseenter", (ev) => showTip(ev, src + " (" + trackEps.length + " signal episodes)"));
      lbl.addEventListener("mouseleave", hideTip);
      lbl.addEventListener("click", () => { if (S.nodeMap.has(srcNid)) { selectNode(srcNid, false); panToNode(srcNid); } });
      svg.appendChild(lbl);

      // Log-scaled sparkline bars (makes both 1-event hits and 10k spikes legible)
      const pts = (S.snap.series || {})[src] || [];
      const maxLog = Math.max(0.5, Math.log10(1 + Math.max(1, ...pts.map((p) => p[1]))));
      for (const [t, n] of pts) {
        if (t < z0 || t > z1 || !n) continue;
        const x = xOf(t);
        const bh = Math.max(3, (Math.log10(1 + n) / maxLog) * (LANE_H - 7));
        const bar = svgEl("rect", {
          x: x - 1.5, y: y + LANE_H - 3 - bh, width: 3.2, height: bh, rx: 1,
          fill: "#38bdf8", opacity: 0.55,
        });
        bar.addEventListener("mouseenter", (ev) => showTip(ev, src + " · " + fmtNum(n) + " events @ " + utc(t)));
        bar.addEventListener("mouseleave", hideTip);
        svg.appendChild(bar);
      }

      // Episode blocks on this track (draw longer spans behind shorter acute detections)
      const sortedEps = [...trackEps].sort((a, b) => ((b.t1 || b.t) - b.t) - ((a.t1 || a.t) - a.t));
      for (const ep of sortedEps) {
        if (ep.t === null || ep.t === undefined) continue;
        const e0 = ep.t, e1 = ep.t1 || ep.t;
        if (e1 < z0 || e0 > z1) continue;
        const x0 = Math.max(LBL_W, xOf(e0));
        const x1 = Math.min(W - PAD_R, Math.max(x0 + 8, xOf(e1)));
        const bw = Math.max(8, x1 - x0);
        const isWide = bw > 140;
        const col = TYPE_COLOR[ep.sev] || TYPE_COLOR.low;
        const sel = S.selectedEpId === ep.id || (S.selectedEdgeId && ((S.edgeMap.get(S.selectedEdgeId) || {}).episodes || []).includes(ep.id));
        const rect = svgEl("rect", {
          x: x0, y: y + 4, width: bw, height: LANE_H - 8, rx: 4,
          fill: col, opacity: sel ? 0.95 : (isWide ? 0.34 : 0.82),
          stroke: sel ? "#ffffff" : col, "stroke-width": sel ? 2 : 1,
          style: "cursor:pointer",
        });
        rect.addEventListener("mouseenter", (ev) => showTip(ev, ep.id + " · " + ep.headline + " (" + utc(ep.t) + ")"));
        rect.addEventListener("mouseleave", hideTip);
        rect.addEventListener("click", (ev) => {
          ev.stopPropagation();
          selectEpisode(ep.id);
        });
        svg.appendChild(rect);
        if (bw >= 24) {
          svg.appendChild(svgEl("text", {
            x: x0 + 5, y: y + LANE_H / 2 + 3.5, fill: isWide ? "#f8fafc" : "#0b0e17",
            "font-size": 9.5, "font-weight": 700, "pointer-events": "none",
          }, bw >= 120 ? (ep.id + " · " + trunc(ep.headline || ep.what, 24)) : ep.id));
        }
      }
    });

    const fw = S.focusW && (S.snap.witnesses || []).find((x) => x.id === S.focusW);
    if (fw && fw.t >= z0 && fw.t <= z1) {
      const fx = xOf(fw.t);
      svg.appendChild(svgEl("line", {
        x1: fx, y1: AXIS_H, x2: fx, y2: H, stroke: "#f59e0b", "stroke-width": 2, "stroke-dasharray": "4 3",
        "pointer-events": "none",
      }));
      svg.appendChild(svgEl("text", {
        x: fx + 4, y: AXIS_H + 11, fill: "#f59e0b", "font-size": 10, "font-weight": 700, "pointer-events": "none",
      }, fw.id));
    }

    // Playhead indicator + sliding window highlight
    if (S.tl.playhead !== null) {
      const px = xOf(S.tl.playhead);
      if (S.tl.mode === "win") {
        const wx0 = Math.max(LBL_W, xOf(S.tl.playhead - S.tl.width));
        svg.appendChild(svgEl("rect", {
          x: wx0, y: AXIS_H, width: Math.max(2, px - wx0), height: H - AXIS_H,
          fill: "rgba(34, 211, 238, 0.12)", "pointer-events": "none",
        }));
      }
      svg.appendChild(svgEl("line", { x1: px, y1: 0, x2: px, y2: H, stroke: "#22d3ee", "stroke-width": 2 }));
      svg.appendChild(svgEl("polygon", { points: (px - 5) + ",0 " + (px + 5) + ",0 " + px + ",8", fill: "#22d3ee" }));
    }

    // Scrubbing on click/drag
    svg.onmousedown = (ev) => {
      const r = svg.getBoundingClientRect();
      const x = ev.clientX - r.left;
      if (x < LBL_W) return;
      setPlayhead(tOf(x));
      const mv = (e2) => setPlayhead(tOf(e2.clientX - r.left));
      const up = () => { window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); };
      window.addEventListener("mousemove", mv);
      window.addEventListener("mouseup", up);
    };

    const atEl = $("#tl-at");
    if (atEl) atEl.textContent = S.tl.playhead !== null ? ("Playhead: " + utc(S.tl.playhead, true)) : (utc(z0) + " → " + utc(z1));
  }

  function setPlayhead(t) {
    S.tl.playhead = t;
    renderTimeline();
    renderCanvas();
    renderDock();
  }

  function zoomTimelineToEpisode(ep) {
    if (!ep || ep.t === null || ep.t === undefined) return;
    const span = Math.max(1800, ((ep.t1 || ep.t) - ep.t) * 2);
    S.tl.z0 = Math.max(S.tl.t0, ep.t - span);
    S.tl.z1 = Math.min(S.tl.t1, (ep.t1 || ep.t) + span);
    switchTab("timeline");
  }

  function selectedEpisodeObj() {
    if (S.selectedEpId && S.epMap.has(S.selectedEpId)) return S.epMap.get(S.selectedEpId);
    if (S.selectedEdgeId) {
      const e = S.edgeMap.get(S.selectedEdgeId);
      const eid = e && (e.episodes || [])[0];
      if (eid && S.epMap.has(eid)) return S.epMap.get(eid);
    }
    return null;
  }

  function syncTlSelection() {
    const btn = $("#tl-peak");
    if (!btn) return;
    btn.disabled = !selectedEpisodeObj();
  }

  function stepEpisode(dir) {
    const eps = (S.snap.episodes || []).filter((e) => S.showBase || (e.state !== "base" && !e.marked));
    if (!eps.length) return;
    const curEp = selectedEpisodeObj();
    let idx = curEp ? eps.findIndex((e) => e.id === curEp.id) : (dir > 0 ? -1 : eps.length);
    idx = (idx + dir + eps.length) % eps.length;
    const ep = eps[idx];
    selectEpisode(ep.id);
    setPlayhead(ep.t1 || ep.t);
  }

  function togglePlay() {
    S.tl.playing = !S.tl.playing;
    const b = $("#tl-play");
    if (b) { b.textContent = S.tl.playing ? "⏸ Pause" : "▶ Play"; b.classList.toggle("on", S.tl.playing); }
    if (!S.tl.playing) return;
    if (S.tl.playhead === null || S.tl.playhead >= S.tl.z1) S.tl.playhead = S.tl.z0;
    let last = performance.now();
    const tick = (now) => {
      if (!S.tl.playing) return;
      const dt = (now - last) / 1000;
      last = now;
      const span = Math.max(1, S.tl.z1 - S.tl.z0);
      S.tl.playhead += (span / S.tl.speed) * dt;
      if (S.tl.playhead >= S.tl.z1) {
        S.tl.playhead = S.tl.z1;
        S.tl.playing = false;
        if (b) { b.textContent = "▶ Play"; b.classList.remove("on"); }
      }
      renderTimeline();
      renderCanvas();
      if (S.tl.playing) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  // ── Baseline Drawer ────────────────────────────────────────────────────────
  function toggleMarkedDrawer() {
    const d = $("#ws-drawer");
    if (!d) return;
    if (!d.hidden) { d.hidden = true; return; }
    clearEl(d);
    const marked = (S.snap.episodes || []).filter((e) => e.marked);
    d.appendChild(el("div", { class: "ws-drawer-hdr" },
      el("strong", { text: "Marked as Baseline (" + marked.length + ")" }),
      el("button", { class: "dk-btn", text: "Close", onclick: () => { d.hidden = true; } })));
    if (!marked.length) {
      d.appendChild(el("div", { class: "ins-k", text: "No episodes marked as baseline yet. Click any link on the graph and click Baseline, or click Baseline on an Attack Chain card." }));
    } else {
      for (const ep of marked) {
        d.appendChild(el("div", { class: "dk-card" },
          el("div", { class: "dk-card-top" },
            el("span", { class: "badge b-low", text: ep.id }),
            el("span", { class: "dk-card-title", text: ep.headline || ep.what }),
            el("button", {
              class: "dk-btn", style: { marginLeft: "auto" }, text: "Restore",
              onclick: () => { toggleBaselineMark(ep); d.hidden = true; },
            }))));
      }
    }
    d.hidden = false;
  }

  // ── Resizable Splitters ────────────────────────────────────────────────────
  function wireSplitters() {
    const vL = $("#ws-vsplit-l"), left = $("#ws-palette");
    if (vL && left) {
      vL.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        vL.classList.add("drag");
        const x0 = ev.clientX, w0 = left.getBoundingClientRect().width;
        const mv = (e2) => {
          left.style.width = Math.max(150, Math.min(340, w0 + (e2.clientX - x0))) + "px";
          renderCanvas();
          renderTimeline();
        };
        const up = () => { vL.classList.remove("drag"); window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); };
        window.addEventListener("mousemove", mv);
        window.addEventListener("mouseup", up);
      });
    }

    const vR = $("#ws-vsplit"), right = $("#ws-inspector");
    if (vR && right) {
      vR.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        vR.classList.add("drag");
        const x0 = ev.clientX, w0 = right.getBoundingClientRect().width;
        const mv = (e2) => {
          right.style.width = Math.max(220, Math.min(480, w0 - (e2.clientX - x0))) + "px";
          renderCanvas();
          renderTimeline();
        };
        const up = () => { vR.classList.remove("drag"); window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); };
        window.addEventListener("mousemove", mv);
        window.addEventListener("mouseup", up);
      });
    }

    const hS = $("#ws-hsplit"), dock = $("#ws-dock"), center = $("#ws-center");
    if (hS && dock && center) {
      hS.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        hS.classList.add("drag");
        const y0 = ev.clientY, h0 = dock.getBoundingClientRect().height;
        const maxH = center.getBoundingClientRect().height - 160;
        const mv = (e2) => {
          const nh = Math.max(140, Math.min(maxH, h0 - (e2.clientY - y0)));
          dock.style.flex = "0 0 " + nh + "px";
          renderCanvas();
          renderTimeline();
        };
        const up = () => { hS.classList.remove("drag"); window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); };
        window.addEventListener("mousemove", mv);
        window.addEventListener("mouseup", up);
      });
    }
  }

  // ── Toolbar & Controls Wiring ──────────────────────────────────────────────
  function wireControls() {
    const invEl = $("#ws-inv");
    if (invEl) invEl.textContent = META.name || SLUG || "Investigation";

    if (!OFFLINE && SLUG) {
      const base = "/api/inv/" + encodeURIComponent(SLUG) + "/workspace/export";
      const pdf = $("#ws-export-pdf");
      if (pdf) {
        const pdfUrl = base + "?what=pdf-file";
        const pdfFile = SLUG + "-executive-report.pdf";
        pdf.href = pdfUrl;
        pdf.setAttribute("download", pdfFile);
        pdf.addEventListener("click", async (ev) => {
          ev.preventDefault();
          if (pdf.dataset.busy === "1") return;
          pdf.dataset.busy = "1";
          const origTxt = pdf.textContent;
          pdf.textContent = "Generating PDF…";
          pdf.classList.add("is-busy");
          const st = $("#ws-status");
          if (st) st.textContent = "Generating PDF report…";
          try {
            savePositions();
            const positions = {};
            for (const n of (S.nodes || [])) {
              if (n && n.id && Number.isFinite(n.x) && Number.isFinite(n.y)) {
                positions[n.id] = { x: Math.round(n.x * 10) / 10, y: Math.round(n.y * 10) / 10 };
              }
            }
            const r = await fetch(pdfUrl, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                positions,
                include_base: Boolean(S.showBase),
                show_raw: true,
                mask_creds: false,
              }),
            });
            if (!r.ok) throw new Error("HTTP " + r.status);
            const blob = await r.blob();
            const eng = r.headers.get("X-Voyager-PDF-Engine") || "pdf";
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = pdfFile;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 30000);
            if (st) st.textContent = "PDF ready (" + Math.max(1, Math.round(blob.size / 1024)) + " KB · " + eng + ")";
          } catch (err) {
            if (st) st.textContent = "PDF export failed: " + (err && err.message ? err.message : err);
          } finally {
            delete pdf.dataset.busy;
            pdf.textContent = origTxt;
            pdf.classList.remove("is-busy");
          }
        });
      }
      const exp = $("#ws-export"); if (exp) exp.href = base;
      const bk = $("#ws-export-book"); if (bk) bk.href = base + "?what=workbook";
    }

    const addInp = $("#ws-add-value"), addBtn = $("#ws-add");
    if (addInp && addBtn) {
      const doAdd = () => {
        const v = addInp.value.trim();
        if (!v) return;
        addInp.value = "";
        expandEntityInSplunk(v);
      };
      addBtn.addEventListener("click", doAdd);
      addInp.addEventListener("keydown", (ev) => { if (ev.key === "Enter") doAdd(); });
    }

    const onClick = (id, fn) => { const b = $(id); if (b) b.addEventListener("click", fn); };
    onClick("#ws-undo", doUndo);
    onClick("#ws-redo", doRedo);
    onClick("#ws-zoom-in", () => { S.userMovedCam = true; S.cam.z = Math.min(4.0, S.cam.z * 1.25); renderCanvas(); });
    onClick("#ws-zoom-out", () => { S.userMovedCam = true; S.cam.z = Math.max(0.02, S.cam.z / 1.25); renderCanvas(); });
    onClick("#ws-fit", () => { S.userMovedCam = false; fitGraph(); });
    onClick("#ws-relayout", () => { S.pinned.clear(); S.userMovedCam = false; runLayout(S.layout, true); });
    onClick("#ws-focus", () => { S.focusMode = (S.focusMode + 1) % 3; syncFocusBtn(); renderCanvas(); });
    onClick("#ws-marked", toggleMarkedDrawer);
    onClick("#ws-hidden-btn", restoreHidden);
    onClick("#ws-reset-view", () => {
      S.focusMode = 0; S.search = ""; S.tl.playhead = null; S.hidden.clear(); S.chainOnly = false; S.expandedNodes.clear();
      const f = $("#ws-filter"); if (f) f.value = "";
      syncFocusBtn(); syncHiddenBtn(); runLayout(S.layout, true); renderTimeline(); renderDock();
    });

    const laySel = $("#ws-layout");
    if (laySel) laySel.addEventListener("change", (ev) => runLayout(ev.target.value, true));

    const baseChk = $("#ws-show-base");
    if (baseChk) baseChk.addEventListener("change", (ev) => {
      S.showBase = ev.target.checked;
      renderCanvas(); renderDock(); renderTimeline();
    });

    const fltBtn = $("#ws-filters-btn"), fltPop = $("#ws-filters-pop");
    if (fltBtn && fltPop) {
      fltBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        fltPop.hidden = !fltPop.hidden;
        fltBtn.classList.toggle("on", !fltPop.hidden);
        if (!fltPop.hidden) renderFiltersPop();
      });
    }

    const searchEl = $("#ws-filter");
    if (searchEl) {
      searchEl.addEventListener("input", (ev) => { S.search = ev.target.value; renderCanvas(); });
    }

    $$("#ws-dock-tabs button").forEach((b) => {
      b.addEventListener("click", () => switchTab(b.dataset.tab));
    });

    // Timeline controls
    onClick("#tl-prev", () => stepEpisode(-1));
    onClick("#tl-step", () => stepEpisode(1));
    onClick("#tl-play", togglePlay);
    onClick("#tl-peak", () => {
      const ep = selectedEpisodeObj();
      if (ep) zoomTimelineToEpisode(ep);
    });
    onClick("#tl-all", () => { S.tl.z0 = S.tl.t0; S.tl.z1 = S.tl.t1; renderTimeline(); });
    onClick("#tl-live", () => { S.tl.playing = false; setPlayhead(null); });

    const tlMode = $("#tl-mode"), tlWidth = $("#tl-width"), tlSpeed = $("#tl-speed");
    if (tlMode) tlMode.addEventListener("change", (ev) => {
      S.tl.mode = ev.target.value;
      if (tlWidth) tlWidth.disabled = S.tl.mode !== "win";
      renderTimeline(); renderCanvas();
    });
    if (tlWidth) tlWidth.addEventListener("change", (ev) => { S.tl.width = Number(ev.target.value) || 21600; renderTimeline(); renderCanvas(); });
    if (tlSpeed) tlSpeed.addEventListener("change", (ev) => { S.tl.speed = Number(ev.target.value) || 20; });

    // Close popups on outside click or Escape; keyboard shortcuts
    document.addEventListener("click", (ev) => {
      const m = $("#ws-menu");
      if (m && !m.hidden && !m.contains(ev.target)) hideMenu();
      const fp = $("#ws-filters-pop"), fb = $("#ws-filters-btn");
      if (fp && !fp.hidden && !fp.contains(ev.target) && ev.target !== fb) {
        fp.hidden = true;
        if (fb) fb.classList.remove("on");
      }
    });

    document.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "f") {
        const f = $("#ws-filter");
        if (f) { ev.preventDefault(); f.focus(); f.select(); }
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "z" && !ev.shiftKey) {
        if (document.activeElement.tagName !== "INPUT") { ev.preventDefault(); doUndo(); }
      } else if ((ev.ctrlKey || ev.metaKey) && (ev.key.toLowerCase() === "y" || (ev.shiftKey && ev.key.toLowerCase() === "z"))) {
        if (document.activeElement.tagName !== "INPUT") { ev.preventDefault(); doRedo(); }
      } else if (ev.key === "Escape") {
        hideMenu(); hideDropPop();
        const fp = $("#ws-filters-pop"); if (fp) fp.hidden = true;
        const dr = $("#ws-drawer"); if (dr) dr.hidden = true;
      }
    });
  }

  // ── Data Loading & Live Polling ────────────────────────────────────────────
  function snapshotDataSig(snap, creds) {
    if (!snap) return "";
    const marked = (snap.episodes || []).filter((e) => e.marked).map((e) => e.id).join(",");
    return [
      snap.written || 0,
      (snap.episodes || []).length,
      (snap.relations || []).length,
      (snap.keys || []).length,
      (creds || []).length,
      marked,
    ].join("|");
  }

  function syncJobStatus(jobsRunning) {
    if (jobsRunning > 0) {
      setStatus(jobsRunning + " Splunk job" + (jobsRunning === 1 ? "" : "s") + " running…", true);
      startPolling();
    } else {
      setStatus("", false);
      stopPolling();
    }
  }

  function applySnapshot(snap, creds, opts) {
    const isRefresh = Boolean(opts && opts.isRefresh);
    S.snap = snap;
    S.creds = Array.isArray(creds) ? creds : [];
    S.lastDataSig = snapshotDataSig(snap, S.creds);
    const emp = $("#ws-empty");
    if (emp) emp.hidden = true;

    initTimelineRange(isRefresh);
    buildGraph(isRefresh);
    syncMarkedBtn();
    syncHiddenBtn();
    syncFocusBtn();
    updateTabBadges();
    renderPalette();
    renderInspector();
    if (!S.hasCamera || (!isRefresh && !S.userMovedCam)) fitGraph();
    else renderCanvas();
    if (S.activeTab === "timeline") renderTimeline();
    else renderDock();

    syncJobStatus(snap.jobs_running || 0);
  }

  function showEmpty(msg) {
    const emp = $("#ws-empty");
    if (!emp) return;
    clearEl(emp);
    emp.appendChild(el("strong", { text: "No analysis snapshot yet" }));
    emp.appendChild(el("div", { text: msg || "Drop an entity above or from the left palette to start mapping this investigation in Splunk." }));
    emp.hidden = false;
  }

  let wsFetchBusy = false;
  let wsEtag = null;
  let wsFailStreak = 0;

  async function fetchLive() {
    if (OFFLINE || !SLUG || wsFetchBusy) return;
    if (document.hidden && S.snap) return;
    wsFetchBusy = true;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), 15000) : null;
    try {
      const headers = wsEtag ? { "If-None-Match": wsEtag } : {};
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace", {
        cache: "no-store",
        headers,
        signal: ctrl ? ctrl.signal : undefined,
      });
      if (r.status === 304) {
        wsFailStreak = 0;
        if (S.snap) syncJobStatus(S.snap.jobs_running || 0);
        return;
      }
      const d = await r.json();
      if (!r.ok) {
        wsFailStreak = 0;
        showEmpty(d.jobs_running ? ("Analysis running (" + d.jobs_running + " job)…") : d.message);
        if (d.jobs_running > 0) {
          setStatus(d.jobs_running + " job running…", true);
          startPolling();
        }
        return;
      }
      wsFailStreak = 0;
      wsEtag = r.headers.get("ETag") || null;
      let creds = S.creds;
      // Avoid redundant report fetch & full redraw while polling an unchanged snapshot
      if (S.snap && (d.written || 0) === (S.snap.written || 0) &&
          (d.episodes || []).length === (S.snap.episodes || []).length &&
          (d.relations || []).length === (S.snap.relations || []).length &&
          (d.keys || []).length === (S.snap.keys || []).length &&
          snapshotDataSig(d, S.creds) === S.lastDataSig) {
        S.snap.jobs_running = d.jobs_running || 0;
        syncJobStatus(S.snap.jobs_running);
        return;
      }
      try {
        const cr = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/report", {
          cache: "no-store",
          signal: ctrl ? ctrl.signal : undefined,
        });
        if (cr.ok) {
          const cd = await cr.json();
          creds = cd.creds || [];
        }
      } catch (_) { /* ignore */ }
      if (S.snap && snapshotDataSig(d, creds) === S.lastDataSig) {
        S.snap.jobs_running = d.jobs_running || 0;
        syncJobStatus(S.snap.jobs_running);
        return;
      }
      applySnapshot(d, creds, { isRefresh: Boolean(S.snap) });
    } catch (e) {
      wsFailStreak += 1;
      if (wsFailStreak >= 2 || !S.snap) {
        setStatus("Offline or unreachable: " + e.message, false);
      }
    } finally {
      if (timer) clearTimeout(timer);
      wsFetchBusy = false;
    }
  }

  function startPolling() {
    if (OFFLINE || S.pollTimer) return;
    S.pollTimer = setInterval(fetchLive, 3500);
  }

  function stopPolling() {
    if (S.pollTimer) { clearInterval(S.pollTimer); S.pollTimer = null; }
  }

  if (!OFFLINE) {
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && S.pollTimer) fetchLive();
    });
  }

  // ── Boot ───────────────────────────────────────────────────────────────────
  loadPositions();
  wireControls();
  wireCanvas();
  wireSplitters();

  if (OFFLINE) {
    const snap = JSON.parse(($("#ws-snap") || { textContent: "null" }).textContent || "null");
    const creds = JSON.parse(($("#ws-creds") || { textContent: "[]" }).textContent || "[]");
    const marks = new Set(JSON.parse(($("#ws-marks") || { textContent: "[]" }).textContent || "[]"));
    if (snap) {
      for (const ep of snap.episodes || []) if (marks.has(ep.id)) ep.marked = true;
      applySnapshot(snap, creds);
    } else {
      showEmpty("No snapshot embedded in this export.");
    }
  } else {
    renderPalette();
    fetchLive();
  }
})();
