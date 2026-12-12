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

  function clientInterpretEvent(raw, ep) {
    const s = String(raw || "").trim();
    if (!s) return { summary: (ep && (ep.summary || ep.headline)) || "", fields: {} };
    const fields = {};
    const grab = (rx) => { const m = rx.exec(s); return m ? m[1].trim() : ""; };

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
  const STORAGE_KEY = "voyager-ws-pos-" + (SLUG || META.name || "offline");

  const S = {
    snap: null,
    creds: [],
    nodes: [],
    nodeMap: new Map(),
    edges: [],
    adj: new Map(),
    pos: new Map(),
    pinned: new Set(),
    hidden: new Set(),
    selected: new Set(),
    primaryId: null,
    hoverId: null,
    layout: "sources",
    focusMode: 0, // 0=off, 1=1-hop, 2=2-hop
    showBase: false,
    showAllNodes: false,
    chainOnly: false,
    expandedNodes: new Set(),
    foldedCount: 0,
    search: "",
    layers: { key: true, source: true, entity: true, episode: true, cred: true, http: true },
    sevs: { high: true, medium: true, low: true },
    showEdgeLabels: true,
    fadeUnselected: true,
    activeTab: "timeline",
    evFilter: { q: "", sev: "all" },
    httpFilter: { q: "", stage: "all", cat: "all" },
    entSubTab: "indicators",
    cam: { x: 0, y: 0, z: 1 },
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

  function buildGraph() {
    const snap = S.snap;
    if (!snap) return;
    const nodes = [];
    const nodeMap = new Map();
    const edges = [];
    const edgeSeen = new Set();

    const addNode = (n) => {
      if (nodeMap.has(n.id)) return nodeMap.get(n.id);
      n.deg = 0;
      nodes.push(n);
      nodeMap.set(n.id, n);
      return n;
    };

    const addEdge = (from, to, rel, label, kind, sev) => {
      if (!from || !to || from === to || !nodeMap.has(from) || !nodeMap.has(to)) return;
      const key = from + "->" + to + "|" + rel;
      if (edgeSeen.has(key)) return;
      edgeSeen.add(key);
      edges.push({ id: key, from, to, rel, label: label || rel, kind: kind || "rel", sev: sev || "low" });
      nodeMap.get(from).deg += 1;
      nodeMap.get(to).deg += 1;
    };

    const keyIdOf = new Map();
    const entIdOf = new Map();
    const srcIdOf = new Map();

    // Precompute causal bridge entities (snap.links[].via) and top drivers of high/chain episodes
    const linkViaLow = new Set();
    for (const lk of snap.links || []) {
      if (lk.via && lk.via.value) linkViaLow.add(String(lk.via.value).toLowerCase());
    }
    const sigEpIds = new Set();
    const highChainDrivers = new Set();
    const relSources = new Set();
    for (const ep of snap.episodes || []) {
      const isBase = ep.state === "base" || ep.marked;
      if (!isBase) sigEpIds.add(ep.id);
      const isRelEp = !isBase && (ep.state === "chain" || (ep.group !== null && ep.group !== undefined) ||
        ep.sev === "high" || (ep.creds && ep.creds.length > 0));
      if (isRelEp && ep.source) relSources.add(ep.source);
      if (!isBase && (ep.state === "chain" || ep.sev === "high")) {
        for (const d of (ep.drivers || []).slice(0, 2)) {
          if (d && d.value) highChainDrivers.add(String(d.value).toLowerCase());
        }
      }
    }
    for (const c of snap.cred_nodes || []) {
      if (c.verdict === "in clear" || c.verdict === "clear") {
        for (const s of c.sources || []) relSources.add(s);
      }
    }
    for (const h of ((snap.http_analysis || {}).items || [])) {
      if (h.stage !== "probing") {
        for (const s of h.log_sources || [h.log_source]) if (s) relSources.add(s);
      }
    }

    // 1. Key Entities & Discovered Signal Entities
    for (const ent of snap.entities || []) {
      const isKey = Boolean(ent.key);
      const lowVal = String(ent.value || "").toLowerCase();
      const id = (isKey ? "key:" : "ent:" + (ent.typ || "v") + ":") + lowVal;
      const subKind = ent.kind || ent.typ || "keyword";
      const sigEps = (ent.episodes || []).filter((eid) => sigEpIds.has(eid));
      const isRelevant = isKey || linkViaLow.has(lowVal) || sigEps.length >= 2 ||
        (ent.sources || []).length >= 2 || highChainDrivers.has(lowVal);
      addNode({
        id,
        layer: isKey ? "key" : "entity",
        kind: isKey ? "key" : subKind,
        icon: subKind,
        label: ent.value,
        sublabel: isKey ? ("Key · " + subKind) : subKind,
        color: isKey ? TYPE_COLOR.key : (TYPE_COLOR[subKind] || TYPE_COLOR.keyword),
        sev: ent.sev || "low",
        relevant: isRelevant,
        t0: ent.first_t,
        t1: ent.last_t,
        weight: Math.max(1, sigEps.length * 2 + (isKey ? 6 : 1)),
        data: ent,
      });
      if (isKey) keyIdOf.set(lowVal, id);
      else entIdOf.set(lowVal, id);
    }

    // 2. Log Sources (index · sourcetype)
    const sources = synthSources(snap);
    for (const src of sources) {
      const id = "src:" + src.name;
      srcIdOf.set(src.name, id);
      addNode({
        id,
        layer: "source",
        kind: "source",
        icon: "source",
        label: src.name,
        sublabel: fmtNum(src.events) + " ev" + (src.http_matches ? (" · " + src.http_matches + " HTTP") : ""),
        color: TYPE_COLOR.source,
        sev: src.sev || "low",
        relevant: relSources.has(src.name),
        t0: src.first_t,
        t1: src.last_t,
        weight: Math.max(2, Math.log10(Math.max(10, src.events || 10)) * 2 + (src.episodes || []).length),
        data: src,
      });
      for (const kv of src.key_entities || []) {
        const kid = keyIdOf.get(String(kv).toLowerCase());
        if (kid) addEdge(kid, id, "seen_in", "seen in", "source", src.sev);
      }
      for (const ev of src.entities || []) {
        const eid = entIdOf.get(String(ev).toLowerCase());
        if (eid) addEdge(id, eid, "observed", "observed", "entity", src.sev);
      }
    }

    // 3. Episodes
    const epById = new Map();
    for (const ep of snap.episodes || []) {
      epById.set(ep.id, ep);
      const isBase = ep.state === "base" || ep.marked;
      const isRelevant = !isBase && (ep.state === "chain" || (ep.group !== null && ep.group !== undefined) ||
        ep.sev === "high" || (ep.creds && ep.creds.length > 0));
      const id = "ep:" + ep.id;
      addNode({
        id,
        layer: "episode",
        kind: "episode",
        icon: ep.kind === "change" ? "spike" : "alert",
        label: ep.id + ": " + trunc(ep.headline || ep.what, 36),
        sublabel: (ep.source || "") + " · " + (ep.amount || ""),
        color: TYPE_COLOR[ep.sev] || TYPE_COLOR.low,
        sev: ep.sev || "low",
        isBase,
        relevant: isRelevant,
        t0: ep.t,
        t1: ep.t1 || ep.t,
        weight: ep.sev === "high" ? 5 : (ep.sev === "medium" ? 3.5 : 2),
        data: ep,
      });
      const sid = srcIdOf.get(ep.source);
      if (sid) {
        addEdge(sid, id, "ep_in", ep.kind === "change" ? "change" : "detection", "source", ep.sev);
      } else {
        for (const kv of ep.key_entities || []) {
          const kid = keyIdOf.get(String(kv).toLowerCase());
          if (kid) addEdge(kid, id, "ep_key", "activity", "episode", ep.sev);
        }
      }
      for (const e of ep.ents || []) {
        if (!e.driver && !e.linkable) continue;
        const eid = entIdOf.get(String(e.value || "").toLowerCase());
        if (eid) addEdge(eid, id, e.driver ? "drives" : "links", e.driver ? "drives" : "in", "entity", ep.sev);
      }
    }

    // 4. Causal & Corroboration Links between Episodes
    for (const lk of snap.links || []) {
      const via = lk.via && lk.via.value ? lk.via.value : "";
      const relLabel = lk.kind === "corr" ? ("confirms" + (via ? " · " + trunc(via, 18) : "")) :
        (via ? "via " + trunc(via, 20) : "linked");
      addEdge("ep:" + lk.from, "ep:" + lk.to, lk.kind, relLabel, lk.kind === "link" ? "chain" : "corr",
        (epById.get(lk.to) || {}).sev || "medium");
    }

    // 5. Credential Nodes (masked refs only — clear-text stays exclusively in Credentials tab!)
    for (const c of snap.cred_nodes || []) {
      const id = "cred:" + c.ref;
      const isClear = c.verdict === "in clear" || c.verdict === "clear";
      addNode({
        id,
        layer: "cred",
        kind: "cred",
        icon: "cred",
        label: c.label || c.ref,
        sublabel: c.verdict + (c.events ? (" · " + c.events + " ev") : ""),
        color: TYPE_COLOR.cred,
        sev: isClear ? "high" : "low",
        relevant: isClear,
        t0: c.t0,
        t1: c.t1,
        weight: isClear ? 4 : 2,
        data: c,
      });
      for (const epId of c.episodes || []) addEdge("ep:" + epId, id, "disclosed", "disclosed", "cred", "high");
      for (const srcName of c.sources || []) {
        const sid = srcIdOf.get(srcName);
        if (sid && !(c.episodes || []).length) addEdge(sid, id, "disclosed", "credential", "cred", "high");
      }
    }

    // 6. HTTP & Network Payload Analyzer Clusters
    const httpGroups = new Map();
    for (const h of ((snap.http_analysis || {}).items || [])) {
      const gkey = h.category + "|" + h.stage + "|" + (h.site || "");
      let g = httpGroups.get(gkey);
      if (!g) {
        g = {
          id: "http:" + gkey,
          category: h.category,
          category_label: h.category_label,
          stage: h.stage,
          sev: h.sev,
          site: h.site,
          items: [],
          requests: 0,
          source_ips: new Set(),
          log_sources: new Set(),
          episodes: new Set(),
          t0: h.t0,
          t1: h.t1,
        };
        httpGroups.set(gkey, g);
      }
      g.items.push(h);
      g.requests += Number(h.requests || 0);
      (h.source_ips || []).forEach((ip) => g.source_ips.add(ip));
      (h.log_sources || [h.log_source]).forEach((s) => s && g.log_sources.add(s));
      (h.episodes || []).forEach((eid) => g.episodes.add(eid));
      if (h.t0 !== null && h.t0 !== undefined) g.t0 = g.t0 === null ? h.t0 : Math.min(g.t0, h.t0);
      if (h.t1 !== null && h.t1 !== undefined) g.t1 = g.t1 === null ? h.t1 : Math.max(g.t1, h.t1);
    }

    for (const g of httpGroups.values()) {
      const label = g.category_label + " (" + g.stage + ")" + (g.site && g.site !== "(unknown host)" ? " → " + trunc(g.site, 22) : "");
      addNode({
        id: g.id,
        layer: "http",
        kind: "http",
        icon: "http",
        label,
        sublabel: g.items.length + " payload" + (g.items.length === 1 ? "" : "s") + " · " + fmtNum(g.requests) + " req",
        color: TYPE_COLOR.http,
        sev: g.sev || "medium",
        relevant: g.stage !== "probing",
        t0: g.t0,
        t1: g.t1,
        weight: g.sev === "high" ? 5 : 3.5,
        data: {
          ...g,
          source_ips: Array.from(g.source_ips),
          log_sources: Array.from(g.log_sources),
          episodes: Array.from(g.episodes),
        },
      });
      for (const sName of g.log_sources) {
        const sid = srcIdOf.get(sName);
        if (sid) addEdge(sid, g.id, "http_match", g.stage, "http", g.sev);
      }
      for (const ip of g.source_ips) {
        const kid = keyIdOf.get(ip.toLowerCase()) || entIdOf.get(ip.toLowerCase());
        if (kid) addEdge(kid, g.id, "http_src", "sent " + g.category, "http", g.sev);
      }
      for (const epId of g.episodes) {
        addEdge(g.id, "ep:" + epId, "http_ep", "matches", "http", g.sev);
      }
      if (g.site) {
        const tid = keyIdOf.get(g.site.toLowerCase()) || entIdOf.get(g.site.toLowerCase());
        if (tid) addEdge(g.id, tid, "http_tgt", "targets", "http", g.sev);
      }
    }

    // Build adjacency map for fast focus/neighbor queries
    const adj = new Map();
    for (const n of nodes) adj.set(n.id, new Set());
    for (const e of edges) {
      adj.get(e.from).add(e.to);
      adj.get(e.to).add(e.from);
    }

    // Compute degree-scaled radii (like OGI's applyDegreeSizing)
    const maxDeg = Math.max(1, ...nodes.map((n) => n.deg));
    for (const n of nodes) {
      const base = n.layer === "key" ? 21 : (n.layer === "source" ? 17 : 12);
      const degBoost = (n.deg / maxDeg) * 11;
      n.r = Math.round(Math.min(30, base + degBoost));
    }

    S.nodes = nodes;
    S.nodeMap = nodeMap;
    S.edges = edges;
    S.adj = adj;

    // Preserve existing positions where present; lay out visible nodes cleanly
    const { vis } = getVisibleSet();
    const needsLayout = Array.from(vis).some((id) => !S.pos.has(id));
    if (needsLayout) runLayout(S.layout, false);
  }

  // ── Visibility & Focus Filtering (Progressive Disclosure for 1000+ node cases) ─
  function nodeInTime(n) {
    const ph = S.tl.playhead;
    if (ph === null) return true;
    if (n.layer === "key") return true;
    const t0 = n.t0, t1 = n.t1 !== null && n.t1 !== undefined ? n.t1 : n.t0;
    if (t0 === null || t0 === undefined) return true;
    if (S.tl.mode === "cum") return t0 <= ph;
    const w0 = ph - S.tl.width;
    return t1 >= w0 && t0 <= ph;
  }

  function getVisibleSet() {
    const eligible = [];
    const q = S.search.trim().toLowerCase();
    for (const n of S.nodes) {
      if (S.hidden.has(n.id)) continue;
      if (!S.layers[n.layer]) continue;
      if (n.layer === "episode" && n.isBase && !S.showBase) continue;
      if (n.layer === "episode" && !S.sevs[n.sev || "low"]) continue;
      if (S.chainOnly && n.layer === "episode" && n.data && n.data.state !== "chain") continue;
      if (!nodeInTime(n)) continue;
      eligible.push(n);
    }

    const vis = new Set();
    if (S.showAllNodes || q) {
      for (const n of eligible) vis.add(n.id);
      S.foldedCount = 0;
    } else {
      // Rule of thumb: show ONLY linked nodes & relevant entities by default (never dump unlinked network artifacts).
      // Selecting or expanding a node pulls in its connected neighbors on demand.
      const mustKeep = new Set();
      for (const id of S.expandedNodes) {
        mustKeep.add(id);
        for (const nb of S.adj.get(id) || []) mustKeep.add(nb);
      }
      for (const id of S.selected) {
        mustKeep.add(id);
        const selN = S.nodeMap.get(id);
        if (selN && selN.layer !== "source") {
          for (const nb of S.adj.get(id) || []) {
            const nbn = S.nodeMap.get(nb);
            if (nbn && (nbn.relevant || S.expandedNodes.has(id))) mustKeep.add(nb);
          }
        }
      }

      const relevantPool = eligible.filter((n) => n.relevant || mustKeep.has(n.id));
      const hasNonKeyRelevant = relevantPool.some((n) => n.layer !== "key");
      const pool = hasNonKeyRelevant ? relevantPool : eligible.filter((n) => n.layer === "key" || n.layer === "source" || n.layer === "episode");

      if (pool.length <= 90) {
        for (const n of pool) vis.add(n.id);
      } else {
        // Even among relevant nodes, cap gently on very large incidents so the canvas stays readable
        const sevRank = { high: 0, medium: 1, low: 2 };
        const byLayer = { key: [], source: [], http: [], episode: [], entity: [], cred: [] };
        for (const n of pool) {
          if (mustKeep.has(n.id) || n.layer === "key" || n.layer === "source" || n.layer === "http") vis.add(n.id);
          else if (byLayer[n.layer]) byLayer[n.layer].push(n);
        }
        byLayer.episode.sort((a, b) =>
          ((a.data && a.data.state === "chain") ? 0 : 1) - ((b.data && b.data.state === "chain") ? 0 : 1) ||
          (sevRank[a.sev] ?? 2) - (sevRank[b.sev] ?? 2) || b.deg - a.deg
        );
        byLayer.episode.slice(0, 35).forEach((n) => vis.add(n.id));
        byLayer.entity.sort((a, b) => b.deg - a.deg || (sevRank[a.sev] ?? 2) - (sevRank[b.sev] ?? 2));
        byLayer.entity.slice(0, 30).forEach((n) => vis.add(n.id));
        byLayer.cred.sort((a, b) => ((b.data && b.data.events) || 0) - ((a.data && a.data.events) || 0));
        byLayer.cred.slice(0, 15).forEach((n) => vis.add(n.id));
      }
      S.foldedCount = Math.max(0, eligible.length - vis.size);
    }

    // Search highlights/filters
    let focusSet = null;
    if (S.focusMode > 0 && S.selected.size > 0) {
      focusSet = new Set(S.selected);
      let frontier = new Set(S.selected);
      for (let hop = 0; hop < S.focusMode; hop++) {
        const next = new Set();
        for (const id of frontier) {
          for (const nb of S.adj.get(id) || []) {
            if (vis.has(nb) && !focusSet.has(nb)) {
              focusSet.add(nb);
              next.add(nb);
            }
          }
        }
        frontier = next;
      }
    } else if (q) {
      focusSet = new Set();
      for (const id of vis) {
        const n = S.nodeMap.get(id);
        const hay = (n.label + " " + (n.sublabel || "") + " " + n.kind).toLowerCase();
        if (hay.includes(q)) focusSet.add(id);
      }
    }
    return { vis, focusSet };
  }

  // ── Pure-JS Graph Layout Engine (5 OGI-inspired presets) ───────────────────
  function runLayout(preset, animateFit) {
    S.layout = preset || "sources";
    const sel = $("#ws-layout");
    if (sel && sel.value !== S.layout) sel.value = S.layout;

    const { vis } = getVisibleSet();
    const active = S.nodes.filter((n) => vis.has(n.id));
    if (!active.length) return;

    const GOLDEN = Math.PI * (3 - Math.sqrt(5));
    const setP = (id, x, y) => {
      if (S.pinned.has(id) && S.pos.has(id)) return;
      S.pos.set(id, { x, y });
    };

    if (S.layout === "sources") {
      // Balanced Concentric Log Source Hub (scales cleanly from 5 to 1000+ nodes without crushing inner ring)
      const gKey = active.filter((n) => n.layer === "key");
      const gSrc = active.filter((n) => n.layer === "source");
      const gMid = active.filter((n) => n.layer === "entity" || n.layer === "http");
      const gOut = active.filter((n) => n.layer === "episode" || n.layer === "cred");

      const placeRing = (group, baseR, maxPerRing) => {
        if (!group.length) return baseR;
        const per = maxPerRing || 44;
        const subRings = Math.max(1, Math.ceil(group.length / per));
        let maxR = baseR;
        for (let sr = 0; sr < subRings; sr++) {
          const slice = group.slice(sr * per, (sr + 1) * per);
          const r = baseR + sr * 82;
          maxR = Math.max(maxR, r);
          const offset = (sr % 2) * (Math.PI / Math.max(1, slice.length));
          slice.forEach((n, i) => {
            const a = (i / slice.length) * Math.PI * 2 - Math.PI / 2 + offset;
            setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
          });
        }
        return maxR;
      };

      const r0 = gKey.length <= 1 ? 0 : Math.max(60, Math.min(130, gKey.length * 24));
      placeRing(gKey, r0, 16);
      const r1Start = Math.max(r0 + 165, Math.min(420, gSrc.length * 24));
      const r1End = placeRing(gSrc, r1Start, 24);
      const r2Start = r1End + 165;
      const r2End = placeRing(gMid, r2Start, 42);
      const r3Start = r2End + 155;
      placeRing(gOut, r3Start, 52);
    } else if (S.layout === "flow") {
      // Chronological left-to-right Attack Flow (Layered)
      const byTime = [...active].sort((a, b) => (a.t0 || 0) - (b.t0 || 0));
      const cols = Math.max(4, Math.min(10, Math.ceil(Math.sqrt(byTime.length))));
      const buckets = Array.from({ length: cols }, () => []);
      byTime.forEach((n, i) => {
        const c = n.layer === "key" ? 0 : Math.min(cols - 1, Math.floor((i / Math.max(1, byTime.length)) * cols));
        buckets[c].push(n);
      });
      buckets.forEach((col, ci) => {
        const x = (ci - (cols - 1) / 2) * 210;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 86;
          setP(n.id, x, y);
        });
      });
    } else if (S.layout === "concentric") {
      const sorted = [...active].sort((a, b) => b.deg - a.deg);
      sorted.forEach((n, i) => {
        if (i === 0) { setP(n.id, 0, 0); return; }
        const ring = Math.ceil((Math.sqrt(1 + 4 * i / 3) - 1) / 2);
        const r = ring * 125;
        const a = i * GOLDEN;
        setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
      });
    } else if (S.layout === "types") {
      const order = ["key", "source", "entity", "http", "episode", "cred"];
      const cols = order.map((l) => active.filter((n) => n.layer === l)).filter((g) => g.length);
      cols.forEach((col, ci) => {
        const x = (ci - (cols.length - 1) / 2) * 230;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 76;
          setP(n.id, x, y);
        });
      });
    } else {
      // Force-directed (Fruchterman-Reingold with balanced repulsion & centroid centering — OGI default look)
      active.forEach((n, i) => {
        if (S.pinned.has(n.id) && S.pos.has(n.id)) return;
        const r = n.layer === "key" ? 28 * i : 72 * Math.sqrt(i + 1);
        const a = i * GOLDEN;
        S.pos.set(n.id, { x: Math.cos(a) * r, y: Math.sin(a) * r });
      });
      const N = active.length;
      const area = Math.max(620, Math.sqrt(N) * 195);
      const k = Math.sqrt((area * area) / Math.max(1, N)) * 0.95;
      const disp = new Map();
      const iters = N > 180 ? 110 : 210;
      const activeSet = new Set(active.map((n) => n.id));
      const actEdges = S.edges.filter((e) => activeSet.has(e.from) && activeSet.has(e.to));

      for (let it = 0; it < iters; it++) {
        const temp = (1 - it / iters) * (area * 0.12);
        for (const n of active) disp.set(n.id, { x: 0, y: 0 });
        // Repulsion
        for (let i = 0; i < N; i++) {
          const u = active[i], pu = S.pos.get(u.id), du = disp.get(u.id);
          for (let j = i + 1; j < N; j++) {
            const v = active[j], pv = S.pos.get(v.id), dv = disp.get(v.id);
            const dx = pu.x - pv.x, dy = pu.y - pv.y;
            let dist = Math.hypot(dx, dy) || 0.01;
            const minD = (u.r + v.r) * 2.4;
            const f = (k * k) / dist * (dist < minD ? 2.1 : 1.0);
            const fx = (dx / dist) * f, fy = (dy / dist) * f;
            du.x += fx; du.y += fy;
            dv.x -= fx; dv.y -= fy;
          }
        }
        // Attraction along edges
        for (const e of actEdges) {
          const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
          const du = disp.get(e.from), dv = disp.get(e.to);
          const dx = pu.x - pv.x, dy = pu.y - pv.y;
          const dist = Math.hypot(dx, dy) || 0.01;
          const ideal = e.kind === "source" ? k * 1.05 : k * 1.25;
          const f = (dist * dist) / ideal;
          const fx = (dx / dist) * f * 0.28, fy = (dy / dist) * f * 0.28;
          du.x -= fx; du.y -= fy;
          dv.x += fx; dv.y += fy;
        }
        // Gentle gravity pulling hubs toward origin
        for (const n of active) {
          if (S.pinned.has(n.id)) continue;
          const p = S.pos.get(n.id), d = disp.get(n.id);
          const grav = n.deg <= 1 ? 0.16 : (n.layer === "key" ? 0.14 : (n.layer === "source" ? 0.07 : 0.035));
          d.x -= p.x * grav;
          d.y -= p.y * grav;
          const mag = Math.hypot(d.x, d.y) || 0.01;
          const step = Math.min(mag, temp);
          p.x += (d.x / mag) * step;
          p.y += (d.y / mag) * step;
        }
      }
      // Recenter unpinned centroid to (0, 0)
      let cx = 0, cy = 0;
      for (const n of active) { const p = S.pos.get(n.id); cx += p.x; cy += p.y; }
      cx /= N; cy /= N;
      for (const n of active) {
        if (S.pinned.has(n.id)) continue;
        const p = S.pos.get(n.id);
        p.x -= cx; p.y -= cy;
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
      x0 = Math.min(x0, p.x - n.r - 40);
      x1 = Math.max(x1, p.x + n.r + 40);
      y0 = Math.min(y0, p.y - n.r - 30);
      y1 = Math.max(y1, p.y + n.r + 30);
    }
    const { w, h } = canvasSize();
    const bw = Math.max(120, x1 - x0), bh = Math.max(120, y1 - y0);
    S.cam.x = (x0 + x1) / 2;
    S.cam.y = (y0 + y1) / 2;
    S.cam.z = Math.max(0.18, Math.min(1.65, Math.min((w - 80) / bw, (h - 80) / bh)));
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

  // ── Main Canvas 2D Render Loop ─────────────────────────────────────────────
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

    const { vis, focusSet } = getVisibleSet();
    const selHighlight = S.selected.size > 0 && S.fadeUnselected;
    const selNeighbors = new Set(S.selected);
    if (selHighlight) {
      for (const id of S.selected) {
        for (const nb of S.adj.get(id) || []) selNeighbors.add(nb);
      }
    }

    const activeIds = new Set();
    for (const id of vis) {
      if (focusSet && !focusSet.has(id)) continue;
      activeIds.add(id);
    }

    // Update bottom dock stats & floating density bar
    const visEdges = S.edges.filter((e) => vis.has(e.from) && vis.has(e.to));
    const stats = $("#ws-graph-stats");
    if (stats) {
      let txt = activeIds.size + " shown";
      if (S.foldedCount > 0) txt += " (" + (activeIds.size + S.foldedCount) + " total)";
      txt += " · " + visEdges.length + " edges";
      if (S.selected.size) txt += " · " + S.selected.size + " selected";
      stats.textContent = txt;
    }
    renderDensityBar(activeIds.size);
    const resetBtn = $("#ws-reset-view");
    if (resetBtn) resetBtn.hidden = !(S.focusMode > 0 || S.search || S.tl.playhead !== null || S.hidden.size > 0 || S.chainOnly || S.expandedNodes.size > 0);

    // 1. Draw Edges (adaptive ambient alpha prevents hairball cobwebs on dense cases)
    const dense = visEdges.length > 140;
    ctx.save();
    for (const e of visEdges) {
      const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
      if (!pu || !pv) continue;
      const a = worldToScreen(pu.x, pu.y), b = worldToScreen(pv.x, pv.y);
      const u = S.nodeMap.get(e.from), v = S.nodeMap.get(e.to);

      const inFocus = !focusSet || (focusSet.has(e.from) && focusSet.has(e.to));
      const touched = S.selected.has(e.from) || S.selected.has(e.to) || S.hoverId === e.from || S.hoverId === e.to;
      let alpha = dense ? 0.13 : 0.42;
      if (!inFocus) alpha = 0.03;
      else if (selHighlight && !touched) alpha = dense ? 0.035 : 0.09;
      else if (touched) alpha = 0.92;

      const strokeCol = e.kind === "http" ? "#fb7185" :
        (e.kind === "chain" ? "#f59e0b" :
          (e.kind === "cred" ? "#c084fc" :
            (touched ? "#38bdf8" : "#475569")));

      ctx.strokeStyle = strokeCol;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = touched ? 2.1 : (e.kind === "chain" ? 1.7 : 1.15);
      if (e.kind === "corr") ctx.setLineDash([4, 4]); else ctx.setLineDash([]);

      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ru = u.r * S.cam.z + 3, rv = v.r * S.cam.z + 6;
      if (dist <= ru + rv) continue;
      const sx = a.x + (dx / dist) * ru, sy = a.y + (dy / dist) * ru;
      const ex = b.x - (dx / dist) * rv, ey = b.y - (dy / dist) * rv;

      ctx.beginPath();
      ctx.moveTo(sx, sy);
      ctx.lineTo(ex, ey);
      ctx.stroke();

      // Arrowhead
      const ang = Math.atan2(dy, dx);
      const al = Math.max(5, Math.min(9, 7 * S.cam.z));
      ctx.fillStyle = strokeCol;
      ctx.beginPath();
      ctx.moveTo(ex, ey);
      ctx.lineTo(ex - al * Math.cos(ang - 0.42), ey - al * Math.sin(ang - 0.42));
      ctx.lineTo(ex - al * Math.cos(ang + 0.42), ey - al * Math.sin(ang + 0.42));
      ctx.closePath();
      ctx.fill();

      // Edge label when zoomed or touched
      if (S.showEdgeLabels && e.label && (touched || (S.cam.z >= 0.82 && inFocus && !selHighlight))) {
        const mx = (sx + ex) / 2, my = (sy + ey) / 2;
        ctx.save();
        ctx.translate(mx, my);
        let rot = ang;
        if (rot > Math.PI / 2 || rot < -Math.PI / 2) rot += Math.PI;
        ctx.rotate(rot);
        ctx.font = "500 10px system-ui, sans-serif";
        ctx.fillStyle = touched ? "#e2e8f0" : "#8b97b4";
        ctx.textAlign = "center";
        ctx.textBaseline = "bottom";
        ctx.fillText(trunc(e.label, 24), 0, -3);
        ctx.restore();
      }
    }
    ctx.restore();

    // 2. Draw Nodes + Collision-Free Labels
    let hoveredNode = null;
    const labelQueue = [];
    for (const n of S.nodes) {
      if (!vis.has(n.id)) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      const sp = worldToScreen(p.x, p.y);
      const r = Math.max(5, n.r * S.cam.z);
      if (sp.x < -80 || sp.x > w + 80 || sp.y < -80 || sp.y > h + 80) continue;

      const isSel = S.selected.has(n.id);
      const isHov = S.hoverId === n.id;
      const inFocus = !focusSet || focusSet.has(n.id);
      const dim = !inFocus || (selHighlight && !selNeighbors.has(n.id));
      if (isHov) hoveredNode = { n, sp, r };

      ctx.save();
      ctx.globalAlpha = dim ? 0.14 : 1;

      // Severity halo for high-severity or HTTP attacks
      if (!dim && (n.sev === "high" || n.layer === "key" || isSel)) {
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, r + (isSel ? 6 : 4), 0, Math.PI * 2);
        ctx.fillStyle = isSel ? "rgba(34, 211, 238, 0.25)" :
          (n.layer === "key" ? "rgba(34, 211, 238, 0.18)" : "rgba(239, 68, 68, 0.22)");
        ctx.fill();
      }

      // Node shape (hexagon for Log Source, circle for others)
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

      // Crisp border ring
      ctx.lineWidth = isSel ? 2.6 : (isHov ? 2.2 : 1.4);
      ctx.strokeStyle = isSel ? "#ffffff" : (isHov ? "#e2e8f0" : "#0b0e17");
      ctx.stroke();

      // Inner vector icon when large enough
      if (r >= 9) drawIcon(ctx, n.icon, sp.x, sp.y, r);

      // Pin dot indicator
      if (S.pinned.has(n.id)) {
        ctx.beginPath();
        ctx.arc(sp.x + r * 0.72, sp.y - r * 0.72, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = "#f8fafc";
        ctx.fill();
        ctx.strokeStyle = "#0b0e17";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      const showLbl = isSel || n.layer === "key" || n.layer === "source" ||
        (S.cam.z >= 0.7 && (n.sev === "high" || n.deg >= 3)) || S.cam.z >= 0.95;
      if (showLbl && !isHov && !dim) {
        const prio = isSel ? 0 : (n.layer === "key" ? 1 : (n.layer === "source" ? 2 : (n.sev === "high" ? 3 : 4)));
        labelQueue.push({ n, sp, r, isSel, prio });
      }
      ctx.restore();
    }

    // 2b. Collision-free label pass (highest priority first so labels never mash together)
    labelQueue.sort((a, b) => a.prio - b.prio || b.n.deg - a.n.deg);
    const placed = [];
    for (const item of labelQueue) {
      const { n, sp, r, isSel } = item;
      ctx.font = (n.layer === "key" || isSel ? "600 " : "500 ") + "11.5px system-ui, -apple-system, sans-serif";
      const lbl = truncMid(n.label, 28);
      const tw = ctx.measureText(lbl).width;
      const lx = sp.x + r + 6, ly = sp.y + 4;
      const box = { x0: lx - 4, y0: ly - 12, x1: lx + tw + 4, y1: ly + 4 };
      if (!isSel && placed.some((b) => !(box.x1 < b.x0 || box.x0 > b.x1 || box.y1 < b.y0 || box.y0 > b.y1))) {
        continue;
      }
      placed.push(box);
      ctx.fillStyle = "rgba(11, 14, 23, 0.82)";
      ctx.fillRect(box.x0, box.y0, box.x1 - box.x0, box.y1 - box.y0);
      ctx.fillStyle = isSel ? "#ffffff" : (n.layer === "key" ? "#67e8f9" : "#dbe4f3");
      ctx.fillText(lbl, lx, ly);
    }

    // 3. Draw Hover Pill on top of everything
    if (hoveredNode) {
      drawHoverPill(ctx, hoveredNode.n.label + (hoveredNode.n.sublabel ? " · " + hoveredNode.n.sublabel : ""),
        hoveredNode.sp.x, hoveredNode.sp.y, hoveredNode.r);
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

  // ── Selection & Cross-Pane Sync ────────────────────────────────────────────
  function selectNode(id, additive) {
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

  function clearSelection() {
    S.selected.clear();
    S.primaryId = null;
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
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
        S.drag = { type: "pan", start: pt, cam0: { ...S.cam }, moved: false };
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
          S.cam.x = d.cam0.x - (pt.x - d.start.x) / S.cam.z;
          S.cam.y = d.cam0.y - (pt.y - d.start.y) / S.cam.z;
          renderCanvas();
        } else if (d.type === "node" && d.moved) {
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
        if (hid !== S.hoverId) {
          S.hoverId = hid;
          canvas.classList.toggle("pointer", Boolean(hid));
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
        clearSelection();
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
      const pt = relPos(ev);
      const before = screenToWorld(pt.x, pt.y);
      const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
      S.cam.z = Math.max(0.14, Math.min(3.5, S.cam.z * factor));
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
        const sevCol = s.sev === "high" ? TYPE_COLOR.high : (s.sev === "medium" ? TYPE_COLOR.med : TYPE_COLOR.source);
        const row = el("div", {
          class: "pal-src" + (active ? " on" : ""),
          title: s.name + " · " + s.events + " events · " + (s.episodes || []).length + " episodes",
          onclick: () => { selectNode(nid, false); panToNode(nid); },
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
          el("span", { class: "pal-dot", style: { background: TYPE_COLOR.key } }),
          el("span", { class: "pal-src-name", text: k.label }),
          el("span", { class: "pal-badge", text: String(k.deg) })));
      }
      body.appendChild(gEl);
    }
  }

  // ── Floating Graph Filters Popover (OGI-style) ─────────────────────────────
  function renderDensityBar(shownCount) {
    let bar = $("#ws-density");
    const stage = $("#ws-canvas");
    if (!stage) return;
    if (!bar) {
      bar = el("div", { class: "ws-density", id: "ws-density", hidden: true });
      stage.appendChild(bar);
    }
    if (S.foldedCount <= 0 && !S.showAllNodes && !S.chainOnly) {
      bar.hidden = true;
      return;
    }
    clearEl(bar);
    const msg = S.foldedCount > 0
      ? ("Linked & relevant: " + shownCount + " nodes (" + S.foldedCount + " unlinked artifacts hidden)")
      : ("Showing all " + shownCount + " nodes");
    bar.appendChild(el("span", { text: msg }));
    bar.appendChild(el("button", {
      class: S.showAllNodes ? "on" : "",
      text: S.showAllNodes ? "Linked & relevant only" : "Show all",
      onclick: () => { S.showAllNodes = !S.showAllNodes; runLayout(S.layout, true); },
    }));
    bar.appendChild(el("button", {
      class: S.chainOnly ? "on" : "",
      text: S.chainOnly ? "All episodes" : "Chain only",
      onclick: () => { S.chainOnly = !S.chainOnly; runLayout(S.layout, true); },
    }));
    bar.hidden = false;
  }

  function renderFiltersPop() {
    const pop = $("#ws-filters-pop");
    if (!pop) return;
    clearEl(pop);

    const layerDefs = [
      ["key", "Key Entities", TYPE_COLOR.key],
      ["source", "Log Sources", TYPE_COLOR.source],
      ["entity", "Signal Entities", TYPE_COLOR.ip],
      ["episode", "Attack Episodes", TYPE_COLOR.high],
      ["http", "HTTP Payloads", TYPE_COLOR.http],
      ["cred", "Credentials", TYPE_COLOR.cred],
    ];
    pop.appendChild(el("div", { class: "flt-sec", text: "Graph Layers" }));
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

    pop.appendChild(el("div", { class: "flt-sec", text: "Episode Severity" }));
    for (const sev of ["high", "medium", "low"]) {
      const cb = el("input", {
        type: "checkbox", checked: S.sevs[sev],
        onchange: (ev) => { S.sevs[sev] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: TYPE_COLOR[sev] } }),
        el("span", { text: sev.toUpperCase() })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Display" }));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showAllNodes, onchange: (ev) => { S.showAllNodes = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Include unlinked artifacts" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.chainOnly, onchange: (ev) => { S.chainOnly = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Attack chain episodes only" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showEdgeLabels, onchange: (ev) => { S.showEdgeLabels = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Edge labels" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.fadeUnselected, onchange: (ev) => { S.fadeUnselected = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Fade unselected" })));
  }

  // ── Right Sidebar: Context Inspector (OGI-style) ───────────────────────────
  function renderInspector() {
    const host = $("#ws-inspector");
    if (!host) return;
    clearEl(host);
    const snap = S.snap;
    if (!snap) return;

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

      if (snap.how_it_started) {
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

      body.appendChild(el("div", { class: "ins-sec", text: "Tips" }));
      body.appendChild(el("div", { class: "ins-k", text: "Click any node to inspect properties & connections. Right-click a node to run Splunk transforms, focus 1-hop/2-hop, pin, or mark baseline. Shift+drag selects multiple nodes." }));
      host.appendChild(body);
      return;
    }

    // Selected Node Header
    const actions = el("div", { class: "ins-actions" });
    if (!OFFLINE && (n.layer === "entity" || n.layer === "key")) {
      actions.appendChild(el("button", { class: "primary", text: "⚡ Expand in Splunk", onclick: () => expandEntityInSplunk(n.data.value || n.label) }));
    }
    if (n.layer === "episode") {
      actions.appendChild(el("button", {
        text: n.data.marked ? "↺ Restore" : "⊘ Baseline",
        onclick: () => toggleBaselineMark(n.data),
      }));
      actions.appendChild(el("button", { text: "⏱ Peak", onclick: () => zoomTimelineToEpisode(n.data) }));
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
    } else if (n.layer === "episode") {
      addKv(kv, "Source", n.data.source || "—");
      addKv(kv, "State", n.data.state + (n.data.marked ? " (marked baseline)" : ""));
      addKv(kv, "Amount", n.data.amount || "—");
      addKv(kv, "Hosts", (n.data.hosts || []).join(", ") || "—");
      addKv(kv, "Why", n.data.why || "—");
    } else if (n.layer === "http") {
      addKv(kv, "Category", n.data.category_label);
      addKv(kv, "Stage", n.data.stage);
      addKv(kv, "Target", n.data.site || "—");
      addKv(kv, "Requests", fmtNum(n.data.requests));
      addKv(kv, "Source IPs", (n.data.source_ips || []).join(", ") || "—");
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

    // Episode summary or HTTP payload samples
    if (n.layer === "episode" && n.data.summary) {
      body.appendChild(el("div", { class: "ins-sec", text: "Summary" }));
      body.appendChild(el("div", { class: "dk-ans-txt", text: n.data.summary }));
    }
    if (n.layer === "http" && (n.data.items || []).length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Decoded Payloads (" + n.data.items.length + ")" }));
      for (const p of n.data.items.slice(0, 6)) {
        body.appendChild(el("div", { class: "code-snip", style: { marginBottom: "5px" }, text: (p.param ? p.param + "=" : "") + p.decoded }));
      }
      body.appendChild(el("button", {
        class: "dk-btn", text: "Open in HTTP & Network tab →",
        onclick: () => switchTab("http"),
      }));
    }

    // Connections list (OGI style)
    const conns = S.edges.filter((e) => e.from === n.id || e.to === n.id);
    body.appendChild(el("div", { class: "ins-sec", text: "Connections (" + conns.length + ")" }));
    if (!conns.length) {
      body.appendChild(el("div", { class: "ins-k", text: "No visible connections." }));
    } else {
      for (const e of conns.slice(0, 60)) {
        const out = e.from === n.id;
        const other = S.nodeMap.get(out ? e.to : e.from);
        if (!other) continue;
        body.appendChild(el("div", {
          class: "ins-conn",
          onclick: () => { selectNode(other.id, false); panToNode(other.id); },
        },
          el("span", { class: "ins-conn-rel", text: (out ? (e.label + " →") : ("← " + e.label)) }),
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
    const httpCnt = ((snap.http_analysis || {}).stats || {}).matched_payloads || 0;
    const credCnt = (S.creds || []).length;
    const evCnt = (snap.episodes || []).reduce((acc, e) => acc + Math.max(1, (e.events || []).length), 0);

    const setTab = (name, label, cnt, alert) => {
      const b = $("#ws-dock-tabs button[data-tab='" + name + "']");
      if (!b) return;
      clearEl(b);
      b.appendChild(document.createTextNode(label));
      if (cnt !== null && cnt !== undefined) {
        b.appendChild(el("span", { class: "tab-cnt" + (alert && cnt > 0 ? " alert" : ""), text: String(cnt) }));
      }
    };
    setTab("timeline", "Timeline", Object.keys(snap.series || {}).length || null, false);
    setTab("chain", "Attack Chain", sigEps, sigEps > 0);
    setTab("events", "Key Events", evCnt, false);
    setTab("http", "HTTP & Network", httpCnt, httpCnt > 0);
    setTab("entities", "Entities & Creds", credCnt || (snap.indicators || []).length, credCnt > 0);
  }

  function renderDock() {
    const host = $("#ws-report");
    if (!host || !S.snap || S.activeTab === "timeline") return;
    clearEl(host);
    if (S.activeTab === "chain") renderAttackChain(host);
    else if (S.activeTab === "events") renderKeyEvents(host);
    else if (S.activeTab === "http") renderHttpTab(host);
    else if (S.activeTab === "entities") renderEntitiesTab(host);
  }

  function filteredEpisodes() {
    const snap = S.snap;
    if (!snap) return [];
    const selN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    return (snap.episodes || []).filter((e) => {
      if (!S.showBase && (e.state === "base" || e.marked)) return false;
      if (S.tl.playhead !== null && !nodeInTime({ t0: e.t, t1: e.t1 || e.t, layer: "episode" })) return false;
      if (selN && selN.layer === "source" && e.source !== selN.data.name) return false;
      return true;
    });
  }

  function renderAttackChain(host) {
    const snap = S.snap;
    const answers = snap.answers || [];
    if (answers.length) {
      const g = el("div", { class: "dk-grid-ans" });
      for (const a of answers) {
        g.appendChild(el("div", { class: "dk-ans sev-" + (a.sev || "info") },
          el("div", { class: "dk-ans-lbl", text: a.label }),
          el("div", { class: "dk-ans-txt", text: a.text })));
      }
      host.appendChild(g);
    }

    const eps = filteredEpisodes();
    host.appendChild(el("div", { class: "dk-sec-title", text: "Attack Chain & Signal Episodes (" + eps.length + ")" }));
    if (!eps.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No signal episodes match the current filters or playhead window." }));
    } else {
      for (const ep of eps) {
        const nid = "ep:" + ep.id;
        const on = S.selected.has(nid);
        const card = el("div", {
          class: "dk-card sev-" + (ep.sev || "low") + (on ? " on" : "") + (ep.marked ? " marked" : ""),
          onclick: () => { selectNode(nid, false); panToNode(nid); },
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
            ep.creds && ep.creds.length ? el("span", { class: "badge b-cred", text: "Creds: " + ep.creds.join(", ") }) : null));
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
          let summary = evRow[3], fields = evRow[4];
          if (!summary) {
            const ci = clientInterpretEvent(raw, ep);
            summary = ci.summary;
            fields = ci.fields;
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

    if (!rows.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No key events match the current filter." }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Time (UTC)" }), el("th", { text: "Ep" }), el("th", { text: "Sev" }),
        el("th", { text: "Log Source" }), el("th", { text: "Host" }), el("th", { text: "Interpreted Event" }))));
    const tbody = el("tbody");
    for (const r of rows.slice(0, 300)) {
      const nid = "ep:" + r.ep.id;
      const cell = el("td");
      cell.appendChild(el("div", { class: "ev-interp", text: r.summary }));
      const fEntries = Object.entries(r.fields || {}).slice(0, 7);
      if (fEntries.length) {
        const chips = el("div", { class: "ev-chips" });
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
      tbody.appendChild(el("tr", {
        class: S.selected.has(nid) ? "on" : "",
        onclick: () => { selectNode(nid, false); panToNode(nid); },
      },
        el("td", { class: "mono", style: { whiteSpace: "nowrap" }, text: utc(r.t, true) }),
        el("td", { class: "mono", text: r.ep.id }),
        el("td", null, el("span", { class: "badge b-" + (r.ep.sev || "low"), text: (r.ep.sev || "low").toUpperCase() })),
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

    const metaLine = "Scanned " + fmtNum(st.total_http_events || 0) + " HTTP log events · " +
      (st.from_http_logs || 0) + " matched via Payload Analyzer (HTTP logs) · " +
      (st.from_network_runs || 0) + " from dedicated Network runs";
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
        el("th", { text: "Stage" }), el("th", { text: "Category" }), el("th", { text: "Origin" }),
        el("th", { text: "Target" }), el("th", { text: "Param & Decoded Payload" }),
        el("th", { text: "Source IPs" }), el("th", { text: "Status" }), el("th", { text: "Reqs" }))));
    const tbody = el("tbody");
    for (const it of rows.slice(0, 250)) {
      const nid = "http:" + it.category + "|" + it.stage + "|" + (it.site || "");
      tbody.appendChild(el("tr", {
        class: S.selected.has(nid) ? "on" : "",
        onclick: () => { if (S.nodeMap.has(nid)) { selectNode(nid, false); panToNode(nid); } },
      },
        el("td", null, el("span", { class: "badge b-" + (it.sev || "low"), text: it.stage.toUpperCase() })),
        el("td", null, el("span", { class: "badge b-http", text: it.category_label })),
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

  function renderEntitiesTab(host) {
    const snap = S.snap;
    const tb = el("div", { class: "dk-toolbar" });
    const subs = [
      ["indicators", "Signal Indicators (" + (snap.indicators || []).length + ")"],
      ["creds", "Credentials Found (" + (S.creds || []).length + ")"],
      ["logons", "Logons (" + ((snap.logons || {}).rows || []).length + ")"],
    ];
    for (const [k, label] of subs) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.entSubTab === k ? " on" : ""),
        text: label,
        onclick: () => { S.entSubTab = k; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (S.entSubTab === "creds") {
      if (!S.creds.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No credentials found in this investigation." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Ref" }), el("th", { text: "Verdict" }), el("th", { text: "Account" }),
          el("th", { text: "Value" }), el("th", { text: "Hosts" }), el("th", { text: "Action" }))));
      const tbody = el("tbody");
      for (const c of S.creds) {
        const nid = "cred:" + c.ref;
        const canExpand = !OFFLINE && c.verdict === "clear" && c.value;
        tbody.appendChild(el("tr", {
          onclick: () => { if (S.nodeMap.has(nid)) { selectNode(nid, false); panToNode(nid); } },
        },
          el("td", { class: "mono", text: c.ref }),
          el("td", null, el("span", { class: "badge " + (c.verdict === "clear" ? "b-high" : "b-low"), text: c.verdict })),
          el("td", { class: "mono", text: c.account || "not named" }),
          el("td", { class: "mono", text: c.value || "—" }),
          el("td", { class: "mono", text: (c.hosts || []).join(", ") || "—" }),
          el("td", null,
            canExpand ? el("button", {
              class: "dk-btn", text: "⚡ Expand",
              onclick: (ev) => { ev.stopPropagation(); expandEntityInSplunk(c.value); },
            }) : el("span", { class: "ins-k", text: c.why || "—" }))));
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    } else if (S.entSubTab === "logons") {
      const lg = snap.logons || {};
      if (lg.summary) host.appendChild(el("div", { class: "dk-ans-txt", style: { marginBottom: "8px" }, text: lg.summary }));
      const rows = lg.rows || [];
      if (!rows.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No logon summary rows recorded." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Account" }), el("th", { text: "Host" }), el("th", { text: "OK" }),
          el("th", { text: "Fail" }), el("th", { text: "Lock" }), el("th", { text: "Sources" }))));
      const tbody = el("tbody");
      for (const r of rows) {
        tbody.appendChild(el("tr", null,
          el("td", { class: "mono", text: r.account }),
          el("td", { class: "mono", text: r.host }),
          el("td", { class: "mono", text: String(r.ok) }),
          el("td", { class: "mono", text: String(r.bad) }),
          el("td", { class: "mono", text: String(r.locked) }),
          el("td", { class: "mono", text: r.sources })));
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
            const nid = "ent:" + r.typ + ":" + firstVal.toLowerCase();
            if (S.nodeMap.has(nid)) { selectNode(nid, false); panToNode(nid); }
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
  function initTimelineRange() {
    const snap = S.snap;
    if (!snap) return;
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
    S.tl.z0 = a;
    S.tl.z1 = b;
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
        fill: topSev === 0 ? TYPE_COLOR.high : (topSev === 1 ? TYPE_COLOR.med : TYPE_COLOR.source),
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
        const sel = S.selected.has("ep:" + ep.id);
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
          selectNode("ep:" + ep.id, false);
          panToNode("ep:" + ep.id);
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

  function syncTlSelection() {
    const btn = $("#tl-peak");
    if (!btn) return;
    const n = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    btn.disabled = !(n && n.layer === "episode");
  }

  function stepEpisode(dir) {
    const eps = (S.snap.episodes || []).filter((e) => S.showBase || (e.state !== "base" && !e.marked));
    if (!eps.length) return;
    const curN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    let idx = curN && curN.layer === "episode" ? eps.findIndex((e) => e.id === curN.data.id) : (dir > 0 ? -1 : eps.length);
    idx = (idx + dir + eps.length) % eps.length;
    const ep = eps[idx];
    selectNode("ep:" + ep.id, false);
    panToNode("ep:" + ep.id);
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
      d.appendChild(el("div", { class: "ins-k", text: "No episodes marked as baseline yet. Right-click any episode node or click Baseline on an Attack Chain card." }));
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
      const pdf = $("#ws-export-pdf"); if (pdf) pdf.href = base + "?what=pdf";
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
    onClick("#ws-zoom-in", () => { S.cam.z = Math.min(3.5, S.cam.z * 1.25); renderCanvas(); });
    onClick("#ws-zoom-out", () => { S.cam.z = Math.max(0.14, S.cam.z / 1.25); renderCanvas(); });
    onClick("#ws-fit", fitGraph);
    onClick("#ws-relayout", () => { S.pinned.clear(); runLayout(S.layout, true); });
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
      const n = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
      if (n && n.layer === "episode") zoomTimelineToEpisode(n.data);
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
  function applySnapshot(snap, creds) {
    S.snap = snap;
    S.creds = Array.isArray(creds) ? creds : [];
    const emp = $("#ws-empty");
    if (emp) emp.hidden = true;

    initTimelineRange();
    buildGraph();
    syncMarkedBtn();
    syncHiddenBtn();
    syncFocusBtn();
    updateTabBadges();
    renderPalette();
    renderInspector();
    fitGraph();
    if (S.activeTab === "timeline") renderTimeline();
    else renderDock();

    if (snap.jobs_running > 0) {
      setStatus(snap.jobs_running + " Splunk job" + (snap.jobs_running === 1 ? "" : "s") + " running…", true);
      startPolling();
    } else {
      setStatus("", false);
      stopPolling();
    }
  }

  function showEmpty(msg) {
    const emp = $("#ws-empty");
    if (!emp) return;
    clearEl(emp);
    emp.appendChild(el("strong", { text: "No analysis snapshot yet" }));
    emp.appendChild(el("div", { text: msg || "Drop an entity above or from the left palette to start mapping this investigation in Splunk." }));
    emp.hidden = false;
  }

  async function fetchLive() {
    if (OFFLINE || !SLUG) return;
    try {
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace");
      const d = await r.json();
      if (!r.ok) {
        showEmpty(d.jobs_running ? ("Analysis running (" + d.jobs_running + " job)…") : d.message);
        if (d.jobs_running > 0) {
          setStatus(d.jobs_running + " job running…", true);
          startPolling();
        }
        return;
      }
      let creds = S.creds;
      try {
        const cr = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/report");
        if (cr.ok) {
          const cd = await cr.json();
          creds = cd.creds || [];
        }
      } catch (_) { /* ignore */ }
      applySnapshot(d, creds);
    } catch (e) {
      setStatus("Offline or unreachable: " + e.message, false);
    }
  }

  function startPolling() {
    if (OFFLINE || S.pollTimer) return;
    S.pollTimer = setInterval(fetchLive, 3500);
  }

  function stopPolling() {
    if (S.pollTimer) { clearInterval(S.pollTimer); S.pollTimer = null; }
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
