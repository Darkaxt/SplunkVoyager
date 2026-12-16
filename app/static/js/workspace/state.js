/* Workspace script, part state: Visual taxonomy (entity colours, palette groups), application state S, undo/redo and saved node positions. Load order: pages.WS_JS. */
"use strict";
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

