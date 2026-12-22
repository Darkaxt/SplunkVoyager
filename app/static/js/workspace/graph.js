/* Workspace script, part graph: Graph construction from the snapshot, the relation synthesizer for old snapshots, visibility, edge bundling and focus filtering. Load order: pages.WS_JS. */
"use strict";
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
    // Only snapshots that predate the field need a fallback. An empty list is a result.
    if ("relations" in snap) return Array.isArray(snap.relations) ? snap.relations : [];
    const rels = [];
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
        for (const ip of Array.isArray(it.source_ips) ? it.source_ips : []) {
          if (typeof ip !== "string" || !/[.:]/.test(ip) || /[^0-9a-f:.]/i.test(ip)) continue;
          pushRel("ip", ip, "host", it.site, lbl, "http", it.sev || "medium",
            { relevant: relFlag, episodes: it.episodes || [], sources: it.log_sources || [it.log_source].filter(Boolean), count: it.requests, t0: it.t0, t1: it.t1, summary: it.summary });
        }
      }
    }
    for (const ep of snap.episodes || []) {
      const isBase = ep.state === "base" || ep.marked;
      const isRel = !isBase && (ep.state === "chain" || (ep.group !== null && ep.group !== undefined) || ep.sev === "high" || (ep.creds && ep.creds.length > 0));
      const lbl = (ep.detections && ep.detections[0]) || ep.headline || ep.what || "Activity";
      const epKeys = Array.isArray(ep.key_entities) ? ep.key_entities : [];
      const hosts = Array.isArray(ep.hosts) ? ep.hosts : [];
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

