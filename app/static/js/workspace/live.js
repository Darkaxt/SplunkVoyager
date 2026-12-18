/* Workspace script, part live: Snapshot loading, live polling and boot (the last part: it starts the workspace). Load order: pages.WS_JS. */
"use strict";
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

  function showEmpty(msg, heading) {
    const emp = $("#ws-empty");
    if (!emp) return;
    clearEl(emp);
    emp.appendChild(el("strong", { text: heading || "No analysis snapshot yet" }));
    emp.appendChild(el("div", { text: msg || "Drop an entity above or from the left palette to start mapping this investigation in Splunk." }));
    emp.hidden = false;
  }

  function reportProblem(kind, state, reason, step) {
    if (OFFLINE || !SLUG) return;
    try {
      fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/problem", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, state, reason, step }),
        keepalive: true,
      }).catch(() => {});
    } catch (_) { /* ignore */ }
  }

  let wsFetchBusy = false;
  let wsEtag = null;
  let wsFailStreak = 0;

  async function fetchLive() {
    if (OFFLINE || !SLUG || wsFetchBusy) return;
    if (document.hidden && S.snap) return;
    wsFetchBusy = true;
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), 120000) : null;
    let step = "fetch";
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
      step = "parse";
      let d = null;
      try {
        d = await r.json();
      } catch (parseErr) {
        const reason = !r.ok ? (r.status >= 500 ? "http_5xx" : "http_4xx") : "parse";
        reportProblem("workspace", "failed", reason, step);
        const msg = !r.ok ? ("Server error (HTTP " + r.status + ")") : ("Invalid workspace response: " + parseErr.message);
        setStatus(msg, false);
        if (!S.snap) showEmpty(msg, "Workspace failed to load");
        return;
      }
      if (!r.ok) {
        wsFailStreak = 0;
        if (r.status === 409 || r.status === 503) {
          const msg = d.message || "Workspace busy; retrying…";
          setStatus(msg, true);
          if (!S.snap) showEmpty(msg, "Workspace busy");
          startPolling();
          return;
        }
        if (r.status >= 500) {
          reportProblem("workspace", "failed", "http_5xx", "fetch");
          setStatus(d.message || ("Server error (HTTP " + r.status + ")"), false);
          if (!S.snap) showEmpty(d.message || ("Server error (HTTP " + r.status + ")"), "Workspace failed to load");
          return;
        }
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
        const cr = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/report?creds=1", {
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
      step = "render";
      applySnapshot(d, creds, { isRefresh: Boolean(S.snap) });
    } catch (e) {
      wsFailStreak += 1;
      const isAbort = e && e.name === "AbortError";
      const reason = step === "render" ? "render" : (isAbort ? "timeout" : "network");
      reportProblem("workspace", "failed", reason, step);
      if (wsFailStreak >= 2 || !S.snap) {
        const prefix = step === "render" ? "Workspace render error: " : (isAbort ? "Workspace load timed out: " : "Offline or unreachable: ");
        const msg = prefix + (e && e.message ? e.message : String(e));
        setStatus(msg, false);
        if (!S.snap) showEmpty(msg, "Workspace failed to load");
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
