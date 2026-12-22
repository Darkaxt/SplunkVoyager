/* Workspace script, part live: Snapshot loading, live polling and boot (the last part: it starts the workspace). Load order: pages.WS_JS. */
"use strict";
  // ── Data Loading & Live Polling ────────────────────────────────────────────
  function snapshotDataSig(snap, creds) {
    if (!snap) return "";
    const marked = (snap.episodes || []).filter((e) => e.marked).map((e) => e.id).join(",");
    return [snap.generation || "", snap.written || 0, (snap.episodes || []).length,
      (snap.relations || []).length, (snap.keys || []).length, (creds || []).length, marked].join("|");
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

  async function applySnapshot(snap, creds, opts) {
    const isRefresh = Boolean(opts && opts.isRefresh);
    S.snap = snap;
    S.creds = Array.isArray(creds) ? creds : [];
    S.lastDataSig = snapshotDataSig(snap, S.creds);
    const emp = $("#ws-empty");
    if (emp) emp.hidden = true;

    if (!isRefresh) await loadStage("Building the graph…");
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
    if (!isRefresh) await loadStage("Drawing the timeline…");
    if (S.activeTab === "timeline") renderTimeline();
    else renderDock();
    finishLoading();
  }

  function showEmpty(msg, heading) {
    const emp = $("#ws-empty");
    if (!emp) return;
    clearEl(emp);
    emp.appendChild(el("strong", { text: heading || "No analysis snapshot yet" }));
    emp.appendChild(el("div", { text: msg || "Drop an entity above or from the left palette to start mapping this investigation in Splunk." }));
    emp.hidden = false;
  }

  function reportProblem(kind, state, reason, step, timings) {
    if (OFFLINE || !SLUG) return;
    try {
      fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/problem", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind, state, reason, step, timings }),
        keepalive: true,
      }).catch(() => {});
    } catch (_) { /* ignore */ }
  }

  const loadBox = $("#ws-load");
  const loadBar = loadBox.querySelector("progress");
  const loadLabel = loadBox.querySelector("strong");
  const retryButton = $("#ws-retry");

  function loading(label, detail = "", done = 0, total = 0) {
    loadBox.hidden = false;
    if (loadLabel.textContent !== label) loadLabel.textContent = label;
    $("#ws-load-detail").textContent = detail;
    retryButton.hidden = true;
    loadBar.hidden = false;
    if (total) {
      loadBar.max = total;
      loadBar.value = done;
    } else loadBar.removeAttribute("value");
  }

  function yieldToView() {
    if (document.hidden) return;
    return window.scheduler?.yield ? window.scheduler.yield() : new Promise(resolve => setTimeout(resolve, 0));
  }

  function loadStage(label) {
    loading(label);
    return yieldToView();
  }

  function finishLoading() {
    loadBox.hidden = true;
    $("#ws-grid").dataset.loading = "false";
    $("#ws-dock").setAttribute("aria-busy", "false");
    $("#ws-marked").disabled = !S.snap;
  }

  function loadFailure(message, reload = false) {
    loading(message, reload ? "Reload the workspace to try again." : (S.snap ? "The previous view is still open." : "Try loading the workspace again."));
    loadBar.hidden = true;
    retryButton.hidden = false;
    retryButton.onclick = () => reload ? location.reload() : fetchLive();
  }

  // Keep the live snapshot private until every batch and its matching details have arrived.
  // The read-only overview uses complete fields from the first line, never partial episode totals.
  async function readView(response, first, times, resetTimeout) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let pending = "", snap, total, complete = false;
    let lastYield = performance.now();
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      resetTimeout();
      pending += decoder.decode(chunk.value, { stream: true });
      let start = 0, end;
      while ((end = pending.indexOf("\n", start)) >= 0) {
        const before = performance.now();
        const part = JSON.parse(pending.slice(start, end));
        times.parse += performance.now() - before;
        start = end + 1;
        if (complete) throw Error("Unexpected workspace data");
        if (!snap) {
          snap = part.snapshot;
          total = part.total;
          if (!snap || !Number.isSafeInteger(total) || total < 0) throw Error("Invalid workspace header");
          snap.episodes = [];
          if (first && snap.kpis) {
            renderInspector(snap);
            for (const b of $$("#ws-inspector button")) b.disabled = true;
            await yieldToView();
          }
        } else if (Array.isArray(part)) {
          if (snap.episodes.length + part.length > total) throw Error("Unexpected episode count");
          for (const episode of part) snap.episodes.push(episode);
        } else if (part.done === true && snap.episodes.length === total) {
          complete = true;
        } else throw Error("Incomplete workspace");
        if (first && total) loading("Loading episodes…", `${snap.episodes.length.toLocaleString()} of ${total.toLocaleString()}`, snap.episodes.length, total);
        if (!document.hidden && performance.now() - lastYield > 16) {
          await yieldToView();
          lastYield = performance.now();
        }
      }
      pending = pending.slice(start);
    }
    if (!complete || pending || decoder.decode()) throw Error("Incomplete workspace");
    return snap;
  }

  let wsFetchBusy = false;
  let wsEtag = null;
  let shellTime;

  async function fetchLive() {
    if (OFFLINE || !SLUG || wsFetchBusy || (document.hidden && S.snap)) return;
    wsFetchBusy = true;
    const first = !S.snap;
    const url = "/api/inv/" + encodeURIComponent(SLUG) + "/workspace";
    const ctrl = new AbortController();
    // Bound a stalled request, not the total duration of a progressing stream.
    let timer;
    function resetTimeout() {
      clearTimeout(timer);
      timer = setTimeout(() => ctrl.abort(), 120000);
    }
    resetTimeout();
    const started = performance.now();
    if (shellTime === undefined) shellTime = started;
    const times = { shell: shellTime, parse: 0 };
    let step = "fetch", reason = "network";
    try {
      if (first) {
        $("#ws-empty").hidden = true;
        $("#ws-grid").dataset.loading = "true";
        $("#ws-dock").setAttribute("aria-busy", "true");
        $("#ws-marked").disabled = true;
        clearEl($("#ws-inspector"));
        loading("Reading the saved investigation…");
      }
      const headers = wsEtag ? { "If-None-Match": wsEtag } : {};
      const r = await fetch(url + "?view=live", { cache: "no-store", headers, signal: ctrl.signal });
      resetTimeout();
      const received = performance.now();
      times.wait = received - started;
      if (r.status === 304 && S.snap) {
        const jobs = r.headers.get("X-Workspace-Jobs");
        if (!jobs || !/^\d+$/.test(jobs)) throw Error("Missing job status");
        S.snap.jobs_running = Number(jobs);
        syncJobStatus(S.snap.jobs_running);
        finishLoading();
        return;
      }
      if (r.status === 404) {
        const d = await r.json();
        if (Number.isInteger(d.jobs_running)) {
          if (!S.snap) {
            finishLoading();
            showEmpty(d.jobs_running ? "Analysis running…" : d.message);
          } else loadFailure("The saved workspace is no longer available.");
          syncJobStatus(d.jobs_running);
          return;
        }
      }
      if (r.status === 409 || r.status === 503) {
        if (first) loadFailure("Workspace busy. Retrying…");
        setStatus("Workspace busy; retrying…", true);
        startPolling();
        return;
      }
      if (!r.ok) {
        reason = r.status >= 500 ? "http_5xx" : "http_4xx";
        throw Error("Workspace request failed");
      }
      step = "parse";
      reason = "parse";
      const tag = r.headers.get("ETag");
      if (!tag) throw Error("Missing workspace tag");
      const snap = await readView(r, first, times, resetTimeout);
      const details = performance.now();
      times.receive = Math.max(0, details - received - times.parse);
      step = "fetch";
      reason = "network";
      if (first) loading("Loading credential details…");
      resetTimeout();
      const cr = await fetch(url + "/report?creds=1", {
        cache: "no-store", headers: { "If-Match": tag }, signal: ctrl.signal,
      });
      if (cr.status === 412 || cr.status === 409 || cr.status === 503) {
        if (first) {
          clearEl($("#ws-inspector"));
          loadFailure(cr.status === 412 ? "The report changed. Retrying…" : "Workspace busy. Retrying…");
        }
        startPolling();
        return;
      }
      if (!cr.ok) {
        reason = cr.status >= 500 ? "http_5xx" : "http_4xx";
        throw Error("Details unavailable");
      }
      step = "parse";
      reason = "parse";
      const { creds } = await cr.json();
      if (!Array.isArray(creds)) throw Error("Invalid details");
      clearTimeout(timer);
      step = "render";
      reason = "render";
      const render = performance.now();
      times.details = render - details;
      // Legacy publications have a write time but no generation. Counts alone
      // cannot identify the very oldest snapshots that have neither stamp.
      if (!first && (snap.generation || snap.written) && snapshotDataSig(snap, creds) === S.lastDataSig) {
        S.snap.keepalive = snap.keepalive;
        S.snap.keepalive_url = snap.keepalive_url;
        finishLoading();
      } else {
        await applySnapshot(snap, creds, { isRefresh: !first });
      }
      wsEtag = tag;
      // A single conditional poll checks running jobs after the view is usable. A new
      // publication between the two reads will return a fresh view instead of a 304.
      startPolling();
      if (first) {
        // Observe the next frame after the dock's layout without forcing synchronous
        // reflow. A tab hidden during the measurement has no usable frame time.
        if (!document.hidden) requestAnimationFrame(() => requestAnimationFrame(() => {
          if (document.hidden) return;
          times.render = performance.now() - render;
          for (const key of Object.keys(times)) times[key] = Math.round(times[key] / 1000);
          reportProblem("workspace", "ok", null, "render", times);
        }));
      }
    } catch (e) {
      if (e.name === "AbortError") reason = "timeout";
      ctrl.abort();
      reportProblem("workspace", "failed", reason, step);
      if (first && !S.snap) clearEl($("#ws-inspector"));
      if (step === "render") stopPolling();
      loadFailure(reason === "timeout" ? "Workspace load timed out." : step === "render" ?
        "Could not draw the workspace." : step === "parse" ? "Workspace data was incomplete or invalid." :
        "Could not load the workspace.", step === "render");
    } finally {
      clearTimeout(timer);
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

  async function openExport() {
    try {
      await loadStage("Reading the saved investigation…");
      const snap = JSON.parse(($("#ws-snap") || { textContent: "null" }).textContent || "null");
      const creds = JSON.parse(($("#ws-creds") || { textContent: "[]" }).textContent || "[]");
      const marks = new Set(JSON.parse(($("#ws-marks") || { textContent: "[]" }).textContent || "[]"));
      if (!snap) {
        finishLoading();
        showEmpty("No snapshot embedded in this export.");
        return;
      }
      for (const ep of snap.episodes || []) if (marks.has(ep.id)) ep.marked = true;
      await applySnapshot(snap, creds);
    } catch (_) {
      loadFailure("Could not open this exported workspace.", true);
    }
  }

  if (OFFLINE) openExport();
  else {
    renderPalette();
    fetchLive();
  }
