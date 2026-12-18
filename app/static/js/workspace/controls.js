/* Workspace script, part controls: Resizable splitters and toolbar wiring. Load order: pages.WS_JS. */
"use strict";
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
            if (typeof reportProblem === "function" && !(err && /^HTTP \d+$/.test(err.message || ""))) {
              reportProblem("pdf", "failed", "network", "export");
            }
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

