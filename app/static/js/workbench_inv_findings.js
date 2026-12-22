/* Investigations GUI: network findings & suggested entities */
(() => {
  const WB = (window.Voyager = window.Voyager || {}).workbench || (window.Voyager.workbench = {});

  function invFindings(ctx) {
    const {$, esc, api, apiC, notice, badge} = WB._h;
    const {slug, base, getLast, triggerRefresh, triggerRender, mapValues, ensureKeepalive, rcRange, selecting} = ctx;

    const sugSelected = new Set();
    let sugItems = [];
    let sugOpen = false;       // collapsed by default
    let sugQuery = '';
    let sugType = 'all';
    function sugFiltered() {
      const q = sugQuery.trim().toLowerCase();
      return sugItems.filter(s => {
        if (sugType !== 'all' && s.kind !== sugType) return false;
        if (!q) return true;
        const hay = `${s.value || ''} ${s.meta || ''} ${s.kind_label || s.kind || ''} ${(s.sources || []).join(' ')}`.toLowerCase();
        return hay.includes(q);
      });
    }
    const sugHost = $('#em-suggested');
    if (sugHost) {
      sugHost.addEventListener('input', e => {
        const inp = e.target.closest('input[data-sug-search]');
        if (!inp) return;
        sugQuery = inp.value;
        const last = getLast();
        if (last) renderSuggested(last, true);
      });
      sugHost.addEventListener('change', e => {
        const cb = e.target.closest('input[data-sug-val]');
        if (!cb) return;
        if (cb.checked) sugSelected.add(cb.dataset.sugVal);
        else sugSelected.delete(cb.dataset.sugVal);
        const last = getLast();
        if (last) renderSuggested(last, true);
      });
      sugHost.addEventListener('click', async e => {
        const typeBtn = e.target.closest('[data-sug-type]');
        if (typeBtn) {
          sugType = typeBtn.dataset.sugType || 'all';
          const last = getLast();
          if (last) renderSuggested(last, true);
          return;
        }
        const allBtn = e.target.closest('[data-sug-all]');
        if (allBtn) {
          const vis = sugFiltered();
          const allChecked = vis.length > 0 && vis.every(s => sugSelected.has(s.value));
          vis.forEach(s => { if (allChecked) sugSelected.delete(s.value); else sugSelected.add(s.value); });
          const last = getLast();
          if (last) renderSuggested(last, true);
          return;
        }
        const mapBtn = e.target.closest('[data-sug-map]');
        if (mapBtn) {
          const vals = sugItems.map(s => s.value).filter(v => sugSelected.has(v));
          if (!vals.length) return;
          const ok = await mapValues(vals, mapBtn);
          if (ok) vals.forEach(v => sugSelected.delete(v));
          return;
        }
        const disc = e.target.closest('[data-sug-discard]');
        if (disc) {
          const val = disc.dataset.sugDiscard;
          disc.disabled = true;
          try {
            await api(`${base}/entities/suggested/discard`, {values: [val]});
            sugSelected.delete(val);
            triggerRefresh(true);
          } catch (err) { notice(err.message); disc.disabled = false; }
          return;
        }
        const head = e.target.closest('[data-sug-toggle]');
        if (head) {
          sugOpen = !sugOpen;
          const last = getLast();
          if (last) renderSuggested(last, true);
        }
      });
    }

    // findings
    const TOP = 50, PAGE = 500;
    // The page gets the first rows of each list and the totals. "Show all" pages through the whole list on the
    // server, PAGE rows at a time; a large list is read by the server's worker, so a page may answer "loading":
    // it is asked again every 2 s, and nothing waits for a whole list.
    const paged = new Map();   // "<job>:<which>" -> {job, which, offset, total, rows, loading, error}
    const pkey = (job, which) => job + ':' + which;
    async function loadPage(job, which, offset) {
      const k = pkey(job, which), old = paged.get(k) || {};
      const st = {job, which, offset, total: old.total || 0, rows: old.rows || [], loading: true, error: ''};
      paged.set(k, st); triggerRender(true);
      for (;;) {
        if (paged.get(k) !== st) return;          // closed, or another page was asked for meanwhile
        let r;
        try { r = await api(`${base}/network/${job}/findings/${which}?offset=${offset}&limit=${PAGE}`); }
        catch (err) { st.error = err.message; break; }
        if (r.loading) { await new Promise(res => setTimeout(res, 2000)); continue; }
        if (r.error) { st.error = r.error; break; }
        Object.assign(st, {rows: r.rows, total: r.total, offset: r.offset});
        break;
      }
      st.loading = false;
      if (paged.get(k) === st) { triggerRender(true); }
    }
    function reloadPaged() { for (const st of [...paged.values()]) loadPage(st.job, st.which, st.offset); }
    function pager(job, which) {
      const st = paged.get(pkey(job, which));
      if (!st) return '';
      if (st.error) return `<div class="err">${esc(st.error)}</div>`;
      if (st.loading && !st.rows.length) return '<div class="muted">Reading the list…</div>';
      const a = st.total ? st.offset + 1 : 0, b = st.offset + st.rows.length;
      const btn = (label, off, ok) => `<button class="ghost" data-page="1" data-job="${esc(job)}" data-which="${esc(which)}" data-off="${off}"${ok ? '' : ' disabled'}>${label}</button>`;
      return `<div class="listfoot">Rows ${a.toLocaleString()}-${b.toLocaleString()} of ${st.total.toLocaleString()}${st.loading ? ' (reading…)' : ''}
        ${btn('Previous', Math.max(0, st.offset - PAGE), st.offset > 0)} ${btn('Next', st.offset + PAGE, b < st.total)}</div>`;
    }
    // a paged list whose total no longer matches the run's (findings rewritten, blocklist edited): read it again
    function checkPaged(job, which, total) {
      const st = paged.get(pkey(job, which));
      if (st && !st.loading && !st.error && st.total !== total)
        setTimeout(() => loadPage(job, which, Math.min(st.offset, Math.max(0, Math.floor((total - 1) / PAGE) * PAGE))), 0);
    }
    const hideBtn = v => `<button class="ghost" data-block="${esc(v)}" title="Hide from the findings of every investigation (adds it to the blocklist in Settings)">Hide</button>`;
    function listFoot(job, kind, total, hiddenTotal) {
      const all = paged.has(pkey(job, kind)), hk = 'hidden-' + kind, hid = paged.get(pkey(job, hk));
      let h = '';
      if (total > TOP) h += `<button class="ghost" data-more="1" data-job="${esc(job)}" data-which="${kind}">${all ? `Show the top ${TOP}` : `Show all ${total.toLocaleString()}`}</button> `;
      if (hiddenTotal) h += `<button class="ghost" data-hid="1" data-job="${esc(job)}" data-which="${hk}">${hid ? 'Hide the' : 'Show the'} ${hiddenTotal.toLocaleString()} hidden by the blocklist</button>`;
      if (hid) {
        if (hid.rows.length)
          h += `<table class="t hiddenlist"><tr><th>Value</th><th>Hidden by</th></tr>${hid.rows.map(x => `<tr><td class="mono ellip" title="${esc(x.value)}">${esc(x.value)}</td><td class="mono muted">${esc(x.rule)}</td></tr>`).join('')}</table>`;
        h += pager(job, hk);
      }
      return h ? `<div class="listfoot">${h}</div>` : '';
    }
    const cnt = (total, hidTotal, all) => `${total.toLocaleString()}${total > TOP && !all ? `, top ${TOP} shown` : ''}${hidTotal ? ` · ${hidTotal.toLocaleString()} hidden` : ''}`;
    function findingsHtml(inv) {
      const mapped = new Set((inv.entities.seeds || []).map(s => s.value.toLowerCase()));
      const runs = inv.network.filter(n => n.findings || n.map || n.map_url);
      if (!runs.length) return `<div class="empty">${inv.network.length ? 'Waiting for the network analysis to finish.' : 'Run a network analysis to see attack sources and callbacks here.'}</div>`;
      return runs.map(n => {
        const f = n.findings || {};
        if (f.loading || f.error) return `<div class="nrun" style="margin-bottom:18px"><b>${esc(n.title)}</b> ${badge(n.status)}
          <div class="${f.error ? 'err' : 'muted'}" style="margin-top:6px">${f.error ? esc(f.error) : `Reading the findings (${(f.size / 2**20).toLocaleString(undefined, {maximumFractionDigits: 0})} MB)…`}</div>
          <div class="actions" style="margin-top:6px">${n.map_url ? `<a class="b" target="_blank" href="${esc(n.map_url)}">Open attack map</a>` : ''}</div></div>`;
        const cats = Object.entries(f.categories || {}).filter(([k, v]) => v && !['not_attack', 'undetermined'].includes(k));
        const mapBtn = v => mapped.has(String(v).toLowerCase()) ? '<span class="muted">mapped</span>' :
          `<button data-map="${esc(v)}">Map</button>`;
        const chk = v => mapped.has(String(v).toLowerCase()) ? '' : `<input type="checkbox" class="sel" value="${esc(v)}">`;
        const H = f.hidden || {}, HT = f.hidden_total || {};
        const tS = f.sources_total ?? (f.sources || []).length, tC = f.callbacks_total ?? (f.callbacks || []).length;
        const hsT = HT.sources ?? (H.sources || []).length, hcT = HT.callbacks ?? (H.callbacks || []).length;
        checkPaged(n.job, 'sources', tS); checkPaged(n.job, 'callbacks', tC);
        checkPaged(n.job, 'hidden-sources', hsT); checkPaged(n.job, 'hidden-callbacks', hcT);
        const pS = paged.get(pkey(n.job, 'sources')), pC = paged.get(pkey(n.job, 'callbacks'));
        const src = pS ? pS.rows : (f.sources || []).slice(0, TOP), cb = pC ? pC.rows : (f.callbacks || []).slice(0, TOP);
        return `<div class="nrun" style="margin-bottom:18px">
          ${n.mode && n.mode.mode === 'matched-only' ? `<div class="note warn" style="margin:0 0 8px">Analysed on matched parameters only (${esc(n.mode.reason)})${n.mode.slices ? `, in ${n.mode.slices} slices by site and path to stay within memory` : ''}: attack findings are complete; series cover only those parameters.${n.mode.compacted ? ' Non-attack parameters are counted, not kept, in the analysis file (the report shows the same figures).' : ''}</div>` : ''}
          <div class="toolbar"><div><b>${esc(n.title)}</b> ${badge(n.status)}
            ${cats.map(([k, v]) => `<span class="badge cat">${esc(k)} ${v}</span>`).join('')}</div>
            <div>${n.map_url ? `<a class="b" target="_blank" href="${esc(n.map_url)}">Open attack map</a>` : n.map ? `<a class="b" target="_blank" href="/inv/${slug}/files/${esc(n.map)}">Open attack map</a>` : ''}
              ${n.can_reanalyse ? `<button data-reanalyse="${esc(n.job)}" title="Run Payload Analyzer again on what this run kept (after updating it). Splunk isn't queried.">Re-analyse</button>` : ''}
              ${n.can_extend && !n.extend_pending ? `<button data-ext-net="${esc(n.job)}" title="Extend this network run backwards to an earlier start time, keeping existing windows and end bound.">Extend earlier…</button>` : ''}
              ${n.can_extend && !n.extend_pending ? `<button data-ext-net-now="${esc(n.job)}" title="Pull only the windows newer than this run's end (${esc(n.range ? rcRange(n.range) : '')}), up to the time of this click (fixed once).">Extend to now</button>` : ''}
              ${n.can_search_again ? `<button data-search-again="${esc(n.job)}" title="Query Splunk again with this run's search and range, as a new run (this one stays).">Search again</button>` : ''}
              ${f.layout === 'legacy' && n.status !== 'reanalysing' ? `<button data-convert="${esc(n.job)}" title="Write this run's findings in the current layout (one file per list), so its lists are read page by page instead of whole. The old findings.json is kept as findings.json.bak.">Convert findings</button>` : ''}
              <button class="map-sel">Map selected</button></div></div>
          ${n.extend_pending ? `<div class="note warn" style="margin:6px 0">${n.extend_pending.direction === 'later' ? 'Extension to a later end' : 'Earlier-range backfill'} did not finish (${esc(rcRange([n.extend_pending.earliest, n.extend_pending.latest]))}, ${n.extend_pending.remaining}/${n.extend_pending.total} window(s) remaining). <button class="primary" data-ext-net-finish="${esc(n.job)}">${n.extend_pending.direction === 'later' ? 'Finish extending this run' : 'Finish the earlier backfill'}</button></div>` : ''}
          ${f.credentials_total ? `<div class="note warn" style="margin:6px 0">${f.credentials_total.toLocaleString()} credential(s) seen in request URLs
            (${(f.credential_sites || []).slice(0, 5).map(esc).join(', ')}${(f.credential_sites || []).length > 5 ? ', …' : ''}).
            ${inv.report ? `See Credentials in request URLs in the <a target="_blank" href="/inv/${slug}/files/${esc(inv.report)}">incident report</a> (masked).` : ''}
            Full values: credentials.jsonl in this run's folder.</div>` : ''}
          <div class="grid2" style="margin-top:6px">
            <div><h3>Attack sources (${cnt(tS, hsT, pS)})</h3>
              ${src.length ? `<table class="t"><tr><th></th><th>Address</th><th class="right">Requests</th><th>Categories</th><th>Active</th><th></th></tr>
              ${src.map(s => `<tr><td>${chk(s.value)}</td><td class="mono">${esc(s.value)}</td><td class="right">${s.requests.toLocaleString()}</td>
                <td>${s.categories.map(c => `<span class="badge cat">${esc(c)}</span>`).join('')}</td>
                <td class="mono nowrap muted">${esc(s.first || '')}${s.last && s.last !== s.first ? '<br>' + esc(s.last) : ''}</td><td class="nowrap">${mapBtn(s.value)} ${hideBtn(s.value)}</td></tr>`).join('')}</table>` : '<div class="empty">None.</div>'}
              ${pS ? pager(n.job, 'sources') : ''}${listFoot(n.job, 'sources', tS, hsT)}</div>
            <div><h3>Callbacks and embedded hosts (${cnt(tC, hcT, pC)})</h3>
              ${cb.length ? `<table class="t"><tr><th></th><th>Value</th><th>Kind</th><th>Categories</th><th></th></tr>
              ${cb.map(c => `<tr><td>${chk(c.value)}</td><td class="mono ellip" title="${esc(c.display || c.value)}">${esc(c.display || c.value)}</td>
                <td class="muted">${esc(c.kind)}${c.internal ? ' · internal' : ''}</td>
                <td>${c.categories.map(x => `<span class="badge cat">${esc(x)}</span>`).join('')}</td><td class="nowrap">${mapBtn(c.value)} ${hideBtn(c.value)}</td></tr>`).join('')}</table>` : '<div class="empty">None.</div>'}
              ${pC ? pager(n.job, 'callbacks') : ''}${listFoot(n.job, 'callbacks', tC, hcT)}</div>
          </div></div>`;
      }).join('');
    }
    $('#nf').addEventListener('click', async e => {
      const mo = e.target.closest('[data-more]'), hi = e.target.closest('[data-hid]'), bk = e.target.closest('[data-block]');
      const pg = e.target.closest('[data-page]'), cv = e.target.closest('[data-convert]');
      if (mo || hi) {
        const {job, which} = (mo || hi).dataset;
        if (paged.has(pkey(job, which))) { paged.delete(pkey(job, which)); triggerRender(true); }
        else loadPage(job, which, 0);
        return;
      }
      if (pg) { loadPage(pg.dataset.job, pg.dataset.which, Math.max(0, +pg.dataset.off || 0)); return; }
      if (cv) {
        cv.disabled = true;
        try {
          for (;;) {
            const r = await api(`${base}/network/${cv.dataset.convert}/findings/convert`, {});
            if (!r.loading) break;
            await new Promise(res => setTimeout(res, 2000));
          }
          triggerRefresh(true);
        } catch (err) { notice(err.message); cv.disabled = false; }
        return;
      }
      if (bk) {
        const {entry} = await api('/api/blocklist/suggest', {value: bk.dataset.block});
        const v = prompt(`Hide from the findings of every investigation.\n\nBlocklist entry (edit it if needed):\n` +
          `  example.org = the domain and its subdomains · 1.2.3.0/24 = addresses · =value = this exact value`, entry);
        if (!v || !v.trim()) return;
        try { await api('/api/blocklist/add', {entry: v.trim()}); triggerRefresh(true); reloadPaged(); } catch (err) { notice(err.message); }
        return;
      }
      const exn = e.target.closest('[data-ext-net]');
      if (exn) {
        const jid = exn.dataset.extNet;
        const last = getLast();
        const runObj = ((last && last.network) || []).find(x => x.job === jid);
        const cur = runObj && runObj.range ? rcRange(runObj.range) : 'current range';
        const val = prompt(`Extend "${runObj ? runObj.title : jid}" backwards.\nCurrent range: ${cur}\n\nEnter an earlier start time (e.g. 2026-11-01 or -30d).\nOnly the missing earlier windows will be searched; existing results and end bound stay untouched:`);
        if (!val || !val.trim()) return;
        exn.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${jid}/extend`, {earliest: val.trim()}); triggerRefresh(true); }
        catch (err) { notice(err.message); exn.disabled = false; }
        return;
      }
      const exnow = e.target.closest('[data-ext-net-now]');
      if (exnow) {
        exnow.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${exnow.dataset.extNetNow}/extend`, {to_now: true}); triggerRefresh(true); }
        catch (err) { notice(err.message); exnow.disabled = false; }
        return;
      }
      const exnf = e.target.closest('[data-ext-net-finish]');
      if (exnf) {
        const jid = exnf.dataset.extNetFinish;
        exnf.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${jid}/extend`, {}); triggerRefresh(true); }
        catch (err) { notice(err.message); exnf.disabled = false; }
        return;
      }
      const sa = e.target.closest('[data-search-again]');
      if (sa) {
        sa.disabled = true;
        try { await apiC(`${base}/network/${sa.dataset.searchAgain}/search_again`, {}); triggerRefresh(); }
        catch (err) { notice(err.message); }
        sa.disabled = false;
        return;
      }
      const ra = e.target.closest('[data-reanalyse]');
      if (ra) {
        ra.disabled = true;
        try { await apiC(`${base}/network/${ra.dataset.reanalyse}/reanalyze`, {}); triggerRefresh(); }
        catch (err) { notice(err.message); }
        ra.disabled = false;
        return;
      }
      const b = e.target.closest('[data-map]');
      if (b) return mapValues([b.dataset.map], b);
      const s = e.target.closest('.map-sel');
      if (s) {
        const vals = [...s.closest('.nrun').querySelectorAll('.sel:checked')].map(c => c.value);
        if (vals.length) mapValues(vals, s);
      }
    });

    // suggested entities awaiting manual toggle confirmation (collapsible, collapsed by default, searchable & filterable)
    function renderSuggested(inv, forceList = false) {
      if (!sugHost) return;
      const list = ((inv.entities || {}).suggested) || [];
      sugItems = list;
      const valid = new Set(list.map(s => s.value));
      for (const v of [...sugSelected]) if (!valid.has(v)) sugSelected.delete(v);
      if (!list.length) {
        if (sugHost.innerHTML) sugHost.innerHTML = '';
        return;
      }
      // Count per entity kind so the collapsed header and type-filter pills stay informative
      const kindCounts = new Map();
      const kindLabels = new Map();
      for (const s of list) {
        const k = s.kind || 'other';
        kindCounts.set(k, (kindCounts.get(k) || 0) + 1);
        if (!kindLabels.has(k)) kindLabels.set(k, s.kind_label || k);
      }
      if (sugType !== 'all' && !kindCounts.has(sugType)) sugType = 'all';

      // Create the persistent shell once so typing in the search box never loses focus on 3s refreshes
      if (!sugHost.querySelector('.sug-box')) {
        sugHost.innerHTML = `<div class="sug-box">
          <div class="sug-head" data-sug-toggle="1" role="button" tabindex="0" aria-expanded="false">
            <div class="sug-head-l">
              <span class="sug-chev" data-sug-chev="1">▸</span>
              <h3 data-sug-title="1"></h3>
              <span class="muted" style="font-size:12px" data-sug-summary="1"></span>
            </div>
            <span class="muted" style="font-size:11.5px" data-sug-hint="1"></span>
          </div>
          <div class="sug-body" data-sug-body="1" hidden>
            <div class="sug-controls">
              <div class="sug-filters">
                <input type="search" class="sug-search" data-sug-search="1" placeholder="Filter addresses…" autocomplete="off" spellcheck="false">
                <div class="sug-types" data-sug-types="1"></div>
              </div>
              <div class="sug-actions">
                <button type="button" class="ghost" data-sug-all="1">Select visible</button>
                <button type="button" class="primary" data-sug-map="1" disabled>Search selected (0)</button>
              </div>
            </div>
            <div class="sug-list" data-sug-list="1"></div>
          </div>
        </div>`;
        const headEl = sugHost.querySelector('[data-sug-toggle]');
        if (headEl) {
          headEl.addEventListener('keydown', ev => {
            if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); sugOpen = !sugOpen; const last = getLast(); if (last) renderSuggested(last, true); }
          });
        }
      }

      const nSel = sugSelected.size;
      const headEl = sugHost.querySelector('[data-sug-toggle]');
      const chevEl = sugHost.querySelector('[data-sug-chev]');
      const titleEl = sugHost.querySelector('[data-sug-title]');
      const sumEl = sugHost.querySelector('[data-sug-summary]');
      const hintEl = sugHost.querySelector('[data-sug-hint]');
      const bodyEl = sugHost.querySelector('[data-sug-body]');
      const searchEl = sugHost.querySelector('input[data-sug-search]');
      const typesEl = sugHost.querySelector('[data-sug-types]');
      const allBtn = sugHost.querySelector('[data-sug-all]');
      const mapBtn = sugHost.querySelector('[data-sug-map]');
      const listEl = sugHost.querySelector('[data-sug-list]');

      if (headEl) headEl.setAttribute('aria-expanded', sugOpen ? 'true' : 'false');
      if (chevEl) chevEl.textContent = sugOpen ? '▾' : '▸';
      if (titleEl) titleEl.textContent = `Addresses to review (${list.length})`;
      if (sumEl) {
        const parts = [inv.summaries_loading ? 'Updating links…' :
          `${list.filter(s => s.same_event).length} seen in an event naming the selected entity`];
        if (nSel) parts.push(`${nSel} selected`);
        sumEl.textContent = '· ' + parts.join(' · ');
      }
      if (hintEl) hintEl.textContent = sugOpen ? 'Click to collapse' : 'Click to review & confirm';
      if (bodyEl) bodyEl.hidden = !sugOpen;
      if (searchEl && document.activeElement !== searchEl && searchEl.value !== sugQuery) searchEl.value = sugQuery;

      if (!sugOpen) return;

      const pillsHtml = [`<button type="button" class="sug-pill${sugType === 'all' ? ' on' : ''}" data-sug-type="all">All (${list.length})</button>`]
        .concat([...kindCounts.entries()].map(([k, n]) =>
          `<button type="button" class="sug-pill${sugType === k ? ' on' : ''}" data-sug-type="${esc(k)}">${esc(kindLabels.get(k))} (${n})</button>`
        )).join('');
      if (typesEl && typesEl._html !== pillsHtml) { typesEl._html = pillsHtml; typesEl.innerHTML = pillsHtml; }

      const vis = sugFiltered();
      const allVisChecked = vis.length > 0 && vis.every(s => sugSelected.has(s.value));
      if (allBtn) {
        allBtn.disabled = vis.length === 0;
        allBtn.textContent = allVisChecked ? 'Deselect visible' : (vis.length === list.length ? 'Select all' : `Select visible (${vis.length})`);
      }
      if (mapBtn) {
        mapBtn.disabled = nSel === 0;
        mapBtn.textContent = `Search selected (${nSel})`;
      }

      const rowsHtml = vis.length ? vis.map((s, i) => {
        const checked = sugSelected.has(s.value) ? ' checked' : '';
        const group = inv.summaries_loading ? 'Previous results. Updating links…' :
          s.same_event ? 'Seen in an event naming the selected entity' :
            'Seen elsewhere in this investigation. No link to the selected entity shown.';
        const heading = !i || (!inv.summaries_loading && s.same_event !== vis[i - 1].same_event) ? `<strong>${group}</strong>` : '';
        return `${heading}<div class="sug-row">
          <label><input type="checkbox" data-sug-val="${esc(s.value)}"${checked}>
            <span class="badge">${esc(s.kind_label || s.kind)}</span>
            <span class="sug-val">${esc(s.value)}</span>
            <span class="sug-meta">— ${esc(s.meta || '')}${!inv.summaries_loading && s.event_episode ? ` · Shared event in ${esc(s.event_episode)}` : ''}</span>
          </label>
          <button type="button" class="ghost" data-sug-discard="${esc(s.value)}" title="Discard and never suggest again in this investigation">Discard</button>
        </div>`;
      }).join('') : `<div class="empty">No addresses match this filter.</div>`;

      if (listEl && (listEl._html !== rowsHtml || forceList) && !selecting(listEl)) {
        listEl._html = rowsHtml;
        listEl.innerHTML = rowsHtml;
      }
    }

    return {findingsHtml, renderSuggested};
  }

  WB._invFindings = invFindings;
})();
