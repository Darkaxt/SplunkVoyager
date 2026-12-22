/* Investigations GUI: investigation page */
(() => {
  const WB = (window.Voyager = window.Voyager || {}).workbench || (window.Voyager.workbench = {});

  function invPage(slug) {
    const {$, esc, api, apiC, notice, fmt, badge, archivedText} = WB._h;
    const base = `/api/inv/${slug}`;
    const openLogs = new Set();
    let last = null;
    let etag = null;     // the tag of the last answer: the server says 304 while nothing changed (C5)
    let force = false;
    const ACTIVE = new Set(['running', 'waiting', 'queued']);

    // "discard and search again" says what it destroys before it does: the values of that search and its range
    const rcRange = r => r ? r.map(t => new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' ')).join(' → ') + ' UTC'
                           : 'not recorded';
    const selecting = el => { const s = getSelection(); return s && !s.isCollapsed && s.rangeCount && el.contains(s.getRangeAt(0).commonAncestorContainer); };
    const triggerRefresh = isForce => { if (isForce) force = true; refresh(); };
    const triggerRender = isForce => { if (isForce) force = true; render(last); };

    // Header menus (Maintenance / Case): mutually exclusive, close on outside click or Escape, arrow-key reachable.
    const menus = [...document.querySelectorAll('.wb-menu')];
    const closeMenus = except => {
      for (const m of menus) if (m !== except && m.open) m.open = false;
    };
    const isFocusable = target => {
      const el = target && target.nodeType === 3 ? target.parentElement : target;
      if (!el || el.nodeType !== 1 || !el.closest) return false;
      const f = el.closest('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, label[for], [tabindex]:not([tabindex="-1"]), [contenteditable]:not([contenteditable="false"])');
      return !!(f && !f.closest('[hidden]'));
    };
    for (const m of menus) {
      m.addEventListener('toggle', () => { if (m.open) closeMenus(m); });
      m.addEventListener('click', ev => {
        const btn = ev.target && ev.target.closest ? ev.target.closest('.wb-menu-pop button') : null;
        if (btn && btn.id !== 'inv-storage-details') m.open = false;
      });
      m.addEventListener('keydown', ev => {
        if (!m.open) return;
        if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
          const items = [...m.querySelectorAll('.wb-menu-pop button')]
            .filter(b => !b.hidden && !b.disabled && !b.closest('[hidden]'));
          if (!items.length) return;
          ev.preventDefault();
          const i = items.indexOf(document.activeElement);
          const next = i < 0
            ? (ev.key === 'ArrowDown' ? 0 : items.length - 1)
            : (i + (ev.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
          items[next].focus();
        }
      });
    }
    document.addEventListener('click', ev => {
      const target = ev.target && ev.target.nodeType === 3 ? ev.target.parentElement : ev.target;
      if (target && target.closest && target.closest('.wb-menu')) return;
      const open = menus.find(m => m.open);
      if (!open) return;
      closeMenus(null);
      if (!isFocusable(target)) {
        const sum = open.querySelector('summary');
        if (sum) sum.focus();
      }
    });
    document.addEventListener('keydown', ev => {
      if (ev.key !== 'Escape') return;
      const open = menus.find(m => m.open);
      if (!open) return;
      open.open = false;
      const sum = open.querySelector('summary');
      if (sum) sum.focus();
    });

    $('#inv-delete').onclick = async () => {
      $('#inv-delete').disabled = true;
      try { if (await apiC(base, {}, 'DELETE')) location.href = '/investigations'; }
      catch (e) { notice(e.message); }
      $('#inv-delete').disabled = false;
    };

    const {fmtBytes, renderReportState, onStorageJobsChange, archiveButton} = WB._invStorage({
      base, getLast: () => last, triggerRefresh, rcRange, ACTIVE,
    });

    // range editor
    $('#edit-range').onclick = e => { e.preventDefault(); $('#range-editor').style.display = ''; };
    $('#r-cancel').onclick = () => { $('#range-editor').style.display = 'none'; };
    $('#r-save').onclick = async () => {
      const inv = await api(base, {earliest: $('#r-earliest').value, latest: $('#r-latest').value}, 'PATCH');
      $('#inv-range').textContent = `${inv.earliest} → ${inv.latest}`;
      ['#na-earliest', '#na-latest', '#em-earliest', '#em-latest'].forEach((s, i) =>
        $(s).placeholder = i % 2 ? inv.latest : inv.earliest);
      $('#range-editor').style.display = 'none';
    };
    const rExtBtn = $('#r-save-extend');
    if (rExtBtn) {
      rExtBtn.onclick = async () => {
        const want = $('#r-earliest').value.trim();
        if (!want) { notice('Enter an earlier start time first.'); return; }
        rExtBtn.disabled = true;
        ensureKeepalive();
        try {
          await api(`${base}/entities/extend`, {earliest: want, update_meta: true});
          $('#range-editor').style.display = 'none';
          force = true; refresh();
        } catch (err) { notice(err.message); }
        finally { rExtBtn.disabled = false; }
      };
    }

    // network analysis form
    const naFields = () => Object.fromEntries([...document.querySelectorAll('.na-f')].map(i => [i.dataset.k, i.value.trim()]));
    const naBody = () => ({base: $('#na-base').value, extract: $('#na-extract').value, fields: naFields(),
      earliest: $('#na-earliest').value.trim(), latest: $('#na-latest').value.trim(), chunk: $('#na-chunk').value,
      title: $('#na-title').value, low_memory: $('#na-low').checked});
    let tPrev;
    const preview = () => { clearTimeout(tPrev); tPrev = setTimeout(async () => {
      if (!$('#na-base').value.trim()) { $('#na-spl').textContent = '-'; return; }
      try { $('#na-spl').textContent = (await api('/api/network/preview', naBody())).spl; }
      catch (e) { $('#na-spl').textContent = e.message; }
    }, 250); };
    ['#na-base', '#na-extract'].forEach(s => $(s).addEventListener('input', preview));
    document.querySelectorAll('.na-f').forEach(i => i.addEventListener('input', preview));
    const ensureKeepalive = () => {
      if (last && last.keepalive === false && last.keepalive_url && window.Voyager && window.Voyager.openKeepalive) {
        window.Voyager.openKeepalive(last.keepalive_url, {auto: true});
      }
    };
    const kaOpenBtn = $('#keepalive-open');
    if (kaOpenBtn) {
      kaOpenBtn.onclick = () => {
        const u = last && last.keepalive_url;
        if (u && window.Voyager && window.Voyager.openKeepalive) window.Voyager.openKeepalive(u);
      };
    }

    $('#na-run').onclick = async () => {
      $('#na-err').textContent = '';
      $('#na-run').disabled = true;
      ensureKeepalive();
      try { await api(`${base}/network`, naBody()); refresh(); }
      catch (e) { $('#na-err').textContent = e.message; }
      finally { $('#na-run').disabled = false; }
    };

    // entity mapper form
    const emOpts = () => ({earliest: $('#em-earliest').value.trim(), latest: $('#em-latest').value.trim(),
      include: $('#em-include').value, max_events: $('#em-max').value, reset_range: $('#em-reset').checked});
    async function mapValues(values, btn) {
      $('#em-err').textContent = '';
      if (btn) btn.disabled = true;
      ensureKeepalive();
      try {
        if (!await apiC(`${base}/entities`, {values, ...emOpts()})) { if (btn) btn.disabled = false; return false; }
        refresh(); if (btn) btn.textContent = 'queued';
      } catch (e) { $('#em-err').textContent = e.message; if (btn) { btn.disabled = false; } return false; }
      return true;
    }
    $('#em-run').onclick = () => mapValues($('#em-values').value.split('\n').map(s => s.trim()).filter(Boolean), $('#em-run'))
      .then(ok => { $('#em-run').disabled = false; $('#em-run').textContent = 'Search and map'; if (ok) $('#em-values').value = ''; });
    $('#em-structure').onclick = async () => {
      $('#em-structure').disabled = true;
      try { await api(`${base}/structure`, {}); notice('Log structure analysis started: the reports will wait on the Sources page, nothing is sent.'); refresh(); }
      catch (err) { notice(err.message); }
      $('#em-structure').disabled = false;
    };
    $('#em-analyzers').addEventListener('click', async ev => {
      const b = ev.target.closest('[data-analyzer]');
      if (!b) return;
      b.disabled = true;
      try { await api(`${base}/analyzers/${encodeURIComponent(b.dataset.analyzer)}`, {}); refresh(); } catch (err) { notice(err.message); }
      b.disabled = false;
    });
    async function unmap(values, btn) {
      $('#em-err').textContent = '';
      if (btn) btn.disabled = true;
      try { if (await apiC(`${base}/entities`, values ? {values} : {}, 'DELETE')) { force = true; refresh(); } }
      catch (err) { $('#em-err').textContent = err.message; }
      if (btn) btn.disabled = false;
    }
    async function recreate(values, btn) {
      $('#em-err').textContent = '';
      if (btn) btn.disabled = true;
      try { await api(`${base}/parsers/refresh`, {values}); force = true; closeRecreate(); refresh(); }
      catch (err) { $('#em-err').textContent = err.message; if (btn) btn.disabled = false; }
    }
    function closeRecreate() { const b = document.getElementById('em-rc-box'); if (b) b.remove(); }
    function askRecreate(value) {
      closeRecreate();
      const info = ((last && last.entities && last.entities.recreate) || {}).searches || {};
      const one = info[value] || {with: [], range: null};
      const box = document.createElement('div');
      box.id = 'em-rc-box'; box.className = 'panel'; box.style.margin = '8px 0';
      const head = document.createElement('h2');
      head.textContent = 'Discard and search again';
      const what = document.createElement('div');
      what.textContent = 'This deletes everything this search found and runs it again in Splunk with its own '
        + 'settings. Values in this search: ' + [value, ...one.with].join(', ') + '. Range: ' + rcRange(one.range) + '.';
      const go = document.createElement('button');
      go.type = 'button'; go.className = 'primary'; go.textContent = 'Discard and search again';
      go.onclick = () => recreate([value], go);
      const no = document.createElement('button');
      no.type = 'button'; no.textContent = 'Cancel'; no.onclick = closeRecreate;
      const acts = document.createElement('div'); acts.className = 'actions'; acts.append(go, no);
      box.append(head, what, acts);
      $('#em-state').after(box);
    }
    async function extendBack(values, earliest, btn) {
      $('#em-err').textContent = '';
      if (btn) btn.disabled = true;
      ensureKeepalive();
      try {
        const body = {};
        if (earliest) body.earliest = earliest;
        if (values && values.length) body.values = values;
        await api(`${base}/entities/extend`, body);
        force = true; closeExtend(); refresh();
      } catch (err) { $('#em-err').textContent = err.message; if (btn) btn.disabled = false; }
    }
    function closeExtend() { const b = document.getElementById('em-ext-box'); if (b) b.remove(); }
    function askExtend(value) {
      closeRecreate(); closeExtend();
      const info = ((last && last.entities && last.entities.recreate) || {}).searches || {};
      const one = value ? (info[value] || {with: [], range: null}) : null;
      const box = document.createElement('div');
      box.id = 'em-ext-box'; box.className = 'panel'; box.style.margin = '8px 0';
      const head = document.createElement('h2');
      head.textContent = value ? 'Extend search backwards' : 'Extend all searches backwards';
      const what = document.createElement('div');
      what.textContent = value
        ? 'Only the missing earlier interval will be searched in Splunk; existing results, the end bound, and original settings are kept. Values in this search: '
          + [value, ...one.with].join(', ') + '. Current range: ' + rcRange(one.range) + '.'
        : 'Only the missing earlier interval will be searched in Splunk for each existing search; existing results, end bounds, original memberships, and original settings are kept.';
      const inp = document.createElement('input');
      inp.type = 'text'; inp.id = 'em-ext-earliest';
      inp.placeholder = 'Earlier start time (e.g. 2026-11-01 or -30d)';
      inp.value = ($('#em-earliest') && $('#em-earliest').value.trim()) || '';
      inp.style.margin = '6px 0';
      const go = document.createElement('button');
      go.type = 'button'; go.className = 'primary'; go.textContent = 'Extend backwards';
      go.onclick = () => {
        const e = inp.value.trim();
        if (!e) { $('#em-err').textContent = 'Enter an earlier start time.'; return; }
        extendBack(value ? [value] : [], e, go);
      };
      const no = document.createElement('button');
      no.type = 'button'; no.textContent = 'Cancel'; no.onclick = closeExtend;
      const acts = document.createElement('div'); acts.className = 'actions'; acts.append(go, no);
      box.append(head, what, inp, acts);
      $('#em-state').after(box);
      inp.focus();
    }
    const emExtBtn = $('#em-extend');
    if (emExtBtn) emExtBtn.onclick = () => askExtend(null);
    const emNowBtn = $('#em-extend-now');
    if (emNowBtn) emNowBtn.onclick = async () => {
      $('#em-err').textContent = '';
      emNowBtn.disabled = true;
      ensureKeepalive();
      try { await api(`${base}/entities/extend`, {to_now: true}); force = true; refresh(); }
      catch (err) { $('#em-err').textContent = err.message; }
      finally { emNowBtn.disabled = false; }
    };
    $('#em-clear').onclick = () => unmap(null, $('#em-clear'));
    $('#inv-paused-resume').onclick = async () => {
      const b = $('#inv-paused-resume');
      b.disabled = true;
      try { await api(`${base}/automatic/resume`, {}); force = true; refresh(); }
      catch (err) { notice(err.message); }
      b.disabled = false;
    };
    $('#em-state').addEventListener('click', e => {
      const r = e.target.closest('[data-resume-inc]');
      if (r) { mapValues([], r); return; }
      const ex = e.target.closest('[data-extend]');
      if (ex) { askExtend(ex.dataset.extend); return; }
      const exf = e.target.closest('[data-extend-finish]');
      if (exf) { extendBack([], '', exf); return; }
      const rc = e.target.closest('[data-recreate]');
      if (rc) { askRecreate(rc.dataset.recreate); return; }
      const rf = e.target.closest('[data-recreate-finish]');
      if (rf) { recreate([], rf); return; }
      const fd = e.target.closest('[data-unmap-found]');
      if (fd) { unmap(last.entities.seeds.filter(s => s.found).map(s => s.id || s.value), fd); return; }
      const b = e.target.closest('[data-unmap]');
      if (b) unmap([b.dataset.unmap], b);
    });

    const {findingsHtml, renderSuggested} = WB._invFindings({
      slug, base, getLast: () => last, triggerRefresh, triggerRender, mapValues, ensureKeepalive, rcRange, selecting,
    });

    // entity state
    function entityHtml(inv) {
      const e = inv.entities;
      const seedInfo = s => {
        if (inv.summaries_loading && s.done && !s.events) return 'counting search hits…';
        if (s.events == null) return s.done ? 'count unavailable' : (s.status === 'searching' ? 'searching…' : 'incomplete');
        const hits = Number(s.events), sources = Number(s.sources);
        const from = s.sources == null ? 'source count unavailable' : `${sources.toLocaleString()} source${sources === 1 ? '' : 's'}`;
        return `${hits.toLocaleString()} search hit${hits === 1 ? '' : 's'} · ${from}`;
      };
      const inc = e.seeds.filter(s => s.status === 'incomplete');
      const incBar = inc.length
        ? `<div class="actions" style="margin:0 0 8px"><button class="primary" data-resume-inc="1" title="Run one combined Splunk search (with URL-encoding variants) for all incomplete entities">▶ Search ${inc.length} incomplete value${inc.length === 1 ? '' : 's'} together</button></div>`
        : '';
      const found = e.seeds.filter(s => s.found).length;
      const foundBar = found
        ? `<div class="actions" style="margin:0 0 8px"><button class="danger" data-unmap-found="1" title="Remove every password and linked account that was taken from the logs, with their results. The other values stay.">Remove the ${found} value${found === 1 ? '' : 's'} found in the logs…</button></div>`
        : '';
      const rcs = e.recreate || {};
      const exs = e.extend || {};
      const rcPend = rcs.pending
        ? `<div class="actions" style="margin:0 0 8px"><span class="muted">Discard and search again did not finish (${esc(rcs.pending.phase)}): ${esc((rcs.pending.values || []).join(', '))}</span> <button class="primary" data-recreate-finish="1">Finish it</button></div>`
        : '';
      const rcSkip = Object.entries(rcs.skipped || {}).map(([v, why]) =>
        `<div class="muted" style="margin:0 0 4px">Not searched again: ${esc(v)}. ${esc(why)} were not recorded, so its search can't be made again exactly; its results stay.</div>`).join('');
      const extLater = exs.pending && exs.pending.some(p => p.direction === 'later');
      const extPend = exs.pending && exs.pending.length
        ? `<div class="actions" style="margin:0 0 8px"><span class="muted">${extLater ? 'Extension of the searches did not finish' : 'Earlier-range backfill did not finish'}: ${esc(exs.pending.map(p => `${(p.values || []).join(', ')} (${rcRange([p.earliest, p.latest])})`).join(' · '))}</span> <button class="primary" data-extend-finish="1">${extLater ? 'Finish extending the searches' : 'Finish the earlier backfill'}</button></div>`
        : '';
      const extSkip = Object.entries(exs.skipped || {}).map(([v, why]) =>
        `<div class="muted" style="margin:0 0 4px">Not extended backwards: ${esc(v)} (${esc(why)}).</div>`).join('');
      let h = e.seeds.length ? rcPend + rcSkip + extPend + extSkip + incBar + foundBar + e.seeds.map(s => `<span class="pill mono" title="asked for ${esc(s.earliest)} → ${esc(s.latest || 'now')}${s.covered ? ' · covers ' + esc(rcRange(s.covered)) : ''} · ${esc(seedInfo(s))}${s.note ? ' · ' + esc(s.note) : ''}">${esc(s.value)}
        <span class="muted">${esc(seedInfo(s))} · ${s.covered ? esc(rcRange(s.covered)) : `${esc(s.earliest)} → ${esc(s.latest || 'now')}`}</span>
        <button class="x" data-extend="${esc(s.value)}" title="Extend this search backwards…">⇤</button>
        <button class="x" data-recreate="${esc(s.value)}" title="Discard and search again…">↻</button>
        <button class="x" data-unmap="${esc(s.id || s.value)}" title="Remove this value and its Splunk results">×</button></span>`).join('') : '<div class="empty">Nothing yet.</div>';
      // O3: what the page opens is the toolbar's Report and Workbook (and each run's attack map)
      for (const [id, file] of [['#inv-report', inv.report], ['#inv-workbook', inv.workbook]]) {
        const a = $(id);
        if (a) { a.hidden = !file; if (file) a.href = `/inv/${slug}/files/${file}`; }
      }
      document.querySelectorAll('#em-analyzers [data-analyzer]').forEach(b => { b.disabled = !e.seeds.length; });
      $('#em-structure').disabled = !e.seeds.length;
      if ($('#em-extend')) $('#em-extend').disabled = !e.seeds.length;
      if ($('#em-extend-now')) $('#em-extend-now').disabled = !e.seeds.length || !!(exs.pending && exs.pending.length);
      $('#em-clear').disabled = !e.seeds.length;
      return h;
    }

    // jobs
    // time in the running step: "12m 03s", "2h 05m"
    function dur(sec) {
      sec = Math.max(0, Math.floor(sec));
      const two = n => String(n).padStart(2, '0');
      return sec >= 3600 ? `${Math.floor(sec / 3600)}h ${two(Math.floor(sec / 60) % 60)}m` : `${Math.floor(sec / 60)}m ${two(sec % 60)}s`;
    }
    // the step's clock goes on between answers (an unchanged investigation answers 304)
    setInterval(() => document.querySelectorAll('#jobs [data-since]').forEach(el => {
      el.textContent = dur((Date.now() - Number(el.dataset.since)) / 1000);
    }), 1000);
    function stageHtml(j, at) {
      if (j.status !== 'running' || j.elapsed == null) return '';
      const since = (at || Date.now()) - j.elapsed * 1000;
      const st = j.stage ? `${esc(j.stage.stage)}${j.stage.total ? ` (${j.stage.done}/${j.stage.total})` : ''} · ` : '';
      return `<div class="muted" style="font-size:11.5px">${st}<span data-since="${since}">${dur(j.elapsed)}</span></div>`;
    }
    // the 10 newest finished jobs, and every job not done; display only (nothing is removed)
    const shownJobs = (jobs, keep = 10) => { let n = 0; return jobs.filter(j => j.status !== 'done' || n++ < keep); };
    function jobsHtml(inv) {
      if (!inv.jobs.length) return '<div class="empty">No jobs yet.</div>';
      const shown = shownJobs(inv.jobs), older = inv.jobs.length - shown.length;
      return `<table class="t"><tr><th>Job</th><th>Status</th><th>Step</th><th>Started</th><th>Ended</th><th></th></tr>` +
        shown.map(j => {
          const running = ['running', 'waiting', 'queued'].includes(j.status);
          const stepName = j.steps[Math.min(j.step, j.steps.length - 1)] || '';
          const pr = j.progress ? `<div class="bar"><i style="width:${(100 * j.progress.done / j.progress.total).toFixed(1)}%"></i></div>
            <div class="muted" style="font-size:11.5px">${j.progress.done}/${j.progress.total} ${j.meta?.topup ? 'update steps' : 'Splunk windows'}</div>` : '';
          return `<tr><td><b>${esc(j.title)}</b><div class="muted mono" style="font-size:11.5px">${esc(j.kind)} · ${esc(j.id)}</div>
              ${j.error ? `<div class="err">${esc(j.error)}</div>` : ''}${j.kind === 'compact' ? `<div class="muted" data-compact-job="${esc(j.id)}"></div>` : ''}${j.rebuild_result ? `<div class="muted" data-rebuild-job="${esc(j.id)}"></div>` : ''}</td>
            <td>${badge(j.stop_requested ? 'stopping' : j.status)}${j.waiting_reason ? `<div class="muted">${esc(j.waiting_reason)}</div>` : ''}</td>
            <td>${j.status === 'done' ? `<span class="muted">${j.steps.length} steps</span>` : `${Math.min(j.step + 1, j.steps.length)}/${j.steps.length} ${esc(stepName)}`}${stageHtml(j, inv._at)}${pr}</td>
            <td class="mono nowrap muted">${esc(fmt(j.started))}</td><td class="mono nowrap muted">${esc(fmt(j.ended))}</td>
            <td class="nowrap">
              ${j.stop_requested ? '<button disabled>Stopping…</button>' : running && (j.kind !== 'discard' || j.status === 'queued') ? `<button class="danger" data-act="stop" data-j="${esc(j.id)}">Stop</button>` : ''}
              ${j.kind !== 'discard' && ['failed', 'interrupted', 'stopped'].includes(j.status) ? `<button data-act="resume" data-j="${esc(j.id)}">Resume</button>` : ''}
              <button data-log="${esc(j.id)}">${openLogs.has(j.id) ? 'Hide log' : 'Log'}</button>
              ${!running && j.kind !== 'reanalysis' ? `<button class="danger" data-act="delete" data-j="${esc(j.id)}" title="${j.kind === 'network' ? 'Remove this run: its log, export, report and re-analyses' : 'Remove this job and its log'}">✕</button>` : ''}
            </td></tr>
            ${openLogs.has(j.id) ? `<tr class="logrow"><td colspan="6" data-logslot="${esc(j.id)}"></td></tr>` : ''}`;
        }).join('') + '</table>' +
        (older ? `<div class="muted" style="font-size:11.5px">The last 10 finished jobs are shown; ${older} older finished ${older === 1 ? 'job is' : 'jobs are'} kept but not listed.</div>` : '');
    }
    $('#jobs').addEventListener('click', async e => {
      const l = e.target.closest('[data-log]');
      if (l) { openLogs.has(l.dataset.log) ? openLogs.delete(l.dataset.log) : openLogs.add(l.dataset.log); etag = null; force = true; render(last); return; }
      const a = e.target.closest('[data-act]');
      if (!a) return;
      a.disabled = true;
      try {
        const accepted = await apiC(`${base}/jobs/${a.dataset.j}/${a.dataset.act}`, {});
        const stopping = accepted && a.dataset.act === 'stop' && last?.jobs.some(j => j.id === a.dataset.j && j.kind === 'compact');
        if (stopping) a.textContent = 'Stopping…';
        else a.disabled = false;
      } catch (err) { notice(err.message); a.disabled = false; }
      force = true; refresh();
    });

    // A section is only redrawn when its content changed, and never while you are selecting text in it.
    function setHtml(el, html) {
      if (el._html === html && !force) return;
      if (selecting(el)) return;
      el._html = html; el.innerHTML = html;
    }
    const logPanels = new Map();   // job id -> {box, pre, text}
    async function copyText(text, btn) {
      try { await navigator.clipboard.writeText(text); }
      catch (e) {                 // older browsers / non-secure origins
        const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove();
      }
      btn.classList.add('done'); btn.title = 'Copied'; setTimeout(() => { btn.classList.remove('done'); btn.title = 'Copy the whole log'; }, 1200);
    }
    const CLIP = '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path fill="currentColor" d="M5.75 1h4.5c.41 0 .75.34.75.75V2h1.25C13.22 2 14 2.78 14 3.75v9.5c0 .97-.78 1.75-1.75 1.75h-8.5C2.78 15 2 14.22 2 13.25v-9.5C2 2.78 2.78 2 3.75 2H5v-.25c0-.41.34-.75.75-.75ZM5 3.5H3.75a.25.25 0 0 0-.25.25v9.5c0 .14.11.25.25.25h8.5c.14 0 .25-.11.25-.25v-9.5a.25.25 0 0 0-.25-.25H11v.75c0 .41-.34.75-.75.75h-4.5A.75.75 0 0 1 5 4.25V3.5Zm1.5-1v1h3v-1h-3Z"/></svg>';
    // Log panels are kept between refreshes (so a selection or scroll position survives) and placed in their
    // job's row after each redraw of the job table.
    function renderLogs(inv) {
      for (const [id, p] of logPanels) if (!openLogs.has(id)) { p.box.remove(); logPanels.delete(id); }
      for (const j of inv.jobs) {
        if (!openLogs.has(j.id)) continue;
        let p = logPanels.get(j.id);
        if (!p) {
          const box = document.createElement('div');
          box.className = 'logbox';
          box.innerHTML = `<button class="copyico" title="Copy the whole log">${CLIP}</button><pre class="log"></pre>`;
          const cb = box.querySelector('.copyico'); cb.onclick = async () => copyText(await api(`${base}/jobs/${j.id}/log?tail=1000000`), cb);
          p = {box, pre: box.querySelector('pre'), text: null, top: 0};
          logPanels.set(j.id, p);
        }
        const slot = document.querySelector(`#jobs [data-logslot="${CSS.escape(j.id)}"]`);
        if (slot && p.box.parentNode !== slot) {
          const top = p.pre.scrollTop || p.top;
          slot.append(p.box); p.pre.scrollTop = top;
        }
        p.top = p.pre.scrollTop;
        if (j.log == null || j.log === p.text || selecting(p.pre)) continue;
        const atEnd = p.text == null || p.pre.scrollHeight - p.pre.clientHeight - p.pre.scrollTop < 20;
        p.pre.textContent = j.log; p.text = j.log;
        if (atEnd) p.pre.scrollTop = p.pre.scrollHeight;
        p.top = p.pre.scrollTop;
      }
    }
    function renderCompactJobs(inv) {
      for (const j of inv.jobs) {
        if (j.kind !== 'compact') continue;
        const detail = document.querySelector(`#jobs [data-compact-job="${CSS.escape(j.id)}"]`);
        if (!detail || selecting(detail)) continue;
        const o = j.outcome;
        const parts = [j.meta?.by === 'automatic' ? 'Automatic' : 'Manual'];
        if (j.stop_requested) parts.push('Stop requested. Checking for an unresponsive storage worker.');
        else if (j.yield_reason) parts.push(`Stopping at a safe point: ${j.yield_reason}`);
        if (j.recovered || o?.recovered) parts.push('Interrupted round recovered');
        if (o) {
          parts.push(`${fmtBytes(o.reclaimed_bytes)} returned to disk; ${fmtBytes(o.reusable_bytes)} reusable inside the database`);
          if (o.reason) parts.push(o.reason);
        }
        const text = parts.join(' · ');
        if (detail.textContent !== text) detail.textContent = text;
      }
    }
    function renderRebuildJobs(inv) {
      for (const j of inv.jobs) {
        const result = j.rebuild_result;
        if (!result) continue;
        const detail = document.querySelector(`#jobs [data-rebuild-job="${CSS.escape(j.id)}"]`);
        if (!detail || selecting(detail)) continue;
        detail.textContent = `${result.legacy_parts} legacy export part(s) removed`;
        for (const [label, rows] of [['Unmatched baseline marks', result.unmatched], ['Retained files', result.unknown]]) {
          if (!rows.length) continue;
          const box = document.createElement('details');
          const title = document.createElement('summary');
          title.textContent = `${label} (${rows.length})`;
          const list = document.createElement('ul');
          for (const value of rows) {
            const item = document.createElement('li');
            item.textContent = value;
            list.append(item);
          }
          box.append(title, list);
          detail.append(box);
        }
      }
    }
    function render(inv) {
      if (!inv) return;
      const storageJobs = data => data.jobs.filter(j => j.kind === 'discard' || ((j.kind === 'compact' || j.meta?.report || j.meta?.topup) && ACTIVE.has(j.status)))
        .map(j => `${j.id}:${j.status}:${j.meta?.topup ? j.progress?.done : ''}`).join(',');
      if (last && storageJobs(last) !== storageJobs(inv)) {
        onStorageJobsChange();
      }
      last = inv;
      renderReportState();
      // Archived: the badge, the toggle, and the maintenance actions out of the way (the server refuses them too)
      const arch = inv.archived;
      if (archiveButton) {
        archiveButton.dataset.on = arch ? '1' : '';
        archiveButton.textContent = arch ? 'Unarchive' : 'Archive…';
      }
      const archBadge = $('#inv-archived');
      if (archBadge) {
        archBadge.hidden = !arch;
        if (arch) {
          archBadge.textContent = archivedText(arch);
          archBadge.title = arch.compaction === 'failed'
            ? `Archived; its storage compaction did not finish (${arch.compaction_error || 'see Jobs'}). It stays archived.`
            : arch.waiting ? `Archived; compaction waits: ${arch.waiting}` : 'Archived: kept for review; nothing runs on it until Unarchive';
        }
      }
      for (const id of ['#inv-rebuild', '#inv-maint-sep', '#edit-range', '#edit-range-wrap']) { const el = $(id); if (el) el.hidden = !!arch; }
      document.querySelectorAll('#inv-report-recovery [data-rebuild-action]').forEach(b => { b.hidden = !!arch; });
      $('#inv-paused').hidden = !inv.automatic_paused || !!arch;
      const runBadge = $('#inv-running');
      if (runBadge) {
        const nRun = (inv.jobs || []).filter(j => ACTIVE.has(j.status)).length;
        runBadge.hidden = !nRun;
        if (nRun) runBadge.textContent = `${nRun} job${nRun === 1 ? '' : 's'} running`;
      }
      renderSuggested(inv, force);
      setHtml($('#em-state'), entityHtml(inv));
      const sel = new Set([...document.querySelectorAll('#nf .sel:checked')].map(c => c.value));
      setHtml($('#nf'), findingsHtml(inv));
      document.querySelectorAll('#nf .sel').forEach(c => { if (sel.has(c.value)) c.checked = true; });
      $('#nf-sub').textContent = inv.network.length ? `${inv.network.length} run${inv.network.length > 1 ? 's' : ''}` : '';
      logPanels.forEach(p => { if (p.box.isConnected) p.top = p.pre.scrollTop; });
      setHtml($('#jobs'), jobsHtml(inv));
      renderCompactJobs(inv);
      renderRebuildJobs(inv);
      const sumNote = $('#em-sum-loading');
      if (sumNote) sumNote.hidden = !inv.summaries_loading;
      $('#keepalive-warn').hidden = !(inv.jobs.some(j => j.status === 'running' && j.needs_session !== false) && inv.keepalive === false);
      renderLogs(inv);
      force = false;
    }
    let busy = false;
    let failStreak = 0;
    async function refresh() {
      if (busy) return;
      busy = true;
      const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), 15000) : null;
      try {
        // ask with the tag of the last answer (none after an action: its result is wanted at once)
        const r = await fetch(base, {
          cache: 'no-store',
          headers: etag && !force ? {'If-None-Match': etag} : {},
          signal: ctrl ? ctrl.signal : undefined,
        });
        if (r.status === 304) {        // nothing changed: the page already shows it
          failStreak = 0;
          lastOk = new Date();
          notice(null, 'conn');
          return;
        }
        const ct = r.headers.get('content-type') || '';
        const inv = ct.includes('json') ? await r.json() : await r.text();
        if (!r.ok) { const e = new Error((inv && inv.message) || `HTTP ${r.status}`); e.status = r.status; e.data = inv; throw e; }
        etag = r.headers.get('ETag');
        inv._at = Date.now();          // when the elapsed times in it were measured
        // full logs for the open ones
        await Promise.all(inv.jobs.filter(j => openLogs.has(j.id)).map(async j => { j.log = await api(`${base}/jobs/${j.id}/log?tail=400`); }));
        render(inv);
        failStreak = 0;
        lastOk = new Date();
        notice(null, 'conn');
      } catch (e) {
        failStreak += 1;
        // Brief restarts (e.g. auto-update) drop one poll; retry quickly once before flagging unreachable.
        if (!e.status && failStreak === 1 && lastOk) {
          setTimeout(() => { if (!document.hidden) refresh(); }, 1500);
          return;
        }
        // keep the last view, but say it is no longer current
        const when = lastOk ? ` (last update ${lastOk.toLocaleTimeString()})` : '';
        notice(e.status ? `Voyager answered ${e.message}${when}; retrying.` :
               `Voyager can't be reached${when}; is it still running? Retrying.`, 'conn');
      }
      finally {
        if (timer) clearTimeout(timer);
        busy = false;
      }
    }
    let lastOk = null;
    // Every refresh reads each job's state on the server: often while something runs, rarely when nothing
    // does, never while the tab is hidden (it catches up as soon as it is shown again).
    let since = 0;
    async function tick() {
      const idle = last && !last.jobs.some(j => ACTIVE.has(j.status));
      if (!document.hidden && (!idle || Date.now() - since >= 15000)) {
        since = Date.now();
        await refresh();
      }
      setTimeout(tick, 3000);
    }
    document.addEventListener('visibilitychange', () => { if (!document.hidden) { since = Date.now(); refresh(); } });
    tick();
  }

  WB.invPage = invPage;
})();
