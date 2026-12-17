/* Investigations GUI */
window.WB = (window.Voyager = window.Voyager || {}).workbench = (() => {
const {vConfirm} = window.Voyager;   // main.js's shared confirm dialog
  const $ = s => document.querySelector(s);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  async function api(url, body, method) {
    const opt = body === undefined ? {method: method || 'GET'} :
      {method: method || 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    const r = await fetch(url, opt);
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    if (!r.ok) { const e = new Error((data && data.message) || `HTTP ${r.status}`); e.status = r.status; e.data = data; throw e; }
    return data;
  }
  // Destructive requests: the server answers 409 with what would be lost; after the dialog the request is sent
  // again with the confirmation. Resolves to null when cancelled.
  async function apiC(url, body = {}, method) {
    try { return await api(url, body, method); }
    catch (e) {
      if (e.status !== 409 || !e.data || !e.data.confirm) throw e;
      const c = e.data.confirm, r = await vConfirm(c);
      if (!r) return null;
      const extra = (r && typeof r === 'object') ? r : {};
      const tok = (r && typeof r === 'object') ? r.confirm : r;
      return api(url, {...body, ...extra, confirm: c.type ? tok : c.token}, method);
    }
  }
  // One notice line at the top of the page instead of alert(): errors of actions, and the connection state.
  // A sticky notice (key) stays until cleared with the same key; others fade after a while.
  function notice(msg, key) {
    let box = document.getElementById('wb-notice');
    if (!box) {
      box = document.createElement('div');
      box.id = 'wb-notice';
      box.className = 'wb-notice';
      box.hidden = true;                          // created by the first clear too: an empty box stays out of sight
      box.addEventListener('click', () => { if (!box.dataset.key) box.hidden = true; });
      document.body.appendChild(box);
    }
    if (msg == null) { if (box.dataset.key === key) { box.hidden = true; delete box.dataset.key; } return; }
    if (box.dataset.key && !key) return;            // a lost connection stays visible over action errors
    box.textContent = msg;
    box.hidden = false;
    if (key) box.dataset.key = key; else delete box.dataset.key;
    clearTimeout(box._t);
    if (!key) box._t = setTimeout(() => { box.hidden = true; }, 12000);
  }
  const fmt = t => t ? String(t).replace('T', ' ') : '';
  const badge = s => `<span class="badge ${esc(s)}">${esc(s)}</span>`;
  const archivedText = a => `Archived ${fmt(a.at)}${a.report_version ? ` · report v${a.report_version}` : ''}` +
    (a.compaction === 'running' ? ' · compacting' : a.compaction === 'failed' ? ' · compaction failed'
      : a.waiting ? ' · waiting for stopped jobs to exit' : '');

  // ---------------------------------------------------------------- list page
  function listPage() {
    async function load() {
      const list = await api('/api/inv');
      $('#inv-list').innerHTML = list.length ? list.map(i => `
        <a class="card2" href="/investigations/${esc(i.slug)}">
          <div style="font-weight:600;font-size:15px">${esc(i.name)}</div>
          <div class="mono muted" style="margin-top:4px">${esc(i.earliest)} → ${esc(i.latest)}${i.instance ? ' · ' + esc(i.instance) : ''}</div>
          <div class="sub" style="margin-top:6px">${i.jobs_total} job${i.jobs_total === 1 ? '' : 's'}${i.jobs_running ? ` · <span style="color:#8cc8f5">${i.jobs_running} running</span>` : ''} · created ${esc(fmt(i.created))}</div>
          <div class="sub" style="margin-top:6px">${i.archived ? `<span class="badge">${esc(archivedText(i.archived))}</span> ` : ''}<button data-archive="${esc(i.slug)}" data-on="${i.archived ? '1' : ''}">${i.archived ? 'Unarchive' : 'Archive…'}</button></div>
          ${i.notes ? `<div class="sub" style="margin-top:4px">${esc(i.notes)}</div>` : ''}
        </a>`).join('') : '<div class="empty">None yet.</div>';
    }
    // Archive / Unarchive on a row: the card is a link, so the click stays with the button
    $('#inv-list').addEventListener('click', async ev => {
      const b = ev.target.closest('[data-archive]');
      if (!b) return;
      ev.preventDefault();
      ev.stopPropagation();
      b.disabled = true;
      try {
        const url = `/api/inv/${encodeURIComponent(b.dataset.archive)}/${b.dataset.on ? 'unarchive' : 'archive'}`;
        if (await (b.dataset.on ? api(url, {}) : apiC(url, {}))) await load();
      } catch (e) { notice(e.message); }
      finally { b.disabled = false; }
    });
    $('#n-create').onclick = async () => {
      $('#n-err').textContent = '';
      try {
        const inv = await api('/api/inv', {name: $('#n-name').value, earliest: $('#n-earliest').value,
          latest: $('#n-latest').value, notes: $('#n-notes').value, instance: $('#n-inst') ? $('#n-inst').value : ''});
        location.href = `/investigations/${inv.slug}`;
      } catch (e) { $('#n-err').textContent = e.message; }
    };
    load();
  }

  // ---------------------------------------------------------------- settings page
  function updatesPanel(mode) {
    $('#u-mode').value = mode || 'apply';
    const show = u => {
      const parts = [];
      if (u.current) parts.push(`version ${u.current}`);
      if (!u.checkout) parts.push('not a git clone: updates need `git clone`');
      else if (u.error) parts.push(u.error);
      else if (u.behind) parts.push(`${u.behind} new commit${u.behind > 1 ? 's' : ''} on GitHub`);
      else if (u.checked) parts.push('up to date');
      if (u.blocked) parts.push(u.blocked);
      if (u.hold_reason) parts.push(u.hold_reason);
      parts.push(`Last automatic check: ${fmt(u.last_auto_check) || 'not yet'}`);
      parts.push(`Next automatic check: ${fmt(u.next_check) || (u.mode === 'off' || !u.supervised ? 'off' : 'not scheduled')}`);
      parts.push(`Last manual check: ${fmt(u.last_manual_check) || 'not yet'}`);
      if (!u.supervised) parts.push('started with --no-supervisor: no automatic restart');
      $('#u-state').textContent = parts.join(' · ');
      $('#u-apply').style.display = u.behind && !u.blocked && u.supervised && !u.applying ? '' : 'none';
      if ($('#u-force')) $('#u-force').style.display = u.behind && u.blocked && u.can_force && u.supervised && !u.applying ? '' : 'none';
      $('#u-log').style.display = (u.log || []).length ? '' : 'none';
      $('#u-log').textContent = (u.log || []).join('\n');
    };
    let polling = false, checking = false, checkVersion = 0;
    async function refresh() {
      if (polling || checking) return;
      polling = true;
      const version = checkVersion;
      try {
        const u = await api('/api/update');
        if (version === checkVersion) show(u);
      } catch (e) { /* the next local status poll will retry */ }
      finally { polling = false; }
    }
    refresh();
    setInterval(refresh, 15000);
    if ($('#sr-save')) {
      const srMsg = t => { $('#sr-msg').textContent = t; };
      $('#sr-save').onclick = async () => {
        try {
          await api('/api/settings', {source_repo: $('#sr-repo').value, posting_enabled: $('#sr-post').checked,
            publish_status: $('#sr-status').checked,
            coverage_target: $('#sr-cov').value, profile_refresh_days: $('#sr-days').value,
            shape_key_words: $('#sr-words').value, proxy_url: $('#sr-proxy').value, proxy_user: $('#sr-puser').value});
          srMsg('Saved.');
        } catch (e) { srMsg(e.message); }
      };
      $('#sr-test').onclick = async () => {
        srMsg('Testing...');
        try { const r = await api('/api/sources/test', {}); srMsg((r.ok ? 'OK: ' : 'Failed: ') + r.message); }
        catch (e) { srMsg(e.message); }
      };
      const setSecret = async (name, value) => {
        try {
          const r = await api('/api/settings/secret', {name, value});
          $(`#sr-has-${name}`).textContent = r.secrets[name] ? 'saved' : 'not set';
          $(`#sr-${name}`).value = '';
          srMsg(value ? 'Saved.' : 'Cleared.');
        } catch (e) { srMsg(e.message); }
      };
      document.querySelectorAll('[data-secret]').forEach(b => {
        b.onclick = () => setSecret(b.dataset.secret, $(`#sr-${b.dataset.secret}`).value);
      });
      document.querySelectorAll('[data-clear]').forEach(b => { b.onclick = () => setSecret(b.dataset.clear, ''); });
    }
    $('#u-save').onclick = async () => {
      try { await api('/api/settings', {auto_update: $('#u-mode').value, update_interval: $('#u-int').value}); $('#u-msg').textContent = 'Saved.'; }
      catch (e) { $('#u-msg').textContent = e.message; }
    };
    $('#u-check').onclick = async () => {
      if (checking) return;
      checking = true;
      checkVersion++;
      $('#u-msg').textContent = 'Checking...';
      try { show(await api('/api/update/check', {})); $('#u-msg').textContent = ''; }
      catch (e) { $('#u-msg').textContent = e.message; }
      finally { checking = false; }
    };
    const runUpdate = async (endpoint) => {
      $('#u-msg').textContent = 'Updating; Voyager restarts and this page reloads...';
      try {
        await api(endpoint, {});
        const t0 = Date.now();
        await new Promise(r => setTimeout(r, 4000));
        while (Date.now() - t0 < 120000) {            // wait for the restarted server
          try { await api('/api/update'); location.reload(); return; } catch (e) { await new Promise(r => setTimeout(r, 2000)); }
        }
      } catch (e) { $('#u-msg').textContent = e.message; }
    };
    $('#u-apply').onclick = () => runUpdate('/api/update/apply');
    if ($('#u-force')) {
      $('#u-force').onclick = async () => {
        const ok = await vConfirm({
          title: 'Reset tracked app files and update?',
          label: 'Reset & update',
          lines: [
            'This discards local edits or local commits on tracked app files and resets to the latest GitHub version.',
            'Your data/ folder, settings and investigations are not touched.',
          ],
        });
        if (ok) runUpdate('/api/update/force');
      };
    }
  }

  // T2: what the userscript reports from each instance (built with DOM methods; refreshed every 30 s)
  function bridgePanel() {
    const box = $('#bridge-state');
    if (!box) return;
    const API = {'gm': 'Tampermonkey cookie API (BETA), HTTP-only cookies included',
                 'gm-no-httponly': 'Tampermonkey cookie API without HTTP-only cookies: use the BETA build',
                 'document': 'page cookies only (no HTTP-only cookies): use Tampermonkey BETA'};
    const cell = (tr, text, cls) => { const td = document.createElement('td'); td.textContent = text; if (cls) td.className = cls; tr.appendChild(td); };
    const ago = t => { const s = Math.max(0, Math.round(Date.now() / 1000 - t)); return s < 120 ? `${s} s ago` : `${Math.round(s / 60)} min ago`; };
    const draw = b => {
      box.replaceChildren();
      const tbl = document.createElement('table');
      tbl.className = 't';
      const head = document.createElement('tr');
      ['Instance', 'State', 'Script', 'Cookie reading', 'Keep-alive tab'].forEach(h => { const th = document.createElement('th'); th.textContent = h; head.appendChild(th); });
      tbl.appendChild(head);
      (b.instances || []).forEach(i => {
        const tr = document.createElement('tr');
        cell(tr, i.origin, 'mono');
        cell(tr, i.connected ? `connected (${ago(i.last_seen)})` : i.last_seen ? `no tab (last ${ago(i.last_seen)})` : 'never seen', i.connected ? '' : 'muted');
        cell(tr, i.last_seen == null ? '' : `${i.version == null ? 'older (no version)' : i.version}${i.version_ok ? '' : ` (${b.script_version} available, optional)`}${i.matches_ok ? '' : '; not installed for every instance: reinstall'}`);
        cell(tr, i.cookie_api ? API[i.cookie_api] || i.cookie_api : '');
        const kaTd = document.createElement('td');
        if (i.keepalive) {
          kaTd.textContent = 'open';
        } else if (i.keepalive_url) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = 'Open keep-alive tab';
          btn.setAttribute('data-open-keepalive', i.keepalive_url);
          kaTd.appendChild(btn);
        }
        tr.appendChild(kaTd);
        tbl.appendChild(tr);
      });
      box.appendChild(tbl);
      if (b.reinstall) {
        const p = document.createElement('div');
        p.className = 'note warn';
        p.append('The userscript does not run on every instance saved here, so some get no session. ');
        const a = document.createElement('a');
        a.className = 'b'; a.href = '/voyager.user.js'; a.target = '_blank'; a.textContent = 'Reinstall the userscript';
        p.appendChild(a);
        box.appendChild(p);
      }
    };
    const load = async () => { try { const s = await api('/api/settings'); if (s.bridge) draw(s.bridge); } catch (e) { box.textContent = e.message; } };
    load();
    setInterval(load, 30000);
  }

  function settingsPage(instances, def, updateMode) {
    updatesPanel(updateMode);
    bridgePanel();
    const tbl = $('#inst-table');
    const row = (i = {}) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td><input type="radio" name="inst-def"></td>
        <td><input type="text" class="i-name" placeholder="(from the URL)" value="${esc(i.name || '')}"></td>
        <td><input type="text" class="i-base" placeholder="https://splunk.example.com" value="${esc(i.base || '')}"></td>
        <td style="width:90px"><input type="text" class="i-locale" placeholder="en-US" value="${esc(i.locale || '')}"></td>
        <td><input type="text" class="i-app" placeholder="(default app)" value="${esc(i.app || '')}"></td>
        <td><button class="danger i-del" title="Remove">✕</button></td>`;
      tr.querySelector('input[type=radio]').checked = !!i.name && i.name === def;
      tr.querySelector('.i-del').onclick = () => tr.remove();
      tbl.appendChild(tr);
    };
    (instances.length ? instances : [{}]).forEach(row);
    if (!tbl.querySelector('input[type=radio]:checked')) tbl.querySelector('input[type=radio]').checked = true;
    $('#inst-add').onclick = () => row();
    $('#s-save').onclick = async () => {
      $('#s-msg').textContent = '';
      const rows = [...tbl.querySelectorAll('tr')].slice(1);
      const insts = rows.map(r => ({name: r.querySelector('.i-name').value, base: r.querySelector('.i-base').value,
        locale: r.querySelector('.i-locale').value, app: r.querySelector('.i-app').value}));
      const kept = new Set(insts.filter(i => i.base.trim()).map(i => i.name.trim().toLowerCase()));
      const gone = instances.filter(i => !kept.has(i.name.toLowerCase()) && !insts.some(x => x.base.trim().replace(/\/+$/, '') === i.base));
      if (gone.length) {
        let used = [];
        try { used = (await api('/api/inv')).filter(v => gone.some(g => g.name === v.instance)).map(v => `${v.name} (${v.instance})`); } catch (e) { /* list is optional */ }
        const ok = await vConfirm({title: `Remove ${gone.length} Splunk instance(s)?`, label: 'Remove and save', lines: [
          'Removed: ' + gone.map(g => `${g.name} (${g.base})`).join(', ') + '.',
          used.length ? `Investigations using them will run on the default instance from now on: ${used.join(', ')}.` : 'No investigation uses them.',
          'Their sessions stay in the browser; add the instance again to use it.']});
        if (!ok) return;
      }
      const di = rows.findIndex(r => r.querySelector('input[type=radio]').checked);
      try {
        const s = await api('/api/settings', {instances: insts, max_jobs: $('#s-max').value, voyager_url: $('#s-vurl').value,
          keep_awake: $('#s-awake') ? $('#s-awake').checked : true,
          ...($('#s-dim') ? {dim_idle_minutes: $('#s-dim').value} : {}),
          auto_compact: $('#s-compact') ? $('#s-compact').checked : true,
          default_instance: di >= 0 ? (insts[di].name.trim() || '') : ''});
        // names are filled in from the URL when left empty: pick the default again by position
        if (di >= 0 && !insts[di].name.trim() && s.instances[di])
          await api('/api/settings', {default_instance: s.instances[di].name});
        $('#s-msg').textContent = 'Saved. Reinstall the userscript if you added or changed a URL.';
        instances = s.instances;
        tbl.querySelectorAll('tr').forEach((r, k) => { if (k && s.instances[k - 1]) r.querySelector('.i-name').value = s.instances[k - 1].name; });
      } catch (e) { $('#s-msg').textContent = e.message; }
    };
    $('#b-save').onclick = async () => {
      $('#b-msg').textContent = '';
      try {
        const s = await api('/api/settings', {blocklist: $('#b-text').value, blocklist_single_label: $('#b-single').checked});
        $('#b-text').value = s.blocklist;
        $('#b-msg').textContent = 'Saved. Investigation pages apply it at their next refresh.';
      } catch (e) { $('#b-msg').textContent = e.message; }
    };
    $('#a-save').onclick = async () => {
      $('#a-msg').textContent = '';
      try {
        const s = await api('/api/settings', {analyzer_path: $('#a-path').value, field_sourcetypes: $('#a-fields').value});
        $('#a-path').value = s.analyzer_path;
        $('#a-fields').value = s.field_sourcetypes.join('\n');
        $('#a-msg').textContent = 'Saved. Pulls and jobs started from now on use it.';
      } catch (e) { $('#a-msg').textContent = e.message; }
    };
  }

  // ---------------------------------------------------------------- investigation page
  function invPage(slug) {
    const base = `/api/inv/${slug}`;
    const openLogs = new Set();
    let last = null;
    let etag = null;     // the tag of the last answer: the server says 304 while nothing changed (C5)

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

    const fmtBytes = b => {
      const n = Number(b || 0);
      if (n >= 1073741824) return `${(n / 1073741824).toFixed(2)} GB`;
      if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
      if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
      return `${n} B`;
    };
    const details = $('#inv-storage-details'), extra = $('#inv-storage-extra');
    let storageRevision = 0;
    let submittingDiscard = false;
    function discardStatus(job) {
      if (!job) return '';
      if (job.status === 'done') return `Discarded ${fmtBytes(job.freed_bytes)} of conversion scratch.`;
      if (job.status === 'queued') return 'Cleanup queued. Waiting for compaction to release storage. You can close this page.';
      if (job.status === 'running') return 'Pausing jobs and checking the export before discard…';
      return `Cleanup ${job.status}: ${job.error || 'check Jobs for details.'}`;
    }
    let reportInfo = null;
    function renderReportState() {
      const box = $('#inv-report-state');
      if (!box) return;
      const rs = reportInfo?.report_status || {};
      const archived = last ? !!last.archived : !!$('#inv-rebuild')?.hidden;
      const jobs = (last?.jobs || []).filter(j => ACTIVE.has(j.status));
      const parts = [];
      if (rs.refresh_state && !rs.rebuild && !rs.needs_manual_retry) {
        const version = rs.report_version ? `Saved report v${rs.report_version}. ` : '';
        let reason = 'Report refresh check pending.';
        if (archived) reason = 'Report refresh paused while archived.';
        else if (reportInfo.rebuilding) reason = 'Report refresh waits for the investigation rebuild.';
        else if (rs.active) reason = 'Report refresh in progress. See Jobs below.';
        else if (jobs.some(j => j.kind === 'compact') || rs.refresh_state === 'waiting_compaction')
          reason = 'Report refresh waiting for storage compaction.';
        else if (reportInfo.busy_reason) reason = `Report refresh pending while ${reportInfo.busy_reason}.`;
        parts.push(version + reason);
        if (rs.report_version && rs.report_version < 91)
          parts.push('This saved report predates Kerberos command matching.');
      }
      const groups = last?.entities?.command_gap_groups;
      const gap = groups > 0 || (groups == null && !!rs.command_history_gap);
      box.classList.toggle('warn', gap);
      if (gap) {
        const affected = groups ? ` for ${groups.toLocaleString()} destination group${groups === 1 ? '' : 's'}` : '';
        parts.push(`Kerberos commands: incomplete process launch history${affected}. Earlier searches did not keep all launch evidence. A local report refresh cannot recover it.`);
        // what the automatic top-up does about it, from its own state (rs.rebuild); never an instruction to the owner
        const tu = rs.rebuild;
        if (!tu) parts.push('The automatic top-up will fetch the missing launch records.');
        else if (tu.state === 'partial') parts.push('The automatic top-up finished with gaps; the update notice says what it could not read.');
        else if (tu.topup && ['queued', 'running', 'waiting'].includes(tu.state)) parts.push('The automatic top-up is fetching the missing launch records.');
        else if (tu.topup || tu.refused) parts.push(`The automatic top-up is paused (${tu.refused || tu.error || tu.state}).`);
      } else if (groups == null && rs.report_version === 95 && !reportInfo.rebuilding) {
        parts.push(last?.summaries_loading ? 'Checking saved Kerberos command coverage…'
          : 'Kerberos command coverage unavailable here. See Kerberos & Auth in the workspace.');
      }
      box.textContent = parts.join(' ');
      box.hidden = !parts.length;
    }
    const loadStorageNow = async () => {
      const box = $('#inv-storage'), btn = $('#inv-compact'), cbtn = $('#inv-convert'), rrec = $('#inv-report-recovery');
      if (!box) return;
      try {
        const s = await api(`${base}/storage?summary=1`);
        reportInfo = s;
        renderReportState();
        const maintMenu = $('#inv-maint-menu');
        if (maintMenu) maintMenu.classList.toggle('has-warn', !!(s.recovery_pending || s.interrupted_recovery));
        if (details) details.hidden = false;
        if (s.rebuilding) {
          box.textContent = 'Storage: not measured while the investigation is rebuilt.';
        } else if (s.interrupted_recovery) {
          box.textContent = `Storage: ${fmtBytes(s.total_bytes)} — ` + (s.busy
            ? 'Compaction has a round awaiting verification or recovery.'
            : 'An interrupted storage compaction round will be recovered at the next idle turn.');
        } else if (s.recovery_pending) {
          box.textContent = `Storage: ${fmtBytes(s.total_bytes)} — Compaction kept a safety copy: ${s.recovery_reason || 'recovery copy pending owner review'} `;
          const rb = document.createElement('button');
          rb.textContent = 'Resolve…';
          rb.disabled = !!s.busy;
          rb.onclick = async () => {
            const r = await vConfirm({title: 'Resolve the kept safety copy?', label: 'Apply', lines: [
              `Reason it was kept: ${s.recovery_reason || 'not recorded'}.`,
              'Compaction stays blocked on this investigation until you choose.'],
              choice: {key: 'action', default: 'keep', options: [
                {value: 'keep', label: 'Keep the compacted database, delete the copy',
                 detail: 'Deletes the recovery copy permanently. The compacted database could not be fully verified.'},
                {value: 'restore', label: 'Put the removed rows back, then delete the copy',
                 detail: 'Puts back what compaction removed (an older full copy puts the whole database back, and anything pulled since then is lost).'}]}});
            if (!r) return;
            rb.disabled = true;
            try { await api(`${base}/compact/recovery`, {action: r.action}); loadStorage(); }
            catch (e) { notice(e.message); rb.disabled = false; }
          };
          box.appendChild(rb);
        } else {
          const parts = [['entity database', s.mapper_db_bytes], ['network runs', s.network_bytes]]
            .filter(([, b]) => Number(b || 0) >= 1048576).map(([n, b]) => `${n} ${fmtBytes(b)}`);
          const last = s.last_compaction;
          const lastTxt = !last ? '' : `; last compaction (${last.by}, ${last.when}) `
            + (last.status === 'done'
              ? (last.reclaimed_bytes ? `returned ${fmtBytes(last.reclaimed_bytes)} to the disk`
                : `returned nothing to the disk: ${last.reason || 'nothing could be removed'}`)
              : last.status === 'skipped' ? `was skipped: ${last.reason || 'the investigation was busy'}`
                : `did not complete: ${last.reason || 'see its job'}`);
          box.textContent = `Storage: ${fmtBytes(s.total_bytes)}`
            + (parts.length ? ` — ${parts.join(', ')}` : '')
            + ((s.network_runs_not_covered || []).length
              ? `; network runs kept because their raw requests are not proven covered: ${s.network_runs_not_covered.join(', ')}` : '')
            + (Number(s.conversion_input_bytes || 0) >= 1048576
              ? `; old network runs not converted: ${fmtBytes(s.conversion_input_bytes)} (not reclaimable: converting first needs extra space)` : '')
            + (Number(s.staging_bytes || 0) >= 1048576 ? `; conversion scratch: ${fmtBytes(s.staging_bytes)}` : '')
            + (Number(s.old_bytes || 0) >= 1048576 ? `; earlier results kept by an unfinished conversion: ${fmtBytes(s.old_bytes)}` : '')
            + ((s.conversion_runs || []).some(r => r.state === 'installed')
              ? '; a conversion is installed and waits for Convert old network runs to finish it' : '')
            + (s.busy && s.can_compact ? `; Compact is unavailable while ${s.busy_reason}` : '')
            + lastTxt
            + (s.stale ? ' (figures from before the running job)' : '');
        }
        if (s.discard_job) box.append(` · ${discardStatus(s.discard_job)}`);
        for (const r of (s.conversion_runs || [])) {
          const dv = r.discard_preview;
          if (!dv && !r.staging_bytes) continue;
          const db = document.createElement('button');
          db.textContent = `Discard conversion scratch of ${r.run}…`;
          db.onclick = async () => {
            if (submittingDiscard) return;
            const ok = await vConfirm({title: 'Pause jobs and discard conversion scratch?', label: 'Pause and discard', lines: [
              `Delete only unfinished conversion files for ${r.run} (${fmtBytes(dv?.freed_bytes || r.staging_bytes)}). Keep the export and current results.`,
              'Other jobs in this investigation stop. Active searches are cancelled; finished windows stay. Use Resume to continue stopped jobs.',
              'Cleanup waits for safe storage access and checks the export. Changed or unknown files and unfinished installs are protected. You can close this page.']});
            if (!ok || submittingDiscard) return;
            submittingDiscard = true;
            storageRevision++;
            extra.textContent = ' Requesting cleanup…';
            try {
              await api(`${base}/storage/discard-stage`, {run: r.run, stamp: dv?.stamp, confirm: 'pause-and-discard'});
              extra.textContent = '';
              force = true;
              refresh();
            } catch (e) { extra.textContent = ` Cleanup not confirmed: ${e.message}`; }
            finally { submittingDiscard = false; await storageInFlight; loadStorage(); }
          };
          box.append(' ', db);
          if (dv && !dv.ok) box.append(` ${dv.reason}`);
        }
        if (cbtn) {
          const conv = (s.conversion_runs || []).filter(r => r.state !== 'installing' && r.state !== 'cleaning');
          cbtn.hidden = !conv.length || !!s.recovery_pending;
          cbtn.disabled = !!s.busy || !!s.interrupted_recovery;
          cbtn.dataset.tip = cbtn.dataset.tip || cbtn.title;
          cbtn.title = s.busy ? `Unavailable while ${s.busy_reason}` : cbtn.dataset.tip;
          cbtn.onclick = async () => {
            const need = conv.reduce((n, r) => n + Number(r.input_bytes || 0), 0);
            const ok = await vConfirm({title: 'Convert old network runs?', label: 'Convert', lines: [
              `${conv.length} old network run(s), ${fmtBytes(need)} of exports, are converted to the window-by-window store.`,
              'This GROWS the investigation while it runs: the new store and results are built beside the export, which is removed only once they are proven.',
              'It stops by itself, kept and resumable, when free disk runs low; you can Stop it at any time and it stays stopped.']});
            if (!ok) return;
            cbtn.disabled = true;
            try { await api(`${base}/compact`, {convert: true}); refresh(); setTimeout(loadStorage, 1500); }
            catch (e) { notice(e.message); cbtn.disabled = false; }
          };
        }
        if (btn) {
          btn.hidden = !!s.recovery_pending || !s.can_compact;
          btn.disabled = !!s.busy || !!s.recovery_pending || !!s.interrupted_recovery;
          btn.title = s.busy ? `Unavailable while ${s.busy_reason}` : '';
        }
        if (rrec) {
          const rs = s.report_status || {};
          const rbd = rs.rebuild;
          if (rbd) {
            // A new module needs records only a rebuild brings back. Never started from here by itself: the
            // owner's click opens the rebuild's own confirmation.
            rrec.hidden = false;
            rrec.replaceChildren();
            const txt = document.createElement('span');
            const running = ['queued', 'running', 'waiting'].includes(rbd.state);
            // the automatic top-up of a new module: nothing to start or confirm; Jobs pauses and resumes it
            // a finished top-up that could not read or confirm everything (#149): what is left, by kind, described
            // and never prescribed; the owner's Rebuild stays offered beside it
            const GAP = {
              windows: (n) => `${n} window(s) not read for it`,
              pulls: (n) => `${n} pull(s) from an earlier version not read for it`,
              not_updated: (n) => `${n} pull(s) not updated (${Object.keys(rbd.reasons || {}).join('; ') || 'reason not recorded'})`,
              unread: (n) => `${n} record(s) it could not read`,
              failed: (n) => `it failed while reading ${n} pull(s)`,
            };
            const gaps = Object.entries(rbd.left || {}).filter(([k, n]) => n && GAP[k]).map(([k, n]) => GAP[k](n));
            txt.textContent = rbd.state === 'partial'
              ? `The update for ${rbd.module} finished with gaps: ${gaps.join('; ')}. What was held is kept; the report says where it is incomplete. `
              : rbd.refused
              ? `The update for ${rbd.module} cannot run by itself: ${rbd.refused}. The current report is kept. `
              : rbd.topup
              ? (running
                ? `Updating for ${rbd.module}. The current report stays until the update finishes.`
                : `The update for ${rbd.module} is paused (${rbd.error || rbd.state}); resume it in Jobs. The current report is kept.`)
              : running
              ? `Rebuilding for ${rbd.module}. The current report stays until the rebuild finishes. `
              : (rbd.state && rbd.state !== 'done')
                ? `The rebuild for ${rbd.module} did not finish (${rbd.error || rbd.state}); the current report is kept. `
                : `Rebuild needed for ${rbd.module}: it reads records this investigation did not keep. The current report stays until the rebuild finishes. `;
            rrec.append(txt);
            const start = $('#inv-rebuild');
            // an archived case offers no Rebuild (#142): the page's archived flag, as the toolbar's button follows;
            // the investigation render shows or hides it again on Archive and Unarchive (data-rebuild-action)
            const archived = last ? !!last.archived : !!(start && start.hidden);
            if (!running && start && !rbd.topup) {
              const b = document.createElement('button');
              b.type = 'button';
              b.textContent = 'Rebuild investigation…';
              b.dataset.rebuildAction = '1';
              b.hidden = archived;
              b.onclick = () => start.click();
              rrec.append(b);
            }
          } else if (rs.needs_manual_retry) {
            rrec.hidden = false;
            rrec.replaceChildren();
            const txt = document.createElement('span');
            txt.textContent = `Report regeneration failed after ${rs.auto_failed} attempt(s) — the current report is missing or stale. `;
            const rb = document.createElement('button');
            rb.type = 'button';
            rb.textContent = 'Retry report generation';
            rb.onclick = async () => {
              rb.disabled = true;
              try { await api(`${base}/report/retry`, {}); refresh(); setTimeout(loadStorage, 1500); }
              catch (e) { notice(e.message); rb.disabled = false; }
            };
            rrec.append(txt, rb);
          } else {
            rrec.hidden = true;
          }
        }
      } catch (e) {
        const state = $('#inv-report-state');
        if (state && !reportInfo) {
          state.hidden = false;
          state.textContent = 'Report refresh status is unavailable. Check Jobs below.';
        }
        box.textContent = `Storage status could not be read now (${e.message}).`;
        if (btn) btn.hidden = true;
        if (cbtn) cbtn.hidden = true;
      }
    };
    // Database-wide estimates and parser checks are optional. Never replace the live sizes or scratch controls
    // with an older inspection result, including when a job finishes or a discard completes meanwhile.
    if (details) details.onclick = async () => {
      if (submittingDiscard) return;
      const revision = storageRevision;
      details.disabled = true;
      extra.textContent = ' Checking database and parsers…';
      try {
        const s = await api(`${base}/storage`);
        if (revision !== storageRevision) return;
        const reuse = Number((s.mapper || {}).reusable_bytes || 0);
        const unchecked = (s.legacy_network_runs || []).some(r => !r.checked);
        extra.textContent = ` ${unchecked ? 'Up to ' : 'Estimated '}${fmtBytes(s.reclaimable_bytes_est)} reclaimable`
          + (reuse ? `, ${fmtBytes(reuse)} reusable inside the database` : '')
          + (s.stale ? ' (before the running job)' : ' at last check') + '.';
        const pnote = $('#inv-parsers-note');
        if (pnote) {
          const ps = s.parser_status || {};
          const staleN = (ps.stale_runs || []).length;
          const unkN = (ps.unknown_runs || []).length;
          if (s.parsers_stale) {
            pnote.hidden = false;
            pnote.replaceChildren();
            const parts = [];
            if (staleN) parts.push(`${staleN} stale`);
            if (unkN) parts.push(`${unkN} unknown/legacy`);
            const msg = document.createElement('span');
            msg.textContent = `Parser freshness: ${parts.join(', ')} source run(s) may benefit from newer parsers. `;
            const pvBtn = document.createElement('button');
            pvBtn.type = 'button';
            pvBtn.textContent = 'Preview selective refresh';
            const pvBox = document.createElement('div');
            pvBox.style.marginTop = '6px';
            pvBtn.onclick = async () => {
              pvBtn.disabled = true;
              try {
                const pv = await api(`${base}/parsers/preview`);
                pvBox.replaceChildren();
                const searches = pv.searches || [];
                if (!searches.length) {
                  pvBox.textContent = `${pv.stale_count} stale, ${pv.unknown_count} unknown run(s) (no mapped seed values to re-pull).`;
                  return;
                }
                const list = document.createElement('div');
                list.style.margin = '4px 0';
                // one choice per search: discarding takes the whole search, so its values and range are shown
                searches.forEach((srch, i) => {
                  const lbl = document.createElement('label');
                  lbl.style.display = 'block';
                  const cb = document.createElement('input');
                  cb.type = 'checkbox'; cb.value = String(i); cb.checked = true; cb.className = 'pr-seed';
                  lbl.append(cb, ' Search of ' + srch.values.join(', ') + ' (range: ' + rcRange(srch.range) + ')');
                  list.appendChild(lbl);
                });
                const go = document.createElement('button');
                go.type = 'button'; go.textContent = 'Discard and search selected again';
                go.onclick = async () => {
                  const chosen = [...pvBox.querySelectorAll('.pr-seed:checked')]
                    .flatMap(c => searches[Number(c.value)].values);
                  if (!chosen.length) return;
                  go.disabled = true;
                  try { await api(`${base}/parsers/refresh`, {values: chosen}); refresh(); }
                  catch (e) { notice(e.message); go.disabled = false; }
                };
                const warn = document.createElement('div');
                warn.className = 'muted';
                warn.textContent = 'Deletes everything each selected search found, for all the values listed with it, '
                  + 'and runs it again in Splunk with its own range and settings.';
                pvBox.append(list, warn, go);
              } catch (e) { notice(e.message); }
              finally { pvBtn.disabled = false; }
            };
            pnote.append(msg, pvBtn, pvBox);
          } else {
            pnote.hidden = true;
          }
        }
      } catch (e) {
        if (revision === storageRevision) extra.textContent = ` Could not check estimates and parsers (${e.message}).`;
      } finally { details.disabled = false; }
    };
    if ($('#inv-compact')) {
      $('#inv-compact').onclick = async () => {
        const btn = $('#inv-compact');
        btn.disabled = true;
        try { await api(`${base}/compact`, {}); refresh(); setTimeout(loadStorage, 1500); }
        catch (e) { notice(e.message); btn.disabled = false; }
      };
    }
    const archiveButton = $('#inv-archive');
    if (archiveButton) archiveButton.onclick = async () => {
      archiveButton.disabled = true;
      try {
        const on = archiveButton.dataset.on === '1';
        if (await (on ? api(`${base}/unarchive`, {}) : apiC(`${base}/archive`, {}))) { force = true; refresh(); }
      } catch (e) { notice(e.message); }
      finally { archiveButton.disabled = false; }
    };
    const rebuildButton = $('#inv-rebuild');
    if (rebuildButton) rebuildButton.onclick = async () => {
      if (!window.confirm('Rebuild the whole investigation? Local results will be permanently discarded. Only data still available in Splunk can come back.')) return;
      const label = rebuildButton.textContent;
      rebuildButton.disabled = true;
      rebuildButton.textContent = 'Queueing rebuild…';
      try { await api(`${base}/rebuild`, {confirm: 'discard-and-replay'}); force = true; refresh(); }
      catch (e) { notice(e.message); }
      finally { rebuildButton.textContent = label; rebuildButton.disabled = false; }
    };
    // One storage request at a time: a slow answer is never overlapped by the next poll, and a hidden page does not poll.
    let storageInFlight = null;
    const loadStorage = () => {
      if (!storageInFlight) storageInFlight = loadStorageNow().finally(() => { storageInFlight = null; });
      return storageInFlight;
    };
    loadStorage();
    setInterval(() => { if (!document.hidden) loadStorage(); }, 60000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) loadStorage(); });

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
    // "discard and search again" says what it destroys before it does: the values of that search and its range
    const rcRange = r => r ? r.map(t => new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' ')).join(' → ') + ' UTC'
                           : 'not recorded';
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
      const b = e.target.closest('[data-unmap]');
      if (b) unmap([b.dataset.unmap], b);
    });
    const sugHost = $('#em-suggested');
    if (sugHost) {
      sugHost.addEventListener('input', e => {
        const inp = e.target.closest('input[data-sug-search]');
        if (!inp) return;
        sugQuery = inp.value;
        if (last) renderSuggested(last, true);
      });
      sugHost.addEventListener('change', e => {
        const cb = e.target.closest('input[data-sug-val]');
        if (!cb) return;
        if (cb.checked) sugSelected.add(cb.dataset.sugVal);
        else sugSelected.delete(cb.dataset.sugVal);
        if (last) renderSuggested(last, true);
      });
      sugHost.addEventListener('click', async e => {
        const typeBtn = e.target.closest('[data-sug-type]');
        if (typeBtn) {
          sugType = typeBtn.dataset.sugType || 'all';
          if (last) renderSuggested(last, true);
          return;
        }
        const allBtn = e.target.closest('[data-sug-all]');
        if (allBtn) {
          const vis = sugFiltered();
          const allChecked = vis.length > 0 && vis.every(s => sugSelected.has(s.value));
          vis.forEach(s => { if (allChecked) sugSelected.delete(s.value); else sugSelected.add(s.value); });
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
            force = true;
            refresh();
          } catch (err) { notice(err.message); disc.disabled = false; }
          return;
        }
        const head = e.target.closest('[data-sug-toggle]');
        if (head) {
          sugOpen = !sugOpen;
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
      paged.set(k, st); force = true; render(last);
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
      if (paged.get(k) === st) { force = true; render(last); }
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
        if (paged.has(pkey(job, which))) { paged.delete(pkey(job, which)); force = true; render(last); }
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
          force = true; refresh();
        } catch (err) { notice(err.message); cv.disabled = false; }
        return;
      }
      if (bk) {
        const {entry} = await api('/api/blocklist/suggest', {value: bk.dataset.block});
        const v = prompt(`Hide from the findings of every investigation.\n\nBlocklist entry (edit it if needed):\n` +
          `  example.org = the domain and its subdomains · 1.2.3.0/24 = addresses · =value = this exact value`, entry);
        if (!v || !v.trim()) return;
        try { await api('/api/blocklist/add', {entry: v.trim()}); force = true; refresh(); reloadPaged(); } catch (err) { notice(err.message); }
        return;
      }
      const exn = e.target.closest('[data-ext-net]');
      if (exn) {
        const jid = exn.dataset.extNet;
        const runObj = ((last && last.network) || []).find(x => x.job === jid);
        const cur = runObj && runObj.range ? rcRange(runObj.range) : 'current range';
        const val = prompt(`Extend "${runObj ? runObj.title : jid}" backwards.\nCurrent range: ${cur}\n\nEnter an earlier start time (e.g. 2026-11-01 or -30d).\nOnly the missing earlier windows will be searched; existing results and end bound stay untouched:`);
        if (!val || !val.trim()) return;
        exn.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${jid}/extend`, {earliest: val.trim()}); force = true; refresh(); }
        catch (err) { notice(err.message); exn.disabled = false; }
        return;
      }
      const exnow = e.target.closest('[data-ext-net-now]');
      if (exnow) {
        exnow.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${exnow.dataset.extNetNow}/extend`, {to_now: true}); force = true; refresh(); }
        catch (err) { notice(err.message); exnow.disabled = false; }
        return;
      }
      const exnf = e.target.closest('[data-ext-net-finish]');
      if (exnf) {
        const jid = exnf.dataset.extNetFinish;
        exnf.disabled = true;
        ensureKeepalive();
        try { await api(`${base}/network/${jid}/extend`, {}); force = true; refresh(); }
        catch (err) { notice(err.message); exnf.disabled = false; }
        return;
      }
      const sa = e.target.closest('[data-search-again]');
      if (sa) {
        sa.disabled = true;
        try { await apiC(`${base}/network/${sa.dataset.searchAgain}/search_again`, {}); refresh(); }
        catch (err) { notice(err.message); }
        sa.disabled = false;
        return;
      }
      const ra = e.target.closest('[data-reanalyse]');
      if (ra) {
        ra.disabled = true;
        try { await apiC(`${base}/network/${ra.dataset.reanalyse}/reanalyze`, {}); refresh(); }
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
                <input type="search" class="sug-search" data-sug-search="1" placeholder="Filter detected entities…" autocomplete="off" spellcheck="false">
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
            if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); sugOpen = !sugOpen; if (last) renderSuggested(last, true); }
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
      if (titleEl) titleEl.textContent = `Detected entities (${list.length})`;
      if (sumEl) {
        const parts = [...kindCounts.entries()].map(([k, n]) => `${n} ${kindLabels.get(k)}${n === 1 ? '' : 's'}`);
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

      const rowsHtml = vis.length ? vis.map(s => {
        const checked = sugSelected.has(s.value) ? ' checked' : '';
        const bCls = s.kind === 'credential' ? 'cred' : 'atk';
        return `<div class="sug-row">
          <label><input type="checkbox" data-sug-val="${esc(s.value)}"${checked}>
            <span class="badge ${bCls}">${esc(s.kind_label || s.kind)}</span>
            <span class="sug-val">${esc(s.value)}</span>
            <span class="sug-meta">— ${esc(s.meta || '')}</span>
          </label>
          <button type="button" class="ghost" data-sug-discard="${esc(s.value)}" title="Discard and never suggest again in this investigation">Discard</button>
        </div>`;
      }).join('') : `<div class="empty">No detected entities match the current filter.</div>`;

      if (listEl && (listEl._html !== rowsHtml || forceList) && !selecting(listEl)) {
        listEl._html = rowsHtml;
        listEl.innerHTML = rowsHtml;
      }
    }

    // entity state
    function entityHtml(inv) {
      const e = inv.entities;
      const seedInfo = s => s.events != null
        ? (Number(s.events) === 0 ? '0 ev' : `${Number(s.events).toLocaleString()} ev · ${Number(s.sources || 0).toLocaleString()} src`)
        : (s.done ? '0 ev' : (s.status === 'searching' ? 'searching…' : 'incomplete'));
      const inc = e.seeds.filter(s => s.status === 'incomplete');
      const incBar = inc.length
        ? `<div class="actions" style="margin:0 0 8px"><button class="primary" data-resume-inc="1" title="Run one combined Splunk search (with URL-encoding variants) for all incomplete entities">▶ Search ${inc.length} incomplete value${inc.length === 1 ? '' : 's'} together</button></div>`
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
      let h = e.seeds.length ? rcPend + rcSkip + extPend + extSkip + incBar + e.seeds.map(s => `<span class="pill mono" title="asked for ${esc(s.earliest)} → ${esc(s.latest || 'now')}${s.covered ? ' · covers ' + esc(rcRange(s.covered)) : ''} · ${esc(seedInfo(s))}${s.note ? ' · ' + esc(s.note) : ''}">${esc(s.value)}
        <span class="muted">${esc(seedInfo(s))} · ${s.covered ? esc(rcRange(s.covered)) : `${esc(s.earliest)} → ${esc(s.latest || 'now')}`}</span>
        <button class="x" data-extend="${esc(s.value)}" title="Extend this search backwards…">⇤</button>
        <button class="x" data-recreate="${esc(s.value)}" title="Discard and search again…">↻</button>
        <button class="x" data-unmap="${esc(s.value)}" title="Remove this value and its Splunk results">×</button></span>`).join('') : '<div class="empty">Nothing yet.</div>';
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
    function jobsHtml(inv) {
      if (!inv.jobs.length) return '<div class="empty">No jobs yet.</div>';
      return `<table class="t"><tr><th>Job</th><th>Status</th><th>Step</th><th>Started</th><th>Ended</th><th></th></tr>` +
        inv.jobs.map(j => {
          const running = ['running', 'waiting', 'queued'].includes(j.status);
          const stepName = j.steps[Math.min(j.step, j.steps.length - 1)] || '';
          const pr = j.progress ? `<div class="bar"><i style="width:${(100 * j.progress.done / j.progress.total).toFixed(1)}%"></i></div>
            <div class="muted" style="font-size:11.5px">${j.progress.done}/${j.progress.total} Splunk windows</div>` : '';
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
        }).join('') + '</table>';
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
    let force = false;
    const selecting = el => { const s = getSelection(); return s && !s.isCollapsed && s.rangeCount && el.contains(s.getRangeAt(0).commonAncestorContainer); };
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
      const storageJobs = data => data.jobs.filter(j => j.kind === 'discard' || ((j.kind === 'compact' || j.meta?.report) && ACTIVE.has(j.status)))
        .map(j => `${j.id}:${j.status}`).join(',');
      if (last && storageJobs(last) !== storageJobs(inv)) {
        storageRevision++;
        if (storageInFlight) storageInFlight.then(loadStorage);
        else loadStorage();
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
      // a rebuild notice already shown follows at once (#142), from this same read: no storage read of its own
      document.querySelectorAll('#inv-report-recovery [data-rebuild-action]').forEach(b => { b.hidden = !!arch; });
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
    const ACTIVE = new Set(['running', 'waiting', 'queued']);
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

  return {listPage, invPage, settingsPage};
})();
