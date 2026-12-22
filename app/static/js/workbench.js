/* Investigations GUI */
window.WB = (window.Voyager = window.Voyager || {}).workbench = (() => {
const {vConfirm} = window.Voyager;   // main.js's shared confirm dialog
  const $ = s => document.querySelector(s);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  async function api(url, body, method, tries = 0) {
    const opt = body === undefined ? {method: method || 'GET'} :
      {method: method || 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    const r = await fetch(url, opt);
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    // Stop, a removal and Resume wait for a check the app is finishing instead of failing
    if (r.status === 409 && data && data.status === 'busy' && (opt.method === 'DELETE' || /\/(stop|automatic\/resume)$/.test(url))
        && tries < 40) {
      notice('The app is finishing a check on this investigation; this goes on by itself…');
      await new Promise(done => setTimeout(done, 1000));
      return api(url, body, method, tries + 1);
    }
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

  return {listPage, settingsPage, _h: {$, esc, api, apiC, notice, fmt, badge, archivedText}};
})();
