/* Investigations GUI: storage, compaction, report state & recovery */
(() => {
  const {vConfirm} = window.Voyager;   // main.js's shared confirm dialog
  const WB = (window.Voyager = window.Voyager || {}).workbench || (window.Voyager.workbench = {});

  function invStorage(ctx) {
    const {$, api, apiC, notice} = WB._h;
    const {base, getLast, triggerRefresh, rcRange, ACTIVE} = ctx;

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
      const last = getLast();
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
        const reason = groups == null ? rs.command_reason : last?.entities?.command_reason;
        if (reason === 'no-launch-records') parts.push('Kerberos commands: no process launch records for these hosts in the case.');
        else parts.push(`Kerberos commands: incomplete process launch history${affected}. Most common reason: ${(reason || 'history-gap').replaceAll('-', ' ')}.`);
        const tl = window.Voyager?.topup?.line(rs.topup || []);   // the top-up's own state (topup.js)
        if (tl) parts.push(tl);
      } else if (groups == null && rs.report_version === 95 && !reportInfo.rebuilding) {
        parts.push(last?.summaries_loading ? 'Checking saved Kerberos command coverage…'
          : 'Kerberos command coverage unavailable here. See Kerberos & Auth in the workspace.');
      }
      const view = rs.origins;
      if (view && (view.hosts.length || gap || rs.topup?.some(s => s.analyzer === 'actions') || rs.report_version >= 105)) {
        parts.push(window.Voyager.topup.origins(view));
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
        const originBox = $('#em-origins');
        if (originBox) {
          const hosts = s.report_status?.origins?.hosts || [];
          originBox.hidden = !hosts.length;
          const rows = document.createDocumentFragment();
          for (const host of hosts) {
            const row = Object.assign(document.createElement('div'), {
              className: 'pill mono', textContent: window.Voyager.topup.originRow(host),
            });
            if (host.state !== 'done') {        // nothing left to read of this one: nothing to cancel
              const x = Object.assign(document.createElement('button'), {
                type: 'button', className: 'x', textContent: '×',
                title: 'Do not read this computer. What was already read stays.',
              });
              x.onclick = async () => {
                x.disabled = true;
                try { await api(`${base}/entities/suggested/discard`, {values: [host.host]}); row.remove(); loadStorage(); }
                catch (e) { notice(e.message); x.disabled = false; }
              };
              row.append(x);
            }
            rows.append(row);
          }
          originBox.replaceChildren(rows);
        }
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
            + (s.auto_compact_skip ? `; ${s.auto_compact_skip}` : '')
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
              triggerRefresh(true);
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
            try { await api(`${base}/compact`, {convert: true}); triggerRefresh(); setTimeout(loadStorage, 1500); }
            catch (e) { notice(e.message); cbtn.disabled = false; }
          };
        }
        if (btn) {
          btn.hidden = !!s.recovery_pending || !s.can_compact;
          btn.disabled = !!s.busy || !!s.recovery_pending || !!s.interrupted_recovery;
          btn.title = s.busy ? `Unavailable while ${s.busy_reason}` : '';
        }
        if (rrec) {
          const last = getLast();
          const rs = s.report_status || {};
          const rbd = rs.rebuild;
          const tu = window.Voyager?.topup?.badge(rs.topup || []);
          if (rbd) {
            // A new module needs records only a rebuild brings back. Never started from here by itself: the
            // owner's click opens the rebuild's own confirmation.
            rrec.hidden = false;
            rrec.replaceChildren();
            const txt = document.createElement('span');
            const running = ['queued', 'running', 'waiting'].includes(rbd.state);
            txt.textContent = running
              ? `Rebuilding for ${rbd.module}. The current report stays until the rebuild finishes. `
              : (rbd.state && rbd.state !== 'done')
                ? `The rebuild for ${rbd.module} did not finish (${rbd.error || rbd.state}); the current report is kept. `
                : `Rebuild needed for ${rbd.module}: it reads records this investigation did not keep. The current report stays until the rebuild finishes. `;
            rrec.append(txt);
            if (tu) rrec.append(Object.assign(document.createElement('span'), {textContent: tu + ' '}));
            const start = $('#inv-rebuild');
            // an archived case offers no Rebuild (#142): the page's archived flag, as the toolbar's button follows
            const archived = last ? !!last.archived : !!(start && start.hidden);
            if (!running && start) {
              const b = document.createElement('button');
              b.type = 'button';
              b.textContent = 'Rebuild investigation…';
              b.dataset.rebuildAction = '1';
              b.hidden = archived;
              b.onclick = () => start.click();
              rrec.append(b);
            }
          } else if (tu) {
            rrec.hidden = false;
            rrec.replaceChildren(Object.assign(document.createElement('span'), {textContent: tu}));
            const paused = rs.topup.find(t => t.state === 'paused' && t.job);
            if (paused && !(last ? last.archived : $('#inv-rebuild')?.hidden)) {
              const resume = document.createElement('button');
              resume.textContent = 'Resume update';
              resume.dataset.rebuildAction = '1';
              resume.onclick = async () => {
                resume.disabled = true;
                try { await api(`${base}/jobs/${encodeURIComponent(paused.job)}/resume`, {}); triggerRefresh(); loadStorage(); }
                catch (e) { notice(e.message); resume.disabled = false; }
              };
              rrec.append(resume);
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
              try { await api(`${base}/report/retry`, {}); triggerRefresh(); setTimeout(loadStorage, 1500); }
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
                  try { await api(`${base}/parsers/refresh`, {values: chosen}); triggerRefresh(); }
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
        try { await api(`${base}/compact`, {}); triggerRefresh(); setTimeout(loadStorage, 1500); }
        catch (e) { notice(e.message); btn.disabled = false; }
      };
    }
    const archiveButton = $('#inv-archive');
    if (archiveButton) archiveButton.onclick = async () => {
      archiveButton.disabled = true;
      try {
        const on = archiveButton.dataset.on === '1';
        if (await (on ? api(`${base}/unarchive`, {}) : apiC(`${base}/archive`, {}))) { triggerRefresh(true); }
      } catch (e) { notice(e.message); }
      finally { archiveButton.disabled = false; }
    };
    const rebuildButton = $('#inv-rebuild');
    if (rebuildButton) rebuildButton.onclick = async () => {
      if (!window.confirm('Rebuild the whole investigation? Local results will be permanently discarded. Only data still available in Splunk can come back.')) return;
      const label = rebuildButton.textContent;
      rebuildButton.disabled = true;
      rebuildButton.textContent = 'Queueing rebuild…';
      try { await api(`${base}/rebuild`, {confirm: 'discard-and-replay'}); triggerRefresh(true); }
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

    function onStorageJobsChange() {
      storageRevision++;
      if (storageInFlight) storageInFlight.then(loadStorage);
      else loadStorage();
    }

    return {fmtBytes, renderReportState, loadStorage, onStorageJobsChange, archiveButton};
  }

  WB._invStorage = invStorage;
})();
