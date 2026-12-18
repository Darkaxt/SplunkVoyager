// The automatic top-up's two notices (round 4, D6): the command-history line and the update badge, from the
// computed states report_status() gives as rs.topup ([{state, module, reason, progress, left, reasons}]).
// No state is no promise: an empty list gives no text. Loaded before workbench.js, which uses it.
(function () {
  'use strict';
  const why = (s) => (s.reason ? ` (${s.reason})` : '');

  const LINE = {
    eligible: () => 'The automatic top-up will fetch the missing launch records.',
    waiting: (s) => `The automatic top-up is waiting${why(s)}.`,
    fetching: () => 'The automatic top-up is fetching the missing launch records.',
    paused: (s) => `The automatic top-up is paused${why(s)}; resume it in Jobs.`,
    ineligible: (s) => `The automatic top-up cannot fetch them${why(s)}.`,
    unknown: (s) => `Whether the automatic top-up can fetch them is not known${why(s)}.`,
    gaps: () => 'The automatic top-up finished with gaps; the update notice says what it could not read.',
  };

  const LEFT = [
    ['windows', 'window(s) not read'],
    ['pulls', 'pull(s) not read'],
    ['not_updated', 'pull(s) not updated'],
    ['unread', 'record(s) not read'],
    ['failed', 'pull(s) failed'],
  ];

  function gaps(s) {
    const left = s.left || {};
    const parts = LEFT.filter(([k]) => left[k]).map(([k, w]) => `${left[k]} ${w}`);
    const reasons = Object.keys(s.reasons || {});
    if (left.unread) {
      const breakdown = Object.entries(s.unread || {}).map(([why, n]) => `${n} ${why}`);
      reasons.push(`${breakdown.join(', ') || 'parser details unavailable'}; repeating the search cannot repair unread records`);
    }
    if (left.failed) reasons.push('analysis failed; automatic retry paused');
    if (left.windows || left.pulls) reasons.push('no replayable group search for this selection');
    if (left.not_updated && !reasons.length) reasons.push('no verified replay path');
    return (parts.join(', ') || 'some records not read') + (reasons.length ? ` (${reasons.join('; ')})` : '');
  }

  const BADGE = {
    eligible: (m) => `An update for ${m} will fetch the records it lacks.`,
    waiting: (m, s) => `The update for ${m} is waiting${why(s)}.`,
    fetching: (m, s) => {
      const p = s.progress;
      return `Updating for ${m}${p && p.total ? ` (${p.done}/${p.total})` : ''}. `
        + 'The current report stays until the update finishes.';
    },
    paused: (m, s) => `The update for ${m} is paused${why(s)}; resume it in Jobs. The current report is kept.`,
    ineligible: (m, s) => `The update for ${m} cannot run${why(s)}. The current report is kept.`,
    unknown: (m, s) => `The update for ${m} cannot be checked${why(s)}.`,
    gaps: (m, s) => `The update for ${m} finished with gaps: ${gaps(s)}. `
      + 'What was held is kept; the report says where it is incomplete.'
      + (s.left?.not_updated && s.unread ? ' Automatic recovery cannot replay the affected pulls.' : '')
      + (s.research ? ' To replace an affected entity’s records, use its ↻ Discard and search again… action.' : ''),
  };

  const known = (states) => (Array.isArray(states) ? states : []).filter((s) => s && BADGE[s.state]);

  // The origin search supplies launch evidence even when earlier account pulls still have gaps.
  function line(states) {
    const all = known(states);
    const s = all.find(item => item.analyzer === 'origins') || all.find(item => item.analyzer === 'actions');
    return s ? LINE[s.state](s) : null;
  }

  // The update badge: every module the top-up concerns, one sentence each.
  function badge(states) {
    const all = known(states);
    return all.length ? all.map((s) => BADGE[s.state](s.module || 'a module', s)).join(' ') : null;
  }

  window.Voyager = window.Voyager || {};
  function originRow(s) {
    const label = `${s.host} · process-only`;
    if (!s.total) return `${label}: unavailable — ${s.reason}.`;
    const unread = Object.entries(s.unread || {}).map(([why, n]) => `${n} ${why}`).join(', ');
    const result = s.starts || s.ends ? `found ${s.starts} start(s), ${s.ends} end(s)`
      : unread ? 'no usable process records' : 'nothing found';
    const state = s.state === 'pending' ? 'pending scheduler checks' : s.state;
    const dates = [s.earliest, s.latest].map(t => new Date(t * 1000).toLocaleString()).join(' → ');
    return `${label}: ${state} ${s.done}/${s.total} windows (${dates})${why(s)}`
      + (state === 'done' || s.starts || s.ends ? ` — ${result}` : '')
      + (unread ? `; ${unread}; a repeat search cannot fix decoding` : '') + '.';
  }

  function origins(view) {
    if (!view) return '';
    return view.hosts.length ? view.hosts.map(originRow).join(' ')
      : `No process-only search: ${view.reason}.`;
  }

  window.Voyager.topup = { line, badge, origins, originRow };
}());
