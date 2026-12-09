/* Sources page: view and discard outbox entries (stage 4). Bodies are shown as text, never as HTML. */
(() => {
  const start = document.getElementById('pf-start'), pmsg = document.getElementById('pf-msg');
  if (start) start.addEventListener('click', async () => {
    start.disabled = true;
    try {
      const r = await fetch('/api/sources/profile', {method: 'POST'});
      const j = await r.json();
      if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
      pmsg.textContent = `started (${j.job})`;
    } catch (err) { pmsg.textContent = err.message; start.disabled = false; }
  });
  const post = document.getElementById('ob-post'), omsg = document.getElementById('ob-msg');
  if (post) post.addEventListener('click', async () => {
    post.disabled = true;
    try {
      const r = await fetch('/api/sources/post', {method: 'POST'});
      const j = await r.json();
      if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
      omsg.textContent = `posting (${j.job})`;
    } catch (err) { omsg.textContent = err.message; post.disabled = false; }
  });
  document.querySelectorAll('.ts[data-epoch]').forEach(el => {
    el.textContent = new Date(parseFloat(el.dataset.epoch) * 1000).toLocaleString();
  });
})();

(() => {
  // clicks are taken at the document: the outbox list is replaced as the page refreshes itself
  const pre = document.getElementById('ob-body'), msg = document.getElementById('ob-msg');
  if (!pre) return;
  document.addEventListener('click', async e => {
    if (!e.target.closest('#ob-list')) return;
    const v = e.target.closest('[data-view]'), d = e.target.closest('[data-discard]');
    try {
      if (v) {
        const r = await fetch(`/api/sources/outbox/${v.dataset.view}`);
        const j = await r.json();
        if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
        pre.textContent = j.body;
        pre.style.display = '';
      } else if (d) {
        d.disabled = true;
        const r = await fetch(`/api/sources/outbox/${d.dataset.discard}/discard`, {method: 'POST'});
        const j = await r.json();
        if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
        location.reload();
      }
    } catch (err) { msg.textContent = err.message; if (d) d.disabled = false; }
  });
})();

/* The page follows the profiler and the outbox by itself (Release 6.1): every 3 s while a job is queued or
   running, every 20 s otherwise, and not while the tab is hidden. The page's own HTML is fetched and its live
   parts swapped in as parsed nodes (DOMParser: scripts in it never run). */
(() => {
  const IDS = ['pf-live', 'ob-live', 'ob-list'];
  if (!document.getElementById('pf-live')) return;
  const active = () => IDS.some(id => document.getElementById(id)?.dataset.active === '1');
  const atBottom = el => el.scrollHeight - el.scrollTop - el.clientHeight < 8;
  const tick = async () => {
    if (!document.hidden) {
      try {
        const r = await fetch(location.pathname, {headers: {Accept: 'text/html'}});
        if (r.ok) {
          const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
          for (const id of IDS) {
            const cur = document.getElementById(id), next = doc.getElementById(id);
            if (!cur || !next) continue;
            const logs = [...cur.querySelectorAll('.live-log')].map(atBottom);
            const fresh = document.importNode(next, true);
            cur.replaceWith(fresh);
            fresh.querySelectorAll('.live-log').forEach((el, i) => {
              if (logs[i] !== false) el.scrollTop = el.scrollHeight;
            });
          }
        }
      } catch (err) { /* the next tick tries again */ }
    }
    setTimeout(tick, active() ? 3000 : 20000);
  };
  document.querySelectorAll('.live-log').forEach(el => { el.scrollTop = el.scrollHeight; });
  setTimeout(tick, active() ? 3000 : 20000);
})();
