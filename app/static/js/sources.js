/* Sources page: view and discard outbox entries (stage 4). Bodies are shown as text, never as HTML. */
(() => {
  const start = document.getElementById('pf-start'), pmsg = document.getElementById('pf-msg');
  if (start) start.addEventListener('click', async () => {
    start.disabled = true;
    try {
      const r = await fetch('/api/sources/profile', {method: 'POST'});
      const j = await r.json();
      if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
      pmsg.textContent = `started (${j.job}); reload this page to follow it`;
    } catch (err) { pmsg.textContent = err.message; start.disabled = false; }
  });
  const post = document.getElementById('ob-post'), omsg = document.getElementById('ob-msg');
  if (post) post.addEventListener('click', async () => {
    post.disabled = true;
    try {
      const r = await fetch('/api/sources/post', {method: 'POST'});
      const j = await r.json();
      if (!r.ok) throw new Error(j.message || `HTTP ${r.status}`);
      omsg.textContent = `posting (${j.job}); reload this page to follow it`;
    } catch (err) { omsg.textContent = err.message; post.disabled = false; }
  });
  document.querySelectorAll('.ts[data-epoch]').forEach(el => {
    el.textContent = new Date(parseFloat(el.dataset.epoch) * 1000).toLocaleString();
  });
})();

(() => {
  const table = document.getElementById('ob-table');
  if (!table) return;
  const pre = document.getElementById('ob-body'), msg = document.getElementById('ob-msg');
  table.addEventListener('click', async e => {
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
