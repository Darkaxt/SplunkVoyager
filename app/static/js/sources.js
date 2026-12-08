/* Sources page: view and discard outbox entries (stage 4). Bodies are shown as text, never as HTML. */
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
