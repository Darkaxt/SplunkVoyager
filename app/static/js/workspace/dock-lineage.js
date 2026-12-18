/* Workspace script, part dock-lineage: Stage C1 process lineage drill-through. Load order: pages.WS_JS. */
"use strict";
(function () {

  function mk(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = String(text);
    return node;
  }

  function renderTree(tree) {
    const box = mk("div", "ws-lin-tree");
    box.style.marginTop = "6px";
    box.style.padding = "6px 8px";
    box.style.borderLeft = "2px solid var(--border, #334155)";
    box.style.fontSize = "11px";

    const reasons = (tree.why_sampled || []).join(", ");
    box.appendChild(mk("div", "mono",
      "Instance " + (tree.instance_id || "—") + " · PID " + (tree.pid || "?") +
      " on " + (tree.host || "?") + (reasons ? " [" + reasons + "]" : "")));

    const anc = tree.ancestry || [];
    if (anc.length) {
      const chain = anc.map((p) => (p.proc || "?") + " (PID " + (p.pid || "?") + ", " + (p.qualification || "") + ")").join(" <- ");
      box.appendChild(mk("div", "mono", "Ancestry: " + chain));
    } else {
      box.appendChild(mk("div", "mono", "Ancestry: none established from retained evidence"));
    }

    const desc = tree.descendants || [];
    if (desc.length) {
      const kids = desc.map((d) => (d.proc || "?") + " (PID " + (d.pid || "?") + ", " + (d.qualification || "") + ")").join(", ");
      box.appendChild(mk("div", "mono", "Descendants: " + kids));
    }

    const unc = tree.uncertain_edges || [];
    if (unc.length) {
      const uTxt = unc.map((u) => (u.edge || "edge") + " PID " + (u.pid || "?") + " (" + (u.reason || "uncertain") + ")").join("; ");
      box.appendChild(mk("div", "mono", "Uncertain / rejected: " + uTxt));
    }

    const gaps = tree.gaps || [];
    if (gaps.length) {
      box.appendChild(mk("div", "mono", "Gaps: " + gaps.join(", ")));
    }
    return box;
  }

  function appendLineage(container, group) {
    const lin = group && group.process_lineage;
    if (!container || !lin) return;

    const det = mk("details", "ws-lin-det");
    det.style.marginTop = "6px";
    const sCount = Number(lin.sampled_count || 0);
    const pCount = Number(lin.population_count || 0);
    const pKnown = (lin.qualified_parents || []).length;
    const dKnown = (lin.qualified_descendants || []).length;
    const c2n = (lin.c2_requests || []).length;
    const label = "Process lineage: sampled " + sCount + "/" + pCount +
      " · " + pKnown + " parent(s) · " + dKnown + " descendant(s)" +
      (lin.ambiguous_edges ? " · " + lin.ambiguous_edges + " ambiguous" : "") +
      (c2n ? " · " + c2n + " parent evidence gap(s)" : "");
    det.appendChild(mk("summary", "mono", label));

    let mounted = false;
    det.addEventListener("toggle", function () {
      if (!det.open || mounted) return;
      mounted = true;
      if (lin.unsampled_limit) {
        det.appendChild(mk("div", "ws-lin-limit", lin.unsampled_limit));
      }
      const trees = lin.trees || [];
      for (let i = 0; i < trees.length; i++) {
        det.appendChild(renderTree(trees[i]));
      }
      if (c2n) {
        const c2Box = mk("div", "mono");
        c2Box.style.marginTop = "6px";
        c2Box.style.fontSize = "11px";
        const reqs = lin.c2_requests || [];
        c2Box.textContent = "Missing parent evidence (recovery subject to scope and coverage): " + reqs.map((r) =>
          (r.origin || "?") + " [" + (r.instance_id || "?") + ": " + (r.reason || "missing") + "]"
        ).join("; ");
        det.appendChild(c2Box);
      }
    });
    container.appendChild(det);
  }

  window.WS_LINEAGE = { appendLineage: appendLineage };
})();
