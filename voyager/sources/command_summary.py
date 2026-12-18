def _command_evidence_lines(cmd_ev):
    """Sanitized command evidence summary for the shapes digest (counts/categories only, never command bodies)."""
    st = (cmd_ev or {}).get("stats") or {}
    groups = (cmd_ev or {}).get("groups") or []
    if not groups and not st.get("groups"):
        return []
    periodic = sum(1 for g in groups if g.get("periodicity") == "periodic")
    burst = sum(1 for g in groups if g.get("periodicity") == "burst")
    out = [
        "",
        "##### Command Evidence Summary",
        "",
        (
            f"- **Command evidence**: {int(st.get('groups') or len(groups)):,} groups · "
            f"{int(st.get('distinct_commands') or 0):,} distinct commands · "
            f"{int(st.get('variants') or 0):,} variants · "
            f"linked 4648 attempts: {int(st.get('linked_attempts') or 0):,} · "
            f"unresolved 4648 attempts: {int(st.get('unresolved_attempts') or 0):,} · "
            f"unlinked executions: {int(st.get('unlinked_executions') or 0):,} · "
            f"unconfirmed records: {int(st.get('records') or 0):,} · "
            f"suspicious variants: {int(st.get('suspicious_variants') or 0):,} · "
            f"exception variants: {int(st.get('exception_variants') or 0):,} · "
            f"periodic groups: {periodic:,} · burst groups: {burst:,}."
        ),
    ]
    asmt = (cmd_ev or {}).get("assessment") or {}
    cbc = asmt.get("counts_by_category") or {}
    if cbc:
        out.append(
            f"- **Command assessment**: unauthorized_or_suspicious: {int(cbc.get('unauthorized_or_suspicious') or 0):,} · "
            f"insecure_automation: {int(cbc.get('insecure_automation') or 0):,} · "
            f"malfunction: {int(cbc.get('malfunction') or 0):,} · "
            f"expected_noise: {int(cbc.get('expected_noise') or 0):,} · "
            f"insufficient_evidence: {int(cbc.get('insufficient_evidence') or 0):,} · "
            f"corroborated_effects: {int(asmt.get('corroborated_effects') or 0):,} · "
            f"parent_unknown: {int(asmt.get('parent_unknown_groups') or 0):,}."
        )
    return out
