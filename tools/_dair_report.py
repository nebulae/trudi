"""DAIR sections of the final report — rendered server-side from typed entries.

    ## DAIR record                              Verify & Triage verdict, the loop
                                                (passes, exit decision, residual
                                                risks accepted), root cause
    ## Response recommendations (not performed) contain / eradicate / recover,
                                                each with its grounding findings
    ## Lessons learned and improvement plan     Debrief: what would have made the
                                                incident easier to detect, verify
                                                or scope (for Prepare / Detect)

Nothing here is agent-authored prose: every row comes from a `dair_decision`,
`recommendation`, `disposition` or `dair_call` entry. A section whose heading
the report body already carries is left to the author.
"""
from __future__ import annotations

from core.dair_phases import DEBRIEF, canonical


def _cell(v, cap: int = 240) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ").strip()[:cap]


def _has(content: str, heading: str) -> bool:
    return heading.lower() in (content or "").lower()


def dair_record_section(entries) -> str:
    from tools._gates import _loop as L
    from tools._gates._root_cause import root_cause_status
    v = L.latest_verification(entries)
    sec = ["\n\n## DAIR record",
           "How this investigation moved through the stages of the Dynamic Approach to "
           "Incident Response as a read-only forensic examination runs them: Verify, Scope, "
           "Collect, Analyze, Recommend, Debrief. Nothing was contained, eradicated or "
           "recovered — the evidence was examined read-only, and every response action is a "
           "recommendation."]
    sec.append("\n### Verify & Triage\n")
    if v is None:
        sec.append("No verdict was recorded.")
    else:
        sec.append("| field | value |\n|---|---|")
        sec.append(f"| verdict | {_cell(v.get('verdict'))} |")
        if v.get("risk"):
            sec.append(f"| risk class | {_cell(v.get('risk'))} |")
        if v.get("classification"):
            sec.append(f"| classification | {_cell(v.get('classification'))} |")
        w = v.get("window") if isinstance(v.get("window"), dict) else None
        if w:
            sec.append(f"| window examined | {_cell(w.get('start'))} → {_cell(w.get('end'))} |")
        sec.append(f"| decided by | {_cell(v.get('decided_by'))}"
                   + (" (no person signed this decision)"
                      if v.get("decided_by") == "unattended_default" else "") + " |")
        sec.append(f"| detection verified | {_cell(v.get('premise'), 400)} |")
        sec.append(f"| rationale | {_cell(v.get('rationale'), 600)} |")
        sec.append(f"| evidence calls | "
                   f"{', '.join(str(c) for c in (v.get('evidence_call_ids') or [])[:12]) or '—'} |")
        sec.append(f"| recorded | {_cell(v.get('ts'))} (call {v.get('call_id')}) |")
        op = v.get("operator_statement") if isinstance(v.get("operator_statement"), dict) else None
        if op:
            sec.append(f"| operator statement | \"{_cell(op.get('content'), 300)}\" "
                       f"(call {op.get('call_id')}) |")
    if v is not None and v.get("verdict") == "stop":
        sec.append("\nThe detection was closed at the Verify & Triage gate; the response "
                   "actions loop was not entered.")
        return "\n".join(sec)

    st = L.loop_status(entries)
    sec.append("\n### Response actions loop\n")
    sec.append(f"Passes of Scope → Collect → Analyze → Recommend: **{st['pass']}** "
               f"(cap {st['max_passes']}{', reached' if st['cap_reached'] else ''}).")
    ex = L.current_exit_decision(entries)
    if ex is None:
        sec.append("\nNo loop-exit decision is recorded for the final pass.")
    else:
        ti = ex.get("technical_indicators") if isinstance(ex.get("technical_indicators"), dict) else {}
        sec.append("\n| exit decision | value |\n|---|---|")
        sec.append(f"| decided by | {_cell(ex.get('decided_by'))}"
                   + (" (no person signed this decision)"
                      if ex.get("decided_by") == "unattended_default" else "") + " |")
        sec.append(f"| recorded | {_cell(ex.get('ts'))} (call {ex.get('call_id')}) |")
        sec.append(f"| rationale | {_cell(ex.get('rationale'), 600)} |")
        if ti:
            sec.append(f"| no unscoped indicator | {'yes' if ti.get('no_unscoped_items') else 'NO'} |")
            sec.append(f"| no open scoping lead | "
                       f"{'yes' if ti.get('no_open_scoping_leads') else 'NO'} |")
        op = ex.get("operator_statement") if isinstance(ex.get("operator_statement"), dict) else None
        if op:
            sec.append(f"| operator statement | \"{_cell(op.get('content'), 300)}\" "
                       f"(call {op.get('call_id')}) |")
        risks = list(ex.get("residual_risks") or [])
        sec.append("\n**Residual risks accepted at exit:**"
                   + (" none recorded." if not risks else ""))
        for r in risks:
            sec.append(f"- {_cell(r, 400)}")

    rc = root_cause_status(entries)
    sec.append("\n### Root cause (how did they get in?)\n")
    if rc["status"] == "answered":
        sec.append(f"Answered by finding(s) {', '.join(str(c) for c in rc['findings'])} "
                   f"(highest tier: {rc['tier']}).")
    elif rc["status"] == "settled":
        d = rc["disposition"] or {}
        sec.append(f"Not established — settled as `{_cell(d.get('reason'))}` "
                   f"(call {d.get('call_id')})"
                   + (f": {_cell(d.get('note'), 300)}" if d.get("note") else "."))
    else:
        sec.append("NOT addressed.")
    return "\n".join(sec)


def recommendations_section(entries) -> str:
    from tools._gates._response_plan import recommendations, uncovered_items, ACTION_KINDS
    recs = recommendations(entries)
    unc = uncovered_items(entries)
    if not recs and not unc:
        return ""
    sec = ["\n\n## Response recommendations (not performed)",
           "The acting half of the DAIR Contain, Eradicate and Recover activities, for the "
           "people who will act. **None of these was performed** — the evidence was examined "
           "read-only. Each rests on the cited finding(s)."]
    titles = {"contain": "Recommended containment — stop the activity (not performed)",
              "eradicate": "Recommended eradication — remove the presence (not performed)",
              "recover": "Recommended recovery — restore and harden (not performed)"}
    for kind in ACTION_KINDS:
        rows = [r for r in recs if r.get("action_kind") == kind]
        if not rows:
            continue
        sec.append(f"\n### {titles[kind]}\n")
        sec.append("| target | recommended action | grounding findings |\n|---|---|---|")
        for r in rows:
            sec.append(f"| {_cell(r.get('target'))} | {_cell(r.get('action'), 500)} | "
                       f"{', '.join(str(c) for c in (r.get('finding_call_ids') or []))} |")
    if unc:
        sec.append("\n### Scoped malicious items without a recommendation\n")
        for u in unc:
            sec.append(f"- {_cell(u.get('ioc_type'))}: {_cell(u.get('value'))}")
    return "\n".join(sec)


_GAP_REASONS = {
    "absent_from_evidence": "not present in the evidence",
    "evidence_unavailable": "the evidence could not show it",
    "present_unparseable": "present but no tool could parse it",
    "tool_unavailable": "the tool to examine it was not available",
}


def lessons_section(entries) -> str:
    """Debrief — organisational learning. Built from what the investigation
    could NOT see (typed dispositions, unexamined lifecycle phases) and the
    director's Debrief lessons."""
    gaps = []
    for e in entries or []:
        if not (isinstance(e, dict) and e.get("type") == "disposition"):
            continue
        if e.get("target_kind") not in ("source", "coverage", "tool", "host", "root_cause"):
            continue
        why = _GAP_REASONS.get(str(e.get("reason") or ""))
        if why:
            gaps.append((e.get("target_kind"), e.get("target_id"), why, e.get("call_id")))
    try:
        from tools._gates._lifecycle import uncovered_phases
        unexamined = uncovered_phases(entries or [])
    except Exception:
        unexamined = []
    lessons = []
    for e in reversed(entries or []):
        if (isinstance(e, dict) and e.get("type") == "dair_call"
                and canonical(e.get("dair_phase")) == DEBRIEF and e.get("recommended_actions")):
            lessons = [str(x) for x in e.get("recommended_actions") if str(x).strip()]
            break
    if not gaps and not unexamined and not lessons:
        return ""
    sec = ["\n\n## Lessons learned and improvement plan",
           "DAIR Debrief: what would have made this incident easier to detect, verify or "
           "scope. These feed the organisation's Prepare and Detect work; owners and dates "
           "are for the organisation to assign."]
    if gaps:
        sec.append("\n### Visibility gaps met during the investigation\n")
        sec.append("| what | why it could not be examined | call |\n|---|---|---|")
        seen = set()
        for kind, tid, why, cid in gaps:
            if (kind, tid) in seen:
                continue
            seen.add((kind, tid))
            sec.append(f"| {_cell(kind)}: {_cell(tid)} | {why} | {cid} |")
        sec.append("\nFor each: decide whether the source should be enabled, collected or "
                   "retained so the next investigation can use it.")
    if unexamined:
        sec.append("\n### Attack-lifecycle phases never examined\n")
        for _pid, label, hints in unexamined:
            sec.append(f"- {_cell(label)} — sources: {_cell(hints, 300)}")
    if lessons:
        sec.append("\n### Lessons recorded at Debrief\n")
        for x in lessons:
            sec.append(f"- {_cell(x, 500)}")
    return "\n".join(sec)


def append_dair_sections(content: str, entries) -> str:
    """`content` with the DAIR sections appended (static cases only)."""
    try:
        from core.evidence_kinds import is_live_monitoring_trace
        if is_live_monitoring_trace(entries or []):
            return content
    except Exception:
        pass
    out = content
    for heading, fn in (("## DAIR record", dair_record_section),
                        ("## Response recommendations", recommendations_section),
                        ("## Lessons learned", lessons_section)):
        if _has(out, heading):
            continue
        try:
            block = fn(entries or [])
        except Exception as exc:
            import sys
            print(f"[TRUDI WARN] DAIR report section {heading!r} failed: {exc}", file=sys.stderr)
            block = ""
        if block:
            out = out.rstrip() + block + "\n"
    return out
