"""DAIR response actions loop — pass accounting, iteration triggers, exit.

The loop is Scope → Collect → Analyze → Recommend, repeated "until no new
evidence of compromise is found". Everything here is computed from typed trace
entries (never prose):

  pass            a pass starts each time the server-recorded phase ENTERS Scope
                  by a push or a server transition (a pop back into Scope
                  resumes the pass it left).
  unscoped item   an indicator (malicious / suspicious IOC) or a declared
                  candidate (host, forced principal) FIRST recorded in the
                  current pass after its Scope activity — i.e. surfaced by the
                  evidence work and not yet swept across the evidence. This is
                  the book's "new indicators of compromise" / "scope expansion"
                  iteration trigger: it forces another pass.
  exit            technical indicators (no unscoped item, no open scoping lead)
                  plus a RECORDED decision naming who decided and the residual
                  risks accepted (`dair_decision` / decision_kind="loop_exit").

The pass cap (TRUDI_DAIR_MAX_PASSES, default 5) is the resource constraint the
book expects: beyond it an unscoped item no longer forces a pass — it becomes a
residual risk on the exit decision.
"""
from __future__ import annotations

import os

from core.dair_phases import (canonical, SCOPE, VERIFY, COLLECT, ANALYZE,
                              RECOMMEND, DEBRIEF)

DECISION_VERIFICATION = "verification"
DECISION_LOOP_EXIT = "loop_exit"

VERDICTS = ("continue", "stop", "defer")
RISK_CLASSES = ("low", "medium", "high", "critical")
STOP_CLASSIFICATIONS = ("false_positive", "authorized_activity", "duplicate", "other")
DECIDED_BY = ("operator", "unattended_default")

_TRIGGER_IOC_STATUSES = frozenset({"malicious", "suspicious"})
_AFTER_SCOPE = frozenset({COLLECT, ANALYZE, RECOMMEND, DEBRIEF})

# Dispositions that leave something honestly unresolved — the residual risks an
# exit decision accepts.
_PARKED_REASONS = frozenset({"controller_unknown", "evidence_unavailable", "undetermined",
                             "present_unparseable", "tool_unavailable"})


def max_passes() -> int:
    try:
        return max(1, int(os.environ.get("TRUDI_DAIR_MAX_PASSES") or "5"))
    except ValueError:
        return 5


def _phase(e: dict) -> str:
    return canonical(e.get("dair_phase"))


def pass_starts(entries) -> list[int]:
    """Indexes (into `entries`) of the entry at which each pass started."""
    starts: list[int] = []
    prev = ""
    for i, e in enumerate(entries or []):
        if not isinstance(e, dict):
            continue
        ph = _phase(e)
        if not ph:
            continue
        if ph == SCOPE and prev != SCOPE:
            popped = (e.get("type") == "dair_call"
                      and str(e.get("stack_action") or "").lower() == "pop")
            if not (popped and starts):
                starts.append(i)
        prev = ph
    return starts


def current_pass(entries) -> int:
    """1-based number of the pass under way; 0 before the loop is entered."""
    return len(pass_starts(entries))


def unscoped_items(entries) -> list[dict]:
    """Items first recorded in the current pass AFTER its Scope activity.
    Each: {kind: ioc|host|principal, value, call_id, phase}. [] before the loop."""
    entries = entries or []
    starts = pass_starts(entries)
    if not starts:
        return []
    start = starts[-1]
    from ._dispositions import index_from_entries, find_disposition
    try:
        didx = index_from_entries(entries)
    except Exception:
        didx = None

    # IOC keys / pivots already known before this pass started.
    seen_iocs: set = set()
    seen_pivots: set = set()
    for e in entries[:start]:
        if not isinstance(e, dict):
            continue
        if e.get("type") == "ioc":
            seen_iocs.add((e.get("ioc_type"), e.get("normalized")))
        elif e.get("type") == "dair_call":
            for pv in e.get("candidate_pivots") or []:
                if isinstance(pv, dict):
                    seen_pivots.add((str(pv.get("kind") or "").lower(),
                                     str(pv.get("value") or "").strip().lower()))

    # Latest status per IOC over the whole trace (a later record may clear it).
    status: dict = {}
    for e in entries:
        if isinstance(e, dict) and e.get("type") == "ioc":
            status[(e.get("ioc_type"), e.get("normalized"))] = str(e.get("status") or "observed")

    out: list[dict] = []
    for e in entries[start:]:
        if not isinstance(e, dict):
            continue
        ph = _phase(e)
        if e.get("type") == "ioc":
            key = (e.get("ioc_type"), e.get("normalized"))
            if key in seen_iocs:
                continue
            seen_iocs.add(key)
            if ph in _AFTER_SCOPE and status.get(key) in _TRIGGER_IOC_STATUSES:
                out.append({"kind": "ioc", "value": f"{e.get('ioc_type')}:{e.get('value')}",
                            "call_id": e.get("call_id"), "phase": ph})
        elif e.get("type") == "dair_call":
            for pv in e.get("candidate_pivots") or []:
                if not isinstance(pv, dict):
                    continue
                kind = str(pv.get("kind") or "").lower()
                val = str(pv.get("value") or "").strip()
                key = (kind, val.lower())
                if not val or key in seen_pivots:
                    continue
                seen_pivots.add(key)
                # The pivot was declared from the phase the batch ran in.
                src_phase = canonical(pv.get("phase")) or ph
                if src_phase not in _AFTER_SCOPE:
                    continue
                if kind == "principal" and str(pv.get("cue") or "").lower() != "forced":
                    continue
                if kind not in ("host", "principal"):
                    continue
                try:
                    if didx is not None and find_disposition(didx, kind, val) is not None:
                        continue
                except Exception:
                    pass
                out.append({"kind": kind, "value": val, "call_id": e.get("call_id"),
                            "phase": src_phase})
    return out


def scope_additions(entries) -> int:
    """How many indicators / candidates the CURRENT pass's Scope activity itself
    surfaced (first recorded while the phase was Scope). 0 means the sweep
    found nothing new — a later pass may then go straight to Recommend."""
    entries = entries or []
    starts = pass_starts(entries)
    if not starts:
        return 0
    start = starts[-1]
    seen_iocs = {(e.get("ioc_type"), e.get("normalized")) for e in entries[:start]
                 if isinstance(e, dict) and e.get("type") == "ioc"}
    seen_pivots = {(str(pv.get("kind") or "").lower(), str(pv.get("value") or "").strip().lower())
                   for e in entries[:start] if isinstance(e, dict) and e.get("type") == "dair_call"
                   for pv in (e.get("candidate_pivots") or []) if isinstance(pv, dict)}
    n = 0
    for e in entries[start:]:
        if not isinstance(e, dict):
            continue
        if e.get("type") == "ioc":
            key = (e.get("ioc_type"), e.get("normalized"))
            if key not in seen_iocs:
                seen_iocs.add(key)
                if _phase(e) == SCOPE and str(e.get("status") or "") in _TRIGGER_IOC_STATUSES:
                    n += 1
        elif e.get("type") == "dair_call":
            for pv in e.get("candidate_pivots") or []:
                if not isinstance(pv, dict):
                    continue
                key = (str(pv.get("kind") or "").lower(), str(pv.get("value") or "").strip().lower())
                if key in seen_pivots:
                    continue
                seen_pivots.add(key)
                if (canonical(pv.get("phase")) or _phase(e)) == SCOPE:
                    n += 1
    return n


def iteration_required(entries) -> list[dict]:
    """The unscoped items that FORCE another pass ([] at the pass cap)."""
    if current_pass(entries) >= max_passes():
        return []
    return unscoped_items(entries)


def decisions(entries, kind: str) -> list[dict]:
    return [e for e in (entries or [])
            if isinstance(e, dict) and e.get("type") == "dair_decision"
            and e.get("decision_kind") == kind]


def latest_verification(entries) -> dict | None:
    """The verdict in force: the latest continue/stop; a later `defer` does not
    undo an earlier decision, and a defer alone is not a verdict."""
    final = [d for d in decisions(entries, DECISION_VERIFICATION)
             if d.get("verdict") in ("continue", "stop")]
    return final[-1] if final else None


def latest_deferral(entries) -> dict | None:
    ds = decisions(entries, DECISION_VERIFICATION)
    return ds[-1] if ds and ds[-1].get("verdict") == "defer" else None


def verification_stopped(entries) -> bool:
    v = latest_verification(entries)
    return bool(v and v.get("verdict") == "stop")


def current_exit_decision(entries) -> dict | None:
    """The loop-exit decision that still stands: recorded after the current
    pass started and with nothing unscoped recorded since. A decision taken
    before a later pass is stale."""
    entries = entries or []
    starts = pass_starts(entries)
    floor = starts[-1] if starts else 0
    found = None
    for i, e in enumerate(entries):
        if (isinstance(e, dict) and e.get("type") == "dair_decision"
                and e.get("decision_kind") == DECISION_LOOP_EXIT and i >= floor):
            found = e
    return found


def residual_risks(entries) -> list[str]:
    """What an exit decision accepts as unresolved, from typed entries: parked
    dispositions, open scoping leads, unscoped items left at the pass cap."""
    entries = entries or []
    out: list[str] = []
    for e in entries:
        if not (isinstance(e, dict) and e.get("type") == "disposition"):
            continue
        if str(e.get("reason") or "") in _PARKED_REASONS:
            out.append(f"{e.get('target_kind')} '{e.get('target_id')}' — {e.get('reason')}"
                       + (f" ({e.get('note')})" if e.get("note") else ""))
    try:
        from ._scoping import open_scoping_leads
        for lead in open_scoping_leads(entries):
            out.append(f"open scoping lead {lead['kind']} '{lead['value']}' — {lead['why']}")
    except Exception:
        pass
    for it in unscoped_items(entries):
        out.append(f"{it['kind']} '{it['value']}' surfaced in {it['phase']} and was never "
                   f"swept across the evidence (pass cap reached)")
    seen, uniq = set(), []
    for r in out:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq


def loop_status(entries) -> dict:
    """Typed view of the loop for dair_assess, readiness and the report."""
    entries = entries or []
    try:
        from ._scoping import open_scoping_leads
        leads = open_scoping_leads(entries)
    except Exception:
        leads = []
    n = current_pass(entries)
    unscoped = unscoped_items(entries)
    cap = max_passes()
    exit_dec = current_exit_decision(entries)
    return {
        "pass": n,
        "max_passes": cap,
        "cap_reached": n >= cap,
        "unscoped_items": unscoped,
        "open_scoping_leads": leads,
        "technical_exit_indicators_met": bool(n) and not unscoped and not leads,
        "exit_decision": ({"call_id": exit_dec.get("call_id"),
                           "decided_by": exit_dec.get("decided_by")} if exit_dec else None),
    }
