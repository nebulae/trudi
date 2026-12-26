"""Response recommendations — the acting half of Contain / Eradicate / Recover.

TRUDI never contains, eradicates or recovers anything on a static case: those
DAIR activities change systems, and the evidence is read-only. What it owes
instead is a TYPED recommendation per scoped item, grounded in a recorded
finding, for the people who will act:

    contain    stop the attacker's activity (isolate, disable, block)
    eradicate  remove the attacker's presence (persistence, accounts, tooling,
               rotate credentials, close the entry point)
    recover    restore and harden (pre-restoration checks, monitoring and
               detections for the recorded indicators, the root-cause fix)

A recommendation is a trace entry (`recommendation`); it is never executed.
`misc.record_recommendation` refuses one that cites no CONFIRMED / LIKELY
finding — a recommendation is only as good as the finding under it.
"""
from __future__ import annotations

from core.findings import active_findings

from ._entities import norm_entity, entity_matches

ACTION_KINDS = ("contain", "eradicate", "recover")
GROUNDING_TIERS = ("CONFIRMED", "LIKELY")


def grounding_findings(entries, finding_call_ids) -> tuple[list[int], list[int]]:
    """(grounded, rejected) call ids: grounded = active CONFIRMED/LIKELY findings."""
    by_id = {int(f.get("call_id") or 0): f for f in active_findings(entries or [])}
    ok, bad = [], []
    for c in finding_call_ids or []:
        try:
            cid = int(c)
        except (TypeError, ValueError):
            bad.append(c)
            continue
        f = by_id.get(cid)
        if f is not None and str(f.get("confidence") or "").upper() in GROUNDING_TIERS:
            ok.append(cid)
        else:
            bad.append(cid)
    return sorted(set(ok)), bad


def recommendations(entries) -> list[dict]:
    """Recommendations in force: a later record for the same (action_kind,
    target) replaces the earlier one; a `withdrawn` record removes it."""
    latest: dict = {}
    for e in entries or []:
        if isinstance(e, dict) and e.get("type") == "recommendation":
            latest[(e.get("action_kind"), e.get("target_norm"))] = e
    return [e for e in latest.values() if not e.get("withdrawn")]


def actionable_items(entries) -> list[dict]:
    """Scoped items that call for a response: every IOC whose status in force
    is `malicious`. Each: {key, ioc_type, value, normalized}."""
    from core.iocs import ioc_state
    out = []
    for key, ioc in ioc_state(entries or []).items():
        if str(ioc.get("status") or "") == "malicious":
            out.append({"key": key, "ioc_type": ioc.get("ioc_type"),
                        "value": ioc.get("value"), "normalized": ioc.get("normalized"),
                        "aliases": list(ioc.get("aliases") or [])})
    return out


def _covers(rec: dict, item: dict) -> bool:
    if item["key"] in (rec.get("ioc_keys") or []):
        return True
    names = [item.get("value"), item.get("normalized")] + list(item.get("aliases") or [])
    target = rec.get("target") or ""
    tnorm = rec.get("target_norm") or norm_entity(target)
    for n in names:
        if not n:
            continue
        if tnorm and norm_entity(str(n)) == tnorm:
            return True
        try:
            if entity_matches(str(n), target):
                return True
        except Exception:
            pass
    return False


def uncovered_items(entries) -> list[dict]:
    """Actionable items that no recommendation in force addresses."""
    recs = recommendations(entries)
    return [it for it in actionable_items(entries)
            if not any(_covers(r, it) for r in recs)]


def plan_status(entries) -> dict:
    recs = recommendations(entries)
    items = actionable_items(entries)
    unc = [it for it in items if not any(_covers(r, it) for r in recs)]
    return {"recommendations": len(recs),
            "by_kind": {k: sum(1 for r in recs if r.get("action_kind") == k)
                        for k in ACTION_KINDS},
            "actionable_items": len(items),
            "uncovered": [f"{it['ioc_type']}:{it['value']}" for it in unc]}
