"""Root cause — the DAIR question "how did they get in?".

Root cause analysis is a central objective of the Analyze activity: without
the initial access vector the response treats symptoms, and the same door stays
open. The question is REQUIRED before Debrief, and is settled one of two ways:

  answered   an active finding typed category="initial_access" (or
             "device_initial_access") or act="initial_access" — at any tier,
             positive or a grounded negative. The tier is shown in the report.
  settled    misc.record_disposition(target_kind="root_cause",
             target_id="initial_access", reason="inapplicable" |
             "evidence_unavailable" | "undetermined" | "out_of_scope") — e.g. an
             insider who used their own access, or an image that cannot show it.

Prose never counts.
"""
from __future__ import annotations

from core.findings import active_findings

from ._dispositions import index_from_entries, find_disposition, disposition_call

ROOT_CAUSE_ID = "initial_access"
_CATEGORIES = frozenset({"initial_access", "device_initial_access"})
_ACTS = frozenset({"initial_access"})


def root_cause_status(entries) -> dict:
    """{status: answered|settled|open, findings: [cid], tier, disposition}."""
    cids, tiers = [], []
    for f in active_findings(entries or []):
        c = f.get("claim") if isinstance(f.get("claim"), dict) else {}
        if c.get("category") in _CATEGORIES or c.get("act") in _ACTS:
            cids.append(f.get("call_id"))
            tiers.append(str(f.get("confidence") or "").upper())
    if cids:
        order = ("CONFIRMED", "LIKELY", "UNCONFIRMED", "SUSPECTED")
        best = next((t for t in order if t in tiers), tiers[0])
        return {"status": "answered", "findings": cids, "tier": best, "disposition": None}
    d = find_disposition(index_from_entries(entries or []), "root_cause", ROOT_CAUSE_ID)
    if d is not None:
        return {"status": "settled", "findings": [], "tier": "",
                "disposition": {"call_id": d.get("call_id"), "reason": d.get("reason"),
                                "note": d.get("note", "")}}
    return {"status": "open", "findings": [], "tier": "", "disposition": None}


def root_cause_issue(entries) -> str:
    """'' when the root-cause question is answered or settled, else the blocker."""
    if root_cause_status(entries)["status"] != "open":
        return ""
    return ("Root cause not addressed: no finding states how the attacker got in "
            "(category=\"initial_access\" or act=\"initial_access\"; a device vector is "
            "category=\"device_initial_access\"). Establish the initial access vector, "
            "or settle the question typed: "
            + disposition_call("root_cause", ROOT_CAUSE_ID, "inapplicable")
            + " (also evidence_unavailable | undetermined | out_of_scope).")
