"""TRUDI's investigation stages — the one place the phase vocabulary lives.

TRUDI follows the Dynamic Approach to Incident Response (Joshua Wright, SANS,
"Dynamic Incident Response"):

    Prepare → Detect → Verify & Triage → [ Scope → Contain → Eradicate → Recover ]* → Debrief

but it is a READ-ONLY forensic tool. It starts with a detection in hand
(Prepare and Detect are the organisation's standing work) and it never
contains, eradicates or recovers anything. So the stages inside the loop are
named for what TRUDI actually does — a stage called "Eradicate" on a forensic
examination reads as if evidence were being changed:

    TRUDI stage   DAIR waypoint         What happens
    -----------   -------------------   ------------------------------------------
    Verify        Verify & Triage       Is the detection a real incident (continue /
                                        stop / defer), and how much does it matter
                                        (risk class). A gate.
    Scope         Scope                 First activity of every pass: the indicator
                                        inventory, the sweep of each indicator
                                        across all the evidence, what is in scope.
    Collect       Contain (evidence     Collect and preserve, most volatile first.
                  half)                 Stopping the attacker is a recommendation.
    Analyze       Eradicate             Investigate what was collected: what
                  (investigation half)  happened, and the root cause. Removing the
                                        attacker is a recommendation.
    Recommend     Recover               Typed contain / eradicate / recover
                                        recommendations for every scoped item.
                                        Never performed.
    Debrief       Debrief               Closure and learning: the report, the
                                        recorded loop-exit decision, the
                                        improvement plan.

`canonical()` reads every earlier spelling: the DAIR waypoint names (traces
written 2026-11-10 used Contain / Eradicate / Recover) and the pre-DAIR names
(Triage / Scan / Report; Collect and Analyze already meant what they mean now).
"""
from __future__ import annotations

VERIFY = "Verify"
SCOPE = "Scope"
COLLECT = "Collect"
ANALYZE = "Analyze"
RECOMMEND = "Recommend"
DEBRIEF = "Debrief"

PHASES = (VERIFY, SCOPE, COLLECT, ANALYZE, RECOMMEND, DEBRIEF)

# The response actions loop. A pass starts at Scope.
LOOP_PHASES = (SCOPE, COLLECT, ANALYZE, RECOMMEND)

# Phases in which forensic (evidence-reading) tools may run. Debrief is the
# converging phase: new evidence there needs a return to the loop.
ACTIVE_PHASES = frozenset({VERIFY, SCOPE, COLLECT, ANALYZE, RECOMMEND})

# Phases whose work is evidence gathering / reasoning (findings are expected).
INVESTIGATION_PHASES = frozenset({SCOPE, COLLECT, ANALYZE})

# The DAIR waypoint each stage corresponds to (for docs, reports, the dashboard).
DAIR_WAYPOINT = {
    VERIFY: "Verify & Triage",
    SCOPE: "Scope",
    COLLECT: "Contain (evidence half)",
    ANALYZE: "Eradicate (investigation half)",
    RECOMMEND: "Recover (as recommendations)",
    DEBRIEF: "Debrief",
}

LABELS = {
    VERIFY: "Verify & Triage",
    SCOPE: "Scope",
    COLLECT: "Collect (preserve evidence)",
    ANALYZE: "Analyze (investigate & root cause)",
    RECOMMEND: "Recommend (response recommendations)",
    DEBRIEF: "Debrief",
}

# Earlier phase names → the stage. DAIR waypoint names first (2026-11-10
# traces), then the pre-DAIR names.
LEGACY = {
    "Contain": COLLECT,
    "Eradicate": ANALYZE,
    "Recover": RECOMMEND,
    "Triage": VERIFY,
    "Scan": SCOPE,
    "Report": DEBRIEF,
}

_BY_LOWER = {p.lower(): p for p in PHASES}
_BY_LOWER.update({k.lower(): v for k, v in LEGACY.items()})
_BY_LOWER.update({"verify & triage": VERIFY, "verify and triage": VERIFY,
                  "verify/triage": VERIFY, "verify_triage": VERIFY})


def canonical(name) -> str:
    """The stage for `name` in any accepted spelling (case-insensitive, DAIR
    waypoint names and pre-DAIR names included); '' for an empty value; the
    stripped input unchanged when it names no phase (callers validate against
    PHASES)."""
    s = str(name or "").strip()
    if not s:
        return ""
    return _BY_LOWER.get(s.lower(), s)


def is_phase(name) -> bool:
    return canonical(name) in PHASES


def label(name) -> str:
    c = canonical(name)
    return LABELS.get(c, c)
