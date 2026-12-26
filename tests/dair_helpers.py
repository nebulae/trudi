"""Shared DAIR trace builders for tests.

`dair_cycle` drives a configured ExecutionLog through one full pass of the
response actions loop the way a real run does — the Verify & Triage verdict,
Scope → Collect → Analyze, the root-cause settlement and the loop-exit
decision — so a test about some OTHER readiness check is not tripped by the
(separately tested) DAIR structure checks.
"""
from __future__ import annotations


def record_verdict(log, verdict: str = "continue", risk: str = "medium", **extra) -> int:
    return log.record_dair_decision("verification", {
        "verdict": verdict, "risk": risk, "premise": "test detection",
        "rationale": "test", "decided_by": "unattended_default", **extra})


def record_exit(log, decided_by: str = "unattended_default") -> int:
    return log.record_dair_decision("loop_exit", {"decided_by": decided_by,
                                                  "rationale": "test"})


def dair_cycle(log, to: str = "Debrief", verdict: bool = True, root_cause: bool = True,
               exit_decision: bool = True) -> None:
    """Verify → (verdict) → Scope → Collect → Analyze [→ Debrief]."""
    if verdict:
        record_verdict(log)
    for cur, nxt in (("Verify", "Scope"), ("Scope", "Collect"), ("Collect", "Analyze")):
        log.record_dair_call(cur, "", True, nxt, "", "push", "")
    if root_cause:
        log.record_disposition("root_cause", "initial_access", "inapplicable")
    if exit_decision:
        record_exit(log)
    if to == "Debrief":
        log.record_dair_call("Analyze", "", True, "Debrief", "", "push", "")
