"""Operator mode — who makes the decisions DAIR gives to a decision-maker.

The Dynamic Approach to Incident Response hands two decisions to a named
decision-maker rather than to the analyst: triage (how much the verified
incident matters and what response it gets) and the exit from the response
actions loop (which residual risks are accepted).

  pilot   an operator is at the keyboard (`trudi --mode pilot` exports
          TRUDI_MODE=pilot to the client, which the MCP server inherits). The
          operator decides; the decision is bound to a genuine operator message
          in the trace.
  agent   unattended. The decision is recorded as `unattended_default` — an
          honest statement that no person signed it.
"""
from __future__ import annotations

import os

PILOT = "pilot"
AGENT = "agent"


def operator_mode() -> str:
    v = (os.environ.get("TRUDI_MODE") or "").strip().lower()
    return PILOT if v == PILOT else AGENT


_USER_SOURCES = ("claude_code_user_prompt", "claude_code_popup_answer")

# The harness also delivers its own text through the user-prompt channel:
# background-task notifications, system reminders, slash-command and `!` shell
# echoes. None of it is something the operator SAID, and a task notification
# carries tool output the agent influenced — it must never satisfy an
# operator-decision check (2026-11-10 VANKO: 14 "user_message" entries, most of
# them `<task-notification>` blocks).
_HARNESS_PREFIXES = ("<task-notification", "<system-reminder", "<local-command",
                     "<command-name", "<command-message", "<bash-input", "<bash-stdout",
                     "<bash-stderr", "[system notification")


def is_harness_text(text) -> bool:
    """True when `text` is harness-generated, not operator-authored."""
    return str(text or "").lstrip().lower().startswith(_HARNESS_PREFIXES)


def is_operator_entry(e: dict) -> bool:
    """A trace entry written by the harness for something the OPERATOR typed or
    selected (UserPromptSubmit / popup-answer hooks) — never by the agent, and
    never the harness's own notifications."""
    if not isinstance(e, dict):
        return False
    if e.get("operator") is False:
        return False
    if is_harness_text(e.get("content") or e.get("user_message") or ""):
        return False
    t = str(e.get("type") or "")
    src = str(e.get("source") or "")
    return (t == "user_message" or src in _USER_SOURCES or "user_message" in src
            or "user_message" in t or str(e.get("role") or "") == "user")


def _norm(s: str) -> str:
    return " ".join(str(s or "").lower().split())


def find_operator_statement(log, operator_text: str, lookback: int = 400) -> dict | None:
    """The most recent operator entry whose content contains `operator_text`
    (whitespace/case-insensitive). Reads the trace FILE as well as memory: the
    hooks that write operator messages run in another process, and the server's
    in-memory window can lag them. None when no such entry exists — the agent
    can forge the quote argument, but it cannot write an operator entry."""
    want = _norm(operator_text)
    if len(want) < 2:
        return None
    entries = list((getattr(log, "_entries", None) or [])[-lookback:])
    path = getattr(log, "_path", None)
    if path and os.path.exists(path):
        try:
            import json
            with open(path) as f:
                entries.extend((json.load(f).get("entries") or [])[-lookback:])
        except (OSError, ValueError):
            pass
    best = None
    for e in entries:
        if not is_operator_entry(e):
            continue
        content = _norm(e.get("content") or e.get("user_message") or "")
        if content and want in content:
            if best is None or int(e.get("call_id") or 0) >= int(best.get("call_id") or 0):
                best = e
    return best
