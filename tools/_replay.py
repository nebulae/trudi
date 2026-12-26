"""Replay script — an investigation as a runnable, annotated shell script.

`build_script(trace)` turns an execution trace into ONE self-contained bash
script an analyst can run to repeat the investigation step by step:

  * every command the investigation ran, with its exact arguments — the
    subprocess argument vector (`argv`) and the tool-level parameters
    (`mcp_args`) both recorded on the trace entry at the time (core/executor.py,
    core/middleware.py);
  * the evidence hashes the investigation recorded, re-checked first;
  * the reasoning around each step — the agent's narration, the director's
    stage decisions, hypotheses, reviewer verdicts, findings, dispositions —
    rendered beside the step it led to ("WHY") or came from;
  * for each step, what it returned originally (exit code, line count, SHA-256
    of stdout, output tables), compared with what the replay returns.

The script text is the RECORD: commands are written exactly as they ran.
Relocation (another workstation, another mount point, a separate output
folder) happens at run time through path maps, never by rewriting the record.

Two ways to run a step:
  trudi   re-invoke the TRUDI tool with the recorded parameters
          (`python -m tools.trudi_replay call`). Complete: covers tools that
          work in Python (read.output, strings.grep's pattern, device
          inventory, chat export …).
  native  run the recorded external command lines directly. Needs only the
          forensic binaries; a tool with no external command cannot be run.

Model calls (reason.*, dair.*) are never re-run: they are not deterministic.
Their recorded conclusions are shown as annotations.

Pure stdlib, imported by core/execution_log.py on every refresh — keep it free
of TRUDI imports.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shlex
import textwrap

SCRIPT_VERSION = 2

# Tools that record or decide; they are shown through the typed entry they
# wrote (finding, ioc, disposition, decision …), never re-run.
_CONTROL_PREFIXES = ("dair_", "reason_", "monitor_", "respond_", "accuracy_",
                     "coverage_", "attribution_")
_CONTROL_TOOLS = frozenset({
    "misc_submit_finding", "misc_retract_finding", "misc_job_status",
    "misc_start_execution_log", "misc_export_execution_log", "misc_write_final_report",
    "misc_serve_dashboard", "misc_clear_case_run", "misc_list_iocs",
})
# Tools that talk to a live endpoint: the answer belongs to that moment.
_LIVE_PREFIXES = ("live_", "velo_")
_NETWORK_PREFIXES = ("enrich_",)
# Tools that read what an earlier step produced, and tools that make a mount.
_READ_PREFIXES = ("read_", "af_", "correlate_")
_MOUNT_PREFIXES = ("ewf_", "img_")
_MOUNT_BINARIES = frozenset({"ewfmount", "mount", "xmount", "vshadowmount", "bdemount", "losetup"})

_WRAP = 96
_NOTE_CAP = 1600
_FINDING_CAP = 3200
_EXCERPT_LINES = 14

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_MOUNT_RE = re.compile(r"(?<![A-Za-z0-9_.-])(/(?:mnt|media)/[A-Za-z0-9_.-]+)")
_PSEUDO_CMD_RE = re.compile(r"^(<py>:|pyscca\s|[a-z_]+\.[a-z_0-9]+(\s|$))")


# ── text helpers ─────────────────────────────────────────────────────────────

def _clean(text) -> str:
    """Printable text: no control characters (a trace can hold tool output, and
    an escape sequence must never reach the analyst's terminal)."""
    s = str(text if text is not None else "")
    s = s.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return _CTRL_RE.sub("", s)


def _wrap(text, width: int = _WRAP, cap: int = _NOTE_CAP) -> str:
    s = _clean(text).strip()
    cut = len(s) > cap
    if cut:
        s = s[:cap].rstrip()
    out = []
    for para in s.split("\n"):
        if not para.strip():
            out.append("")
            continue
        out.extend(textwrap.wrap(para, width=width, break_long_words=False,
                                 break_on_hyphens=False) or [""])
    if cut:
        out.append("[…] (cut here; the full text is in the trace)")
    return "\n".join(out)


def _one_line(text, cap: int = 110) -> str:
    s = " ".join(_clean(text).split())
    return s if len(s) <= cap else s[:cap - 1].rstrip() + "…"


def _q(s) -> str:
    return shlex.quote(str(s))


def _heredoc(body: str, tag: str = "TRUDI_TEXT") -> tuple[str, str]:
    """(delimiter, body) for a QUOTED heredoc; the delimiter never equals a line."""
    lines = set(body.split("\n"))
    delim, n = f"__{tag}__", 0
    while delim in lines:
        n += 1
        delim = f"__{tag}_{n}__"
    return delim, body


def _ts(e: dict) -> str:
    return str(e.get("ts") or "")


def _hhmmss(ts: str) -> str:
    return ts[11:19] + "Z" if len(ts) >= 19 else ts


def _tool_label(name: str) -> str:
    """`ez_recmd_hive` → `ez.recmd_hive` (the name the docs and reports use)."""
    if not name:
        return ""
    head, sep, tail = name.partition("_")
    return f"{head}.{tail}" if sep else name


def _is_harness(e: dict) -> bool:
    if e.get("operator") is False:
        return True
    src = str(e.get("source") or "")
    if "harness" in src:
        return True
    text = str(e.get("content") or e.get("text") or "").lstrip()
    return text.startswith(("<task-notification", "<system-reminder", "<bash-", "<local-command",
                            "<command-", "[SYSTEM NOTIFICATION"))


# ── model ────────────────────────────────────────────────────────────────────

def _is_control(tool: str) -> bool:
    return bool(tool) and (tool.startswith(_CONTROL_PREFIXES) or tool in _CONTROL_TOOLS
                           or tool.startswith("misc_record_"))


def _orig_case_dir(entries: list, trace_path: str | None) -> str:
    for e in entries:
        if e.get("type") == "system_error" and e.get("category") == "trace_initialized":
            m = re.search(r"trace path (.+)$", str(e.get("detail") or ""))
            if m:
                p = m.group(1).strip()
                d = os.path.dirname(p)
                if os.path.basename(d) in ("analysis", "reports", "exports"):
                    return os.path.dirname(d)
    if trace_path:
        d = os.path.dirname(os.path.abspath(trace_path))
        if os.path.basename(d) in ("analysis", "reports", "exports"):
            return os.path.dirname(d)
        return d
    return ""


def _split_legacy(cmd: str) -> list[str] | None:
    """Best-effort argv for a trace written before `argv` was recorded. The
    display string is the arguments joined by spaces, so an argument holding a
    space is split wrongly — the step is flagged for the analyst to check."""
    if not cmd or _PSEUDO_CMD_RE.match(cmd) or " ; " in cmd:
        return None
    try:
        parts = shlex.split(cmd)
    except ValueError:
        return None
    return parts or None


def _note_for(e: dict, step_of: dict) -> tuple[str, str] | None:
    """(label, body) for a non-command trace entry, or None when it adds nothing."""
    t = e.get("type")

    def calls(ids) -> str:
        out = []
        for c in ids or []:
            try:
                c = int(c)
            except (TypeError, ValueError):
                continue
            out.append(f"call {c} (step {step_of[c]})" if c in step_of else f"call {c}")
        return ", ".join(out)

    if t in ("investigation_narration", "agent_message"):
        body = e.get("content") or e.get("text") or e.get("message")
        return ("WHY", _wrap(body)) if body else None
    if t == "user_message":
        if _is_harness(e):
            return None
        body = e.get("content") or e.get("text")
        return ("OPERATOR", _wrap(body)) if body else None
    if t == "dair_call":
        if e.get("success") is False:
            return None
        phase = e.get("dair_phase") or e.get("current_phase") or ""
        lines = []
        act = str(e.get("stack_action") or "").lower()
        if act in ("push", "pop") and e.get("next_phase"):
            lines.append(f"Stage decision: {e.get('current_phase')} → {e.get('next_phase')} ({act}).")
            if e.get("transition_rationale"):
                lines.append("Reason: " + str(e["transition_rationale"]))
        else:
            lines.append(f"Stage: {phase} (stay).")
        so = e.get("server_override")
        if isinstance(so, dict) and so.get("kind"):
            lines.append(f"Server rule applied: {so['kind']}.")
        if e.get("investigation_focus"):
            lines.append("Focus: " + str(e["investigation_focus"]))
        elif e.get("phase_rationale"):
            lines.append("Assessment: " + str(e["phase_rationale"]))
        tools = (e.get("directives") or {}).get("priority_tools") or []
        if tools:
            lines.append("Work order:")
            for x in tools[:14]:
                x = x.get("tool") if isinstance(x, dict) and x.get("tool") else x
                lines.append("  - " + _one_line(x, 150))
            if len(tools) > 14:
                lines.append(f"  - … {len(tools) - 14} more")
        return ("DIRECTOR", "\n".join(_wrap(x, cap=700) if not x.startswith("  - ") else _clean(x)
                                      for x in lines))
    if t == "dair_decision":
        kind = e.get("decision_kind")
        head = ("Verify & Triage verdict: " + str(e.get("verdict")) if kind == "verification"
                else "Loop exit decision")
        if e.get("risk"):
            head += f" (risk {e['risk']})"
        head += f" — decided by {e.get('decided_by') or 'unknown'}."
        lines = [head]
        for k, lab in (("premise", "Detection"), ("rationale", "Reason"), ("missing", "Missing"),
                       ("classification", "Classification")):
            if e.get(k):
                lines.append(f"{lab}: {e[k]}")
        rr = e.get("residual_risks") or []
        if rr:
            lines.append("Residual risks accepted:")
            lines.extend("  - " + _one_line(x, 160) for x in rr[:12])
        if e.get("evidence_call_ids"):
            lines.append("Rests on: " + calls(e["evidence_call_ids"]))
        return ("DECISION", "\n".join(_wrap(x, cap=900) if not x.startswith("  - ") else x
                                      for x in lines))
    if t == "phase_transition":
        return ("STAGE", f"{e.get('from_phase')} → {e.get('to_phase')} "
                         f"(server transition: {e.get('reason')})")
    if t == "reason_call":
        if e.get("success") is False:
            return ("REVIEWER", f"{_tool_label(str(e.get('tool') or ''))} failed: "
                                + _one_line(e.get("error") or "no answer", 300))
        tool = str(e.get("tool") or "")
        lines = []
        if tool == "reason_hypothesize":
            head = f"Hypothesis {e.get('hypothesis_id') or ''}".strip()
            if e.get("hypothesis_kind"):
                head += f" [{e['hypothesis_kind']}]"
            lines.append(head + ":")
            if e.get("contested_principals"):
                lines.append("Contested principals: " + ", ".join(map(str, e["contested_principals"])))
            for sh in (e.get("sub_hypotheses") or [])[:8]:
                if isinstance(sh, dict):
                    lines.append("  - " + _one_line(
                        f"{sh.get('sub_id') or sh.get('id') or ''} "
                        f"[{sh.get('likelihood_tier') or '?'}] "
                        f"{sh.get('title') or sh.get('statement') or sh.get('text') or ''}", 260))
            if e.get("conclusion"):
                lines.append(str(e["conclusion"]))
        elif tool == "reason_evaluate_finding":
            lines.append(f"Fact-check of a draft finding: {e.get('verdict') or e.get('fact_verdict')}.")
            if e.get("conclusion"):
                lines.append(str(e["conclusion"]))
        elif tool == "reason_synthesize":
            bl = e.get("blockers") or []
            lines.append(f"Cross-finding synthesis (round {e.get('synth_round') or '?'}): "
                         f"{len(bl)} blocker(s).")
            lines.extend("  - " + _one_line(b, 420) for b in bl[:8])
        elif tool == "reason_pre_report_check":
            bi = e.get("blocking_issues") or []
            lines.append(f"Pre-report check: ready_to_report={e.get('ready_to_report')}; "
                         f"{len(bi)} blocking issue(s).")
            lines.extend("  - " + _one_line(b, 300) for b in bi[:10])
        elif tool == "reason_plan":
            lines.append("Investigation plan:")
            if e.get("conclusion"):
                lines.append(str(e["conclusion"]))
        else:
            if not e.get("conclusion"):
                return None
            lines.append(f"{_tool_label(tool)}: {e.get('conclusion')}")
        body = "\n".join(_wrap(x, cap=900) if not x.startswith("  - ") else x for x in lines)
        return ("REVIEWER", body + "\n(model call — recorded, not re-run)")
    if t == "finding":
        fid = e.get("finding_id") or f"call {e.get('call_id')}"
        head = f"{fid} [{e.get('confidence')}]"
        if e.get("supersedes"):
            head += f" — revises finding {e['supersedes']}"
        lines = [head, _wrap(e.get("description"), cap=_FINDING_CAP)]
        ids = list(e.get("input_call_ids") or [])
        if e.get("linked_call_id") and e["linked_call_id"] not in ids:
            ids.insert(0, e["linked_call_id"])
        if ids:
            lines.append(_wrap("Rests on: " + calls(ids), cap=1200))
        if e.get("tier_achievable"):
            lines.append(f"Tier the cited evidence supports: {e['tier_achievable']}.")
        return ("FINDING", "\n".join(lines))
    if t == "disposition":
        lines = [f"{e.get('target_kind')} '{e.get('target_id')}' settled without a finding: "
                 f"{e.get('reason')}."]
        if e.get("note"):
            lines.append(str(e["note"]))
        if e.get("evidence_call_ids"):
            lines.append("Rests on: " + calls(e["evidence_call_ids"]))
        return ("SETTLED", "\n".join(_wrap(x, cap=700) for x in lines))
    if t == "ioc":
        body = f"{e.get('ioc_type')}: {e.get('value')} [{e.get('status')}]"
        if e.get("techniques"):
            body += " " + ", ".join(map(str, e["techniques"]))
        if e.get("note"):
            body += "\n" + str(e["note"])
        if e.get("evidence_call_ids"):
            body += "\nSeen in: " + calls(e["evidence_call_ids"])
        return ("INDICATOR", _wrap(body, cap=600))
    if t == "recommendation":
        body = (f"{e.get('action_kind')} — {e.get('target')}: {e.get('action')}"
                + (f"\nReason: {e['rationale']}" if e.get("rationale") else ""))
        return ("RECOMMEND", _wrap(body, cap=700) + "\n(recommendation only — nothing was performed)")
    if t == "self_correction":
        body = (f"Trigger: {e.get('trigger')}\nBelieved: {e.get('prior_belief')}\n"
                f"Now: {e.get('new_belief')}")
        return ("CORRECTION", _wrap(body, cap=1400))
    if t == "curiosity_probe":
        return ("PROBE", _wrap(e.get("rationale"), cap=500))
    if t == "finding_retraction":
        return ("RETRACTED", _wrap(f"finding {e.get('finding_call_id')}: {e.get('reason')}", cap=500))
    if t == "finding_submission":
        st = str(e.get("status") or "")
        if st in ("needs-evidence", "contradicted", "invalid") and e.get("error"):
            return ("REVIEW", _wrap(f"Draft finding returned '{st}': {e['error']}", cap=900))
        return None
    if t == "call_abandoned":
        return ("ABANDONED", _wrap(f"{_tool_label(str(e.get('tool') or ''))}: {e.get('reason')}", cap=400))
    return None


def build_model(trace: dict, trace_path: str | None = None) -> dict:
    entries = [e for e in (trace.get("entries") or []) if isinstance(e, dict)]
    # Narration is written by a hook after the text was spoken, so file order
    # can put it behind the command it explains; time order restores it.
    order = sorted(range(len(entries)), key=lambda i: (_ts(entries[i]), i))
    entries = [entries[i] for i in order]

    case_dir = _orig_case_dir(entries, trace_path)

    # 1. group tool_call entries into steps
    steps: list[dict] = []
    by_seq: dict = {}
    slot: list = []                        # ("step", step) | ("note", entry)
    for e in entries:
        if e.get("type") != "tool_call":
            slot.append(("note", e))
            continue
        tool = str(e.get("mcp_tool") or "")
        cmd = str(e.get("cmd") or "")
        if not tool and cmd.startswith("<py>:"):
            tool = cmd[5:]
        if tool == "misc_job_status" and not cmd.startswith("<py>:"):
            tool = ""          # older traces: a background job's command, collected by the poll
        if _is_control(tool):
            if not e.get("success", True) or e.get("gate"):
                slot.append(("note", {"type": "_refused", "tool": tool, "entry": e}))
            continue
        seq = e.get("mcp_call")
        if seq and seq in by_seq:
            by_seq[seq]["entries"].append(e)
            continue
        st = {"entries": [e], "tool": tool}
        if seq:
            by_seq[seq] = st
        steps.append(st)
        slot.append(("step", st))

    for n, st in enumerate(steps, 1):
        st["n"] = n
    step_of = {int(e["call_id"]): st["n"] for st in steps for e in st["entries"]
               if isinstance(e.get("call_id"), int)}

    # 2. findings that cite each call
    cited: dict[int, list[str]] = {}
    superseded = {str(e.get("supersedes")) for e in entries
                  if e.get("type") == "finding" and e.get("supersedes")}
    findings = [e for e in entries if e.get("type") == "finding"]
    for f in findings:
        if f.get("superseded_by") or str(f.get("call_id")) in superseded:
            continue
        ids = set(f.get("input_call_ids") or [])
        if f.get("linked_call_id"):
            ids.add(f["linked_call_id"])
        label = f"{f.get('finding_id') or 'call ' + str(f.get('call_id'))} [{f.get('confidence')}] " \
                + _one_line(f.get("description"), 90)
        for c in ids:
            try:
                cited.setdefault(int(c), []).append(label)
            except (TypeError, ValueError):
                pass

    # 3. notes attach to the step that follows them
    pending: list[tuple[str, str]] = []
    closing: list[tuple[str, str]] = []
    for kind, obj in slot:
        if kind == "note":
            if obj.get("type") == "_refused":
                e = obj["entry"]
                why = e.get("gate") or _one_line(e.get("stderr") or "failed", 200)
                pending.append(("REFUSED", _wrap(
                    f"{_tool_label(obj['tool'])} did not go through ({why}). "
                    "Shown because a refusal often explains the next step.", cap=400)))
                continue
            nt = _note_for(obj, step_of)
            if nt:
                pending.append(nt)
        else:
            obj["notes"] = pending
            pending = []
    closing = pending

    # 4. per-step detail
    mounts: set[str] = set()
    binaries: set[str] = set()
    for st in steps:
        es = st["entries"]
        first = es[0]
        tool = st["tool"]
        st["cid"] = first.get("call_id")
        st["ts"] = _ts(first)
        st["stage"] = str(first.get("dair_phase") or "")
        st["source"] = str(first.get("source") or "")
        args = first.get("mcp_args")
        st["args"] = args if isinstance(args, dict) else None
        st["args_truncated"] = bool(first.get("mcp_args_truncated"))
        natives = []
        legacy = False
        for e in es:
            if st["source"] == "claude_code_bash":
                continue
            argvs = [e["argv"]] + list(e.get("argv_more") or []) if e.get("argv") else []
            is_legacy = False
            if not argvs and not e.get("mcp_call"):
                # A trace written before `argv` existed. (With `mcp_call` present the
                # entry is a Python tool's own record: there is no command to split.)
                guess = _split_legacy(str(e.get("cmd") or ""))
                if guess:
                    argvs, is_legacy, legacy = [guess], True, True
            filtered = bool(e.get("argv_filtered")) or len(argvs) > 1
            for argv in argvs:
                natives.append({"cid": e.get("call_id"), "argv": [str(a) for a in argv],
                                "cwd": e.get("cwd"), "env": e.get("env") or {},
                                "stdout_file": e.get("stdout_file"),
                                "sha256": None if filtered else e.get("stdout_sha256"),
                                "exit": None if filtered else e.get("exit_code"),
                                "legacy": is_legacy, "filtered": filtered})
                a0 = [a for a in argv if a not in ("sudo", "env") and "=" not in a[:20]]
                if a0:
                    binaries.add(os.path.basename(a0[0]))
        st["natives"] = natives
        st["legacy"] = legacy
        if st["source"] == "claude_code_bash":
            st["kind"] = "shell"
        elif tool.startswith(_LIVE_PREFIXES):
            st["kind"] = "live"
        else:
            st["kind"] = "tool"
        st["trudi"] = bool(st["kind"] == "tool" and tool and st["args"] is not None
                           and not st["args_truncated"])
        st["network"] = tool.startswith(_NETWORK_PREFIXES)
        st["sudo"] = any(n["argv"][:1] == ["sudo"] for n in natives)
        st["runnable"] = bool(st["kind"] == "shell" or st["trudi"] or natives) and st["kind"] != "live"
        st["cited_by"] = sorted({lab for e in es for lab in cited.get(e.get("call_id"), [])})
        st["expect"] = [{
            "cid": e.get("call_id"), "sha256": e.get("stdout_sha256"),
            "lines": e.get("stdout_lines"), "success": bool(e.get("success")),
            "exit": e.get("exit_code"),
            "tables": {os.path.basename(str(p.get("file"))): p.get("rows")
                       for p in (e.get("parsed_outputs") or []) if isinstance(p, dict)},
        } for e in es]
        blob = json.dumps([e.get("argv") or e.get("cmd") for e in es]) + json.dumps(st["args"] or {})
        mounts.update(_MOUNT_RE.findall(blob))

    # 4b. prerequisites: a step that READS what an earlier step wrote (a query over a
    # parsed table, a tool run against a mount an earlier step made) needs that step
    # to have run in the replay folder first.
    produced: list[tuple[str, int]] = []           # (path, step) in order
    path_re = re.compile(re.escape(case_dir) + r"/(?:analysis|exports)/[^\s'\",\]\}]+") if case_dir else None
    for st in steps:
        tool = st["tool"]
        blob = json.dumps(st["args"] or {}, ensure_ascii=False) + " " + " ".join(
            " ".join(e.get("argv") or []) + " " + str(e.get("cmd") or "") for e in st["entries"])
        paths = set(path_re.findall(blob)) if path_re else set()
        paths = {p.rstrip("/\\") for p in paths}
        own = set()
        for e in st["entries"]:
            for p in (e.get("parsed_outputs") or []):
                if isinstance(p, dict) and p.get("file"):
                    own.add(str(p["file"]))
            if e.get("output_path"):
                own.add(str(e["output_path"]))
            if isinstance(e.get("stdout_file"), dict) and e["stdout_file"].get("path"):
                own.add(str(e["stdout_file"]["path"]))
        reads = tool.startswith(_READ_PREFIXES) or st["kind"] == "shell"
        needs: set[int] = set()
        for p in sorted(paths - own):
            src = None
            for q, qn in reversed(produced):
                if qn != st["n"] and (p == q or p.startswith(q + "/") or q.startswith(p + "/")):
                    src = (q, qn)
                    break
            if src and (reads or steps[src[1] - 1]["tool"].startswith(_MOUNT_PREFIXES)):
                needs.add(src[1])
            elif not reads:
                produced.append((p, st["n"]))
        for p in own:
            produced.append((p, st["n"]))
        st["needs"] = sorted(needs)
    mount_step: dict[str, int] = {}
    for st in steps:
        for nat in st["natives"]:
            av = nat["argv"]
            if any(os.path.basename(a) in _MOUNT_BINARIES for a in av[:3]):
                for mp in _MOUNT_RE.findall(av[-1] if av else ""):
                    mount_step.setdefault(mp, st["n"])

    # 5. evidence hashes the investigation recorded
    hashes: dict[str, dict] = {}
    for e in entries:
        hr = e.get("hash_result")
        if isinstance(hr, dict) and hr.get("file"):
            d = hashes.setdefault(str(hr["file"]), {})
            for algo in ("md5", "sha1", "sha256"):
                if hr.get(algo):
                    d[algo] = str(hr[algo]).lower()
            if hr.get("size_bytes"):
                d["size"] = hr["size_bytes"]
            d.setdefault("cid", e.get("call_id"))
        for path, digest in (e.get("source_hashes") or {}).items() if isinstance(
                e.get("source_hashes"), dict) else []:
            d = hashes.setdefault(str(path), {})
            d.setdefault("sha256", str(digest).lower())
            d.setdefault("cid", e.get("call_id"))

    question = ""
    profile = ""
    for e in entries:
        if not question and e.get("case_question"):
            question = str(e["case_question"])
        if e.get("type") == "run_profile" and e.get("code_identity"):
            profile = str(e["code_identity"])

    active = [f for f in findings if not f.get("superseded_by")
              and str(f.get("call_id")) not in superseded]
    tss = [_ts(e) for e in entries if _ts(e)]
    return {
        "case_id": str(trace.get("case_id") or "CASE"),
        "case_dir": case_dir,
        "trace_path": trace_path or "",
        "entry_count": len(entries),
        "started": min(tss) if tss else "",
        "ended": max(tss) if tss else "",
        "question": question,
        "profile": profile,
        "steps": steps,
        "closing": closing,
        "mounts": sorted(m for m in mounts if not re.match(r"^/mnt/[A-Za-z]$", m)),
        "mount_step": mount_step,
        "binaries": sorted(binaries),
        "hashes": hashes,
        "findings": active,
        "step_of": step_of,
        "legacy": any(st["legacy"] or (st["kind"] == "tool" and st["args"] is None and st["tool"])
                      for st in steps),
    }


# ── rendering ────────────────────────────────────────────────────────────────

_HL_KEYS_REGEX = ("pattern", "regex", "grep")
_HL_KEYS_FIXED = ("query", "keyword", "search", "term", "contains")
_ERE_SPECIAL = re.compile(r"([.\[\]{}()*+?^$|\\])")
_TIERS = {"CONFIRMED": 0, "LIKELY": 1, "SUSPECTED": 2, "UNCONFIRMED": 3}


def _mount_var(path: str) -> str:
    return "MNT_" + re.sub(r"[^A-Za-z0-9]", "_", path.split("/", 2)[2]).upper()


def _emit_note(out: list, label: str, body: str) -> None:
    delim, body = _heredoc(body)
    out.append(f"  note {_q(label)} <<'{delim}'")
    out.append(body)
    out.append(delim)


def _emit_block(out: list, func: str, body: str, tag: str = "TRUDI_TEXT") -> None:
    delim, body = _heredoc(body, tag)
    out.append(f"  {func} <<'{delim}'")
    out.append(body)
    out.append(delim)


def _param_lines(args: dict) -> str:
    lines = []
    for k, v in args.items():
        if v in (None, "", [], {}):
            continue
        val = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        val = _clean(val).replace("\n", " ⏎ ")
        lines.append(f"{_clean(k)}\t{val}")
    return "\n".join(lines)


def _hl_regex(args: dict | None) -> str:
    """An ERE of the terms a step searched for, to highlight them in its output."""
    if not isinstance(args, dict):
        return ""
    terms = []
    for k, v in args.items():
        if not isinstance(v, str) or not v.strip() or len(v) > 160 or "\n" in v:
            continue
        key = str(k).lower()
        if key in _HL_KEYS_REGEX:
            terms.append(v)
        elif key in _HL_KEYS_FIXED:
            terms.append(_ERE_SPECIAL.sub(r"\\\1", v))
        elif key == "where":
            rhs = re.split(r"[=~<>!]+", v, 1)[-1].strip()
            if rhs:
                terms.append(_ERE_SPECIAL.sub(r"\\\1", rhs))
    return _clean("|".join(f"({t})" for t in terms))[:300]


def _fmt_secs(s) -> str:
    try:
        s = float(s)
    except (TypeError, ValueError):
        return ""
    if s <= 0:
        return ""
    if s < 60:
        return f"{s:.1f} s"
    if s < 3600:
        return f"{int(s // 60)} min {int(s % 60)} s"
    return f"{int(s // 3600)} h {int(s % 3600 // 60)} min"


def _duration(a: str, b: str) -> str:
    try:
        ta = datetime.datetime.fromisoformat(a.replace("Z", "+00:00"))
        tb = datetime.datetime.fromisoformat(b.replace("Z", "+00:00"))
    except ValueError:
        return ""
    return _fmt_secs((tb - ta).total_seconds())


def _orig_rows(st: dict) -> list[tuple[str, str]]:
    """(ok|bad|sub, text) rows describing what the step returned originally."""
    rows = []
    for e in st["entries"]:
        bits = [f"call {e.get('call_id')}", f"exit {e.get('exit_code')}"]
        if e.get("exit_meaning"):
            bits.append(str(e["exit_meaning"]))
        if e.get("timed_out"):
            bits.append("timed out")
        if e.get("stdout_lines") is not None:
            bits.append(f"{e.get('stdout_lines')} lines")
        if e.get("elapsed_seconds"):
            bits.append(_fmt_secs(e.get("elapsed_seconds")))
        if e.get("truncated"):
            bits.append("the agent saw a truncated view")
        rows.append(("ok" if e.get("success") else "bad", _clean(" · ".join(b for b in bits if b))))
        if e.get("stdout_sha256"):
            rows.append(("sub", f"sha256 {e['stdout_sha256']}"))
        for p in (e.get("parsed_outputs") or [])[:8]:
            if isinstance(p, dict):
                rows.append(("sub", _clean(f"wrote {os.path.basename(str(p.get('file')))} "
                                           f"({p.get('rows')} rows)")))
        if not e.get("success") and e.get("stderr"):
            rows.append(("sub", "stderr: " + _one_line(e["stderr"], 200)))
    return rows


def _excerpt(st: dict) -> tuple[str, bool]:
    """(the beginning of the original output, is it the whole output?)"""
    parts, complete = [], True
    for e in st["entries"]:
        raw = e.get("stdout_excerpt") or ""
        ex = _clean(raw)
        if (e.get("stdout_chars") or 0) > len(raw):
            complete = False
        if ex:
            parts.append(ex if ex.endswith("\n") else ex + "\n")
    return "".join(parts), complete and bool(parts)


def _finding_steps(f: dict, step_of: dict) -> list[int]:
    ids = list(f.get("input_call_ids") or [])
    if f.get("linked_call_id"):
        ids.append(f["linked_call_id"])
    out = set()
    for c in ids:
        try:
            c = int(c)
        except (TypeError, ValueError):
            continue
        if c in step_of:
            out.add(step_of[c])
    return sorted(out)


def build_script(trace: dict, trace_path: str | None = None, *,
                 trudi_home: str | None = None, python: str | None = None,
                 generated: str | None = None, tool_docs: dict | None = None) -> str:
    m = build_model(trace, trace_path)
    trudi_home = trudi_home or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    python = python or os.environ.get("TRUDI_PYTHON") or "python3"
    generated = generated or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tool_docs = tool_docs or {}
    steps = m["steps"]
    step_of = m["step_of"]
    o: list[str] = []

    findings = sorted(m["findings"], key=lambda f: (_TIERS.get(str(f.get("confidence")), 9),
                                                    _ts(f)))
    f_steps = [_finding_steps(f, step_of) for f in findings]
    step_findings: dict[int, list[int]] = {}
    for i, ss in enumerate(f_steps, 1):
        for s in ss:
            step_findings.setdefault(s, []).append(i)

    runnable = sum(1 for s in steps if s["runnable"])
    o.append("#!/usr/bin/env bash")
    o.append(f"# TRUDI investigation replay — {m['case_id']}")
    o.append("#")
    o.append(f"# Generated {generated} from {m['trace_path'] or 'a trace'}")
    o.append(f"#   investigation: {m['started']} → {m['ended']}  ({m['entry_count']} trace entries)")
    o.append(f"#   steps: {len(steps)} commands ({runnable} can be re-run here), "
             f"{len(findings)} findings, {len(m['hashes'])} evidence files with recorded hashes")
    if m["profile"]:
        o.append(f"#   TRUDI code: {m['profile']}")
    o.append("#")
    o.append("# Every command the investigation ran, in order, exactly as it ran, with the reasoning")
    o.append("# recorded around it. Run it to repeat the investigation one step at a time:")
    o.append("#")
    o.append("#   ./this-script              interactive: a home screen, then one step per screen")
    o.append("#   ./this-script --list       table of the steps")
    o.append("#   ./this-script --dry-run    print everything, run nothing")
    o.append("#   ./this-script --help       all options (relocation, ranges, findings, unattended run)")
    o.append("#")
    o.append("# Nothing here writes to the evidence. Output goes to a separate replay folder, never over")
    o.append("# the original analysis. Reviewer and director model calls are shown, not re-run.")
    if m["legacy"]:
        o.append("#")
        o.append("# NOTE: this trace was written before exact arguments were recorded. Commands marked")
        o.append("# LEGACY were rebuilt from a display string; an argument that contains a space may be")
        o.append("# split wrongly — check those steps before running them. Tools that work inside TRUDI")
        o.append("# (read.output, read.mail …) are shown but cannot be re-run from this trace.")
    o.append("")
    o.append("set -u")
    o.append(f"REPLAY_VERSION={SCRIPT_VERSION}")
    o.append(f"CASE_ID={_q(m['case_id'])}")
    o.append(f"ORIG_CASE={_q(m['case_dir'])}")
    o.append(f"QUESTION={_q(_wrap(m['question'], cap=1200))}")
    o.append(f"N_STEPS={len(steps)}; N_FINDINGS={len(findings)}; N_RUNNABLE={runnable}")
    o.append(f"STARTED={_q(m['started'][:19].replace('T', ' '))}; ENDED={_q(m['ended'][:19].replace('T', ' '))}")
    o.append(f"DURATION={_q(_duration(m['started'], m['ended']))}")
    o.append(f"PROFILE={_q(_one_line(m['profile'], 120))}; LEGACY={1 if m['legacy'] else 0}")
    o.append(f"GENERATED={_q(generated)}")
    o.append("")
    o.append("# ── where things are on THIS workstation (override in the environment or with options) ──")
    o.append('EVIDENCE_SET=${EVIDENCE:+1}; OUT_SET=${OUT:+1}')
    o.append(': "${CASE:=$ORIG_CASE}"                 # the case folder')
    o.append(': "${EVIDENCE:=$CASE/evidence}"         # the evidence (read-only)')
    o.append(': "${OUT:=$CASE/replay}"                # everything the replay writes')
    o.append(f': "${{TRUDI_HOME:={trudi_home}}}"')
    o.append(f': "${{TRUDI_PY:={python}}}"')
    for mp in m["mounts"]:
        o.append(f': "${{{_mount_var(mp)}:={mp}}}"')
    o.append("")
    o.append("MOUNT_FROM=(" + " ".join(_q(mp) for mp in m["mounts"]) + ")")
    o.append("MOUNT_VAR=(" + " ".join(_q(_mount_var(mp)) for mp in m["mounts"]) + ")")
    o.append("MOUNT_TO=(" + " ".join(f'"${_mount_var(mp)}"' for mp in m["mounts"]) + ")")
    o.append("MOUNT_STEP=(" + " ".join(str(m["mount_step"].get(mp, 0)) for mp in m["mounts"]) + ")")
    o.append("BINARIES=(" + " ".join(_q(b) for b in m["binaries"]) + ")")
    o.append("")
    o.append(_PRELUDE)

    # findings
    for i, f in enumerate(findings, 1):
        fid = str(f.get("finding_id") or f"call {f.get('call_id')}")
        o.append(f"F_ID[{i}]={_q(fid)}; F_TIER[{i}]={_q(f.get('confidence') or '')}; "
                 f"F_STEPS[{i}]={_q(','.join(map(str, f_steps[i - 1])))}")
        o.append(f"F_TEXT[{i}]={_q(_one_line(f.get('description'), 400))}")
        o.append(f"finding_{i}() {{")
        _emit_block(o, "cat", _wrap(f.get("description"), width=_WRAP - 4, cap=_FINDING_CAP))
        o.append("}")
    o.append("")

    # evidence hashes
    o.append("verify_evidence() {")
    if m["hashes"]:
        for path, d in sorted(m["hashes"].items()):
            for algo in ("sha256", "sha1", "md5"):
                if d.get(algo):
                    o.append(f"  hashcheck {algo} {d[algo]} {_q(path)}")
    else:
        o.append('  HASH_NONE=1')
    o.append("}")
    o.append(f"N_HASH_FILES={len(m['hashes'])}")
    o.append("")

    for st in steps:
        n = st["n"]
        tool = _tool_label(st["tool"]) or ("shell" if st["kind"] == "shell" else "command")
        first_cmd = _clean(st["entries"][0].get("cmd") or "")
        follows = sorted({step_of[c] for e in st["entries"] for c in (e.get("input_call_ids") or [])
                          if isinstance(c, int) and c in step_of and step_of[c] != n})
        elapsed = sum(float(e.get("elapsed_seconds") or 0) for e in st["entries"])
        lines = sum(int(e.get("stdout_lines") or 0) for e in st["entries"])
        excerpt, complete = _excerpt(st)
        why = " ".join(body for lab, body in (st.get("notes") or []) if lab == "WHY")
        hay = _one_line(f"{tool} {first_cmd} {json.dumps(st['args'] or {}, ensure_ascii=False)} {why}",
                        900).lower()
        doc = _one_line(tool_docs.get(st["tool"], ""), 150) if st["tool"] else ""
        o.append(f"STEP_CALL[{n}]={_q(st['cid'])}; STEP_STAGE[{n}]={_q(st['stage'])}; "
                 f"STEP_TOOL[{n}]={_q(tool)}; STEP_KIND[{n}]={_q(st['kind'])}")
        o.append(f"STEP_TITLE[{n}]={_q(_one_line(first_cmd, 200))}")
        o.append(f"STEP_TRUDI[{n}]={1 if st['trudi'] else 0}; STEP_NATIVE[{n}]={1 if st['natives'] else 0}; "
                 f"STEP_SUDO[{n}]={1 if st['sudo'] else 0}; STEP_RUN[{n}]={1 if st['runnable'] else 0}; "
                 f"STEP_OK[{n}]={1 if all(e.get('success') for e in st['entries']) else 0}")
        o.append(f"STEP_WHEN[{n}]={_q(_hhmmss(st['ts']))}; STEP_ELAPSED[{n}]={_q(_fmt_secs(elapsed))}; "
                 f"STEP_LINES[{n}]={lines}; STEP_ORIGFULL[{n}]={1 if complete else 0}")
        o.append(f"STEP_FOLLOWS[{n}]={_q(' '.join(map(str, follows[:12])))}; "
                 f"STEP_FIND[{n}]={_q(' '.join(map(str, step_findings.get(n, []))))}")
        o.append(f"STEP_HL[{n}]={_q(_hl_regex(st['args']))}; "
                 f"STEP_NEEDS[{n}]={_q(' '.join(map(str, st.get('needs') or [])))}")
        o.append(f"STEP_HAY[{n}]={_q(hay)}")

        # why — everything recorded between the previous command and this one
        o.append(f"why_{n}() {{")
        if st.get("notes"):
            for label, body in st["notes"]:
                _emit_note(o, label, body)
        else:
            o.append("  :")
        o.append("}")

        # card — the command itself and what it returned at the time
        o.append(f"card_{n}() {{")
        if doc:
            o.append(f"  c_doc {_q(doc)}")
        if st["args"] is not None:
            pl = _param_lines(st["args"])
            if pl:
                _emit_block(o, "c_params", pl)
        elif st["kind"] == "tool" and st["tool"]:
            o.append("  c_row parameters 'not recorded in this trace' dim; rl ''")
        cmds = []
        for e in st["entries"]:
            if e.get("argv"):
                for av in [e["argv"]] + list(e.get("argv_more") or []):
                    cmds.append(_clean(" ".join(_q(a) for a in av)))
            else:
                cmds.append(_clean(e.get("cmd") or "").replace("\n", " ⏎ "))
            if e.get("cwd"):
                cmds.append(f"  in {_clean(e['cwd'])}")
            if e.get("env"):
                cmds.append("  environment: " + _clean(" ".join(f"{k}={v}" for k, v in e["env"].items())))
            if isinstance(e.get("stdout_file"), dict):
                cmds.append(f"  stdout written to {_clean(e['stdout_file'].get('path'))}")
        kind_flag = "internal" if (st["kind"] == "tool" and not st["natives"]) else st["kind"]
        _emit_block(o, f"c_cmds {kind_flag}", "\n".join(cmds))
        for kind, text in _orig_rows(st):
            o.append(f"  c_orig {kind} {_q(text)}")
        if st.get("needs"):
            o.append(f"  c_needs {' '.join(map(str, st['needs']))}")
        if follows:
            o.append(f"  c_follows {' '.join(map(str, follows[:12]))}")
        if step_findings.get(n):
            o.append(f"  c_supports {' '.join(map(str, step_findings[n][:8]))}")
        flags = []
        if st["legacy"]:
            flags.append("LEGACY: rebuilt from a display string — check the arguments before running.")
        if st["args_truncated"]:
            flags.append("A parameter was too long to record in full; only the external command can run.")
        if st["kind"] == "live":
            flags.append("Queried a live system; the answer belongs to that moment and is not re-run.")
        if st["network"]:
            flags.append("Network lookup: the service may answer differently today.")
        if st["kind"] == "shell":
            flags.append("A shell command the agent ran itself (not a TRUDI tool).")
        if any(nat.get("filtered") for nat in st["natives"]):
            flags.append("TRUDI filtered this command's output itself, with the parameters above; "
                         "the recorded result is the filtered one.")
        if st["sudo"]:
            flags.append("Uses sudo.")
        if not st["runnable"] and st["kind"] != "live":
            flags.append("Cannot be re-run from this trace: the tool works inside TRUDI and its "
                         "parameters were not recorded.")
        for fl in flags:
            o.append(f"  c_flag {_q(fl)}")
        o.append("}")

        o.append(f"orig_{n}() {{")
        if excerpt:
            _emit_block(o, "cat", excerpt.rstrip("\n"), "TRUDI_OUT")
        else:
            o.append("  :")
        o.append("}")
        paths = [str(e["stdout_path"]) for e in st["entries"] if e.get("stdout_path")]
        o.append(f"origfiles_{n}() {{ " + (("printf '%s\\n' " + " ".join(_q(p) for p in paths))
                                           if paths else ":") + "; }")

        # run
        o.append(f"run_{n}() {{")
        if st["kind"] == "shell":
            e = st["entries"][0]
            _emit_block(o, f"shell_step {n} {_q(e.get('exit_code') if e.get('exit_code') is not None else 0)}",
                        str(e.get("cmd") or ""), "TRUDI_SH")
        elif not st["runnable"]:
            o.append(f"  not_runnable {n}")
        else:
            if st["trudi"]:
                delim, body = _heredoc(json.dumps(st["args"], ensure_ascii=False, indent=1), "TRUDI_ARGS")
                o.append(f"  if use_trudi {n}; then")
                o.append(f"    trudi_call {n} {_q(st['tool'])} {_q(json.dumps(st['expect']))} <<'{delim}'")
                o.append(body)
                o.append(delim)
                o.append("    return")
                o.append("  fi")
            if st["natives"]:
                o.append(f"  native_begin {n}")
                for i, nat in enumerate(st["natives"], 1):
                    opts = [f"--sha {_q(nat['sha256'])}" if nat.get("sha256") else "",
                            f"--exit {_q(nat['exit'])}" if nat.get("exit") is not None else "",
                            f"--cwd {_q(nat['cwd'])}" if nat.get("cwd") else "",
                            "--legacy" if nat.get("legacy") else "",
                            "--filtered" if nat.get("filtered") else ""]
                    for k, v in (nat.get("env") or {}).items():
                        if v != "<redacted>":
                            opts.append(f"--env {_q(f'{k}={v}')}")
                    sf = nat.get("stdout_file")
                    if isinstance(sf, dict) and sf.get("path"):
                        opts.append(f"--stdout-file {_q(sf['path'])}")
                        if "a" in str(sf.get("mode") or ""):
                            opts.append("--append")
                    o.append(f"  native {n} {i} " + " ".join(x for x in opts if x) + " -- "
                             + " ".join(_q(a) for a in nat["argv"]))
                o.append(f"  native_end {n}")
            else:
                o.append(f"  needs_trudi {n}")
        o.append("}")
        o.append("")

    # closing
    o.append("closing() {")
    for label, body in m["closing"]:
        _emit_note(o, label, body)
    o.append("  :")
    o.append("}")
    o.append("")
    o.append('main "$@"')
    o.append("")
    return "\n".join(o)


def script_path_for(trace_path: str) -> str:
    """`<dir>/<CASE>_trace.json` → `<dir>/<CASE>_replay.sh`."""
    d, base = os.path.split(os.path.abspath(trace_path))
    stem = base[:-5] if base.endswith(".json") else base
    stem = stem[:-6] if stem.endswith("_trace") else stem
    return os.path.join(d, stem + "_replay.sh")


def write_script(trace: dict, trace_path: str | None, out_path: str, **kw) -> str:
    """Write the script atomically, executable. Returns `out_path`."""
    if "tool_docs" not in kw:
        try:
            from tools._replay_docs import tool_docs
            kw["tool_docs"] = tool_docs()
        except Exception:
            kw["tool_docs"] = {}
    text = build_script(trace, trace_path, **kw)
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o755)
    os.replace(tmp, out_path)
    return out_path


def _load_runtime() -> str:
    """The bash runtime every generated script carries (tools/replay_runtime.sh)."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "replay_runtime.sh"),
              encoding="utf-8") as f:
        return f.read()


_PRELUDE = _load_runtime()
