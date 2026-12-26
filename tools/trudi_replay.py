"""Replay script — command line.

    python -m tools.trudi_replay <trace.json | case dir> [-o script.sh]
        Write the replay script for a trace (see tools/_replay.py). During an
        investigation the server keeps `analysis/<CASE>_replay.sh` current and
        `misc.export_execution_log` writes `reports/<CASE>_replay.sh`; this is
        for a trace that has neither, or to regenerate one.

    python -m tools.trudi_replay call --tool NAME --step N --out DIR [--map FROM=TO]…
        Used BY the replay script: re-invoke one TRUDI tool with the recorded
        parameters (JSON on stdin), relocated through the path maps, and compare
        what it returns with the original run. It runs the tool function
        directly — no agent, no director, no gates — against an isolated trace
        and cache under DIR, so a replay never touches a live investigation.
"""
from __future__ import annotations

import argparse
import asyncio
import glob
import hashlib
import json
import os
import re
import sys

_TS_DIR_RE = re.compile(r"^\d{14}$")


# ── generate ─────────────────────────────────────────────────────────────────

def _find_trace(target: str) -> str:
    target = os.path.abspath(os.path.expanduser(target))
    if os.path.isfile(target):
        return target
    for sub in ("analysis", "reports"):
        hits = sorted(glob.glob(os.path.join(target, sub, "*_trace.json")),
                      key=os.path.getmtime, reverse=True)
        if hits:
            return hits[0]
    raise SystemExit(f"no *_trace.json under {target}/analysis or {target}/reports")


def _generate(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m tools.trudi_replay",
                                 description="Write the replay script for a TRUDI trace.")
    ap.add_argument("trace", help="a trace JSON, or a case directory")
    ap.add_argument("-o", "--output", help="script path (default: beside the trace, <CASE>_replay.sh)")
    a = ap.parse_args(argv)
    from tools._replay import build_model, script_path_for, write_script
    trace_path = _find_trace(a.trace)
    with open(trace_path) as f:
        trace = json.load(f)
    out = os.path.abspath(a.output) if a.output else script_path_for(trace_path)
    # Tool descriptions come from the live registry; loading it must not touch
    # a running investigation's cache.
    if not os.environ.get("TRUDI_CACHE_DIR"):
        import tempfile
        os.environ["TRUDI_CACHE_DIR"] = tempfile.mkdtemp(prefix="trudi-replay-gen-")
    try:
        from tools._replay_docs import tool_docs
        docs = tool_docs(load=True)
    except Exception:
        docs = {}
    write_script(trace, trace_path, out, python=sys.executable, tool_docs=docs)
    m = build_model(trace, trace_path)
    runnable = sum(1 for s in m["steps"] if s["runnable"])
    print(f"{out}")
    print(f"  {len(m['steps'])} steps ({runnable} can be re-run), {len(m['findings'])} findings, "
          f"{len(m['hashes'])} evidence hashes")
    if m["legacy"]:
        print("  note: this trace predates exact-argument recording; some steps are display-only "
              "or rebuilt from a display string (marked LEGACY).")
    print(f"  run it:  {out} --help")
    return 0


# ── call ─────────────────────────────────────────────────────────────────────

def _remap_str(s: str, maps: list[tuple[str, str]]) -> str:
    """Replace path prefixes; placeholders keep a replacement from being replaced again."""
    live = [(i, f, t) for i, (f, t) in enumerate(maps) if f and f != t]
    for i, f, _ in live:
        s = s.replace(f, f"\x01{i}\x02")
    for i, _, t in live:
        s = s.replace(f"\x01{i}\x02", t)
    return s


def _remap(v, maps):
    if isinstance(v, str):
        return _remap_str(v, maps)
    if isinstance(v, dict):
        return {k: _remap(x, maps) for k, x in v.items()}
    if isinstance(v, list):
        return [_remap(x, maps) for x in v]
    return v


def _retime(v, notes: list[str]):
    """A parser that names its output folder by run time (RECmd: `<out>/<YYYYMMDDhhmmss>/…`)
    writes to a different folder on replay. A recorded path through such a folder is pointed
    at the replay's own run of it, and the substitution is reported."""
    if isinstance(v, dict):
        return {k: _retime(x, notes) for k, x in v.items()}
    if isinstance(v, list):
        return [_retime(x, notes) for x in v]
    if not (isinstance(v, str) and v.startswith("/") and not os.path.exists(v)):
        return v
    parts = v.split("/")
    for i, seg in enumerate(parts):
        if not _TS_DIR_RE.match(seg):
            continue
        parent = "/".join(parts[:i]) or "/"
        rest = parts[i + 1:]
        try:
            sibs = sorted((d for d in os.listdir(parent) if _TS_DIR_RE.match(d)), reverse=True)
        except OSError:
            return v
        for d in sibs:
            cand = os.path.join(parent, d, *rest)
            if os.path.exists(cand):
                notes.append(f"{v}\n      → {cand}  (the parser names this folder by run time)")
                return cand
    return v


def _ensure_parents(v, out: str) -> None:
    """The folders a step writes into existed in the original run (an earlier
    step, or the agent, made them). In the replay folder they may not yet."""
    if isinstance(v, dict):
        for x in v.values():
            _ensure_parents(x, out)
    elif isinstance(v, list):
        for x in v:
            _ensure_parents(x, out)
    elif isinstance(v, str) and v.startswith(out + os.sep):
        try:
            os.makedirs(os.path.dirname(v), exist_ok=True)
        except OSError:
            pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _full_stdout(entry: dict) -> str | None:
    p = entry.get("stdout_path")
    if p and not entry.get("stdout_partial"):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            pass
    ex = entry.get("stdout_excerpt")
    if ex is not None and len(ex) == (entry.get("stdout_chars") or -1):
        return ex
    return None


def _compare(expect: list[dict], new: list[dict], maps: list[tuple[str, str]]) -> tuple[str, list[tuple[str, str]]]:
    """(status, [(kind, text)]). status: match | ran | differs | failed;
    kind: ok | diff | bad | info (the replay script styles each)."""
    lines: list[tuple[str, str]] = []
    if not expect:
        return "ran", [("info", "No original result was recorded to compare with.")]
    if len(new) != len(expect):
        lines.append(("info", f"The original run wrote {len(expect)} command record(s); "
                              f"this run wrote {len(new)}."))
    status = "match"
    back = [(t, f) for f, t in maps]            # new prefix → original prefix
    for i, exp in enumerate(expect):
        if i >= len(new):
            status = "differs" if status == "match" else status
            continue
        got = new[i]
        tag = f"call {exp.get('cid')}"
        if bool(got.get("success")) != bool(exp.get("success")):
            if exp.get("success"):
                lines.append(("bad", f"{tag}: succeeded originally, FAILED now "
                                     f"(exit {got.get('exit_code')}: {str(got.get('stderr') or '')[:200]})"))
                status = "failed"
            else:
                lines.append(("diff", f"{tag}: failed originally (exit {exp.get('exit')}), succeeds now"))
                status = "differs" if status == "match" else status
            continue
        if not exp.get("success"):
            lines.append(("ok", f"{tag}: failed again, as in the original run (exit {got.get('exit_code')})"))
            continue
        want = exp.get("sha256")
        if want and got.get("stdout_sha256") == want:
            lines.append(("ok", f"{tag}: output identical to the original run (sha256 {want[:16]}…)"))
            continue
        text = _full_stdout(got)
        if want and text is not None and _sha(_remap_str(text, back)) == want:
            lines.append(("ok", f"{tag}: output identical to the original run once paths are mapped "
                                f"back (sha256 {want[:16]}…)"))
            continue
        tables = exp.get("tables") or {}
        got_tables = {os.path.basename(str(p.get("file"))): p.get("rows")
                      for p in (got.get("parsed_outputs") or []) if isinstance(p, dict)}
        if tables and tables == got_tables:
            lines.append(("ok", f"{tag}: the same {len(tables)} output table(s) with the same row counts"))
            lines.append(("info", "The console text differs, as it does when a parser prints run "
                                  "times or paths."))
            continue
        if tables:
            diff = sorted(k for k in set(tables) | set(got_tables) if tables.get(k) != got_tables.get(k))
            lines.append(("diff", f"{tag}: output tables differ: "
                          + "; ".join(f"{k}: {tables.get(k)} rows then, {got_tables.get(k)} now"
                                      for k in diff[:6])))
            status = "differs" if status == "match" else status
            continue
        if not want:
            lines.append(("info", f"{tag}: ran, exit {got.get('exit_code')}; no output hash was "
                                  "recorded to compare with"))
            status = "ran" if status == "match" else status
            continue
        lines.append(("diff", f"{tag}: output differs from the original run "
                              f"({exp.get('lines')} lines then, {got.get('stdout_lines')} now)"))
        status = "differs" if status == "match" else status
    return status, lines


def _call(argv: list[str]) -> int:
    """Run one tool for the replay script. Prints nothing on success: the body
    goes to steps/<n>.out, the text to compare to steps/<n>.raw, the verdict
    lines (kind<TAB>text) to steps/<n>.verdict and the status to steps/<n>.status.
    The script renders them."""
    ap = argparse.ArgumentParser(prog="python -m tools.trudi_replay call")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--step", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--case-id", default="CASE")
    ap.add_argument("--expect", default="[]")
    ap.add_argument("--map", action="append", default=[])
    a = ap.parse_args(argv)

    out = os.path.abspath(a.out)
    # Isolate BEFORE any core/tools import: a replay must never touch a live
    # investigation's session beacon, call-id counter or hook state.
    os.environ["TRUDI_CACHE_DIR"] = os.path.join(out, ".trudi-cache")
    os.environ["TRUDI_REPLAY_SCRIPT"] = "0"
    os.environ.setdefault("TRUDI_MODE", "agent")
    for d in ("steps", "analysis", "exports", ".trudi-cache"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    base = os.path.join(out, "steps", str(a.step))
    for ext in (".status", ".verdict", ".out", ".raw", ".json"):
        try:
            os.remove(base + ext)
        except OSError:
            pass
    verdicts: list[tuple[str, str]] = []

    def finish(status: str, rc: int) -> int:
        with open(base + ".verdict", "w") as f:
            for kind, text in verdicts:
                f.write(f"{kind}\t{' '.join(str(text).split())}\n")
        with open(base + ".status", "w") as f:
            f.write(status)
        return rc

    maps = [tuple(m.split("=", 1)) for m in a.map if "=" in m]
    try:
        args = json.load(sys.stdin)
        expect = json.loads(a.expect)
    except ValueError as e:
        verdicts.append(("bad", f"could not read the recorded parameters: {e}"))
        return finish("failed", 2)
    args = _remap(args, maps)
    notes: list[str] = []
    args = _retime(args, notes)
    _ensure_parents(args, out)
    for n in notes:
        verdicts.append(("info", "path adjusted: " + n))
    if any(v == "<redacted>" for v in args.values()):
        verdicts.append(("bad", "a parameter was redacted when the trace was written (a password or "
                                "key); this step cannot be repeated automatically."))
        return finish("unavailable", 3)

    from core.execution_log import current_mcp_call, current_mcp_tool, log
    trace_path = os.path.join(out, "analysis", f"{a.case_id}-REPLAY_trace.json")
    log.configure(f"{a.case_id}-REPLAY", trace_path, save_session=False)
    before = len(log._entries)

    async def run():
        import server
        tool = await server.mcp.get_tool(a.tool)
        current_mcp_tool.set(a.tool)
        current_mcp_call.set({"seq": f"replay-{a.step}", "args": args, "args_truncated": False})
        return await tool.run(args)

    try:
        res = asyncio.run(run())
    except Exception as e:  # the tool refused its input or raised
        msg = f"{a.tool} raised {type(e).__name__}: {str(e)[:600]}"
        with open(base + ".out", "w") as f:
            f.write(msg + "\n")
        if bool(expect) and not any(x.get("success") for x in expect):
            verdicts.append(("ok", "it raised an error, and it also failed in the original run"))
            return finish("match", 0)
        verdicts.append(("bad", msg))
        return finish("failed", 1)

    payload = getattr(res, "structured_content", None)
    if not isinstance(payload, dict):
        text = "".join(getattr(c, "text", "") or "" for c in (getattr(res, "content", None) or []))
        try:
            payload = json.loads(text)
        except ValueError:
            payload = {"stdout": text}
    if isinstance(payload.get("result"), dict) and len(payload) == 1:
        payload = payload["result"]
    with open(base + ".json", "w") as f:
        json.dump(payload, f, indent=1, default=str)
    # What the tool returned as text (a parser's console output, a read's rows);
    # otherwise the whole result. The complete result is in steps/<n>.json.
    body = next((payload[k] for k in ("stdout", "body", "text")
                 if isinstance(payload.get(k), str) and payload[k].strip()), None)
    if body is None:
        body = json.dumps({k: v for k, v in payload.items() if not str(k).startswith("_")},
                          indent=1, default=str, ensure_ascii=False)
    with open(base + ".out", "w") as f:
        f.write(body if body.endswith("\n") else body + "\n")

    new = [e for e in log._entries[before:] if e.get("type") == "tool_call"]
    # The text the original output is compared with: the commands' complete
    # stdout, with this workstation's paths mapped back to the original ones.
    back = [(t, f) for f, t in maps]
    raws = [_full_stdout(e) for e in new]
    if raws and all(r is not None for r in raws):
        with open(base + ".raw", "w") as f:
            f.write("".join(_remap_str(r, back) for r in raws))
    if not new:
        ok = payload.get("success", True) is not False
        orig_ok = any(x.get("success") for x in expect) if expect else ok
        if not ok and payload.get("error"):
            verdicts.append(("info", "the tool answered: " + str(payload.get("error"))[:400]))
        if ok == orig_ok:
            verdicts.append(("info", "ran; the tool wrote no command record to compare with"))
            return finish("ran", 0)
        verdicts.append(("bad", "succeeded originally, failed now") if orig_ok
                        else ("diff", "failed originally, succeeds now"))
        return finish("failed" if orig_ok else "differs", 1)
    status, vlines = _compare(expect, new, maps)
    verdicts.extend(vlines)
    return finish(status, 0 if status in ("match", "ran") else 1)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "call":
        return _call(argv[1:])
    return _generate(argv)


if __name__ == "__main__":
    sys.exit(main())
