"""Safe subprocess executor for SIFT forensic tools."""
import os
import re
import subprocess
import hashlib
import shlex
import time
import asyncio
from typing import Any, Callable
from .paths import (OUTPUT_CAP, MAX_TOOL_OUTPUT_LINES, STDOUT_SIDECAR_CAP,
                    assert_output_safe, DEFAULT_TIMEOUT, VOL_TIMEOUT)

_TRUNCATION_FOOTER = (
    "\n[TRUNCATED — {n} lines omitted. Use a targeted follow-up query "
    "with focus_paths or focus_pids to retrieve specific records.]\n"
)

# Matches Volatility 3 progress lines: "\rProgress:  33.01\t\tdescription\r"
_PROGRESS_RE = re.compile(r"^Progress:\s+[\d.]+\t", re.MULTILINE)


def _apply_line_cap(text: str, max_lines: int) -> tuple[str, bool]:
    """Trim text to max_lines, appending a footer if trimmed."""
    lines = text.splitlines(keepends=True)
    if len(lines) <= max_lines:
        return text, False
    omitted = len(lines) - max_lines
    return "".join(lines[:max_lines]) + _TRUNCATION_FOOTER.format(n=omitted), True


def _parse_stderr(raw: str) -> tuple[str, list[str]]:
    """Split raw stderr into (error_text, progress_lines).

    Progress lines (\rProgress: XX.XX\t...) are extracted into a list for
    the trace log and stripped from the stored stderr so error messages
    are not crowded out by the 4096-char cap.
    """
    progress: list[str] = []
    errors: list[str] = []
    for line in re.split(r"[\r\n]+", raw):
        line = line.strip()
        if not line:
            continue
        if re.match(r"Progress:\s+[\d.]+\t", line):
            progress.append(line)
        else:
            errors.append(line)
    return "\n".join(errors)[:4096], progress[-20:]


def _apply_exit_policy(result: dict, returncode: int,
                       success_codes, exit_meanings) -> None:
    """Map a returncode to success per the wrapper's declared policy
    (default: only 0 succeeds) and stamp the tool-specific meaning."""
    result["exit_code"] = returncode
    codes = success_codes if success_codes is not None else frozenset({0})
    result["success"] = returncode in codes
    meaning = (exit_meanings or {}).get(returncode)
    if meaning:
        result["exit_meaning"] = meaning


_SECRET_KEY_RE = re.compile(r"pass(word|wd)?|secret|token|api[_-]?key|credential", re.I)


def _env_delta(env: dict | None) -> dict | None:
    """The environment overrides a command ran with: the entries of `env` that
    differ from this process's environment. Secret-looking values are redacted."""
    if not env:
        return None
    out = {}
    for k, v in env.items():
        if os.environ.get(k) != v:
            out[str(k)] = "<redacted>" if _SECRET_KEY_RE.search(str(k)) else str(v)
    return out or None


def _sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _log_tool(result: dict) -> None:
    """Write a tool_call trace entry for the just-run command.

    Trace integrity is required for the audit story — if recording the entry
    fails (disk full, perms, log not configured), re-raise so the caller
    sees a structured error instead of returning a tool result with a
    fabricated `_trudi_call_id: 0`. The middleware wraps the raise into a
    ToolError that the agent must read.
    """
    # The complete stdout is persisted to the trace sidecar, never returned to
    # the client (the agent-facing `stdout` keeps its caps). Pop the private
    # keys BEFORE the trace write so a logging failure cannot leak them.
    stdout_full = result.pop("_stdout_full", None)
    result.pop("_stdout_chars", None)
    # Replay record (tools/_replay.py): the exact argument vector, working
    # directory, environment overrides and a hash of the complete stdout. The
    # display string `cmd` is " ".join(argv) and cannot be split back when an
    # argument holds a space.
    argv = result.pop("_argv", None)
    argv_more = None
    if argv and isinstance(argv[0], (list, tuple)):      # a tool that ran several commands
        argv, argv_more = list(argv[0]), [list(a) for a in argv[1:]]
    # The recorded stdout is the tool's own filtered result (strings.grep's
    # matches, misc.evtx_filter's events), not what the command printed.
    argv_filtered = bool(result.pop("_argv_filtered", False))
    cwd = result.pop("_cwd", None)
    env_delta = _env_delta(result.pop("_env", None))
    stdout_sha256 = result.pop("_stdout_sha256", None)
    stdout_file = result.pop("_stdout_file", None)
    if stdout_full is None:
        stdout_full = result.get("stdout", "")
    try:
        from core.execution_log import log
        parent = [log._last_dair_cid] if log._last_dair_cid else None
        cid = log.record_tool_call(
            cmd=result["cmd"],
            success=result["success"],
            truncated=result["truncated"],
            retries=result["retries"],
            exit_code=result["exit_code"],
            stderr=result["stderr"],
            elapsed_seconds=result.get("elapsed_seconds", 0.0),
            stdout_excerpt=result.get("stdout", ""),
            timed_out=result.get("timed_out", False),
            input_call_ids=parent,
            stdout_full=stdout_full,
            output_path=result.get("output_path"),
            exit_meaning=result.get("exit_meaning", ""),
            argv=argv,
            argv_more=argv_more,
            argv_filtered=argv_filtered,
            cwd=cwd,
            env_delta=env_delta,
            stdout_sha256=stdout_sha256,
            stdout_file=stdout_file,
        )
        result["_trudi_call_id"] = cid
    except Exception as e:
        import sys
        print(f"[TRUDI WARN] _log_tool failed for {result.get('cmd', '?')[:80]}: {e}",
              file=sys.stderr)
        raise


def run(
    cmd: list[str] | str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    output_dir: str | None = None,
    needs_sudo: bool = False,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    line_cap: int | None = MAX_TOOL_OUTPUT_LINES,
    success_codes: frozenset[int] | None = None,
    exit_meanings: dict[int, str] | None = None,
    classify: Callable[[dict, str, str], None] | None = None,
) -> dict[str, Any]:
    """
    Execute a forensic tool command safely.

    classify: optional ``(result, full_stdout, raw_stderr) -> None`` hook run
    after the exit policy and BEFORE the trace entry is written, for binaries
    whose exit code alone misstates the outcome (ewfverify exits 1 on a
    completed verification that found a mismatch; a dotnet tool can crash
    with exit 0). It may set ``success`` / ``exit_meaning`` / typed fields.

    success_codes / exit_meanings: the wrapper's exit-code policy (see
    tools/_exit_codes.py) for binaries whose non-zero exit is a result
    (clamscan 1 = infected). Default: only 0 succeeds.

    Returns dict with keys: success, stdout, stderr, exit_code, truncated,
    cmd, retries, elapsed_seconds, progress_lines.
    Never raises — all errors are captured in the return value.
    Does NOT retry on TimeoutExpired — a timeout means the tool needs more
    time or missing symbols; retrying just wastes time.
    """
    if output_dir:
        assert_output_safe(output_dir)

    if isinstance(cmd, str):
        cmd = shlex.split(cmd)

    # subprocess.run() with a list does not shell-expand ~ — expand explicitly
    cmd = [os.path.expanduser(a) if a.startswith("~") else a for a in cmd]

    if needs_sudo and cmd[0] != "sudo":
        cmd = ["sudo"] + cmd

    result: dict[str, Any] = {
        "success": False,
        "stdout": "",
        "stderr": "",
        "exit_code": -1,
        "elapsed_seconds": 0.0,
        "truncated": False,
        "cmd": " ".join(cmd),
        "retries": 0,
        "progress_lines": [],
        "_argv": list(cmd), "_cwd": cwd, "_env": env,
    }

    start = time.perf_counter()

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
        )
        _apply_exit_policy(result, proc.returncode, success_codes, exit_meanings)

        result["_stdout_sha256"] = hashlib.sha256(proc.stdout).hexdigest()
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr_raw = proc.stderr.decode("utf-8", errors="replace")
        # Complete stdout goes to the trace sidecar (popped by _log_tool);
        # the agent-facing copy below keeps the byte/line caps.
        result["_stdout_full"] = stdout[:STDOUT_SIDECAR_CAP]
        result["_stdout_chars"] = len(stdout)

        if len(stdout) > OUTPUT_CAP:
            stdout = stdout[:OUTPUT_CAP]
            result["truncated"] = True

        if line_cap is not None:
            stdout, line_truncated = _apply_line_cap(stdout, line_cap)
            if line_truncated:
                result["truncated"] = True

        result["stdout"] = stdout
        result["stderr"], result["progress_lines"] = _parse_stderr(stderr_raw)
        if classify is not None:
            try:
                classify(result, result["_stdout_full"], stderr_raw)
            except Exception as e:  # a parser bug must not lose the run
                result["classify_error"] = f"{type(e).__name__}: {e}"

    except subprocess.TimeoutExpired:
        result["stderr"] = f"Command timed out after {timeout}s: {' '.join(cmd)}"
        result["timed_out"] = True

    except FileNotFoundError as e:
        result["stderr"] = f"Tool not found: {e}"

    except Exception as e:
        result["stderr"] = f"Executor error: {e}"

    result["elapsed_seconds"] = round(time.perf_counter() - start, 1)
    _log_tool(result)
    return result


async def run_with_progress(
    cmd: list[str],
    ctx: Any,  # fastmcp.Context — typed as Any to avoid importing fastmcp in core
    *,
    timeout: int = VOL_TIMEOUT,
    output_dir: str | None = None,
    line_cap: int | None = MAX_TOOL_OUTPUT_LINES,
    success_codes: frozenset[int] | None = None,
    exit_meanings: dict[int, str] | None = None,
) -> dict[str, Any]:
    """
    Async variant of run() that streams stderr progress lines to ctx.report_progress().
    Use this for long-running tools (vol_psscan, vol_filescan, etc.) where real-time
    feedback matters. ctx must be a fastmcp.Context injected by FastMCP.
    """
    if output_dir:
        assert_output_safe(output_dir)

    # subprocess does not shell-expand ~ in list args — expand explicitly
    cmd = [os.path.expanduser(a) if a.startswith("~") else a for a in cmd]

    result: dict[str, Any] = {
        "success": False,
        "stdout": "",
        "stderr": "",
        "exit_code": -1,
        "elapsed_seconds": 0.0,
        "truncated": False,
        "cmd": " ".join(cmd),
        "retries": 0,
        "progress_lines": [],
        "_argv": list(cmd),
    }

    start = time.perf_counter()
    stderr_buf: list[str] = []

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        async def _drain_stderr() -> None:
            # `ctx` is cleared below once progress reporting fails; without
            # nonlocal that assignment made it local here, so the first stderr
            # line raised UnboundLocalError and every vol.* call failed.
            nonlocal ctx
            # Read in chunks and split on \r or \n — Volatility writes progress
            # with \r (carriage return), not \n, so line-based iteration misses them.
            buf = b""
            while True:
                if proc.stderr is None:
                    break
                chunk = await proc.stderr.read(512)
                if not chunk:
                    break
                buf += chunk
                parts = re.split(rb"[\r\n]+", buf)
                buf = parts[-1]
                for part in parts[:-1]:
                    line = part.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    stderr_buf.append(line)
                    if ctx is not None:
                        elapsed = time.perf_counter() - start
                        try:
                            await ctx.report_progress(elapsed, float(timeout), line[:120])
                        except Exception as _progress_err:
                            # Once the request has gone (a background job outlives
                            # it) every later report fails: log once, then stop.
                            ctx = None
                            # Don't let progress-reporting bugs interrupt the
                            # tool run, but surface them in the trace so
                            # they're not invisible.
                            import sys as _sys
                            print(f"[TRUDI WARN] progress_drain failed: "
                                  f"{_progress_err}", file=_sys.stderr)
                            try:
                                from core.execution_log import log as _log
                                _log.record_system_error(
                                    "progress_drain",
                                    f"report_progress raised "
                                    f"{type(_progress_err).__name__}: "
                                    f"{_progress_err}",
                                )
                            except Exception:
                                pass
            # flush any remaining bytes
            if buf:
                line = buf.decode("utf-8", errors="replace").strip()
                if line:
                    stderr_buf.append(line)

        async def _drain_stdout() -> bytes:
            if proc.stdout is None:
                return b""
            return await proc.stdout.read()

        try:
            stdout_bytes, _ = await asyncio.wait_for(
                asyncio.gather(_drain_stdout(), _drain_stderr()),
                timeout=float(timeout),
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.communicate()
            result["stderr"] = f"Command timed out after {timeout}s: {' '.join(cmd)}"
            result["timed_out"] = True
            result["elapsed_seconds"] = round(time.perf_counter() - start, 1)
            _, result["progress_lines"] = _parse_stderr("\n".join(stderr_buf))
            _log_tool(result)
            return result

        await proc.wait()

        result["_stdout_sha256"] = hashlib.sha256(stdout_bytes).hexdigest()
        stdout = stdout_bytes.decode("utf-8", errors="replace")
        result["_stdout_full"] = stdout[:STDOUT_SIDECAR_CAP]
        result["_stdout_chars"] = len(stdout)
        if len(stdout) > OUTPUT_CAP:
            stdout = stdout[:OUTPUT_CAP]
            result["truncated"] = True
        if line_cap is not None:
            stdout, line_truncated = _apply_line_cap(stdout, line_cap)
            if line_truncated:
                result["truncated"] = True

        result["stdout"] = stdout
        _apply_exit_policy(result, proc.returncode, success_codes, exit_meanings)
        result["stderr"], result["progress_lines"] = _parse_stderr("\n".join(stderr_buf))

    except Exception as e:
        result["stderr"] = f"Executor error: {e}"

    result["elapsed_seconds"] = round(time.perf_counter() - start, 1)
    _log_tool(result)
    return result


def run_dotnet(
    dll_path: str,
    args: list[str],
    *,
    timeout: int = DEFAULT_TIMEOUT,
    output_dir: str | None = None,
    classify: Callable[[dict, str, str], None] | None = None,
) -> dict[str, Any]:
    """Run an EZ Tools .NET binary via dotnet runtime."""
    cmd = ["dotnet", dll_path] + args
    return run(cmd, timeout=timeout, output_dir=output_dir, classify=classify)


def run_with_output_file(
    cmd: list[str] | str,
    *,
    output_path: str,
    mode: str = "w",
    timeout: int = DEFAULT_TIMEOUT,
    needs_sudo: bool = False,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    success_codes: frozenset[int] | None = None,
    exit_meanings: dict[int, str] | None = None,
) -> dict[str, Any]:
    """
    Execute a forensic tool with stdout redirected to output_path.

    Use this when the tool's stdout *is* the artifact (icat → file contents,
    blkls → raw blocks, mactime → CSV, evtx_dump → JSON, etc.). The standard
    run() captures stdout in memory and would be wrong for binary or large
    outputs. Returns the standard executor result dict with `output_path`
    added and a synthetic stdout summary.

    mode: "w" for text, "wb" for binary.
    """
    assert_output_safe(output_path)
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    if isinstance(cmd, str):
        cmd = shlex.split(cmd)
    cmd = [os.path.expanduser(a) if a.startswith("~") else a for a in cmd]
    if needs_sudo and cmd[0] != "sudo":
        cmd = ["sudo"] + cmd

    result: dict[str, Any] = {
        "success": False,
        "stdout": "",
        "stderr": "",
        "exit_code": -1,
        "elapsed_seconds": 0.0,
        "truncated": False,
        "cmd": " ".join(cmd),
        "retries": 0,
        "progress_lines": [],
        "output_path": output_path,
        "_argv": list(cmd), "_cwd": cwd, "_env": env,
        "_stdout_file": {"path": output_path, "mode": mode},
    }

    start = time.perf_counter()

    try:
        with open(output_path, mode) as f:
            proc = subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.PIPE,
                timeout=timeout,
                env=env,
                cwd=cwd,
            )
        _apply_exit_policy(result, proc.returncode, success_codes, exit_meanings)
        if "a" not in mode:
            result["_stdout_sha256"] = _sha256_file(output_path)
        result["stdout"] = f"Output written to {output_path}"
        stderr_raw = proc.stderr.decode("utf-8", errors="replace")
        result["stderr"], result["progress_lines"] = _parse_stderr(stderr_raw)

    except subprocess.TimeoutExpired:
        result["stderr"] = f"Command timed out after {timeout}s: {' '.join(cmd)}"
        result["timed_out"] = True

    except FileNotFoundError as e:
        result["stderr"] = f"Tool not found: {e}"

    except Exception as e:
        result["stderr"] = f"Executor error: {e}"

    result["elapsed_seconds"] = round(time.perf_counter() - start, 1)
    _log_tool(result)
    return result
