"""Replay script: what the trace records for it, how it is built, and that the
generated script really repeats an investigation (tools/_replay.py,
tools/trudi_replay.py)."""
import json
import os
import shutil
import subprocess
import sys
import threading

import pytest

from core import executor
from core.execution_log import (ExecutionLog, current_mcp_call, current_mcp_tool,
                                replay_args)
from tools import _replay as R

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def log(tmp_path, monkeypatch):
    lg = ExecutionLog()
    (tmp_path / "analysis").mkdir()
    lg.configure("RP-1", str(tmp_path / "analysis" / "RP-1_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", lg)
    return lg


def _bash_ok(script_text, tmp_path):
    p = tmp_path / "s.sh"
    p.write_text(script_text)
    r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return p


# ── what the trace records ───────────────────────────────────────────────────

class TestRecording:
    def test_a_subprocess_records_its_exact_arguments_and_output_hash(self, log, tmp_path):
        import hashlib
        f = tmp_path / "a file.txt"
        f.write_text("one\ntwo\n")
        r = executor.run(["cat", str(f)], cwd=str(tmp_path),
                         env={**os.environ, "TZ": "UTC", "MY_API_KEY": "s3cret"})
        e = log._entries[-1]
        assert e["argv"] == ["cat", str(f)]                 # the space survives
        assert e["cmd"] == f"cat {f}"
        assert e["cwd"] == str(tmp_path)
        assert e["env"]["MY_API_KEY"] == "<redacted>"
        assert e["env"].get("TZ", "UTC") == "UTC"
        assert e["stdout_sha256"] == hashlib.sha256(b"one\ntwo\n").hexdigest()
        # nothing private leaks into what the agent is handed
        assert not [k for k in r if k.startswith("_") and k != "_trudi_call_id"]

    def test_a_redirected_command_records_where_stdout_went(self, log, tmp_path):
        import hashlib
        out = tmp_path / "analysis" / "o.txt"
        executor.run_with_output_file(["printf", "abc"], output_path=str(out))
        e = log._entries[-1]
        assert e["stdout_file"] == {"path": str(out), "mode": "w"}
        assert e["stdout_sha256"] == hashlib.sha256(b"abc").hexdigest()

    def test_the_invocation_is_stamped_on_every_entry_it_writes(self, log):
        current_mcp_tool.set("strings_grep")
        args, cut = replay_args({"file_path": "/x y", "pattern": "a|b", "_note": "why"})
        tok = current_mcp_call.set({"seq": "s1", "args": args, "args_truncated": cut})
        try:
            executor.run(["true"])
            log.record_tool_call(cmd="strings.grep /x y", success=True, truncated=False, retries=0,
                                 exit_code=0, stdout_full="hit\n")
        finally:
            current_mcp_call.reset(tok)
            current_mcp_tool.set("")
        a, b = log._entries[-2:]
        assert a["mcp_call"] == b["mcp_call"] == "s1"
        assert a["mcp_args"] == {"file_path": "/x y", "pattern": "a|b"}      # no narration
        assert "argv" not in b and b["stdout_sha256"]                         # a Python tool

    def test_secrets_are_redacted_and_long_values_marked(self):
        a, cut = replay_args({"password": "hunter2", "nested": {"api_key": "k"}, "p": "ok"})
        assert a == {"password": "<redacted>", "nested": {"api_key": "<redacted>"}, "p": "ok"}
        assert cut is False
        a, cut = replay_args({"blob": "x" * 5000})
        assert cut is True and len(a["blob"]) == 4000
        assert replay_args({"blob": ["y" * 3000] * 9}) == (None, True)
        assert replay_args(None) == (None, False)

    def test_the_timeout_wrapper_keeps_the_tool_identity(self, log):
        from core.timeout import with_tool_timeout

        @with_tool_timeout(5)
        def body():
            return log.record_tool_call(cmd="hash.file /e", success=True, truncated=False,
                                        retries=0, exit_code=0)

        current_mcp_tool.set("hash_file")
        tok = current_mcp_call.set({"seq": "h1", "args": {"file_path": "/e"}})
        try:
            body()
        finally:
            current_mcp_call.reset(tok)
            current_mcp_tool.set("")
        e = log._entries[-1]
        assert e["mcp_tool"] == "hash_file" and e["mcp_args"] == {"file_path": "/e"}


# ── the script is kept current ───────────────────────────────────────────────

class TestRefresh:
    def test_export_writes_the_script_beside_the_exported_trace(self, log, tmp_path):
        executor.run(["true"])
        (tmp_path / "reports").mkdir()
        r = log.export(str(tmp_path / "reports" / "RP-1_trace"))
        assert r["replay_script"] == str(tmp_path / "reports" / "RP-1_replay.sh")
        assert os.access(r["replay_script"], os.X_OK)
        assert (tmp_path / "analysis" / "RP-1_replay.sh").exists()          # working copy too
        assert subprocess.run(["bash", "-n", r["replay_script"]]).returncode == 0

    def test_a_short_lived_log_never_writes_one(self, log, tmp_path):
        for _ in range(5):
            executor.run(["true"])
        assert not (tmp_path / "analysis" / "RP-1_replay.sh").exists()

    def test_it_is_rewritten_once_the_interval_has_passed(self, log, tmp_path, monkeypatch):
        executor.run(["true"])
        log._replay_last -= 3600
        executor.run(["true"])
        for t in threading.enumerate():
            if t.name == "trudi-replay-script":
                t.join(10)
        assert "Step 2 of" not in (tmp_path / "analysis" / "RP-1_replay.sh").read_text()
        assert "N_STEPS=2" in (tmp_path / "analysis" / "RP-1_replay.sh").read_text()

    def test_it_can_be_switched_off(self, log, tmp_path, monkeypatch):
        monkeypatch.setenv("TRUDI_REPLAY_SCRIPT", "0")
        executor.run(["true"])
        log._replay_last -= 3600
        executor.run(["true"])
        (tmp_path / "reports").mkdir()
        assert log.export(str(tmp_path / "reports" / "RP-1_trace"))["replay_script"] is None
        assert not list(tmp_path.rglob("*_replay.sh"))


# ── building the script from a trace ─────────────────────────────────────────

def _trace():
    """A small trace in the current format, with every kind of entry."""
    case = "/cases/demo"
    return {"case_id": "DEMO-1", "entries": [
        {"call_id": 1, "type": "system_error", "ts": "2026-01-01T10:00:00+00:00",
         "category": "trace_initialized", "detail": f"trace path {case}/analysis/DEMO-1_trace.json"},
        {"call_id": 2, "type": "run_profile", "ts": "2026-01-01T10:00:00+00:00",
         "code_identity": "commit abc"},
        {"call_id": 3, "type": "tool_call", "ts": "2026-01-01T10:00:05+00:00",
         "cmd": f"hash.file {case}/evidence/disk.E01", "success": True, "exit_code": 0,
         "mcp_tool": "hash_verify_evidence_hash", "mcp_call": "a1",
         "mcp_args": {"evidence_path": f"{case}/evidence/disk.E01"}, "dair_phase": "Verify",
         "hash_result": {"file": f"{case}/evidence/disk.E01", "md5": "AA", "sha256": "bb"},
         "stdout_sha256": "c" * 64, "stdout_lines": 1},
        {"call_id": 4, "type": "dair_call", "ts": "2026-01-01T10:00:10+00:00", "current_phase": "Verify",
         "dair_phase": "Verify", "stack_action": "stay", "case_question": "Who took the file?",
         "investigation_focus": "Is the account real?",
         "directives": {"priority_tools": ["tsk.fls — list the profile root", {"tool": "ez.recmd_hive"}]}},
        # written late by the hook: file order after the command, time order before it
        {"call_id": 9, "type": "investigation_narration", "ts": "2026-01-01T10:00:11+00:00",
         "content": "Listing the profile root to see whether the account ever logged on.\x1b[31m"},
        {"call_id": 5, "type": "tool_call", "ts": "2026-01-01T10:00:20+00:00",
         "cmd": "sudo ewfmount /cases/demo/evidence/disk.E01 /mnt/ewf_demo", "success": True,
         "exit_code": 0, "argv": ["sudo", "ewfmount", f"{case}/evidence/disk.E01", "/mnt/ewf_demo"],
         "mcp_tool": "ewf_mount_full_image", "mcp_call": "b1", "dair_phase": "Verify",
         "mcp_args": {"image_path": f"{case}/evidence/disk.E01", "mount_point": "/mnt/demo"}},
        {"call_id": 6, "type": "tool_call", "ts": "2026-01-01T10:00:21+00:00",
         "cmd": "sudo mount -o ro /mnt/ewf_demo/ewf1 /mnt/demo", "success": True, "exit_code": 0,
         "argv": ["sudo", "mount", "-o", "ro", "/mnt/ewf_demo/ewf1", "/mnt/demo"],
         "mcp_tool": "ewf_mount_full_image", "mcp_call": "b1", "dair_phase": "Verify"},
        {"call_id": 7, "type": "tool_call", "ts": "2026-01-01T10:00:30+00:00",
         "cmd": "strings -a -n 4 /mnt/demo/Users/PC User/notes.txt", "success": True, "exit_code": 0,
         "argv": ["strings", "-a", "-n", "4", "/mnt/demo/Users/PC User/notes.txt"],
         "mcp_tool": "strings_grep", "mcp_call": "c1", "dair_phase": "Scope",
         "mcp_args": {"file_path": "/mnt/demo/Users/PC User/notes.txt", "pattern": "plan|$MFT"},
         "stdout_sha256": "d" * 64, "stdout_lines": 2, "stdout_excerpt": "the plan\n__TRUDI_OUT__\n",
         "stdout_path": f"{case}/analysis/.tool_output/7.txt", "input_call_ids": [4, 5]},
        {"call_id": 8, "type": "tool_call", "ts": "2026-01-01T10:00:40+00:00",
         "cmd": "<py>:misc_record_ioc", "success": True, "exit_code": 0, "mcp_tool": "misc_record_ioc",
         "mcp_call": "d1", "mcp_args": {"value": "x"}, "dair_phase": "Scope"},
        {"call_id": 10, "type": "ioc", "ts": "2026-01-01T10:00:40+00:00", "ioc_type": "account",
         "value": "defaultprinter", "status": "malicious", "evidence_call_ids": [7]},
        {"call_id": 11, "type": "tool_call", "ts": "2026-01-01T10:00:50+00:00",
         "cmd": "<py>:misc_submit_finding", "success": False, "exit_code": 1,
         "gate": "tier_contract", "mcp_tool": "misc_submit_finding", "dair_phase": "Scope"},
        {"call_id": 12, "type": "tool_call", "ts": "2026-01-01T10:01:00+00:00", "source": "claude_code_bash",
         "cmd": f"ls -la '{case}/analysis' | head -3", "success": True, "exit_code": 0, "dair_phase": "Scope"},
        {"call_id": 13, "type": "tool_call", "ts": "2026-01-01T10:01:10+00:00", "cmd": "ps aux",
         "success": True, "exit_code": 0, "mcp_tool": "live_processes", "mcp_call": "e1",
         "mcp_args": {"host": "h"}, "argv": ["ssh", "h", "ps", "aux"], "dair_phase": "Collect"},
        {"call_id": 14, "type": "finding", "ts": "2026-01-01T10:02:00+00:00", "finding_id": "F-14",
         "confidence": "CONFIRMED", "description": "The note holds the plan.", "linked_call_id": 7,
         "input_call_ids": [7, 5]},
        {"call_id": 15, "type": "dair_decision", "ts": "2026-01-01T10:02:10+00:00",
         "decision_kind": "verification", "verdict": "continue", "risk": "high",
         "decided_by": "unattended_default", "rationale": "The account exists.", "evidence_call_ids": [7]},
        {"call_id": 16, "type": "user_message", "ts": "2026-01-01T10:02:20+00:00",
         "content": "<task-notification>done</task-notification>"},
        {"call_id": 17, "type": "reason_call", "ts": "2026-01-01T10:02:30+00:00",
         "tool": "reason_pre_report_check", "ready_to_report": True, "blocking_issues": []},
    ]}


class TestModel:
    def test_one_step_per_invocation_and_control_calls_are_not_steps(self):
        m = R.build_model(_trace())
        assert [s["tool"] for s in m["steps"]] == [
            "hash_verify_evidence_hash", "ewf_mount_full_image", "strings_grep", "", "live_processes"]
        mount = m["steps"][1]
        assert [e["call_id"] for e in mount["entries"]] == [5, 6] and len(mount["natives"]) == 2
        assert mount["sudo"] is True and mount["trudi"] is True
        assert m["case_dir"] == "/cases/demo"
        assert m["mounts"] == ["/mnt/demo", "/mnt/ewf_demo"]
        assert m["question"] == "Who took the file?"
        assert m["legacy"] is False

    def test_reasoning_is_attached_to_the_step_it_led_to(self):
        m = R.build_model(_trace())
        labels = [lab for lab, _ in m["steps"][1]["notes"]]
        assert labels == ["DIRECTOR", "WHY"]              # the late-written narration, in time order
        why = dict(m["steps"][1]["notes"])["WHY"]
        assert "whether the account ever logged on" in why and "\x1b" not in why
        assert [lab for lab, _ in m["steps"][3]["notes"]] == ["INDICATOR", "REFUSED"]
        assert "tier_contract" in dict(m["steps"][3]["notes"])["REFUSED"]
        # harness text is never the operator, and what follows the last command closes the script
        assert [lab for lab, _ in m["closing"]] == ["FINDING", "DECISION", "REVIEWER"]
        assert "call 7 (step 3)" in dict(m["closing"])["FINDING"]

    def test_a_step_knows_which_findings_rest_on_it(self):
        m = R.build_model(_trace())
        assert m["steps"][2]["cited_by"] == ["F-14 [CONFIRMED] The note holds the plan."]
        assert m["steps"][1]["cited_by"] and not m["steps"][0]["cited_by"]

    def test_step_kinds(self):
        st = {s["cid"]: s for s in R.build_model(_trace())["steps"]}
        assert st[12]["kind"] == "shell" and st[12]["runnable"] and not st[12]["trudi"]
        assert st[13]["kind"] == "live" and not st[13]["runnable"]
        assert st[3]["trudi"] and not st[3]["natives"]     # a Python tool: TRUDI only
        assert st[7]["expect"][0]["sha256"] == "d" * 64

    def test_evidence_hashes_are_collected(self):
        assert R.build_model(_trace())["hashes"] == {
            "/cases/demo/evidence/disk.E01": {"md5": "aa", "sha256": "bb", "cid": 3}}

    def test_a_superseded_finding_is_not_listed_as_standing(self):
        t = _trace()
        t["entries"].append({"call_id": 20, "type": "finding", "ts": "2026-01-01T10:03:00+00:00",
                             "finding_id": "F-14", "confidence": "LIKELY", "supersedes": "14",
                             "description": "The note probably holds the plan.", "input_call_ids": [7]})
        m = R.build_model(t)
        assert [f["call_id"] for f in m["findings"]] == [20]
        assert m["steps"][2]["cited_by"] == ["F-14 [LIKELY] The note probably holds the plan."]

    def test_a_trace_without_recorded_arguments_is_flagged_legacy(self):
        t = _trace()
        for e in t["entries"]:
            for k in ("argv", "mcp_args", "mcp_call"):
                e.pop(k, None)
        m = R.build_model(t)
        assert m["legacy"] is True
        by = {s["cid"]: s for s in m["steps"]}
        assert by[5]["natives"][0]["legacy"] and by[5]["runnable"]          # best-effort split
        assert not by[3]["runnable"] and not by[3]["trudi"]                 # a Python tool
        # each entry is its own step when nothing ties them together
        assert by[6]["tool"] == "ewf_mount_full_image"
        assert "LEGACY" in R.build_script(t)


class TestScript:
    def test_it_is_valid_bash_and_carries_the_record_verbatim(self, tmp_path):
        text = R.build_script(_trace(), "/cases/demo/analysis/DEMO-1_trace.json",
                              trudi_home="/opt/trudi", python="/usr/bin/python3")
        _bash_ok(text, tmp_path)
        assert "ORIG_CASE=/cases/demo" in text
        assert ': "${MNT_DEMO:=/mnt/demo}"' in text and ': "${MNT_EWF_DEMO:=/mnt/ewf_demo}"' in text
        # the command exactly as it ran — the space and the dollar sign intact
        assert "-- strings -a -n 4 '/mnt/demo/Users/PC User/notes.txt'" in text
        assert '"pattern": "plan|$MFT"' in text
        assert "hashcheck sha256 bb /cases/demo/evidence/disk.E01" in text
        assert "hashcheck md5 aa /cases/demo/evidence/disk.E01" in text
        assert "\x1b[31m" not in text

    def test_text_can_never_close_its_own_heredoc(self, tmp_path):
        t = _trace()
        t["entries"].append({"call_id": 30, "type": "investigation_narration",
                             "ts": "2026-01-01T10:00:29+00:00",
                             "content": "line\n__TRUDI_TEXT__\n$(touch /tmp/never) `id`"})
        text = R.build_script(t)
        p = _bash_ok(text, tmp_path)
        r = subprocess.run(["bash", str(p), "--dry-run", "--no-color", "--only", "3"],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert "$(touch /tmp/never) `id`" in r.stdout          # printed, never evaluated
        assert "__TRUDI_OUT__" not in r.stdout                 # 'o' was not pressed

    def test_list_and_dry_run_execute_nothing(self, tmp_path):
        p = _bash_ok(R.build_script(_trace()), tmp_path)
        env = {**os.environ, "OUT": str(tmp_path / "out")}
        r = subprocess.run(["bash", str(p), "--list"], capture_output=True, text=True, env=env)
        assert r.returncode == 0 and "strings.grep" in r.stdout and r.stdout.count("\n") >= 6
        r = subprocess.run(["bash", str(p), "--dry-run", "--no-color"], capture_output=True,
                           text=True, env=env)
        assert r.returncode == 0, r.stderr
        for needle in ("STAGE: Verify", "STAGE: Scope", "Step 3 of 5", "WHY", "DIRECTOR",
                       "plan|$MFT", "supports", "F-14 [CONFIRMED]", "After the last command",
                       "Queried a live system", "Who took the file?", "The investigation",
                       "This workstation", "5 commands", "follows", "step 2"):
            assert needle in r.stdout, needle
        assert "\x1b[" not in r.stdout                       # no colour when piped
        assert not (tmp_path / "out").exists()

    def test_it_refuses_to_run_blind(self, tmp_path):
        p = _bash_ok(R.build_script(_trace()), tmp_path)
        r = subprocess.run(["bash", str(p), "--out", str(tmp_path / "o")], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL)
        assert r.returncode == 2 and "Not a terminal" in r.stderr

    def test_script_path_for(self):
        assert R.script_path_for("/c/analysis/X_trace.json") == "/c/analysis/X_replay.sh"
        assert R.script_path_for("/c/analysis/X_INV-001_trace.json") == "/c/analysis/X_INV-001_replay.sh"


# ── end to end: record a small investigation, then replay it ─────────────────

_RECORD = r'''
import asyncio, os, sys, uuid
case = sys.argv[1]
os.chdir(case)
from core.execution_log import log, current_mcp_tool, current_mcp_call, replay_args
import server
log.configure("E2E-1", case + "/analysis/E2E-1_trace.json", save_session=False)
log.record_system_error("trace_initialized", "trace path " + case + "/analysis/E2E-1_trace.json")
log.record_dair_call("Verify", "", False, "", "", "stay",
                     "Is the planning note on the device?")

async def call(tool, args, note):
    log.record_agent_message(note)
    t = await server.mcp.get_tool(tool)
    current_mcp_tool.set(tool)
    a, cut = replay_args(args)
    current_mcp_call.set({"seq": uuid.uuid4().hex[:12], "args": a, "args_truncated": cut})
    r = await t.run(args)
    assert (r.structured_content or {}).get("success") is not False, r.structured_content

async def main():
    ev = case + "/evidence"
    note = ev + "/dir with space/notes one.txt"
    os.makedirs(case + "/analysis/strings", exist_ok=True)
    await call("hash_file", {"file_path": ev + "/table.bin"}, "Hashing the table before reading it.")
    await call("strings_grep", {"file_path": note, "pattern": "secret-plan|gamma"},
               "Searching the note for the plan.")
    await call("strings_extract", {"file_path": note,
                                   "output_path": case + "/analysis/strings/notes.txt"},
               "Keeping every string of the note.")
    await call("read_output", {"path": case + "/analysis/strings/notes.txt", "query": "beta"},
               "Reading the extracted strings for the second word.")
asyncio.run(main())
log.export(case + "/reports/E2E-1_trace")
'''


def _py(args, env, cwd=None, stdin=None):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, env=env,
                          cwd=cwd or REPO, input=stdin, timeout=300)


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    root = tmp_path_factory.mktemp("replay e2e")            # a space in every path
    case = root / "case one"
    (case / "evidence" / "dir with space").mkdir(parents=True)
    for d in ("analysis", "exports", "reports"):
        (case / d).mkdir()
    (case / "evidence" / "dir with space" / "notes one.txt").write_text(
        "alpha line\nsecret-plan beta\ngamma $MFT `x`\n")
    (case / "evidence" / "table.bin").write_bytes(b"x,y\n1,2\n3,4\n")
    env = {**os.environ, "TRUDI_CACHE_DIR": str(root / "cache"), "PYTHONPATH": REPO,
           "TRUDI_REPLAY_SCRIPT": "1"}
    r = _py(["-c", _RECORD, str(case)], env)
    assert r.returncode == 0, r.stderr[-3000:]
    script = case / "reports" / "E2E-1_replay.sh"
    assert script.exists(), r.stderr[-2000:]
    return {"root": root, "case": case, "script": script, "env": env}


def _status(out_dir):
    rows = [ln.split("\t") for ln in (out_dir / "replay_status.tsv").read_text().splitlines()]
    return {int(r[0]): r[3] for r in rows}


def _replay(rec, *args, stdin=None, extra_env=None):
    env = {**rec["env"], "TRUDI_HOME": REPO, "TRUDI_PY": sys.executable, "NO_COLOR": "1",
           **(extra_env or {})}
    env.pop("TRUDI_CACHE_DIR", None)
    return subprocess.run(["bash", str(rec["script"]), *args], capture_output=True, text=True,
                          env=env, input=stdin, timeout=600)


class TestEndToEnd:
    def test_the_recorded_trace_holds_what_a_replay_needs(self, recorded):
        t = json.loads((recorded["case"] / "reports" / "E2E-1_trace.json").read_text())
        calls = [e for e in t["entries"] if e.get("type") == "tool_call"]
        assert {e["mcp_tool"] for e in calls} == {"hash_file", "strings_grep", "strings_extract",
                                                  "read_output"}
        assert all(e.get("mcp_args") and e.get("mcp_call") for e in calls)
        grep = [e for e in calls if e["mcp_tool"] == "strings_grep"]
        assert grep[0]["argv"][0] == "strings" and grep[0]["argv"][-1].endswith("notes one.txt")
        assert grep[0]["argv_filtered"] is True
        assert grep[0]["mcp_args"]["pattern"] == "secret-plan|gamma"

    def test_trudi_mode_repeats_every_step_and_matches(self, recorded):
        out = recorded["root"] / "out trudi"
        r = _replay(recorded, "--yes", "--mode", "trudi", "--out", str(out))
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
        st = _status(out)
        assert set(st.values()) == {"match"}, (st, r.stdout[-4000:])
        assert len(st) >= 4
        assert "recorded hashes checked: 3 ok, 0 mismatched, 0 file(s) missing" in r.stdout   # sha256, sha1, md5
        assert "Searching the note for the plan." in r.stdout             # the why
        assert "secret-plan beta" in r.stdout                             # the replayed output
        # the replay wrote into its own folder, never over the original analysis
        assert (out / "analysis" / "strings" / "notes.txt").exists()
        assert (out / "analysis" / "E2E-1-REPLAY_trace.json").exists()
        assert not list((recorded["case"] / "analysis").glob("*REPLAY*"))

    def test_native_mode_runs_the_external_commands_only(self, recorded):
        out = recorded["root"] / "out native"
        r = _replay(recorded, "--yes", "--mode", "native", "--no-hash", "--out", str(out))
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
        st = _status(out)
        # hash.file and read.output work inside TRUDI; strings.grep filters in Python,
        # so its raw command is run but not compared; strings.extract is byte-identical.
        assert st == {1: "unavailable", 2: "ran", 3: "match", 4: "unavailable"}, (st, r.stdout[-3000:])
        assert "$ strings" in r.stdout and "notes\\ one.txt" in r.stdout

    def test_it_relocates_to_another_workstation_layout(self, recorded):
        moved = recorded["root"] / "elsewhere" / "the case"
        shutil.copytree(recorded["case"] / "evidence", moved / "evidence")
        out = recorded["root"] / "out moved"
        r = _replay(recorded, "--yes", "--mode", "trudi", "--case", str(moved), "--out", str(out))
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
        st = _status(out)
        # hash.file prints the path: identical once the path is mapped back
        assert set(st.values()) == {"match"}, (st, r.stdout[-4000:])
        assert "once paths are mapped back" in r.stdout
        assert str(moved / "evidence") in r.stdout

    def test_a_changed_evidence_file_is_reported(self, recorded):
        moved = recorded["root"] / "tampered" / "case"
        shutil.copytree(recorded["case"] / "evidence", moved / "evidence")
        (moved / "evidence" / "table.bin").write_bytes(b"x,y\n1,2\n3,5\n")
        (moved / "evidence" / "dir with space" / "notes one.txt").write_text("nothing here\n")
        out = recorded["root"] / "out tampered"
        r = _replay(recorded, "--verify-only", "--case", str(moved), "--out", str(out))
        assert r.returncode == 1 and "MISMATCH" in r.stdout
        r = _replay(recorded, "--yes", "--mode", "trudi", "--case", str(moved), "--out", str(out),
                    "--no-hash")
        st = _status(out)
        assert "differs" in st.values() and "match" not in {st[2]}, (st, r.stdout[-3000:])
        assert "returned different output" in r.stdout

    def test_interactive_keys(self, recorded):
        out = recorded["root"] / "out keys"
        keys = [
            "h", "",            # home: check the evidence hashes, then go on
            "",                 # home: start
            "c",                # step 1: the command, ready to copy
            "s",                # step 1: skip
            "o",                # step 2: the original output
            "",                 # step 2: run
            "d",                # step 2: diff against the original
            "",                 # step 2: next
            "/second word",     # step 3: search → step 4 (its note mentions it)
            "?", "",            # step 4: help
            "l", "",            # step 4: list
            "p",                # back to step 3
            "g 4",              # and forward again
            "q",
        ]
        r = _replay(recorded, "--mode", "trudi", "--out", str(out),
                    stdin="\n".join(keys) + "\n", extra_env={"TRUDI_REPLAY_KEYS": "1"})
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
        st = _status(out)
        assert st == {1: "skipped", 2: "match"}
        for needle in ("EVIDENCE VERIFIED", "Ready to copy", "TRUDI tool hash_file",
                       "Original output", "secret-plan beta", "MATCH", "no difference in the output text",
                       "Step 3 of 4", "Step 4 of 4", "KEYS at a step", "4 step(s)", "Replay summary"):
            assert needle in r.stdout, needle
        assert (out / ".replay_position").read_text().strip() == "2"
        report = (out / "replay_report.md").read_text()
        assert "| 2 | 6 | Verify | strings.grep | match |" in report and "| 1 | 4 | Verify | hash.file | skipped |" in report

    def test_following_a_finding_walks_only_its_steps(self, tmp_path):
        p = tmp_path / "s.sh"
        p.write_text(R.build_script(_trace()))
        r = subprocess.run(["bash", str(p), "--dry-run", "--no-color", "--finding", "F-14"],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert "Step 2 of 5" in r.stdout and "Step 3 of 5" in r.stdout
        assert "Step 1 of 5" not in r.stdout and "Step 4 of 5" not in r.stdout
        r = subprocess.run(["bash", str(p), "--list", "--finding", "nope"], capture_output=True, text=True)
        assert r.returncode == 2 and "No finding" in r.stdout
        r = subprocess.run(["bash", str(p), "--list", "--search", "PLAN"], capture_output=True, text=True)
        assert "strings.grep" in r.stdout and "1 step(s) matching" in r.stdout

    def test_on_a_terminal_single_keys_drive_it(self, recorded):
        """The real interactive path: a pty, one keypress at a time, colour on."""
        import pty
        import select
        import time
        out = recorded["root"] / "out pty"
        env = {**recorded["env"], "TRUDI_HOME": REPO, "TRUDI_PY": sys.executable, "TERM": "xterm-256color",
               "COLUMNS": "120", "LINES": "50", "LC_ALL": "C.UTF-8"}
        env.pop("TRUDI_CACHE_DIR", None)
        env.pop("NO_COLOR", None)
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", str(recorded["script"]), "--mode", "trudi", "--out", str(out)], env)
        buf = b""

        def read_until(marker: bytes, timeout: float = 90.0) -> bool:
            nonlocal buf
            end = time.time() + timeout
            while time.time() < end:
                if marker in buf:
                    return True
                r, _, _ = select.select([fd], [], [], 0.2)
                if r:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
            return marker in buf

        try:
            assert read_until("start".encode()), buf[-800:]
            os.write(fd, b"\r")                              # home: start
            assert read_until("Step 1".encode()), buf[-800:]
            os.write(fd, b"n")                                # one key, no Enter: next
            assert read_until("Step 2".encode()), buf[-800:]
            mark = len(buf)
            os.write(fd, b"\r")                              # run step 2
            assert read_until(b"MATCH"), buf[-1500:]
            assert b"secret-plan" in buf[mark:]
            os.write(fd, b"\x1b[D")                          # left arrow: back to step 1
            buf = b""
            assert read_until("Step 1".encode()), buf[-800:]
            os.write(fd, b"q")
            assert read_until(b"Replay summary"), buf[-800:]
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            os.waitpid(pid, 0)
        assert b"\x1b[" in buf                               # colour on a terminal
        assert _status(out) == {2: "match"}

    def test_the_command_line_regenerates_a_script(self, recorded, tmp_path):
        target = tmp_path / "again.sh"
        r = _py(["-m", "tools.trudi_replay", str(recorded["case"]), "-o", str(target)],
                recorded["env"])
        assert r.returncode == 0, r.stderr
        assert "4 steps (4 can be re-run)" in r.stdout
        assert subprocess.run(["bash", "-n", str(target)]).returncode == 0


class TestBackgroundJobs:
    def test_a_detached_job_is_recorded_as_the_tool_that_started_it(self, log, tmp_path, monkeypatch):
        import time
        from core import jobs
        monkeypatch.setattr(jobs, "JOBS_DIR", str(tmp_path / "jobs"))
        current_mcp_tool.set("carve_foremost_carve")
        tok = current_mcp_call.set({"seq": "j1", "args": {"image": "/e/d.img"}})
        try:
            r = jobs.start_job(["printf", "carved one"], tool="carve", timeout=30,
                               output_dir=str(tmp_path / "analysis" / "carve"))
        finally:
            current_mcp_call.reset(tok)
        # the result is collected later, by a poll that is a different tool call
        current_mcp_tool.set("misc_job_status")
        tok = current_mcp_call.set({"seq": "p9", "args": {"job_id": r["job_id"]}})
        try:
            for _ in range(200):
                st = jobs.job_status(r["job_id"])
                if st.get("status") != "running":
                    break
                time.sleep(0.05)
        finally:
            current_mcp_call.reset(tok)
            current_mcp_tool.set("")
        e = [x for x in log._entries if x.get("type") == "tool_call"][-1]
        assert e["mcp_tool"] == "carve_foremost_carve" and e["mcp_call"] == "j1"
        assert e["mcp_args"] == {"image": "/e/d.img"}
        assert e["argv"] == ["printf", "carved one"]
        m = R.build_model({"case_id": "J", "entries": log._entries})
        assert [s["tool"] for s in m["steps"]] == ["carve_foremost_carve"] and m["steps"][0]["trudi"]


class TestPrerequisites:
    def _t(self):
        case = "/cases/demo"
        base = {"type": "tool_call", "success": True, "exit_code": 0, "dair_phase": "Collect"}
        return {"case_id": "PRE-1", "entries": [
            {"call_id": 1, "type": "system_error", "ts": "2026-01-01T10:00:00+00:00",
             "category": "trace_initialized", "detail": f"trace path {case}/analysis/PRE-1_trace.json"},
            {**base, "call_id": 2, "ts": "2026-01-01T10:00:01+00:00", "mcp_tool": "ewf_mount_full_image",
             "mcp_call": "m", "mcp_args": {"image_path": f"{case}/evidence/d.E01"},
             "cmd": "sudo ewfmount d.E01 /mnt/ewf_demo",
             "argv": ["sudo", "ewfmount", f"{case}/evidence/d.E01", "/mnt/ewf_demo"]},
            {**base, "call_id": 3, "ts": "2026-01-01T10:00:02+00:00", "mcp_tool": "ez_recmd_hive",
             "mcp_call": "a", "cmd": "dotnet RECmd.dll",
             "argv": ["dotnet", "RECmd.dll", "-f", "/mnt/demo/SAM", "--csv", f"{case}/analysis/registry/SAM"],
             "mcp_args": {"hive_path": "/mnt/demo/SAM", "output_dir": f"{case}/analysis/registry/SAM"},
             "parsed_outputs": [{"file": f"{case}/analysis/registry/SAM/2026/users.csv", "rows": 6}]},
            {**base, "call_id": 4, "ts": "2026-01-01T10:00:03+00:00", "mcp_tool": "ez_recmd_hive",
             "mcp_call": "b", "cmd": "dotnet RECmd.dll",
             "argv": ["dotnet", "RECmd.dll", "-f", "/mnt/demo/SYSTEM", "--csv", f"{case}/analysis/registry/SYSTEM"],
             "mcp_args": {"hive_path": "/mnt/demo/SYSTEM", "output_dir": f"{case}/analysis/registry/SYSTEM"}},
            {**base, "call_id": 5, "ts": "2026-01-01T10:00:04+00:00", "mcp_tool": "read_output",
             "mcp_call": "c", "cmd": "read.output users.csv",
             "mcp_args": {"path": f"{case}/analysis/registry/SAM/2026/users.csv", "query": "covert"}},
            {"call_id": 6, "type": "finding", "ts": "2026-01-01T10:00:05+00:00", "finding_id": "F-6",
             "confidence": "CONFIRMED", "description": "A covert account exists.", "linked_call_id": 5,
             "input_call_ids": [5]},
        ]}

    def test_a_read_needs_the_step_that_wrote_what_it_reads(self):
        m = R.build_model(self._t())
        assert [s["needs"] for s in m["steps"]] == [[], [], [], [2]]      # only the query; not the parsers
        assert m["mount_step"] == {"/mnt/ewf_demo": 1}

    def test_following_a_finding_brings_its_prerequisites(self, tmp_path):
        p = tmp_path / "s.sh"
        p.write_text(R.build_script(self._t()))
        r = subprocess.run(["bash", str(p), "--dry-run", "--no-color", "--finding", "F-6"],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert "Step 2 of 4" in r.stdout and "Step 4 of 4" in r.stdout      # the parser, then the query
        assert "Step 1 of 4" not in r.stdout and "Step 3 of 4" not in r.stdout
        assert "not run in this replay folder yet" in r.stdout
        assert "step 1 mounts it" in r.stdout                               # home screen hint

    def test_status_from_an_earlier_session_is_remembered(self, tmp_path):
        p = tmp_path / "s.sh"
        p.write_text(R.build_script(self._t()))
        out = tmp_path / "out"
        out.mkdir()
        (out / "replay_status.tsv").write_text("2\t3\tez.recmd_hive\tmatch\t2026-01-01T00:00:00Z\n"
                                               "9\t9\tx\tmatch\t-\n2\t999\tother\tfailed\t-\n")
        r = subprocess.run(["bash", str(p), "--dry-run", "--no-color", "--only", "4", "--out", str(out)],
                           capture_output=True, text=True)
        assert "run in this replay" in r.stdout and "not run in this replay folder yet" not in r.stdout
