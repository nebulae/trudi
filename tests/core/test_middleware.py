"""Tests for core/middleware.py — narration capture and DAIR gate enforcement."""
import asyncio
import datetime
import re
import pytest
from unittest.mock import patch, MagicMock, AsyncMock


def _build_context(tool_name: str, args: dict | None = None):
    """Construct a fake MiddlewareContext that mirrors what fastmcp passes."""
    msg = MagicMock()
    msg.name = tool_name
    msg.arguments = args or {}
    # The middleware does context.copy(message=...) and msg.model_copy(...);
    # make those produce a fresh MagicMock so chains don't blow up.
    msg.model_copy = MagicMock(return_value=msg)
    ctx = MagicMock()
    ctx.message = msg
    ctx.copy = MagicMock(return_value=ctx)
    return ctx


async def _run_middleware(mw, tool_name: str, args: dict | None = None,
                          call_next_return="OK"):
    ctx = _build_context(tool_name, args)
    call_next = AsyncMock(return_value=call_next_return)
    result = await mw.on_call_tool(ctx, call_next)
    return result, call_next


class TestDairGateMiddleware:
    """dair_required: tools outside the allowlist refused when no recent dair_call."""

    def test_allowlisted_tool_runs_without_dair(self, tmp_path):
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        l = ExecutionLog()
        l.configure("MW-001", str(tmp_path / "trace.json"))
        mw = NarrationMiddleware()
        with patch("core.execution_log.log", l):
            result, call_next = asyncio.run(
                _run_middleware(mw, "dair_assess")
            )
        # call_next was invoked → tool ran
        assert call_next.await_count == 1
        assert result == "OK"

    def test_cold_start_allows_non_allowlisted_tools(self, tmp_path):
        """Before any dair_call exists, non-allowlisted tools run freely so the
        agent can do the mandatory pre-plan reads."""
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        l = ExecutionLog()
        l.configure("MW-002", str(tmp_path / "trace.json"))
        mw = NarrationMiddleware()
        with patch("core.execution_log.log", l):
            result, call_next = asyncio.run(
                _run_middleware(mw, "vol_psscan")
            )
        assert call_next.await_count == 1

    def test_forensic_tool_in_report_phase_moves_to_collect(self, tmp_path):
        """Evidence work found in Report goes to Collect (above Report, so a
        pop resumes it) instead of a refusal plus a manual dair_assess."""
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        l = ExecutionLog()
        l.configure("MW-002b", str(tmp_path / "trace.json"))
        l.record_dair_call("Analyze", "", True, "Debrief", "", "push", "")
        mw = NarrationMiddleware()
        with patch("core.execution_log.log", l):
            _, call_next = asyncio.run(_run_middleware(mw, "vol_psscan"))
        assert call_next.await_count == 1 and l._current_phase == "Collect"
        assert l._phase_stack[-2]["phase"] == "Debrief"

    @pytest.mark.parametrize('correction', [False, True])
    def test_submission_in_debrief_moves_the_phase_only_for_a_new_finding(self, tmp_path, correction):
        # A correction (supersedes=) is Debrief work and stays there. A NEW
        # finding is evidence work: it is let through and the server records the
        # move to Collect, so the phase changes when the work starts.
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        log = ExecutionLog()
        log.configure('SUBMISSION-REPORT', str(tmp_path / 'trace.json'), save_session=False)
        parent = log.record_finding('Previous claim', 'SUSPECTED')
        log.record_dair_call('Analyze', '', True, 'Debrief', '', 'push', '')
        args = {'supersedes': parent} if correction else {}
        with patch('core.execution_log.log', log):
            _, next_call = asyncio.run(_run_middleware(NarrationMiddleware(), 'misc_submit_finding', args))
        assert next_call.await_count == 1
        moves = [e for e in log._entries if e.get('type') == 'phase_transition']
        if correction:
            assert log._current_phase == 'Debrief' and not moves
        else:
            assert log._current_phase == 'Collect' and log._phase_stack[-2]['phase'] == 'Debrief'
            assert moves[-1]['reason'] == 'debrief_follow_up'
            assert moves[-1]['trigger'] == 'misc_submit_finding'

    @pytest.mark.parametrize('tool', ['coverage_report', 'attribution_attribute_actors',
                                      'misc_record_disposition', 'reason_synthesize'])
    def test_debrief_own_tools_never_move_the_phase(self, tmp_path, tool):
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        log = ExecutionLog()
        log.configure('DEBRIEF-OWN', str(tmp_path / 'trace.json'), save_session=False)
        log.record_dair_call('Analyze', '', True, 'Debrief', '', 'push', '')
        with patch('core.execution_log.log', log):
            _, next_call = asyncio.run(_run_middleware(NarrationMiddleware(), tool))
        assert next_call.await_count == 1 and log._current_phase == 'Debrief'
        assert not [e for e in log._entries if e.get('type') == 'phase_transition']

    def test_long_collect_batch_never_blocks(self, tmp_path):
        """Regression: a long lead-following batch in a collection phase must
        not be blocked — findings/narration/tool churn do not close the gate."""
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        l = ExecutionLog()
        l.configure("MW-002c", str(tmp_path / "trace.json"))
        l.record_dair_call("Verify", "", True, "Collect", "", "push", "")
        for _ in range(30):
            l.record_tool_call("ez.mftecmd -f x", True, False, 0, 0)
            l.record_agent_message("filler")
        mw = NarrationMiddleware()
        with patch("core.execution_log.log", l):
            asyncio.run(_run_middleware(mw, "vol_psscan"))  # no exception

    def test_non_allowlisted_tool_runs_after_dair(self, tmp_path):
        from core.execution_log import ExecutionLog
        from core.middleware import NarrationMiddleware
        l = ExecutionLog()
        l.configure("MW-003", str(tmp_path / "trace.json"))
        l.record_dair_call("Verify", "", False, "", "", "stay", "")
        mw = NarrationMiddleware()
        with patch("core.execution_log.log", l):
            result, call_next = asyncio.run(
                _run_middleware(mw, "vol_psscan")
            )
        assert call_next.await_count == 1

    def test_pre_plan_tools_allowlisted(self):
        """The 4 pre-plan reads (per CLAUDE.md) must be on the allowlist so
        they can run before the first dair_assess at the start of a case."""
        from core.middleware import DAIR_GATE_ALLOWLIST
        assert "ez_recmd_hive" in DAIR_GATE_ALLOWLIST
        assert "strings_stat_file" in DAIR_GATE_ALLOWLIST

    def test_dair_assess_allowlisted(self):
        from core.middleware import DAIR_GATE_ALLOWLIST
        assert "dair_assess" in DAIR_GATE_ALLOWLIST
        assert "dair_assess" in DAIR_GATE_ALLOWLIST

    def test_start_execution_log_allowlisted(self):
        from core.middleware import DAIR_GATE_ALLOWLIST
        assert "misc_start_execution_log" in DAIR_GATE_ALLOWLIST

    def test_hash_verify_allowlisted(self):
        from core.middleware import DAIR_GATE_ALLOWLIST
        assert "hash_verify_evidence_hash" in DAIR_GATE_ALLOWLIST

    def test_reason_plan_allowlisted(self):
        from core.middleware import DAIR_GATE_ALLOWLIST
        assert "reason_plan" in DAIR_GATE_ALLOWLIST


class TestUtcTimestamps:
    """Execution log timestamps are always UTC (ISO 8601 with +00:00 suffix)."""

    def test_utcnow_helper_returns_utc(self):
        from core.execution_log import _utcnow
        ts = _utcnow()
        # ISO 8601 ending with +00:00 (timezone-aware UTC).
        assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$", ts)

    def test_tool_call_entry_has_utc_timestamp(self, tmp_path):
        from core.execution_log import ExecutionLog
        l = ExecutionLog()
        l.configure("UTC-001", str(tmp_path / "trace.json"))
        l.record_dair_call("Verify", "", False, "", "", "stay", "")
        l.record_tool_call("vol.psscan", True, False, 0, 0)
        ts = l._entries[-1]["ts"]
        assert ts.endswith("+00:00")
        # Round-trip parses as a UTC datetime
        parsed = datetime.datetime.fromisoformat(ts)
        assert parsed.utcoffset() == datetime.timedelta(0)

    def test_no_naive_datetime_usage_in_core(self):
        """Lint-style: core/ modules must not call datetime.now() without tz."""
        import pathlib
        offenders = []
        core_dir = pathlib.Path(__file__).parent.parent.parent / "core"
        for py in core_dir.glob("*.py"):
            text = py.read_text()
            # Allow datetime.now(timezone...) but flag bare datetime.now() or
            # datetime.datetime.now() with no argument.
            if re.search(r"datetime\.now\(\s*\)", text):
                offenders.append(str(py))
            if re.search(r"datetime\.datetime\.now\(\s*\)", text):
                offenders.append(str(py))
        assert offenders == [], f"naive datetime.now() in: {offenders}"


class TestForensicBinaryPatterns:
    """Constants used by record_finding's mcp_routing gate."""

    def test_constants_exported(self):
        from core.middleware import FORENSIC_BINARY_PATTERNS, MCP_WRAPPER_HINTS
        assert isinstance(FORENSIC_BINARY_PATTERNS, tuple)
        assert len(FORENSIC_BINARY_PATTERNS) > 5
        assert isinstance(MCP_WRAPPER_HINTS, dict)
        for key, hint in MCP_WRAPPER_HINTS.items():
            assert isinstance(hint, str) and hint, key

    def test_every_hint_names_a_real_tool(self):
        """The deny message is the model's self-correction lifeline: a hint
        naming a nonexistent tool (observed live: 'net.net_tcpdump_read',
        doubled prefix) sends a small model hunting for a tool that isn't
        there and back into the denied bash call — an infinite deny loop.
        Every dotted token in every hint must resolve to a mounted tool."""
        import asyncio
        import re
        import server
        from core.middleware import MCP_WRAPPER_HINTS

        async def names():
            return {t.name for t in await server.mcp.list_tools()}
        mounted = asyncio.run(names())
        token_re = re.compile(r"\b([a-z]+)\.([A-Za-z0-9_*]+)")
        for key, hint in MCP_WRAPPER_HINTS.items():
            for ns, rest in token_re.findall(hint):
                if (ns, rest) == ("e", "g"):   # prose "e.g." in the vol hint
                    continue
                if rest.endswith("*"):
                    assert any(n.startswith(f"{ns}_{rest[:-1]}") for n in mounted), \
                        f"{key}: wildcard {ns}.{rest} matches no mounted tool"
                else:
                    assert f"{ns}_{rest}" in mounted, \
                        f"{key}: hint names nonexistent tool {ns}.{rest}"

    def test_identify_forensic_binary_vol(self):
        from core.middleware import _identify_forensic_binary
        assert _identify_forensic_binary(
            "/usr/local/bin/vol -f mem.img windows.psscan"
        ) == "vol"

    def test_identify_forensic_binary_eztool(self):
        from core.middleware import _identify_forensic_binary
        out = _identify_forensic_binary(
            "dotnet /opt/zimmermantools/EvtxECmd/EvtxECmd.dll -f sec.evtx"
        )
        assert out == "EvtxECmd"

    def test_identify_forensic_binary_tcpdump(self):
        from core.middleware import _identify_forensic_binary
        assert _identify_forensic_binary("tcpdump -nn -r capture.pcap") == "tcpdump"

    def test_identify_forensic_binary_returns_none_for_safe_cmd(self):
        from core.middleware import _identify_forensic_binary
        assert _identify_forensic_binary("ls /cases/example-case/analysis") is None
        assert _identify_forensic_binary("jq '.entries[0]' trace.json") is None

    def test_identify_forensic_binary_word_boundary(self):
        # Regression: word boundaries prevent matching inside unrelated tokens.
        from core.middleware import _identify_forensic_binary
        assert _identify_forensic_binary("evolve --options") is None
        assert _identify_forensic_binary("./icatcher --help") is None
        assert _identify_forensic_binary("./tsk_recover -h") == "tsk_recover"
