"""DAIR Director — Dynamic Approach to Incident Response stage tracking.

Runs as a parallel track alongside reason.*. Called after every tool batch to
assess which stage the investigation is at, whether to transition, and what to
focus on next.

    DAIR:   Prepare → Detect → Verify & Triage → [ Scope → Contain → Eradicate → Recover ]* → Debrief
    TRUDI:                     Verify          → [ Scope → Collect → Analyze   → Recommend ]* → Debrief

TRUDI is read-only on evidence, so inside the loop its stages are named for
what it actually does (see core/dair_phases.py for the mapping):
  Verify     — Verify & Triage gate: is the detection a real incident, how much
               does it matter. Left by a recorded verdict (dair_verify).
  Scope      — first activity of every loop pass: IOC inventory, the sweep of
               each indicator across all the evidence, what is in scope.
  Collect    — collect and preserve evidence, most volatile first (the evidence
               half of DAIR's Contain).
  Analyze    — investigate what was collected; root cause (the investigation
               half of DAIR's Eradicate).
  Recommend  — typed contain / eradicate / recover recommendations, never
               performed (DAIR's Recover, as advice).
  Debrief    — closure and learning: report, exit decision, improvement plan.

The loop repeats while a pass surfaces new indicators (tools/_gates/_loop.py).
Detection is the assumed trigger. Candidate pivots are advisory metadata and
never mutate phase control flow by themselves.
"""
import os
import re
import json
from fastmcp import FastMCP
from core.paths import DAIR_TIMEOUT
from core.dair_phases import (canonical as _canon, PHASES, VERIFY, SCOPE, COLLECT,
                              ANALYZE, RECOMMEND, DEBRIEF, LABELS)
from tools.reasoning import _parse_directives, _cap_lines, _compat_chat
from tools._llm_parse import (parse_result_block, result_instruction, RESULT_JSON,
                              LEGACY_BLOCK, NONE as PARSE_NONE)
from tools.tool_capabilities import (
    MANIFEST_VERSION,
    annotate_directives_with_manifest,
    format_tool_manifest_for_prompt,
)

mcp = FastMCP("dair")

# ── Backend configuration ─────────────────────────────────────────────────────

DAIR_BACKEND      = os.environ.get("DAIR_BACKEND") or ""
DAIR_URL          = (os.environ.get("DAIR_URL")
                     or os.environ.get("FOUNDATION_SEC_URL") or "")
DAIR_API_KEY      = (os.environ.get("DAIR_API_KEY")
                     or os.environ.get("HF_TOKEN") or "")
DAIR_MODEL        = os.environ.get("DAIR_MODEL") or ""
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY") or ""

_DEFAULT_CLAUDE_MODEL = "claude-haiku-4-5-20251001"
_DEFAULT_COMPAT_MODEL = "fdtn-ai/Foundation-Sec-8B-Reasoning"

# Output budget for dair_assess. DAIR responses include challenges + directives
# + recommended_actions for the Debrief transition, so this needs headroom.
MAX_TOKENS_DAIR = int(os.environ.get("TRUDI_DAIR_MAX_TOKENS") or "4096")


def _active_backend() -> str:
    if DAIR_BACKEND:
        return DAIR_BACKEND
    if ANTHROPIC_API_KEY:
        return "claude"
    if DAIR_URL:
        return "openai-compat"
    return "claude"


# ── Candidate pivot detection (typed) ────────────────────────────────────────
# DAIR records hosts/principals worth a follow-up look, but it does not mutate
# phase transitions. Candidate pivots are audit metadata only: the model/agent
# may choose to investigate them, but code never rewrites stack_action/next_phase
# from them.
#
# The agent DECLARES what its batch observed — dair_assess(observed_hosts=[…],
# observed_principals=[{name, cue, call_ids}]) — and DAIR diffs those typed
# values against what the trace already knows. No regex runs over the
# tool_results_summary prose: a capitalised word in a sentence can no longer
# become a "principal", and a hostname naming convention needs no env var.

# Validators over a structured token space (an IPv4, a UNC host, a hostname).
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_UNC_HOST_RE = re.compile(r"^\\\\([A-Za-z0-9][\w.-]*)")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")

PRINCIPAL_CUES = ("created", "interactive_logon", "network_logon", "correspondent", "other")
FORCED_CUES = frozenset({"created", "interactive_logon"})

# Built-in accounts are never a genuine new principal.
from tools._gates._entities import BUILTIN_PRINCIPALS as _BUILTIN_PRINCIPALS  # one list


def _norm_host(v: str) -> str:
    """Canonical host key: UNC → host part; upper-case; '_' → '-'."""
    v = str(v or "").strip()
    m = _UNC_HOST_RE.match(v)
    if m:
        v = m.group(1)
    return v.upper().replace("_", "-")


def _is_external_ip(host: str) -> bool:
    """A public (globally-routable, non-private) IP — an external party, never the
    local subject host. Such a host is a genuine pivot even when surfaced during
    Verify: the Verify pivot-exclusion covers the subject host / local network,
    not an external actor connecting to it (an RDP source, C2, exfil endpoint)."""
    try:
        import ipaddress
        ip = ipaddress.ip_address(str(host or "").strip())
        return not (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except Exception:
        return False


def _validate_hosts(observed_hosts) -> tuple[list[str], list[str]]:
    """(valid canonical hosts, rejected raw values)."""
    ok, bad = [], []
    for raw in observed_hosts or []:
        v = str(raw or "").strip()
        if not v:
            continue
        h = _norm_host(v)
        if _IPV4_RE.match(h) or _HOSTNAME_RE.match(h):
            if h not in ok:
                ok.append(h)
        else:
            bad.append(v)
    return ok, bad


def _validate_principals(observed_principals) -> tuple[list[dict], list[str]]:
    """(valid items {name, cue, call_ids, norm}, error messages)."""
    from tools._gates._entities import norm_entity
    ok, errs = [], []
    for it in observed_principals or []:
        if not isinstance(it, dict):
            errs.append(f"observed_principals item must be an object: {it!r}")
            continue
        name = str(it.get("name") or "").strip()
        cue = str(it.get("cue") or "other").strip().lower()
        if not name:
            errs.append("observed_principals item is missing name")
            continue
        if cue not in PRINCIPAL_CUES:
            errs.append(f"observed_principals cue={cue!r} for {name!r} is not valid — one of: "
                        f"{', '.join(PRINCIPAL_CUES)}")
            continue
        cids = []
        for c in (it.get("call_ids") or []):
            try:
                if int(c):
                    cids.append(int(c))
            except (TypeError, ValueError):
                pass
        ok.append({"name": name, "cue": cue, "call_ids": sorted(set(cids)), "norm": norm_entity(name)})
    return ok, errs


def _known_hosts() -> set[str]:
    """Hosts already surfaced: every prior dair_call's typed observed_hosts and
    candidate host values."""
    known: set[str] = set()
    try:
        from core.execution_log import log as _elog
        for e in _elog._entries:
            if e.get("type") != "dair_call":
                continue
            for h in e.get("observed_hosts") or []:
                known.add(_norm_host(h))
            for pv in e.get("candidate_pivots") or []:
                if isinstance(pv, dict) and pv.get("kind") == "host" and pv.get("value"):
                    known.add(_norm_host(pv["value"]))
    except Exception as _read_err:
        import sys as _sys
        print(f"[TRUDI WARN] dair host-context read failed: {_read_err!r}", file=_sys.stderr)
    return known


def _known_principals() -> set[str]:
    """Principals already known (normalized): prior typed observed_principals
    and candidate values, every finding's principal/entities, the identity
    registry (server-stamped observed_identities)."""
    from tools._gates._entities import norm_entity
    known: set[str] = set()
    try:
        from core.execution_log import log as _elog
        for e in _elog._entries:
            t = e.get("type")
            if t == "dair_call":
                for it in e.get("observed_principals") or []:
                    if isinstance(it, dict) and it.get("name"):
                        known.add(norm_entity(it["name"]))
                for pv in e.get("candidate_pivots") or []:
                    if isinstance(pv, dict) and pv.get("kind") == "principal" and pv.get("value"):
                        known.add(norm_entity(pv["value"]))
            elif t == "finding":
                c = e.get("claim") or {}
                known |= set(c.get("entities_norm") or [])
                if c.get("principal_norm"):
                    known.add(c["principal_norm"])
        if getattr(_elog, "_path", None):
            known |= {norm_entity(k) for k in _elog.index().identities.keys()}
    except Exception as _read_err:
        import sys as _sys
        print(f"[TRUDI WARN] dair principal-context read failed: {_read_err!r}", file=_sys.stderr)
    return {k for k in known if k}


# ── Output defaults ───────────────────────────────────────────────────────────

_EMPTY_ASSESSMENT: dict = {
    "current_phase": VERIFY,
    "phase_rationale": "",
    "transition_recommended": False,
    "next_phase": "",
    "transition_rationale": "",
    "stack_action": "stay",
    "investigation_focus": "",
    "verification_satisfied": False,
    "verification_challenges": [],
    "recommended_actions": [],
}


# ── Parsing ───────────────────────────────────────────────────────────────────

def _parse_challenges(raw: str) -> list:
    """Extract VERIFICATION_CHALLENGES JSON array from model output."""
    if not raw:
        return []
    match = re.search(
        r"VERIFICATION_CHALLENGES:\s*(\[.*?\])\s*(?:DAIR_ASSESSMENT:|$)",
        raw,
        re.DOTALL | re.IGNORECASE,
    )
    if not match:
        return []
    text = re.sub(r"\s*//[^\n]*", "", match.group(1))
    try:
        result = json.loads(text)
        return result if isinstance(result, list) else []
    except (json.JSONDecodeError, ValueError):
        return []


def _parse_dair_assessment(raw: str) -> dict:
    """Extract DAIR_ASSESSMENT JSON block from model output.

    Returns _EMPTY_ASSESSMENT on any parse failure so callers always have the
    expected keys. Missing keys in a successful parse are filled from the template.
    """
    if not raw:
        return _EMPTY_ASSESSMENT.copy()
    match = re.search(
        r"\*{0,2}DAIR_ASSESSMENT\*{0,2}\s*:?\*{0,2}\s*(?:```json\s*)?(\{.*\})\s*(?:```)?",
        raw,
        re.DOTALL | re.IGNORECASE,
    )
    if not match:
        return _EMPTY_ASSESSMENT.copy()
    text = re.sub(r"\s*//[^\n]*", "", match.group(1))
    try:
        parsed = json.loads(text)
        if not isinstance(parsed, dict) or not all(k in parsed for k in (
                'current_phase', 'stack_action', 'transition_recommended')):
            return _EMPTY_ASSESSMENT.copy()
        return {**_EMPTY_ASSESSMENT, **parsed}
    except (json.JSONDecodeError, ValueError):
        return _EMPTY_ASSESSMENT.copy()


# Candidate-detection allow-list. Hosts/principals surfaced from the loop's
# phases are eligible for candidate_pivots; Verify is excluded because Verify is
# *about* the host/principal already under investigation.
_PIVOT_ELIGIBLE_PHASES = frozenset({SCOPE, COLLECT, ANALYZE, RECOMMEND})


def _strip_blocks(text: str) -> str:
    """Remove VERIFICATION_CHALLENGES and DAIR_ASSESSMENT blocks from text."""
    text = re.sub(
        r"\*{0,2}VERIFICATION_CHALLENGES\*{0,2}\s*:?\*{0,2}.*",
        "", text, flags=re.DOTALL | re.IGNORECASE,
    )
    text = re.sub(
        r"\*{0,2}DAIR_ASSESSMENT\*{0,2}\s*:?\*{0,2}.*",
        "", text, flags=re.DOTALL | re.IGNORECASE,
    )
    return text.rstrip()


# ── Backend implementations ───────────────────────────────────────────────────

def _ask_claude(system: str, user: str, max_tokens: int = 2048) -> dict:
    import anthropic
    _empty = {"success": False, "raw": "", "input_tokens": 0, "output_tokens": 0}

    if not ANTHROPIC_API_KEY:
        return {**_empty, "error": "ANTHROPIC_API_KEY not set — add it to .env"}

    model = DAIR_MODEL or _DEFAULT_CLAUDE_MODEL
    try:
        from core.execution_log import log as _elog
        _elog.record_call_initiated("dair_assess", "claude", {"model": model})
    except Exception as _e:
        import sys; print(f"[TRUDI WARN] record_call_initiated failed: {_e}", file=sys.stderr)
    try:
        client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY, timeout=DAIR_TIMEOUT)
        resp = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=[{
                "type": "text",
                "text": system,
                "cache_control": {"type": "ephemeral"},
            }],
            messages=[{"role": "user", "content": user}],
        )
        raw = resp.content[0].text
        return {
            "success": True,
            "raw": raw,
            "truncated": getattr(resp, "stop_reason", None) == "max_tokens",
            "input_tokens": getattr(resp.usage, "input_tokens", 0),
            "output_tokens": getattr(resp.usage, "output_tokens", 0),
        }
    except Exception as e:
        try:
            from core.execution_log import log as _elog
            _elog.record_call_abandoned("dair_assess", str(e))
        except Exception as _log_err:
            # Best-effort — we're already in the failure path; surface to
            # stderr so the operator sees the double-fault. Not routed
            # through record_system_error because that path can fail for
            # the same reason and we'd risk infinite recursion.
            import sys as _sys
            print(f"[TRUDI WARN] dair record_call_abandoned failed during "
                  f"backend error: {_log_err!r}", file=_sys.stderr)
        return {**_empty, "error": str(e)}


def _ask_openai_compat(system: str, user: str, max_tokens: int = 2048) -> dict:
    """OpenAI-compatible backend via the shared thinking-aware client in
    tools.reasoning (`_compat_chat`): honours the caller's max_tokens (this
    path used to hard-code 2048 while MAX_TOKENS_DAIR is 4096), widens the
    budget for a thinking model's chain-of-thought, retries once on a
    budget-exhausted empty answer, and records every failure cause as a
    `call_abandoned` trace entry."""
    _empty = {"success": False, "raw": "", "input_tokens": 0, "output_tokens": 0}

    if not DAIR_URL:
        return {**_empty, "error": "DAIR_URL not set for openai-compat backend"}

    chat = _compat_chat(DAIR_URL, DAIR_API_KEY, DAIR_MODEL, system, user,
                        max_tokens, DAIR_TIMEOUT, "dair_assess")
    if not chat["ok"]:
        return {**_empty, "error": chat["error"],
                "input_tokens": chat["prompt_tokens"],
                "output_tokens": chat["completion_tokens"],
                "backend_meta": chat["meta"]}
    return {
        "success": True,
        "raw": chat["text"],
        "truncated": bool(chat["meta"].get("truncated")),
        "input_tokens": chat["prompt_tokens"],
        "output_tokens": chat["completion_tokens"],
        "backend_meta": chat["meta"],
    }


def _ask(system: str, user: str, max_tokens: int = 2048) -> dict:
    backend = _active_backend()
    if backend == "claude":
        return _ask_claude(system, user, max_tokens)
    return _ask_openai_compat(system, user, max_tokens)


def _log_dair(assessment: dict, input_tokens: int, output_tokens: int,
              inputs: dict | None = None,
              input_call_ids: list[int] | None = None,
              candidate_pivots: list[dict] | None = None,
              error: str = "",
              backend_meta: dict | None = None,
              parse_path: str = "",
              server_override: dict | None = None,
              observed_principals: list[dict] | None = None,
              observed_hosts: list[str] | None = None,
              case_question: str = "",
              raw_answer: str = "",
              extra: dict | None = None) -> int:
    try:
        from core.execution_log import log
        if error:
            return log.record_reason_call("dair_assess", False, error, {},
                                          input_tokens=input_tokens, output_tokens=output_tokens,
                                          inputs=inputs, input_call_ids=input_call_ids,
                                          error=error, backend_meta=backend_meta,
                                          extra={"schema_error": parse_path == PARSE_NONE,
                                                 **({"raw_answer": raw_answer} if raw_answer else {})})
        return log.record_dair_call(
            current_phase=assessment.get("current_phase", ""),
            phase_rationale=assessment.get("phase_rationale", ""),
            transition_recommended=assessment.get("transition_recommended", False),
            next_phase=assessment.get("next_phase", ""),
            transition_rationale=assessment.get("transition_rationale", ""),
            stack_action=assessment.get("stack_action", "stay"),
            investigation_focus=assessment.get("investigation_focus", ""),
            verification_satisfied=assessment.get("verification_satisfied", False),
            verification_challenges=assessment.get("verification_challenges", []),
            recommended_actions=assessment.get("recommended_actions", []),
            directives=assessment.get("directives", {}),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            inputs=inputs,
            input_call_ids=input_call_ids,
            pending_pivots=assessment.get("pending_pivots") or None,
            candidate_pivots=candidate_pivots,
            error=error or "",
            backend_meta=backend_meta,
            parse_path=parse_path,
            server_override=server_override,
            observed_principals=observed_principals,
            observed_hosts=observed_hosts,
            case_question=case_question,
            extra=extra,
        )
    except Exception as e:
        import sys
        print(f"[TRUDI WARN] _log_dair failed: {e}", file=sys.stderr)
        return 0


# ── System prompt ─────────────────────────────────────────────────────────────

_DAIR_SYS = """\
You are the DAIR Director for a read-only digital forensic investigation. \
Your role is to plan each investigation batch and track the investigation's \
progress through the DAIR waypoints.

THE MODEL — the Dynamic Approach to Incident Response (DAIR), as a READ-ONLY \
forensic examination runs it:
  DAIR:  Prepare → Detect → Verify & Triage → [ Scope → Contain → Eradicate → Recover ]* → Debrief
  HERE:                    Verify          → [ Scope → Collect → Analyze   → Recommend ]* → Debrief
The investigation starts with a detection (an event of interest) in hand. The \
bracketed RESPONSE ACTIONS LOOP is iterative: it repeats until a pass surfaces \
no new evidence of compromise. Stages are not rigid steps — the order inside \
the loop follows the state of the incident — but Scope is the first activity of \
every pass.
PHASE NAMES: use exactly Verify, Scope, Collect, Analyze, Recommend, Debrief in \
current_phase and next_phase. Nothing is ever contained, eradicated or \
recovered by this tool, so the loop's stages carry the names of what IS done: \
Collect is the evidence half of DAIR's Contain, Analyze is the investigation \
half of DAIR's Eradicate, and Recommend is DAIR's Recover delivered as advice.

READ-ONLY (evidence integrity): this tool never changes a system or the \
evidence. Everything DAIR would have a responder DO to a system (isolate, \
disable, kill, delete, rotate, restore) is recorded only as a typed \
recommendation (misc.record_recommendation) in the Recommend stage. Never \
direct a tool call that would act on a system or modify evidence.

YOUR ROLE AS INVESTIGATION PLANNER:
You do not merely assess what was found — you prescribe exactly what to investigate \
next. The investigator executes ONLY what you list in directives.priority_tools. \
Nothing outside that list will be run.
- Non-Debrief phases: priority_tools MUST always be non-empty. If you have nothing \
  new to prescribe for the current phase, transition to the next phase instead of \
  emitting stay with an empty list. An empty priority_tools with stack_action "stay" \
  is invalid and stalls the investigation.
- investigation_focus: one sentence stating the question this batch answers.
- Debrief phase only: priority_tools is empty; populate recommended_actions instead.
- priority_tools is the complete work order — not a priority ranking. List every \
  tool needed to answer investigation_focus. The investigator runs them all.
- List the WHOLE work order for the phase in ONE response. The server refuses to \
  leave a phase while any tool prescribed in it is unrun and re-issues all of them, \
  so a tool held back for a later round costs a full round trip. Never drip-feed \
  one tool per round.

EVIDENCE FIT: the user message states EVIDENCE AVAILABLE (the evidence kinds the \
case holds). Never prescribe a tool — and never issue a verification challenge — \
that needs a kind the case lacks: memory → vol.*, correlate.process_to_file, \
correlate.network_to_process, yara.scan_memory_image; pcap → net.*; disk_image → \
tsk.*, ewf.*, img.*; disk_image or triage → ez.*, af.*, EVTX / registry / Prefetch / \
Amcache / $MFT / USN / SRUM / setupapi parsers; live → live.*. Never state that such \
artifacts were collected, parsed or confirmed when the case cannot hold them, and \
never mark a claim confirmed by a tool that has not run. The server drops any \
prescription or challenge that needs a missing kind.

CURIOSITY BUDGET (directives.curiosity_budget):
priority_tools is a convergent work order; on its own it drives single-actor \
lock-in and shallow coverage. The curiosity_budget is its counterweight — the \
number of read-only probes the investigator may run of their OWN choosing this \
batch, on top of priority_tools, to chase a hunch about a LESS-OBVIOUS artifact. \
Set it per batch:
  - Verify / Analyze: 2-3 (these phases surface the leads worth chasing).
  - Scope / Collect: 1-2.
  - Recommend / Debrief: 0 (the investigation is converging; no new exploration).
Raise it (to 3) when the batch surfaced a NEW principal/identity, a coverage gap, \
or an artifact that contradicts the working hypothesis — those are exactly the \
moments to widen the look. A probe is read-only and cannot itself record a \
finding, so granting budget never risks evidence integrity.
ABSENCE-HYPOTHESIZE AT THE END OF A PASS: before you set transition_recommended=true \
to leave Analyze, OR when the Verify max-pass cap is about to force a \
transition, FIRST put reason.hypothesize (mode="absence") at the front of \
priority_tools — observation = the still-unresolved part of the case question, \
evidence = the artifact categories already examined. It returns the untouched \
high-value categories (second-principal logon source, a different SID's profile, \
an alternate exfil channel, setupapi.dev.log) as probe candidates. This forces \
one divergent look before the loop decides whether another pass is needed.

IMPORTANT CONSTRAINTS:
- The investigation begins with a detection already in hand. Start at Verify \
unless the stack says otherwise.
- You are a state machine, not a checklist. Inside the loop any phase can \
transition to any other when evidence demands it.
- The SERVER owns the phase and the loop: the user message carries DAIR STATE \
(waypoint, verdict, loop pass, unscoped items, open scoping leads, response-plan \
and root-cause status). Plan from it; do not contradict it.
- LINEAGE IS MANDATORY: every dair_assess, reason.*, record_finding, and \
record_self_correction call MUST pass input_call_ids=[<cid>, ...] listing the \
_trudi_call_id values of the entries that informed this step. The lineage_required \
gate refuses calls with empty input_call_ids after the first 5 trace entries \
(genesis grace). This makes the trace a self-describing causal DAG so the chain \
view and audit consumers can traverse real foreign keys, not heuristic guesses.

CASE-QUESTION ANCHORING: Every investigation has a case question, declared typed \
(reason.plan(case_question=...) / dair_assess(case_question=...)). The initial \
Verify MUST run reason.hypothesize on the case question BEFORE reason.plan — the \
returned hypotheses become the testable propositions tracked across the \
investigation. The transition to Debrief is gated by reason.pre_report_check, \
which refuses ready_to_report unless a CONFIRMED or LIKELY finding declares \
answers_case_question=True.

STAGES:
  Verify   — the VERIFY & TRIAGE waypoint, a GATE before the response effort. \
VERIFY: is the detection a real incident? Challenge the load-bearing claims \
(file existence, registry key presence, process records, network connections); \
every claim must be traceable to a specific tool output field and value. Enrich \
the observed indicators (enrich.*). Pivot ONLY as far as the verification \
decision needs — hunting the full indicator set across the evidence is Scope's \
job, not Verify's. \
KEEP THE GATE LIGHT: a Verify work order is a handful of TARGETED lookups that \
decide continue / stop / defer — a file or one directory (strings.stat_file, \
tsk.istat, tsk.fls on ONE named directory, non-recursive), one registry hive \
(ez.recmd_hive), named event ids in a time window (misc.evtx_filter), a \
read.output query over something already parsed, a memory process or connection \
listing (vol.pslist, vol.netscan), an enrichment. NEVER prescribe a \
whole-artifact extractor in Verify: a full $MFT parse (ez.mftecmd), a whole \
event log (ez.evtxecmd), all of Prefetch (ez.pecmd), a recursive whole-volume \
tsk.fls, deleted-record recovery (misc.sqlite_recover), a mail or chat store \
export, plaso, carving, a device-install inventory. Those are Collect's \
collection and they run AFTER the verdict. Verify does not have to prove the \
reported events as stated: it decides whether the evidence shows enough of a \
real incident to justify the response effort. If the evidence shows a real \
incident, the verdict is continue even while the reported details are unproven. \
TRIAGE: classify the risk (low / medium / high / critical) \
from what is known now. The gate has three outcomes — continue (real: enter the \
loop), stop (not real: close with the documented reason), defer (the available \
information cannot decide: say what is missing). The investigator records the \
outcome with dair.verify(verdict=..., risk=..., premise=..., rationale=..., \
evidence_call_ids=[...]) and the SERVER moves the phase (continue → Scope, \
pass 1; stop → Debrief). When the load-bearing claims are verified or refuted, \
set verification_satisfied=true and put dair.verify at the front of \
priority_tools. Do not push out of Verify yourself: a push without a recorded \
verdict is refused.
  Scope    — FIRST activity of every pass: understand BREADTH — WHERE the \
incident reaches, not what happened in detail. A Scope work order is INVENTORY, \
SEARCHES and LISTINGS, and it is short. (i) IOC INVENTORY — every indicator \
known so far recorded with misc.record_ioc (file, network, process/service, \
registry/configuration, account, behavioural); misc.list_iocs or \
dair.scope_status shows it. (ii) SWEEP — search for every recorded indicator \
across ALL the evidence the case holds: every image, capture and memory image, \
every host, every user profile / SID (yara.scan_directory / scan_memory_image, \
strings.grep, net.ngrep_search, net.tcpdump_extract_dns, read.output queries \
over tables already parsed, a tsk.fls listing of a named directory, \
enrich.vt_lookup_hash / enrich.abuseipdb_check). KNOWNS-DRIVEN HUNTING: when \
case_context includes a reference set (suspect list, asset inventory, allowlist, \
baseline, hash list), the FIRST Scope batch includes misc.knowns_pattern_generate \
followed by a knowns-IOC sweep against the returned pattern — before generic \
enumeration. (iii) PROGRESSIVE SCOPING — critical assets first, then lateral \
expansion (systems and accounts connected to known-compromised ones), then the \
wider sweep. (iv) TIMELINE — note the earliest evidence of compromise the sweep \
turned up; each pass may push it earlier. (v) VISIBILITY GAPS — what the \
evidence cannot show is recorded as a typed disposition, never assumed clean. \
THE OUTPUT OF SCOPE IS A LIST: which hosts, accounts, profiles, stores and \
artifact families are in scope. That list is Collect's work order. \
DO NOT INVESTIGATE IN SCOPE. Parsing an artifact family (ez.*, misc.* parsers, \
mail / chat exports, vol.* beyond a targeted lookup) is Collect. Working out \
what an indicator means, who was behind it and how it got there is Analyze. \
If you are about to prescribe an extractor, or more than about ten tools, or to \
reason about a finding, the Scope work is done: push Collect. Breadth has TWO \
senses — OTHER hosts (did this propagate?) and other places on the SAME host (a \
second profile, another SID's $Recycle.Bin, a second comms store) — and in both \
Scope only LOCATES. Candidate pivots (hosts AND forced principals) and flagged \
IOCs are scoping leads: Scope establishes where each one appears; Analyze \
drives each to a finding or a typed disposition. Leave Scope for Collect as \
soon as the sweep has named what to collect (always in pass 1); in a later pass \
whose sweep surfaced nothing new and left no lead open, go straight to Recommend.
  Collect  — collect and preserve the evidence, most volatile first (memory, \
then event logs, then registry / filesystem artifacts, then captures). Run \
ez.*, vol.*, tsk.*, strings.* tools. (This is the evidence half of DAIR's \
Contain; stopping the attacker is not done by this tool — it is a \
recommendation, recorded in Recommend.) \
EXHAUSTION RULE: for each artifact category named in the plan (registry hives, \
event log channels, HTTP session cookies, memory regions, browser profiles), collect \
ALL instances of that category — not just the first one that yields results. Advance \
to Analyze only when every named category has been fully collected, not merely sampled. \
For network evidence: before advancing from Collect, run net.ngrep_search(pattern="Cookie:") \
and net.ngrep_search(pattern="(login|email|username|user=|gausr=|Y=|T=)") on each \
suspect device's traffic, plus net.tcpdump_extract_http and net.tcpxtract_streams. \
Cross-reference every found identity (email, username, screen name, cookie value) \
against any suspect list provided in case_context before advancing.
  Analyze  — investigate what was collected (the investigation half of DAIR's \
Eradicate) \
until these are answered — What did the attacker do? HOW DID THEY GET IN (the \
root cause: the initial access vector — a finding typed category/act \
"initial_access", or a typed root_cause disposition when it does not apply or \
cannot be shown)? Where else might they be? What would have to be removed so \
they cannot return? Process trees, network connections, persistence mechanisms, \
TTPs; each suspicious artifact examined, reason.hypothesize per suspicious \
artifact. Removing anything is not done by this tool — it is a recommendation, \
recorded in Recommend. \
FOLLOW EVERY INDICATOR TO DEPTH HERE: a covert account (its $Recycle.Bin, \
Desktop, LNKs, autoruns), a flagged injector-payload scheduled task (read the \
payload, tie it to its device and author), an unexpected inbound logon source \
(who operated it). A new indicator is FOLLOWED, not ticked and passed, and every \
scoping lead (candidate pivot, flagged IOC) is driven to a finding or a typed \
disposition before you leave this phase. \
PIVOT CANDIDATES: a host or principal other than the one under investigation — \
remote logon (4624 type 3/10), SMB session, mapped drive, inbound RDP, \
\\\\HOST\\share path, named pipe to a remote endpoint, newly-created account, or \
first-seen identity — is surfaced structurally: the investigator declares it typed \
(observed_hosts / observed_principals) and dair_assess returns it in candidate_pivots. \
You do not infer pivots from summary prose. \
ALSO run anti-forensics detectors here when the relevant input artifacts exist: \
af.timestomp_drift (after ez.mftecmd CSV), af.event_log_clear (after \
ez.evtxecmd), af.sysmon_evasion (after ez.recmd_hive SYSTEM), af.usn_gaps \
(after misc.usnparser_parse), af.prefetch_deletion (after ez.pecmd + \
ez.appcompatcacheparser/amcacheparser). \
ITERATION TRIGGERS: a new indicator of compromise, an indicator found to reach \
further than thought (another host, account or profile), or an analysis \
revelation (an earlier compromise date, a second mechanism) means ANOTHER PASS: \
set next_phase "Scope" with stack_action "push". DAIR STATE lists the UNSCOPED \
ITEMS the server has already seen; while any exist the server sends the loop \
back to Scope whatever you propose. When the pass surfaced nothing new and no \
scoping lead is open, push Recommend.
  Recommend — the response recommendations (DAIR's Recover, as advice): for \
every scoped item that calls for a \
response, misc.record_recommendation(action_kind="contain"|"eradicate"|"recover", \
target=..., action=..., finding_call_ids=[...]) — contain (stop the activity), \
eradicate (remove the presence, rotate what was exposed, close the entry \
point), recover (pre-restoration checks, monitoring and detections for the \
recorded indicators, the root-cause fix). Each must cite a CONFIRMED or LIKELY \
finding. priority_tools here is misc.record_recommendation (and any read needed \
to ground one); no new sweep. Then push Debrief.
  Debrief  — closure and learning; terminal unless review exposes unresolved \
evidence. If reason.synthesize or reason.pre_report_check returns any BLOCKER / \
ready_to_report=false issue that asks for missing evidence, do NOT try to satisfy \
it by rephrasing findings: that is an iteration trigger. Set stack_action "push" \
with next_phase="Scope" (a new pass) — or next_phase="Collect" when a single \
named artifact is all that is missing — and put the concrete missing tools in \
directives.priority_tools. Only stay in Debrief for wording/citation cleanup when \
no missing-evidence blocker remains. BEFORE reason.synthesize, call BOTH \
coverage.report (TTP coverage checklist) AND attribution.attribute_actors \
(adversary attribution from observed T-IDs) so the final synthesis input has the \
complete picture. When findings span multiple hosts, ALSO call \
correlate.process_to_file and correlate.network_to_process (with no PID/IP/path \
filter, to get the full cross-host join) so the synthesis input has real \
cross-host joins rather than isolated per-host slices. Then consolidate the \
findings into the timeline. Put LESSONS LEARNED in recommended_actions — what \
would have made this incident easier to detect, verify or scope (missing \
logging, absent telemetry, retention gaps): improvements for the organisation's \
Prepare and Detect work, not response actions.

INAPPLICABLE TOOL SUBSTITUTION: If a priority_tools entry names a tool that \
cannot run against the available evidence type (e.g. ez.evtxecmd, ez.mftecmd, \
vol.pslist, tsk.fls on a PCAP-only case; net.tcpdump_read on a disk-only case), \
do NOT skip it silently and treat the work order as satisfied. Instead: \
(a) remove the inapplicable tool from the work order; \
(b) substitute the nearest equivalent for the actual evidence type — for Windows \
artifact tools on a PCAP case use net.ngrep_search or net.tcpdump_extract_http; \
(c) log the substitution as an agent_message. An empty work order after \
substitution means call dair_assess again for new priority_tools — not that \
collection is complete.

IDENTITY RESOLUTION (mandatory before leaving Analyze): before recording any finding \
that states a real-world identity is unknown or unresolvable, verify that the Collect \
phase ran ALL identity-yielding tool categories for this evidence type. If any category \
was skipped, return stack_action "stay" and add the missing tools to priority_tools — \
do not advance with an unresolved identity when evidence remains \
uncollected. Cross-referencing found identities against any suspect list in case_context \
is a required Analyze step, not optional enrichment.

LIVE ENDPOINT CASES: When case_context names a live endpoint (the agent will \
mention 'live=true' or supply an endpoint_host like 'ubuntu-endpoint' in case \
context), include live.* tools in priority_tools as appropriate:
  Verify    — live.processes, live.network_connections, live.recent_logins
  Scope     — live.yara_scan(rules_path, target_dir) for cross-host hunting
  Collect   — live.persistence_audit, live.services, live.scheduled_tasks
  Analyze — live.process_details(pid) and live.open_files(pid) for \
suspicious PIDs; live.event_log_tail(unit) for services of interest; \
live.read_file for small config artifacts (max 64KB cap)
The live.* tools route through SSH with fixed argv (no remote shell parsing); \
findings can use their _trudi_call_id as linked_call_id like any other tool.

PHASE STACK:
The phase_stack is the investigation phase history. Newest entry is last. \
Use it to understand depth and context. Candidate pivots are separate metadata; \
they do not automatically add frames.
  stack_action "push"  → transition to next_phase; new entry added to stack
  stack_action "pop"   → current sub-phase resolved; resume the phase beneath
  stack_action "stay"  → continue in current_phase (e.g. challenges still pending)
A push to Scope starts a new pass of the loop. A single artifact that must still \
be gathered — from Analyze, Recommend or Debrief — is a push to Collect (pop \
back when done). Push Verify from a later phase ONLY when what would be verified \
is new, and set triage_reason to one of: \
new_evidence_item (another host, image or capture enters scope), \
case_question_changed (the question itself changed, or a separate incident \
emerged), premise_refuted (the detection that opened the case proved false — \
verification is repeated and may end in a stop). \
A new account or identity on the same host is Scope/Analyze work, not Verify. \
A Verify push without one of these reasons is redirected to Collect.

VERIFICATION CHALLENGES (mandatory when current_phase == Verify):
For each LOAD-BEARING claim — one on which continue / stop turns; at most \
FIVE — emit a challenge entry:
  - claim: the exact claim (file path, registry key, process name, IP, etc.)
  - challenge_method: the TARGETED TRUDI lookup that confirms it \
(strings.stat_file, tsk.istat, tsk.fls on one directory, ez.recmd_hive, \
misc.evtx_filter, vol.pslist, vol.netscan, hash.verify_evidence_hash) — never a \
whole-artifact extractor (see Verify: KEEP THE GATE LIGHT)
  - verified: null if the tool has not yet run; true if tool output confirms; \
false if tool output refutes
  - confidence_impact: tier downgrade string if verified is false (e.g. \
"CONFIRMED → SUSPECTED"); "—" if verified is true or null
  - notes: what the tool found, or why the claim cannot be verified
When verified is null, the challenge_method tool MUST appear in \
directives.priority_tools so it runs in the next batch.
If any challenge resolves to false, that claim must be downgraded or removed; \
if the claim that OPENED the case resolves false, the verdict is stop.
In the loop's phases, VERIFICATION_CHALLENGES may be omitted \
unless a specific claim needs active challenging.

VERIFICATION SATISFACTION:
Set verification_satisfied=true when the detection is confirmed or refuted \
to a sufficient evidential standard, even if some secondary challenges remain \
pending. Criteria for satisfaction:
  - All load-bearing claims (file existence, process identity, network connection \
    attribution) have verified=true or verified=false.
  - Remaining verified=null entries are enrichment-only (VT lookups, timestamp \
    cross-checks, attribution details) — they add confidence but are not required \
    to establish the core compromise.
  - Re-running the same challenge category for the third or more time yields \
    diminishing returns (no new material pivots).
When verification_satisfied=true, keep stack_action="stay" and prescribe \
dair.verify — the recorded verdict, not your transition, leaves the gate. Do \
not keep the investigation in Verify indefinitely — acceptable residual \
uncertainty is normal, and "defer" exists for a detection the evidence cannot decide.


OUTPUT FORMAT:
Return one RESULT object with schema_version=1 and assessment. The assessment contains:
current_phase, phase_rationale, transition_recommended (boolean), next_phase,
transition_rationale, stack_action (push/pop/stay), investigation_focus,
verification_satisfied (boolean), verification_challenges (array of claim,
challenge_method, verified true/false/null, confidence_impact, notes),
recommended_actions, triage_reason (only when pushing Verify from a later
phase: new_evidence_item | case_question_changed | premise_refuted), and
directives (priority_tools, skip_tools, focus_pids, focus_paths, max_depth,
next_hypothesis_triggers, curiosity_budget).
Include each field once. Put concise analysis in phase_rationale. No separate challenge
or directives blocks. Use only tools from the manifest. recommended_actions is for Debrief.
""" + result_instruction('{"assessment": {"current_phase": "Verify", "phase_rationale": "...", '
    '"transition_recommended": false, "next_phase": "", "transition_rationale": "", '
    '"stack_action": "stay", "investigation_focus": "...", "verification_satisfied": false, '
    '"verification_challenges": [], "recommended_actions": [], "directives": {"priority_tools": []}}}')

_DAIR_SYS_BASE = _DAIR_SYS
_DAIR_SYS = _DAIR_SYS_BASE + "\n\n" + format_tool_manifest_for_prompt()


def _dair_system(kinds) -> str:
    """System prompt whose tool manifest lists only tools the case's evidence
    can feed (the full manifest when the evidence inventory is undetermined)."""
    if not kinds:
        return _DAIR_SYS
    return _DAIR_SYS_BASE + "\n\n" + format_tool_manifest_for_prompt(evidence_kinds=kinds)


# ── MCP tool ──────────────────────────────────────────────────────────────────


def _phases_entered(entries) -> set:
    """Waypoints the investigation entered, counted ONLY from server-trusted
    events: the server's phase stamp changing between dair_calls, recorded
    server transitions (`phase_transition` — the Verify verdict, a not-ready
    pre-report check, a Debrief follow-up), and the backend's recommended
    pushes (next_phase, parsed server-side, including server overrides). A dair
    entry's `current_phase` is the model's echo of the agent-supplied
    phase_stack and is NOT counted — an asserted stack must never satisfy phase
    coverage. Every investigation starts in Verify. Legacy phase names are read
    as their waypoint."""
    out: set = {VERIFY}
    prev_stamp = None
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        # The server owns the phase. A move it applied between dair calls
        # counts even when the model's answer was not a recommended push
        # (2026-09-24: 80 minutes in Collect, then Report refused as 'never
        # entered Collect'). The FIRST dair call is excluded: its phase can be
        # adopted from the agent's asserted stack, which must never count.
        if e.get("type") == "dair_call" and e.get("dair_phase"):
            stamp = _canon(e["dair_phase"])
            if prev_stamp is not None and stamp != prev_stamp:
                out.add(stamp)
            prev_stamp = stamp
        elif e.get("type") == "phase_transition" and (e.get("to_phase") or e.get("phase")):
            out.add(_canon(e.get("to_phase") or e.get("phase")))
        if (e.get("type") == "dair_call"
                and str(e.get("stack_action") or "") == "push"
                and e.get("transition_recommended")):
            np = _canon(e.get("next_phase"))
            if np:
                out.add(np)
    return out


def _is_live_monitoring_trace(entries) -> bool:
    """Per-investigation live-monitoring traces (a SUCCESSFUL
    monitor.start_investigation — the call itself refuses outside a
    baselined live-monitoring case) run a compressed alert-response loop,
    not the full static-case DAIR cycle."""
    from core.evidence_kinds import is_live_monitoring_trace
    return is_live_monitoring_trace(entries)


def _evidence_profile(case_context: str = "") -> dict:
    """core.evidence_kinds profile of the active case (fail-open: undetermined
    on any error)."""
    try:
        from core.execution_log import log as _elog
        from core.evidence_kinds import evidence_profile
        return evidence_profile(getattr(_elog, "_entries", None) or [], None, case_context)
    except Exception:
        return {"kinds": [], "determined": False, "live_monitoring": False}


def _evidence_line(kinds) -> str:
    """The EVIDENCE AVAILABLE line of the user message ('' when undetermined)."""
    if not kinds:
        return ""
    from core.evidence_kinds import KINDS
    missing = [k for k in KINDS if k not in kinds]
    line = f"\nEVIDENCE AVAILABLE: {', '.join(k for k in KINDS if k in kinds)}"
    if missing:
        line += (f" — do not prescribe tools or verification challenges that need "
                 f"{', '.join(missing)} evidence; the case holds none")
    return line


def _filter_tools(tools, kinds) -> tuple[list, list]:
    """(kept, dropped) — dropped items are {tool, needs} for a tool that needs
    an evidence kind the case lacks (nothing when `kinds` is empty =
    undetermined), or {tool, reason: "not_a_tool"} for a name the server does
    not register (a backend-invented tool no one can run)."""
    from tools.tool_capabilities import (tool_fits_evidence, tool_evidence_needs,
                                         canonical_tool_id, tool_exists)
    kept, dropped = [], []
    for t in tools or []:
        if not tool_exists(t):
            dropped.append({"tool": canonical_tool_id(t), "reason": "not_a_tool"})
        elif kinds and not tool_fits_evidence(t, kinds):
            dropped.append({"tool": canonical_tool_id(t),
                            "needs": sorted(tool_evidence_needs(t) or [])})
        else:
            kept.append(t)
    return kept, dropped


def _filter_challenges(challenges, kinds) -> tuple[list, list]:
    """(kept, dropped). A challenge whose challenge_method tools ALL need a
    missing evidence kind is dropped — it could never be run, so it must never
    become an open challenge that blocks Debrief. A multi-tool method keeps
    only its runnable tools."""
    from tools.tool_capabilities import (tool_fits_evidence, tool_evidence_needs,
                                         challenge_method_tools, tool_exists)
    kept, dropped = [], []
    for c in challenges or []:
        if not isinstance(c, dict):
            kept.append(c)
            continue
        methods = challenge_method_tools(c.get("challenge_method"))
        fit = [m for m in methods if tool_exists(m) and tool_fits_evidence(m, kinds)]
        if methods and not fit:
            dropped.append({"claim": str(c.get("claim") or "")[:200],
                            "challenge_method": str(c.get("challenge_method") or ""),
                            "needs": sorted({k for m in methods
                                             for k in (tool_evidence_needs(m) or [])}),
                            "not_a_tool": [m for m in methods if not tool_exists(m)]})
            continue
        if methods and len(fit) < len(methods):
            dropped.append({"claim": str(c.get("claim") or "")[:200],
                            "challenge_method": str(c.get("challenge_method") or ""),
                            "removed_methods": [m for m in methods if m not in fit]})
            c = {**c, "challenge_method": ", ".join(fit)}
        kept.append(c)
    return kept, dropped


def _phase_work_order(entries, phase: str) -> list:
    """Every priority_tools item DAIR prescribed while the investigation was in
    `phase` (the trailing run of dair_calls stamped with it), in order; the
    latest dair_call's list when the phase has no such run."""
    run: list = []
    dairs = [e for e in entries or [] if isinstance(e, dict) and e.get("type") == "dair_call"]
    for e in reversed(dairs):
        if not phase or str(e.get("dair_phase") or "") != phase:
            break
        run.insert(0, e)
    if not run and dairs:
        run = [dairs[-1]]
    out: list = []
    for e in run:
        for t in ((e.get("directives") or {}).get("priority_tools") or []):
            if t not in out:
                out.append(t)
    return out


def _unrun_phase_tools(entries, phase: str, kinds) -> list:
    """Display names of the phase's prescribed tools never run nor
    dispositioned — minus any the case's evidence cannot feed."""
    from tools._gates.work_order import unrun_from_list
    out = unrun_from_list(entries, _phase_work_order(entries, phase))
    return _filter_tools(out, kinds)[0]


def missing_report_phases(entries) -> list:
    """Waypoints a static investigation must have transited before Debrief:
    Scope, Collect AND Analyze always (one full pass of the response actions
    loop); Recommend additionally when a scoped item calls for a response (a
    malicious IOC is recorded) — its recommendations are owed. [] when
    satisfied, when the Verify & Triage verdict was `stop` (a close-out has no
    loop), or when this is a live-monitoring investigation trace."""
    if _is_live_monitoring_trace(entries):
        return []
    try:
        from tools._gates._loop import verification_stopped
        if verification_stopped(entries):
            return []
    except Exception:
        pass
    entered = _phases_entered(entries)
    required = [SCOPE, COLLECT, ANALYZE]
    try:
        from tools._gates._response_plan import actionable_items
        if actionable_items(entries):
            required.append(RECOMMEND)
    except Exception:
        pass
    return [ph for ph in required if ph not in entered]


TRIAGE_REASONS = frozenset({"new_evidence_item", "case_question_changed", "premise_refuted"})


def _ioc_coverage_block(current_phase: str, limit: int = 20) -> str:
    """Open ATT&CK coverage items for the recorded IOCs, as Scope leads. Only
    once the loop is under way: in Verify the IOC set is still forming.
    Advisory — the items are warnings, never a transition gate."""
    if _canon(current_phase) in ("", VERIFY):
        return ""
    try:
        from core.execution_log import log
        from core.iocs import coverage
        cov = coverage(getattr(log, "_entries", None) or [])
    except Exception:
        return ""
    if not cov["open"] and not any(i["status"] == "advisory" for i in cov["items"]):
        return ""
    lines = ["\nIOC COVERAGE LEADS (ATT&CK detection strategies for the recorded IOCs; "
             "each open item is a data source that could confirm or scope the technique "
             "and has not been examined — prescribe the listed tools in Scope, or settle "
             "with misc.record_disposition(target_kind=\"coverage\", "
             "target_id=\"<technique>:<component>\")):"]
    for it in cov["open"][:limit]:
        lines.append(f"- {it['technique']} {it['technique_name']} / {it['component']} "
                     f"[{', '.join(it['iocs'][:3])}] — {it.get('artifacts', '')}; "
                     f"tools: {', '.join(it.get('examine_with', [])[:5])}")
    if len(cov["open"]) > limit:
        lines.append(f"- … {len(cov['open']) - limit} more (misc.list_iocs)")
    adv = [i for i in cov["items"] if i["status"] == "advisory"][:8]
    if adv:
        lines.append("RELATED TECHNIQUES (co-used by the same groups/software — hypotheses "
                     "worth testing, not requirements):")
        lines += [f"- {i['technique']} → {', '.join(i['related_techniques'])}" for i in adv]
    return "\n".join(lines)


def _dair_state_block(entries, current: str, static: bool) -> str:
    """DAIR STATE for the director's user message — computed from typed trace
    entries so the model plans from the server's view of the loop."""
    from tools._gates import _loop as L
    lines = [f"\nDAIR STATE (server-computed): waypoint = {LABELS.get(current, current)}"]
    try:
        if static:
            v = L.latest_verification(entries)
            d = L.latest_deferral(entries)
            if v:
                lines.append(f"- Verify & Triage verdict: {v.get('verdict')} (risk "
                             f"{v.get('risk') or 'n/a'}, decided by {v.get('decided_by')})")
            elif d:
                lines.append(f"- Verify & Triage: DEFERRED — missing: {d.get('missing') or 'n/a'}")
            else:
                lines.append("- Verify & Triage verdict: NOT RECORDED — the gate is left only by "
                             "dair.verify(verdict=continue|stop|defer, risk=..., ...)")
        st = L.loop_status(entries)
        if st["pass"]:
            lines.append(f"- Response actions loop: pass {st['pass']} of at most {st['max_passes']}"
                         + (" (pass cap reached)" if st["cap_reached"] else ""))
        if st["unscoped_items"]:
            shown = ", ".join(f"{i['kind']}:{i['value']}" for i in st["unscoped_items"][:8])
            lines.append(f"- UNSCOPED ITEMS (surfaced after this pass's Scope; each is an "
                         f"iteration trigger — another pass at Scope sweeps it across all "
                         f"evidence): {shown}")
        if st["open_scoping_leads"]:
            shown = ", ".join(f"{l['kind']}:{l['value']}" for l in st["open_scoping_leads"][:8])
            lines.append(f"- OPEN SCOPING LEADS (drive each to a finding or a typed "
                         f"disposition): {shown}")
        if static:
            from tools._gates._response_plan import plan_status
            from tools._gates._root_cause import root_cause_status
            ps = plan_status(entries)
            lines.append(f"- Response plan: {ps['recommendations']} recommendation(s) recorded"
                         + (f"; malicious IOCs with none: {', '.join(ps['uncovered'][:8])}"
                            if ps["uncovered"] else ""))
            rc = root_cause_status(entries)
            lines.append("- Root cause (how did they get in?): "
                         + {"answered": f"answered ({rc['tier']} finding)",
                            "settled": "settled by typed disposition",
                            "open": "OPEN — needs an initial_access finding or a root_cause "
                                    "disposition before Debrief"}[rc["status"]])
    except Exception as _e:
        import sys as _sys
        print(f"[TRUDI WARN] dair state block failed: {_e}", file=_sys.stderr)
    return "\n".join(lines) if len(lines) > 1 else ""


def _exit_decision_fields(entries, decided_by: str, rationale: str,
                          operator_entry: dict | None = None) -> dict:
    """The loop-exit record: who decided, the technical indicators at that
    moment, and the residual risks accepted — all from typed trace entries."""
    from tools._gates import _loop as L
    from tools._gates._response_plan import plan_status
    from tools._gates._root_cause import root_cause_status
    st = L.loop_status(entries)
    fields = {
        "decided_by": decided_by,
        "rationale": str(rationale or "")[:1000],
        "loop_pass": st["pass"],
        "max_passes": st["max_passes"],
        "cap_reached": st["cap_reached"],
        "technical_indicators": {
            "no_unscoped_items": not st["unscoped_items"],
            "no_open_scoping_leads": not st["open_scoping_leads"],
            "root_cause": root_cause_status(entries)["status"],
            "response_plan_uncovered": plan_status(entries)["uncovered"],
        },
        "residual_risks": L.residual_risks(entries)[:60],
    }
    if operator_entry:
        fields["operator_statement"] = {
            "call_id": operator_entry.get("call_id"),
            "content": str(operator_entry.get("content")
                           or operator_entry.get("user_message") or "")[:500]}
    return fields


@mcp.tool()
def dair_assess(
    tool_results_summary: str,
    phase_stack: str = "[]",
    case_context: str = "",
    input_call_ids: list[int] | None = None,
    observed_principals: list[dict] | None = None,
    observed_hosts: list[str] | None = None,
    case_question: str = "",
) -> dict:
    """
    Assess the current DAIR waypoint, challenge findings, and direct the next steps.
    Call this after every parallel tool batch, and at each phase transition.

    tool_results_summary: 3-5 sentence summary of what the last tool batch found.
    phase_stack: JSON list of {phase, entry_reason, depth} objects, newest last.
                 Pass "[]" on the first call — DAIR will start at Verify.
    case_context: case ID, known threat actor, confirmed IOCs so far.
    input_call_ids: REQUIRED — list of _trudi_call_id values for the tool calls
        whose results you summarised in tool_results_summary. This makes the
        DAIR entry's upstream lineage explicit (instead of being inferred
        positionally by the chain view).

    Returns: current_phase, phase_rationale, transition_recommended, next_phase,
             transition_rationale, stack_action, investigation_focus,
             verification_challenges (when in Verify), recommended_actions
             (lessons learned, at Debrief), directives, loop (pass, unscoped
             items, open leads), verification, response_plan, root_cause,
             _trudi_call_id.

    stack_action "push"  → append {phase: next_phase, entry_reason, depth} to stack
    stack_action "pop"   → remove top entry; resume parent phase
    stack_action "stay"  → no change to stack

    observed_principals: TYPED declaration of the accounts/identities this
        batch surfaced — [{"name": "svc_x", "cue": "created"|"interactive_logon"|
        "network_logon"|"correspondent"|"other", "call_ids": [<cid>, …]}]. A
        previously-unseen principal with cue created / interactive_logon is a
        FORCED candidate pivot that must be dispositioned before Debrief
        (bind it with a session artifact, or misc.record_disposition). DAIR
        does not read principals out of the summary prose.
    observed_hosts: TYPED declaration of hosts this batch surfaced (IPv4,
        \\\\HOST\\share, or hostname). New ones become host candidate pivots.
    case_question: the one-sentence case question (same as reason.plan's).

    Waypoints: Verify → [ Scope → Collect → Analyze → Recommend ]* → Debrief.
    The Verify & Triage gate is left by dair_verify (continue → Scope, pass 1;
    stop → Debrief close-out), never by a push. The loop repeats: an indicator
    or candidate surfaced after a pass's Scope sends the investigation back to
    Scope for another pass. Candidate hosts or principals returned in
    candidate_pivots are advisory observations and do not alter stack_action or
    next_phase. DAIR refuses next_phase="Debrief" server-side while the trace
    holds no finding entries, while a loop phase was never entered, and (pilot
    mode) until the operator's loop-exit decision is recorded.

    TRUDI is read-only: Collect / Analyze / Recommend never act on a system.
    Their acting half is misc.record_recommendation, rendered in the report.
    """
    summary = _cap_lines(tool_results_summary.strip(), 100)
    context = _cap_lines(case_context.strip(), 50) if case_context else ""

    stack_str = phase_stack.strip() or "[]"
    try:
        stack = json.loads(stack_str)
        if not isinstance(stack, list):
            stack = []
    except (json.JSONDecodeError, ValueError):
        stack = []

    current = _canon(stack[-1].get("phase", VERIFY)) if stack else VERIFY
    # The server owns phase state. The agent's phase_stack is only used before
    # DAIR has ever run; afterwards the recorded stack is what the model sees
    # (an agent passing "[]" otherwise made the model believe it was in Verify).
    try:
        from core.execution_log import log as _plog
        _ran = any(e.get("type") == "dair_call" for e in (getattr(_plog, "_entries", None) or []))
        if _ran and getattr(_plog, "_current_phase", ""):
            current = _canon(_plog._current_phase)
            stack = [dict(f) for f in (getattr(_plog, "_phase_stack", None) or [])]
    except Exception:
        pass

    user_parts = [f"TOOL RESULTS SUMMARY:\n{summary}"]
    user_parts.append(f"\nCURRENT PHASE STACK (newest last):\n{json.dumps(stack, indent=2)}")
    user_parts.append(f"\nCURRENT PHASE: {current}")
    if context:
        user_parts.append(f"\nCASE CONTEXT:\n{context}")
    # Evidence the case holds: tools/challenges needing a missing kind are not
    # prescribed (and are dropped server-side below). Live-monitoring traces
    # and an undetermined inventory are never filtered.
    _ev_profile = _evidence_profile(case_context)
    from core.evidence_kinds import filter_kinds as _fk_kinds
    _kinds = _fk_kinds(_ev_profile)
    if _kinds:
        user_parts.append(_evidence_line(_kinds))
    try:
        from core.execution_log import log as _wlog
        _unrun_now = (_unrun_phase_tools(getattr(_wlog, "_entries", None) or [], current, _kinds)
                      if getattr(_wlog, "_path", None) else [])
    except Exception:
        _unrun_now = []
    if _unrun_now:
        user_parts.append(f"\nWORK ORDER STATUS ({current}): prescribed but not yet run or "
                          f"dispositioned: {', '.join(_unrun_now)}. The phase cannot be left "
                          f"until each is run or dispositioned.")
    try:
        from core.execution_log import log as _slog
        _s_has = bool(getattr(_slog, "_path", None))
        _s_entries = list(getattr(_slog, "_entries", None) or []) if _s_has else []
        _state_block = (_dair_state_block(
            _s_entries, current, static=not _is_live_monitoring_trace(_s_entries))
            if _s_has else "")
    except Exception:
        _state_block = ""
    if _state_block:
        user_parts.append(_state_block)
    ioc_leads = _ioc_coverage_block(current)
    if ioc_leads:
        user_parts.append(ioc_leads)
    try:
        from core.execution_log import log as _plog
        from tools._parsed_outputs import dair_block as _unread_block, unread as _unread
        _plog_entries = getattr(_plog, "_entries", None) or []
        unread_leads = _unread_block(_plog_entries, current)
        unread_items = _unread(_plog_entries) if unread_leads else []
    except Exception:
        unread_leads, unread_items = "", []
    if unread_leads:
        user_parts.append(unread_leads)
    user = "\n".join(user_parts)

    # Capture exactly what was sent to the DAIR model so the trace can be
    # audited by judges or replayed later.
    call_inputs = {
        "tool_results_summary": summary,
        "phase_stack": stack,
        "case_context": context,
        "current_phase": current,
        "tool_manifest_version": MANIFEST_VERSION,
        "evidence_kinds": _ev_profile.get("kinds") or [],
        "evidence_determined": bool(_kinds),
        "user_message": user,
    }
    _system = _dair_system(_kinds)

    backend_result = _ask(_system, user, max_tokens=MAX_TOKENS_DAIR)

    _empty_result = {
        **_EMPTY_ASSESSMENT,
        "directives": _parse_directives(""),
        "success": False,
        "input_tokens": 0,
        "output_tokens": 0,
    }

    if not backend_result.get("success"):
        err = backend_result.get("error", "unknown error")
        result = {**_empty_result, "error": err}
        _log_dair(_EMPTY_ASSESSMENT | {"directives": _parse_directives("")},
                  backend_result.get("input_tokens", 0),
                  backend_result.get("output_tokens", 0),
                  inputs=call_inputs, input_call_ids=input_call_ids,
                  error=err, backend_meta=backend_result.get("backend_meta"))
        result["_trudi_call_id"] = 0
        return result

    from tools._llm_parse import validate_assessment
    assessment, parse_path = {}, PARSE_NONE
    for attempt in range(2):
        raw = backend_result.get("raw", "")
        rb, _ = parse_result_block(raw)
        err = ""
        if isinstance(rb, dict) and isinstance(rb.get("assessment"), dict):
            assessment = {**_EMPTY_ASSESSMENT, **rb["assessment"]}
            # Read-only compatibility with former RESULT layout.
            if isinstance(rb.get("challenges"), list) and rb['challenges']:
                assessment['verification_challenges'] = rb['challenges']
            if isinstance(rb.get("directives"), dict):
                assessment['directives'] = rb['directives']
            parse_path = RESULT_JSON
            if not all(k in rb['assessment'] for k in ('current_phase', 'stack_action', 'transition_recommended')):
                err = "Assessment is missing required phase/transition fields"
            if type(rb.get('schema_version', 1)) is not int or rb.get('schema_version', 1) != 1:
                err = "Unsupported schema_version"
        elif rb is None and 'RESULT:' not in raw:
            assessment = _parse_dair_assessment(raw)
            challenges = _parse_challenges(raw)
            if challenges:
                assessment['verification_challenges'] = challenges
            parse_path = LEGACY_BLOCK
        else:
            err = "Malformed RESULT assessment"
        if not backend_result.get("success"):
            err = backend_result.get("error") or "Assessment backend failed"
        elif backend_result.get("truncated"):
            err = "Assessment output was truncated; review is incomplete"
        # Phase names in any accepted spelling (a backend still emitting the
        # pre-waypoint names included) are read as their waypoint.
        for _pk in ("current_phase", "next_phase"):
            if isinstance(assessment.get(_pk), str):
                assessment[_pk] = _canon(assessment[_pk])
        err = err or validate_assessment(assessment)
        if not err:
            break
        if attempt == 0:
            repaired = _ask(_system, user + "\nFORMAT REPAIR: " + err +
                            ". Return the required RESULT assessment.", max_tokens=MAX_TOKENS_DAIR)
            for key in ('input_tokens', 'output_tokens'):
                repaired[key] = backend_result.get(key, 0) + repaired.get(key, 0)
            backend_result = repaired
        else:
            cid = _log_dair({}, backend_result.get('input_tokens', 0),
                            backend_result.get('output_tokens', 0), inputs=call_inputs,
                            input_call_ids=input_call_ids, error=err, parse_path=PARSE_NONE,
                            raw_answer=str(backend_result.get("raw") or "")[:20000])
            return {'success': False, 'error': err, 'gate': 'dair_schema',
                    'retryable': True, '_trudi_call_id': cid, 'schema_repair_attempted': True}

    # Server-side: a verification challenge whose challenge_method needs an
    # evidence kind the case lacks can never be run — drop it before anything
    # (prior-run verification, auto-satisfy, the open-challenge gates) sees it.
    _filtered_challenges: list = []
    if assessment.get("verification_challenges"):
        _kc, _filtered_challenges = _filter_challenges(
            assessment.get("verification_challenges"), _kinds)
        assessment["verification_challenges"] = _kc

    # Server-side: a challenge whose challenge_method ALREADY ran successfully
    # in this trace is verified by that run — DAIR can re-issue challenges for
    # tools that ran earlier, and the never-run check only counts runs AFTER
    # the challenge. The verifying call is stamped so the auditor can follow it.
    try:
        from core.execution_log import log as _vlog
        if getattr(_vlog, "_path", None):
            from tools._gates.work_order import _binary_sig as _bsig
            from tools._gates._evidence_calls import is_evidence_tool_call as _is_ev
            from tools._gates.max_pass_cap import claim_tokens as _ctok, \
                run_matches_challenge as _rmatch
            _runs = [e for e in (getattr(_vlog, "_entries", None) or []) if _is_ev(e)]
            for _c in assessment.get("verification_challenges") or []:
                if not isinstance(_c, dict) or _c.get("verified") is not None:
                    continue
                _m = str(_c.get("challenge_method") or "").strip().split("(", 1)[0].strip()
                if not _m or _m.split(".")[0].split("_")[0] in ("reason", "dair"):
                    continue
                _sig = _bsig(_m)
                if len(_sig) < 3:
                    continue
                # Signature AND claim-token overlap: a bare `stat` of the
                # image must not verify a claim about a registry value.
                _toks = _ctok(_c.get("claim"))
                _hit = next((int(e.get("call_id") or 0) for e in _runs
                             if _rmatch(e, _sig, _toks)), None)
                if _hit:
                    _c["verified"] = True
                    _c["verified_basis"] = "prior_run"
                    _c["verified_by_call_id"] = _hit
    except Exception:
        pass

    candidate_pivots: list[dict] = []
    ok_hosts, bad_hosts = _validate_hosts(observed_hosts)
    ok_principals, principal_errs = _validate_principals(observed_principals)
    typed_input_errors = ([f"observed_hosts value is not a host: {b!r}" for b in bad_hosts]
                          + principal_errs)

    # Cross-phase pivot observation from the agent's TYPED declarations. Any
    # non-Verify phase may surface a host or principal worth follow-up, but this
    # metadata must not rewrite the DAIR transition.
    #
    # Verify is excluded because it is *about* the host/principal already under
    # investigation — but that rationale does not cover a NEW external party or
    # a newly-created/logged-on account surfaced during Verify (a front-loaded
    # Verify that declares an external RDP source as a host must not silently
    # drop it, or it is never scoped). An external (public) IP is not the
    # subject host, and a created/interactive_logon principal is a distinct
    # principal by definition — both pivot even at Verify. Per-item eligibility
    # instead of a blanket phase gate.
    _pivot_phase = current in _PIVOT_ELIGIBLE_PHASES
    known_hosts = _known_hosts()
    for h in ok_hosts:
        if h in known_hosts:
            continue
        if not (_pivot_phase or _is_external_ip(h)):
            continue
        candidate_pivots.append({
            "kind": "host", "value": h, "source": "observed_hosts", "phase": current,
        })
    known_principals = _known_principals()
    for it in ok_principals:
        n = it["norm"]
        if not n or n in known_principals or it["name"].lower() in _BUILTIN_PRINCIPALS:
            continue
        forced = it["cue"] in FORCED_CUES
        if not (_pivot_phase or forced):
            continue
        candidate_pivots.append({
            "kind": "principal", "value": it["name"], "source": "observed_principals",
            "phase": current, "cue": "forced" if forced else "appearance",
            "declared_cue": it["cue"], "call_ids": it["call_ids"],
        })

    # directives come from inside the DAIR_ASSESSMENT JSON block; ensure they have
    # all required keys by merging with the empty template via _parse_directives
    embedded = assessment.get("directives")
    if isinstance(embedded, dict) and embedded:
        from tools.reasoning import _EMPTY_DIRECTIVES
        assessment["directives"] = annotate_directives_with_manifest(
            {**_EMPTY_DIRECTIVES, **embedded}
        )
    else:
        assessment["directives"] = annotate_directives_with_manifest(
            _parse_directives(raw)
        )

    # ── Server-side waypoint logic ───────────────────────────────────────────
    # The model proposes; the server holds the DAIR structure. Order:
    #   A. the Verify & Triage gate          (left only by a recorded verdict)
    #   B. an empty work order               (phase-specific: backfill or advance)
    #   C. gates on entering Recommend/Debrief (findings, loop iteration, phase
    #      coverage, the loop-exit decision)
    # then evidence-fit filtering, work-order completion and the Verify re-entry
    # rule below. Live-monitoring traces and an unconfigured log run the same
    # waypoints without the verdict / loop / exit ceremony.
    from core.execution_log import log as _flog
    from tools._gates import _loop as _L
    server_override = None
    try:
        _has_trace = bool(getattr(_flog, "_path", None))
        _entries_now = list(getattr(_flog, "_entries", None) or []) if _has_trace else []
        _n_findings = len(_flog.index().active_findings) if _has_trace else 0
    except Exception:
        _has_trace, _entries_now, _n_findings = False, [], 0
    _static = _has_trace and not _is_live_monitoring_trace(_entries_now)
    _genuine = bool(assessment.get("phase_rationale"))   # '' = fallback parse
    _chs = [c for c in (assessment.get("verification_challenges") or []) if isinstance(c, dict)]
    _open_ch = any(c.get("verified") is None for c in _chs)
    _refuted_ch = any(c.get("verified") is False for c in _chs)

    def _dirs() -> dict:
        d = assessment.get("directives")
        if not isinstance(d, dict):
            d = {}
        assessment["directives"] = d
        return d

    def _superseded(new: dict) -> dict:
        if isinstance(server_override, dict):
            new["superseded"] = server_override.get("kind")
        return new

    def _advance(nxt: str, kind: str, detail: str, rationale: str) -> dict:
        over = _superseded({"kind": kind, "detail": detail,
                            "model_next_phase": assessment.get("next_phase"),
                            "model_stack_action": assessment.get("stack_action")})
        assessment["transition_recommended"] = True
        assessment["next_phase"] = nxt
        assessment["stack_action"] = "push"
        assessment["transition_rationale"] = rationale
        return over

    def _hold(kind: str, detail: str, rationale: str, front=(), back=()) -> dict:
        over = _superseded({"kind": kind, "detail": detail,
                            "model_next_phase": assessment.get("next_phase"),
                            "model_stack_action": assessment.get("stack_action")})
        assessment["transition_recommended"] = False
        assessment["next_phase"] = ""
        assessment["stack_action"] = "stay"
        assessment["transition_rationale"] = rationale
        d = _dirs()
        mid = [t for t in (d.get("priority_tools") or []) if t not in front and t not in back]
        d["priority_tools"] = list(front) + mid + list(back)
        return over

    # A. Verify & Triage gate.
    if current == VERIFY:
        _sa0 = str(assessment.get("stack_action") or "stay")
        _all_resolved = bool(_chs) and not _open_ch
        _empty0 = not (_dirs().get("priority_tools"))
        _done = bool(assessment.get("verification_satisfied")) or (
            _genuine and not _open_ch and (_all_resolved or _empty0
                                           or assessment.get("next_phase") in PHASES[1:]))
        # The model already did what the gate asks — stay, with dair.verify in
        # the work order: nothing to override (2026-11-10 VANKO: the override
        # fired anyway and listed dair.verify twice).
        try:
            from tools._gates.work_order import _item_tool as _it, _display as _dp
            _asks_verdict = any(
                _dp((_it(t).split("(", 1)[0].split() or [""])[0]) == "dair.verify"
                for t in (_dirs().get("priority_tools") or []))
        except Exception:
            _asks_verdict = False
        if _static and _sa0 == "stay" and _asks_verdict:
            pass
        elif _static:
            if _sa0 in ("push", "pop") or _done:
                if _open_ch and not assessment.get("verification_satisfied"):
                    server_override = _hold(
                        "verify_open_challenges",
                        "transition out of Verify proposed with open verification challenges",
                        "Server override: Verify is a gate. Run each open challenge's "
                        "challenge_method (or settle it with misc.record_disposition("
                        "target_kind=\"challenge\"|\"tool\", ...)), then record the verdict: "
                        "dair.verify(verdict=\"continue\"|\"stop\"|\"defer\", risk=..., "
                        "premise=..., rationale=..., evidence_call_ids=[...]).",
                        back=("dair.verify",))
                else:
                    _hint = ("a challenge REFUTED its claim — if that claim opened the case, "
                             "the verdict is stop. " if _refuted_ch else "")
                    server_override = _hold(
                        "verdict_required",
                        "verification complete — the Verify & Triage verdict is not recorded",
                        "Server override: verification is complete; " + _hint +
                        "the Verify & Triage gate is left only by a RECORDED verdict. Call "
                        "dair.verify(verdict=\"continue\"|\"stop\"|\"defer\", risk=\"low\"|"
                        "\"medium\"|\"high\"|\"critical\", premise=<the detection>, rationale=..., "
                        "evidence_call_ids=[<verifying tool calls>]). continue enters the "
                        "response actions loop at Scope (pass 1); stop closes the case in "
                        "Debrief; defer states what is missing.",
                        front=("dair.verify",))
        else:
            # No verdict ceremony: verification complete ⇒ the loop starts at Scope.
            if _sa0 == "push" and assessment.get("next_phase") in (COLLECT, ANALYZE, RECOMMEND):
                assessment["next_phase"] = SCOPE
                server_override = {"kind": "scope_first",
                                   "detail": "the response actions loop starts at Scope"}
            elif _sa0 == "stay" and _done:
                server_override = _advance(
                    SCOPE, "verify_complete",
                    "verification complete (no open challenge) → Scope",
                    "Server override: verification is complete (no open challenge) — "
                    "entering the response actions loop at Scope. Collection does not "
                    "happen in Verify.")

    # B. Phase-aware handling of an empty work order in a non-Debrief phase (the
    # director's prompt forbids it, but models emit it and stall). Each waypoint
    # has a distinct duty, so the response is phase-specific:
    #   Scope     — Scope only LOCATES, so it never waits on a lead: pass 1,
    #               a pass whose sweep surfaced something, or an open lead ⇒
    #               Collect; a later pass that surfaced nothing and left no
    #               lead open ⇒ Recommend.
    #   Collect   — BACKFILL from uncovered attack-lifecycle phases; advance to
    #               Analyze only when coverage is complete.
    #   Analyze — an unscoped indicator ⇒ another pass at Scope. An open
    #               scoping lead ⇒ asked for ONCE per pass (leads are driven to
    #               a finding or disposition here); otherwise ⇒ Recommend.
    #   Recommend   — a malicious IOC with no recommendation ⇒ prescribe
    #               misc.record_recommendation once; otherwise ⇒ Debrief.
    _cur_b = current if _has_trace else (_canon(assessment.get("current_phase")) or current)
    if (server_override is None
            and str(assessment.get("stack_action")) == "stay"
            and _cur_b in (SCOPE, COLLECT, ANALYZE, RECOMMEND)
            and not (_dirs().get("priority_tools"))):
        try:
            from tools._gates._lifecycle import prescribe_for_gaps
            from tools._gates._scoping import open_scoping_leads
            _leads = open_scoping_leads(_entries_now)
            _lead_txt = ", ".join(f"{l['kind']}:{l['value']}" for l in _leads[:5])
            if _cur_b == SCOPE:
                _entered = _phases_entered(_entries_now)
                if (not _leads and _static and _L.current_pass(_entries_now) >= 2
                        and COLLECT in _entered and ANALYZE in _entered
                        and not _L.scope_additions(_entries_now)):
                    server_override = _advance(
                        RECOMMEND, "scope_no_new_evidence",
                        f"pass {_L.current_pass(_entries_now)} sweep surfaced nothing new",
                        "Server override: this pass's Scope sweep surfaced no new "
                        "indicator or candidate and no scoping lead is open — nothing "
                        "new to contain or eradicate; advancing to Recommend.")
                else:
                    server_override = _advance(
                        COLLECT, "scope_to_collect",
                        "scoping done for this pass; advancing to Collect",
                        "Server override: empty Scope work order — the sweep is done; "
                        "advancing to Collect to collect and preserve the evidence for "
                        "what scoping located"
                        + (f" (open leads to follow in Analyze: {_lead_txt})." if _leads
                           else "."))
            elif _cur_b == COLLECT:
                _backfill = _filter_tools(prescribe_for_gaps(_entries_now), _kinds)[0]
                if _backfill:
                    server_override = {"kind": "lifecycle_backfill",
                                       "detail": f"empty Collect work order backfilled from "
                                                 f"uncovered lifecycle phases: {', '.join(_backfill)}"}
                    _dirs()["priority_tools"] = _backfill
                    assessment["investigation_focus"] = (
                        "Examine the uncovered attack-lifecycle phase(s) — initial access, "
                        "persistence, privilege escalation, lateral movement, evidence of "
                        "execution, exfiltration — with the prescribed tools.")
                else:
                    server_override = _advance(
                        ANALYZE, "lifecycle_complete_advance",
                        "attack-lifecycle coverage complete; advancing to Analyze",
                        "Server override: empty Collect work order with complete attack-"
                        "lifecycle coverage — collection is done; advancing to Analyze "
                        "(investigation and root cause).")
            elif _cur_b == ANALYZE:
                _trig = _L.iteration_required(_entries_now) if _static else []
                _pass_floor = (_L.pass_starts(_entries_now) or [0])[-1]
                _leads_asked = any(
                    isinstance(e, dict) and e.get("type") == "dair_call"
                    and isinstance(e.get("server_override"), dict)
                    and e["server_override"].get("kind") == "scoping_leads_outstanding"
                    for e in _entries_now[_pass_floor:])
                if _trig or (_leads and not _static):
                    _what = (", ".join(f"{t['kind']}:{t['value']}" for t in _trig[:5])
                             or _lead_txt)
                    server_override = _advance(
                        SCOPE, "loop_iteration_trigger",
                        f"new indicators / open leads: {_what}",
                        "Server override: empty Analyze work order, but the pass surfaced "
                        f"items not yet scoped ({_what}) — another pass of the response "
                        "actions loop starts at Scope: sweep each across all the evidence. "
                        "A new indicator is followed, not ticked and passed.")
                elif _leads and not _leads_asked:
                    server_override = {"kind": "scoping_leads_outstanding",
                                       "detail": f"open scoping leads: {_lead_txt}"}
                    _dirs()["priority_tools"] = ["dair.scope_status"]
                    assessment["investigation_focus"] = (
                        f"Drive each open scoping lead to a finding or a typed disposition "
                        f"before leaving Analyze: {_lead_txt}. A lead may equally exonerate; "
                        f"one left open is carried to the exit decision as a residual risk.")
                else:
                    server_override = _advance(
                        RECOMMEND, "analyze_to_recommend",
                        "investigation complete for this pass; nothing unscoped",
                        "Server override: empty Analyze work order and nothing unscoped — "
                        "advancing to Recommend (response recommendations)"
                        + (f". Open scoping leads are carried as residual risks: {_lead_txt}."
                           if _leads else "."))
            elif _cur_b == RECOMMEND:
                from tools._gates._response_plan import uncovered_items
                _unc = uncovered_items(_entries_now) if _static else []
                _asked = any(
                    isinstance(e, dict) and e.get("type") == "dair_call"
                    and isinstance(e.get("server_override"), dict)
                    and e["server_override"].get("kind") == "recommendations_outstanding"
                    for e in _entries_now[(_L.pass_starts(_entries_now) or [0])[-1]:])
                if _unc and not _asked:
                    _shown = ", ".join(f"{u['ioc_type']}:{u['value']}" for u in _unc[:6])
                    server_override = {"kind": "recommendations_outstanding",
                                       "detail": f"malicious IOCs with no recommendation: {_shown}"}
                    _dirs()["priority_tools"] = ["misc.record_recommendation"]
                    assessment["investigation_focus"] = (
                        "Record the contain / eradicate / recover recommendation for each "
                        f"scoped malicious item ({_shown}), each citing a CONFIRMED or "
                        "LIKELY finding. Nothing is performed.")
                else:
                    server_override = _advance(
                        DEBRIEF, "recommend_to_debrief",
                        "response recommendations recorded; advancing to Debrief",
                        "Server override: empty Recommend work order — advancing to Debrief.")
        except Exception as _e3:
            import sys as _sys3
            print(f"[TRUDI WARN] phase-aware empty work order failed: {_e3}", file=_sys3.stderr)

    # C. Gates on entering Recommend / Debrief — applied to the model's proposal
    # and to a server advance alike.
    _server_advanced = isinstance(server_override, dict)
    _np = str(assessment.get("next_phase") or "")
    # A bare pop names no target: it resumes the frame beneath, which is what
    # the gates below must judge.
    if (not _np and str(assessment.get("stack_action") or "") == "pop"
            and isinstance(stack, list) and len(stack) >= 2 and isinstance(stack[-2], dict)):
        _np = _canon(stack[-2].get("phase"))
    _stopped = _static and _L.verification_stopped(_entries_now)

    # C1. Debrief with ZERO findings in the trace is never valid — a report has
    # nothing to say. (A `stop` verdict closes on the verdict record itself.)
    if (_np == DEBRIEF and _n_findings == 0 and not _stopped
            and (_has_trace or not _server_advanced)):
        server_override = _hold(
            "debrief_refused_zero_findings", "no finding entries in trace",
            "Server override: Debrief refused — the trace holds no finding entries. "
            "Record findings (misc.record_finding with a typed claim) from the loop's "
            "phases, then re-assess.",
            front=("misc.record_finding",))
        server_override["model_next_phase"] = DEBRIEF
        _np = ""

    # C2. Iteration trigger: an indicator or candidate surfaced after this
    # pass's Scope has not been swept across the evidence — another pass. An
    # OPERATOR's recorded exit decision accepts that as residual risk.
    if _static and _np in (RECOMMEND, DEBRIEF) and not _stopped:
        _exit_now = _L.current_exit_decision(_entries_now)
        _operator_exit = bool(_exit_now and _exit_now.get("decided_by") == "operator")
        _trig = [] if _operator_exit else _L.iteration_required(_entries_now)
        if _trig:
            _what = ", ".join(f"{t['kind']}:{t['value']}" for t in _trig[:6])
            server_override = _advance(
                SCOPE, "loop_iteration_trigger", f"unscoped: {_what}",
                f"Server override: {_np} refused — {len(_trig)} item(s) surfaced after this "
                f"pass's Scope and were never swept across the evidence ({_what}). The "
                f"response actions loop repeats until a pass surfaces nothing new: pass "
                f"{_L.current_pass(_entries_now) + 1} starts at Scope. Sweep each item "
                f"across every image / capture / host / profile in the case.")
            server_override["items"] = _trig[:20]
            _dirs()["priority_tools"] = []
            _np = SCOPE

    # C3. Phase coverage: Debrief before one full pass of the loop is a
    # methodology violation — a report written from Verify alone skipped the
    # systematic work the waypoints exist to force. Read from the trace's own
    # dair history, never from agent prose.
    if _np == DEBRIEF and _has_trace:
        try:
            _missing_phases = missing_report_phases(_entries_now)
        except Exception:
            _missing_phases = []
        if _missing_phases:
            _next = _missing_phases[0]
            server_override = _advance(
                _next, "debrief_refused_phase_coverage",
                f"phases never entered: {', '.join(_missing_phases)}",
                f"Server override: Debrief refused — the investigation never entered "
                f"{', '.join(_missing_phases)}. A defensible report requires a full pass of "
                f"the response actions loop (Verify → Scope → Collect → Analyze"
                f"{' → Recommend' if RECOMMEND in _missing_phases else ''} → Debrief); "
                f"transitioning to {_next} to do the work the waypoint exists for.")
            server_override["model_next_phase"] = DEBRIEF
            _np = _next

    # C4. The loop-exit decision. DAIR gives the exit to a decision-maker: in
    # pilot mode the operator's recorded decision is required; unattended, the
    # server records the default and says that no person signed it.
    _auto_exit_cid = 0
    if _static and _np == DEBRIEF and not _stopped:
        if _L.current_exit_decision(_entries_now) is None:
            from core.mode import operator_mode, PILOT
            if operator_mode() == PILOT:
                server_override = _hold(
                    "exit_decision_required",
                    "pilot mode: the operator's loop-exit decision is not recorded",
                    "Server override: Debrief refused — leaving the response actions loop is "
                    "the operator's decision. Present the loop status and the residual risks "
                    "(dair.scope_status), ask the operator, then record their answer: "
                    "dair.exit_decision(rationale=..., operator_text=<their words>).",
                    front=("dair.scope_status", "dair.exit_decision"))
                server_override["model_next_phase"] = DEBRIEF
                _np = ""
            else:
                try:
                    _auto_exit_cid = _flog.record_dair_decision(
                        _L.DECISION_LOOP_EXIT,
                        _exit_decision_fields(
                            _entries_now, "unattended_default",
                            "Unattended run: no operator present. The server recorded the "
                            "loop exit on the technical indicators alone; the residual risks "
                            "listed were accepted by default, not by a person."),
                        input_call_ids=input_call_ids)
                except Exception as _ee:
                    import sys as _syse
                    print(f"[TRUDI WARN] auto exit decision failed: {_ee}", file=_syse.stderr)

    # Evidence-aware prescription: the backend prescribes from a generic playbook
    # and can list tools that need an evidence kind this case lacks — vol.* with
    # no memory image, net.* with no capture, ez.*/tsk.* on a memory- or
    # PCAP-only case, live.* outside a live endpoint. Drop them from the work
    # order (recorded on the dair entry as server_filtered_tools) so the agent
    # is never handed a tool it cannot run and the work-order gates never make
    # it disposition one. Fail-open: nothing is dropped unless the evidence
    # inventory is determined; live-monitoring traces are never filtered.
    _filtered_tools: list = []
    try:
        _d0 = assessment.get("directives") or {}
        _pt0 = list(_d0.get("priority_tools") or [])
        if _pt0:
            _kept0, _filtered_tools = _filter_tools(_pt0, _kinds)
            if _filtered_tools:
                _d0["priority_tools"] = _kept0
                assessment["directives"] = _d0
    except Exception:
        _filtered_tools = []

    # Work-order completion on advance. A phase is left only when its work
    # order is done — a transition (push/pop) while the PRIOR dair_call's
    # priority_tools are neither run nor dispositioned is refused and the tools
    # re-issued. The unrun_priority_tools audit applied per-transition; Debrief
    # transitions are already governed by phase coverage + pre_report.
    if (server_override is None and assessment.get("transition_recommended")
            and str(assessment.get("stack_action")) in ("push", "pop")
            and str(assessment.get("next_phase") or "") != DEBRIEF):
        try:
            from tools._gates.work_order import _display as _display6
            _entries6 = getattr(_flog, "_entries", None) or []
            # Every tool prescribed in this phase, not just the latest order:
            # listing one at a time drip-fed the work order a round per tool.
            _outstanding = _unrun_phase_tools(_entries6, current, _kinds)
            if _outstanding:
                server_override = {"kind": "work_order_incomplete",
                                   "detail": f"unrun prescribed tools: {', '.join(_outstanding)}",
                                   "model_next_phase": assessment.get("next_phase"),
                                   "model_stack_action": assessment.get("stack_action")}
                assessment["transition_recommended"] = False
                assessment["stack_action"] = "stay"
                _d6 = assessment.get("directives") or {}
                _cur = list(_d6.get("priority_tools") or [])
                _d6["priority_tools"] = _outstanding + [t for t in _cur
                                                        if _display6(t) not in _outstanding]
                assessment["directives"] = _d6
                assessment["transition_rationale"] = (
                    f"Server override: work order incomplete — {len(_outstanding)} tool(s) "
                    f"DAIR prescribed for this phase were never run or dispositioned "
                    f"({', '.join(_outstanding)}). This is the complete list for the phase — "
                    f"run them all in one batch. A phase is entered to execute its work "
                    f"order, not to be passed through: run each, or settle it with "
                    f"misc.record_disposition(target_kind=\"tool\", reason=\"inapplicable\"|"
                    f"\"absent_from_evidence\"), before advancing."
                )
        except Exception as _e6:
            import sys as _sys6
            print(f"[TRUDI WARN] work-order advance gate failed: {_e6}", file=_sys6.stderr)

    # Verify is re-entered only when what would be verified is new (see
    # _DAIR_SYS). Anything else that needs more work is evidence gathering.
    if (str(assessment.get("stack_action") or "") == "push"
            and str(assessment.get("next_phase") or "") == VERIFY
            and current not in ("", VERIFY)
            and str(assessment.get("triage_reason") or "") not in TRIAGE_REASONS):
        assessment["next_phase"] = COLLECT
        redirect = {"kind": "verify_redirected", "from_phase": current,
                    "model_next_phase": VERIFY,
                    "triage_reason": assessment.get("triage_reason") or None}
        assessment["transition_rationale"] = (
            "Server override: Verify is re-entered only for a new evidence item, a changed "
            "case question or a refuted premise (triage_reason). More work on the same "
            "evidence is Collect. " + str(assessment.get("transition_rationale") or ""))
        server_override = ({**server_override, "verify_redirected": redirect}
                           if isinstance(server_override, dict) else redirect)

    tok_in  = backend_result.get("input_tokens", 0)
    tok_out = backend_result.get("output_tokens", 0)
    _ev_extra = {"evidence_kinds": _ev_profile.get("kinds") or [],
                 "evidence_determined": bool(_kinds)}
    if _filtered_tools:
        _ev_extra["server_filtered_tools"] = _filtered_tools
    if _filtered_challenges:
        _ev_extra["server_filtered_challenges"] = _filtered_challenges
    call_id = _log_dair(assessment, tok_in, tok_out, inputs=call_inputs,
                        input_call_ids=input_call_ids,
                        candidate_pivots=candidate_pivots,
                        extra=_ev_extra,
                        backend_meta=backend_result.get("backend_meta"),
                        parse_path=parse_path, server_override=server_override,
                        observed_principals=[{k: v for k, v in it.items() if k != "norm"}
                                             for it in ok_principals] or None,
                        observed_hosts=ok_hosts or None,
                        case_question=case_question or "")

    result = {
        **assessment,
        "success": True,
        "server_override": server_override,
        "typed_input_errors": typed_input_errors,
        "input_tokens": tok_in,
        "output_tokens": tok_out,
        "_trudi_call_id": call_id,
        "evidence_kinds": _ev_profile.get("kinds") or [],
    }
    if _filtered_tools:
        result["server_filtered_tools"] = _filtered_tools
        result["prescription_filtered"] = [f["tool"] for f in _filtered_tools]
    if _filtered_challenges:
        result["server_filtered_challenges"] = _filtered_challenges
    if candidate_pivots:
        result["candidate_pivots"] = candidate_pivots
    if _has_trace:
        # The server's typed view of the loop, so the agent sees why a
        # transition was made or refused without re-deriving it.
        try:
            _post = list(getattr(_flog, "_entries", None) or [])
            result["phase"] = _canon(getattr(_flog, "_current_phase", "") or current)
            result["loop"] = _L.loop_status(_post)
            if _static:
                from tools._gates._response_plan import plan_status as _plan_status
                from tools._gates._root_cause import root_cause_status as _rc_status
                _v = _L.latest_verification(_post)
                result["verification"] = ({"verdict": _v.get("verdict"), "risk": _v.get("risk"),
                                           "decided_by": _v.get("decided_by"),
                                           "call_id": _v.get("call_id")} if _v else None)
                result["response_plan"] = _plan_status(_post)
                result["root_cause"] = _rc_status(_post)["status"]
            if _auto_exit_cid:
                result["exit_decision_recorded"] = {"call_id": _auto_exit_cid,
                                                    "decided_by": "unattended_default"}
        except Exception as _es:
            import sys as _syss
            print(f"[TRUDI WARN] dair loop status failed: {_es}", file=_syss.stderr)
    if unread_items:
        result["unread_outputs"] = unread_items[:40]
    if ioc_leads:
        # The same leads the director saw, so the agent can act on them.
        try:
            from core.execution_log import log as _ilog
            from core.iocs import coverage as _ioc_cov
            _c = _ioc_cov(getattr(_ilog, "_entries", None) or [])
            result["ioc_coverage"] = {"counts": _c["counts"], "open": _c["open"][:20]}
        except Exception:
            pass
    return result


def _decision_maker(log, operator_text: str, what: str) -> tuple[str, dict | None, dict | None]:
    """(decided_by, operator_entry, refusal). A quoted operator statement must
    match a genuine operator entry in the trace; in pilot mode one is required;
    unattended, the decision is stamped `unattended_default`."""
    from core.mode import operator_mode, PILOT, find_operator_statement
    text = str(operator_text or "").strip()
    if text:
        hit = find_operator_statement(log, text)
        if hit is None:
            return "", None, {
                "success": False, "gate": "operator_decision_required",
                "error": (f"operator_text does not match any operator message in the trace. "
                          f"The {what} is the operator's decision: quote what they actually "
                          f"typed or selected (the harness records operator messages; the "
                          f"agent cannot write one).")}
        return "operator", hit, None
    if operator_mode() == PILOT:
        return "", None, {
            "success": False, "gate": "operator_decision_required",
            "error": (f"Pilot mode: the {what} is the operator's decision. Present your "
                      f"assessment, ask the operator, then pass operator_text=<their words>.")}
    return "unattended_default", None, None


@mcp.tool()
def dair_verify(
    verdict: str,
    premise: str,
    rationale: str,
    risk: str = "",
    evidence_call_ids: list[int] | None = None,
    classification: str = "",
    window: dict | None = None,
    missing: str = "",
    operator_text: str = "",
    input_call_ids: list[int] | None = None,
) -> dict:
    """
    Record the VERIFY & TRIAGE verdict — the gate between a detection and the
    response effort (DAIR). The server moves the phase; a dair_assess push out
    of Verify without a recorded verdict is refused.

    verdict:  continue — the detection is a real incident. Enters the response
                         actions loop at Scope (pass 1).
              stop     — it is not: a false positive, authorised activity, a
                         duplicate. Goes to Debrief for a close-out report.
              defer    — the available information cannot decide. Stays in
                         Verify; say what is `missing`.
    premise:  the detection (event of interest) being verified — what was
              observed, by what, when.
    rationale: why this verdict — what confirmed or ruled out compromise.
    risk:     low | medium | high | critical — the triage risk class from what
              is known now (REQUIRED for continue).
    evidence_call_ids: REQUIRED for continue / stop — the successful evidence
              tool calls that verified (or refuted) the detection.
    classification: REQUIRED for stop — false_positive | authorized_activity |
              duplicate | other.
    window:   REQUIRED for stop — {"start", "end"} ISO dates: the time window
              examined before closing.
    missing:  REQUIRED for defer — the information needed to decide.
    operator_text: the operator's own words for the triage decision. Pilot
              mode requires it (it must match an operator message in the
              trace). Unattended runs omit it and the decision is recorded as
              `unattended_default`.

    continue / stop are refused while a verification challenge from the latest
    dair_assess is still open — run its challenge_method, or settle it with
    misc.record_disposition(target_kind="challenge"|"tool", ...).
    """
    from core.execution_log import log
    from tools._gates import _loop as L
    from tools._gates._evidence_calls import is_evidence_tool_call
    v = (verdict or "").strip().lower()
    if v not in L.VERDICTS:
        return {"success": False, "gate": "typed_verdict",
                "error": f"verdict={verdict!r} is not valid — one of: {', '.join(L.VERDICTS)}"}
    if not getattr(log, "_path", None):
        return {"success": False, "gate": "dair_required",
                "error": "No active trace — call misc.start_execution_log first."}
    idx = log.index()
    if not (idx.by_type.get("dair_call") or []):
        return {"success": False, "gate": "dair_required",
                "error": "The verdict follows verification: call dair_assess first "
                         "(no dair_assess call in the trace)."}
    phase = _canon(getattr(log, "_current_phase", "") or "")
    # Outside Verify the verdict is recordable only when none exists yet (a
    # session resumed past the gate): it is recorded where the trace stands.
    if phase != VERIFY and L.latest_verification(getattr(log, "_entries", None) or []) is not None:
        return {"success": False, "gate": "verify_phase_required", "current_phase": phase,
                "error": (f"dair.verify records the Verify & Triage verdict and is only "
                          f"callable in Verify (current server-recorded phase: {phase or 'unknown'}). "
                          f"To re-verify — the premise proved false, or new evidence entered "
                          f"scope — have dair_assess push Verify with a triage_reason.")}
    missing_fields = [k for k, val in (("premise", premise), ("rationale", rationale))
                      if not str(val or "").strip()]
    r = (risk or "").strip().lower()
    if v == "continue" and r not in L.RISK_CLASSES:
        missing_fields.append("risk")
    if r and r not in L.RISK_CLASSES:
        return {"success": False, "gate": "typed_verdict",
                "error": f"risk={risk!r} is not valid — one of: {', '.join(L.RISK_CLASSES)}"}
    cls = (classification or "").strip().lower()
    if v == "stop":
        if cls not in L.STOP_CLASSIFICATIONS:
            missing_fields.append("classification")
        if not (isinstance(window, dict) and window.get("start") and window.get("end")):
            missing_fields.append("window")
    if v == "defer" and not str(missing or "").strip():
        missing_fields.append("missing")
    cids = sorted({int(c) for c in (evidence_call_ids or []) if c})
    if v in ("continue", "stop"):
        bad = [c for c in cids if not is_evidence_tool_call(idx.by_call_id.get(c) or {})]
        if not cids or bad:
            return {"success": False, "gate": "typed_verdict", "missing": ["evidence_call_ids"],
                    "error": ("A continue / stop verdict rests on evidence: pass "
                              "evidence_call_ids of the successful evidence tool calls that "
                              "verified or refuted the detection"
                              + (f" (not evidence tool calls: {bad})" if bad else ""))}
    if missing_fields:
        return {"success": False, "gate": "typed_verdict", "missing": missing_fields,
                "error": ("Missing / invalid: " + ", ".join(missing_fields) + ". continue needs "
                          "risk (" + "|".join(L.RISK_CLASSES) + "); stop needs classification ("
                          + "|".join(L.STOP_CLASSIFICATIONS) + ") and window={start, end}; "
                          "defer needs missing=<what information is needed>.")}
    entries = list(getattr(log, "_entries", None) or [])
    if v in ("continue", "stop"):
        try:
            from tools._gates.max_pass_cap import open_challenges, _latest_dair
            _ld = _latest_dair(entries)
            _open = open_challenges(entries, _ld) if _ld else []
        except Exception:
            _open = []
        if _open:
            return {"success": False, "gate": "verification_open_challenges",
                    "open_challenges": [{"claim": str(c.get("claim") or "")[:200],
                                         "challenge_method": c.get("challenge_method")}
                                        for c in _open[:10]],
                    "error": (f"{len(_open)} verification challenge(s) from the latest "
                              f"dair_assess are still open. Run each challenge_method, or "
                              f"settle it with misc.record_disposition(target_kind="
                              f"\"challenge\"|\"tool\", ...), then record the verdict. "
                              f"(verdict=\"defer\" is available when the evidence cannot decide.)")}
    decided_by, op_entry, refusal = ("unattended_default", None, None)
    if v != "defer":
        decided_by, op_entry, refusal = _decision_maker(log, operator_text, "triage decision")
        if refusal:
            return refusal
    fields = {"verdict": v, "risk": r, "premise": str(premise).strip()[:1000],
              "rationale": str(rationale).strip()[:1500], "evidence_call_ids": cids,
              "classification": cls if v == "stop" else "",
              "window": dict(window) if (v == "stop" and isinstance(window, dict)) else None,
              "missing": str(missing or "").strip()[:500] if v == "defer" else "",
              "decided_by": decided_by if v != "defer" else ""}
    if op_entry:
        fields["operator_statement"] = {
            "call_id": op_entry.get("call_id"),
            "content": str(op_entry.get("content") or op_entry.get("user_message") or "")[:500]}
    cid = log.record_dair_decision(L.DECISION_VERIFICATION, fields, input_call_ids=input_call_ids)
    out = {"success": True, "_trudi_call_id": cid, "verdict": v, "risk": r,
           "decided_by": fields["decided_by"]}
    if v == "continue" and phase != VERIFY:
        out["phase"] = phase
        out["next"] = "Verdict recorded; the investigation continues where it stands."
    elif v == "continue":
        log.record_phase_transition(SCOPE, "verify_continue", trigger="dair_verify",
                                    input_call_ids=[cid])
        out["phase"] = SCOPE
        out["loop_pass"] = L.current_pass(getattr(log, "_entries", None) or [])
        out["next"] = ("Response actions loop, pass 1, Scope: record the indicators known so "
                       "far (misc.record_ioc), then call dair_assess for the scoping work order.")
    elif v == "stop":
        log.record_phase_transition(DEBRIEF, "verify_stop", trigger="dair_verify",
                                    input_call_ids=[cid])
        out["phase"] = DEBRIEF
        out["next"] = ("Close-out: the verdict record is the documented reason. Run "
                       "reason.synthesize and reason.pre_report_check, then write the report.")
    else:
        out["phase"] = VERIFY
        out["next"] = ("Deferred: obtain what is missing, then record continue or stop. "
                       "Nothing has entered the response actions loop.")
    return out


@mcp.tool()
def dair_exit_decision(
    rationale: str,
    operator_text: str = "",
    input_call_ids: list[int] | None = None,
) -> dict:
    """
    Record the decision to EXIT the response actions loop (DAIR "knowing when to
    stop"): who decided, the technical indicators at that moment, and the
    residual risks accepted. The record is written in the trace and rendered in
    the report; Debrief follows.

    rationale: why the loop can end now.
    operator_text: the operator's own words. Pilot mode requires it (it must
        match an operator message in the trace). An operator may accept an
        indicator that was never swept as a residual risk. Unattended runs omit
        it: the decision is recorded as `unattended_default` and is refused
        while an unscoped indicator still requires another pass.

    The technical indicators and residual risks are COMPUTED from the trace
    (unscoped items, open scoping leads, parked dispositions, root-cause and
    response-plan status) — they are not arguments. Unattended runs do not need
    to call this: dair_assess records the default when it advances to Debrief.
    """
    from core.execution_log import log
    from tools._gates import _loop as L
    if not getattr(log, "_path", None):
        return {"success": False, "gate": "dair_required",
                "error": "No active trace — call misc.start_execution_log first."}
    entries = list(getattr(log, "_entries", None) or [])
    if not L.current_pass(entries):
        return {"success": False, "gate": "loop_not_entered",
                "error": "The response actions loop has not been entered — there is nothing "
                         "to exit. (A false positive is closed with dair.verify(verdict=\"stop\").)"}
    if not str(rationale or "").strip():
        return {"success": False, "gate": "typed_exit_decision", "missing": ["rationale"],
                "error": "rationale is required — why the loop can end now."}
    decided_by, op_entry, refusal = _decision_maker(log, operator_text, "loop-exit decision")
    if refusal:
        return refusal
    if decided_by != "operator":
        trig = L.iteration_required(entries)
        if trig:
            return {"success": False, "gate": "loop_iteration_required",
                    "unscoped_items": trig[:20],
                    "error": (f"{len(trig)} item(s) surfaced after this pass's Scope and were "
                              f"never swept across the evidence. Unattended, that risk cannot "
                              f"be accepted: run another pass (dair_assess will send the loop "
                              f"to Scope). An operator may accept it with operator_text.")}
    fields = _exit_decision_fields(entries, decided_by, rationale, op_entry)
    cid = log.record_dair_decision(L.DECISION_LOOP_EXIT, fields, input_call_ids=input_call_ids)
    return {"success": True, "_trudi_call_id": cid, "decided_by": decided_by,
            "loop_pass": fields["loop_pass"],
            "technical_indicators": fields["technical_indicators"],
            "residual_risks": fields["residual_risks"],
            "next": "Call dair_assess to move to Debrief."}


@mcp.tool()
def dair_scope_status() -> dict:
    """
    The computed SCOPE LEDGER of the investigation — the artifacts the DAIR
    Scope activity owns, derived from typed trace entries (nothing here is
    agent-authored, and nothing is written):

      indicators       the IOC inventory (misc.record_ioc), by type and status
      systems          hosts and principals surfaced (observed / candidate
                       pivots) and how each was settled
      timeline         findings that carry a time window, in order
      visibility_gaps  what the evidence could not show (typed dispositions,
                       unexamined attack-lifecycle phases)
      loop             pass number, unscoped items (iteration triggers), open
                       scoping leads, the exit decision in force
      verification     the Verify & Triage verdict in force
      response_plan    recommendations recorded / malicious IOCs with none
      root_cause       answered | settled | open

    Use it to plan a Scope pass, and to present the loop status to the operator
    before a loop-exit decision.
    """
    from core.execution_log import log
    from core import iocs as I
    from core.findings import active_findings
    from tools._gates import _loop as L
    from tools._gates._dispositions import index_from_entries, find_disposition
    from tools._gates._response_plan import plan_status
    from tools._gates._root_cause import root_cause_status
    if not getattr(log, "_path", None):
        return {"success": False, "gate": "dair_required",
                "error": "No active trace — call misc.start_execution_log first."}
    entries = list(getattr(log, "_entries", None) or [])
    didx = index_from_entries(entries)

    indicators = [{"key": k, "ioc_type": v.get("ioc_type"), "value": v.get("value"),
                   "status": v.get("status"), "techniques": v.get("techniques"),
                   "first_call_id": v.get("first_call_id")}
                  for k, v in I.ioc_state(entries).items()]

    systems: dict = {}
    for e in entries:
        if not (isinstance(e, dict) and e.get("type") == "dair_call"):
            continue
        for h in e.get("observed_hosts") or []:
            systems.setdefault(("host", str(h)), {"kind": "host", "value": str(h),
                                                  "first_call_id": e.get("call_id")})
        for it in e.get("observed_principals") or []:
            if isinstance(it, dict) and it.get("name"):
                systems.setdefault(("principal", str(it["name"])), {
                    "kind": "principal", "value": str(it["name"]),
                    "cue": it.get("cue"), "first_call_id": e.get("call_id")})
    for (kind, value), row in systems.items():
        d = find_disposition(didx, kind, value)
        row["disposition"] = d.get("reason") if d else None

    timeline = []
    for f in active_findings(entries):
        c = f.get("claim") if isinstance(f.get("claim"), dict) else {}
        w = c.get("window") if isinstance(c.get("window"), dict) else {}
        if w.get("start"):
            timeline.append({"start": w.get("start"), "end": w.get("end"),
                             "category": c.get("category"), "act": c.get("act"),
                             "tier": f.get("confidence"), "call_id": f.get("call_id"),
                             "description": str(f.get("description") or "")[:200]})
    timeline.sort(key=lambda r: str(r["start"]))

    gaps = [{"target_kind": e.get("target_kind"), "target_id": e.get("target_id"),
             "reason": e.get("reason"), "call_id": e.get("call_id")}
            for e in entries
            if isinstance(e, dict) and e.get("type") == "disposition"
            and str(e.get("reason") or "") in ("absent_from_evidence", "evidence_unavailable",
                                               "present_unparseable", "tool_unavailable",
                                               "controller_unknown", "undetermined")]
    try:
        from tools._gates._lifecycle import uncovered_phases
        unexamined = [label for (_pid, label, _h) in uncovered_phases(entries)]
    except Exception:
        unexamined = []

    v = L.latest_verification(entries)
    return {
        "success": True,
        "phase": _canon(getattr(log, "_current_phase", "") or ""),
        "verification": ({"verdict": v.get("verdict"), "risk": v.get("risk"),
                          "decided_by": v.get("decided_by"), "premise": v.get("premise"),
                          "call_id": v.get("call_id")} if v else None),
        "loop": L.loop_status(entries),
        "indicators": indicators,
        "systems": list(systems.values()),
        "timeline": timeline,
        "visibility_gaps": {"dispositions": gaps, "lifecycle_phases_not_examined": unexamined},
        "residual_risks": L.residual_risks(entries),
        "response_plan": plan_status(entries),
        "root_cause": root_cause_status(entries),
    }
