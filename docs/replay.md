# Replay script

Every investigation leaves a shell script that repeats it: every command, in order, with its exact arguments, the evidence hashes checked first, and the reasoning that was recorded around each step. An analyst who was not there can run it and watch the investigation happen again, one step at a time.

| File | When it is written |
|------|--------------------|
| `analysis/<CASE_ID>_replay.sh` | Kept current while the investigation runs (rewritten at most every 30 s, and at export). It exists at any moment, also for a run that never reaches its report. |
| `reports/<CASE_ID>_replay.sh` | Written by `misc.export_execution_log`, beside the exported trace. This is the copy to hand over. |

For a trace that has neither, or to regenerate one:

```
python -m tools.trudi_replay <trace.json | case directory> [-o script.sh]
```

The agent does nothing to produce it. The server writes it from the trace.

## Running it

```
./VANKO-2016-DAIR_replay.sh                    # interactive
./VANKO-2016-DAIR_replay.sh --list             # table of the steps (--search TEXT narrows it)
./VANKO-2016-DAIR_replay.sh --finding F-265    # only the steps one finding rests on
./VANKO-2016-DAIR_replay.sh --dry-run          # print every step and its reasoning; run nothing
./VANKO-2016-DAIR_replay.sh --help             # all options and keys
```

**Home screen.** The case question, when the investigation ran and how long it took, the number of commands and findings by tier, a bar per stage, and a check of this workstation: the evidence folder, the replay folder, the TRUDI checkout, each mount point (mounted or not, and which step mounts it), the external tools the investigation used (missing ones named), and whether the evidence hashes have been checked. From there: Enter starts, `h` checks the hashes, `f` follows a finding, `l` lists the steps.

**One step per screen.** A strip on top shows the running totals (matched, different, failed, skipped), the stage trail with the current stage marked, and a progress bar. Below it:

```
 ▌ WHY · the agent's note
 ▌ Looking for the covert account in the parsed user table.

 ┌─ Step 3 of 3 · read.output ─────────────────────────── Verify · call 8 · 01:07:56Z
 │  Read a produced-output file under analysis/, exports/ or reports/ and return the rows …
 │
 │  path   /cases/demo/analysis/registry/SAM/20261112010754/registry_UserAccounts.csv
 │         ↳ here: /cases/demo/replay/analysis/registry/SAM/20261112010754/registry_UserAccounts.csv
 │  query  defaultprinter
 │
 │  trudi read.output --output /cases/demo/analysis/registry/SAM/… query=defaultprinter
 │
 │  originally  ✓ call 8 · exit 0 · 2 lines
 │                sha256 4d21c04cecb451dc…
 │  needs       step 1 · ez.recmd_hive ✓ run in this replay
 │  supports     CONFIRMED  F-210 On 2016-06-18 the local account defaultprinter was used …
 └───

 ⏎ run  n next  s skip  p back  o original  / search  f findings  l list  ? help  q quit ▸
```

Colour carries meaning: the card's rail takes the colour of its stage, flags in a command are tinted, a relocated path is shown in green under the recorded one, finding tiers are badges (green confirmed, yellow likely, magenta suspected), and the terms a step searched for are highlighted in its output. Long reasoning blocks from the director and the reviewer are folded to a few lines; `w` unfolds them.

Running a step shows a spinner with the elapsed time and how long it took originally (Ctrl-C stops the step, not the script), then the output with line numbers, one line per comparison, and a verdict badge: `✓ MATCH`, `≠ DIFFERS` (with the first lines of the diff when the original output is at hand), `✗ FAILED`.

| Key | Does |
|-----|------|
| Enter | Run the step; once it has run, go on to the next |
| `r` | Run it again |
| `n` / `p`, arrows | Next / previous step, without running |
| `s` | Skip (recorded as skipped) |
| `g N`, or just the number | Go to step N |
| `/text` | Jump to the next step that mentions the text (tool, command, parameters, the agent's note) |
| `o` | The original output: complete when the original case folder is present, its beginning otherwise |
| `v` | The replay's full output, in a pager |
| `d` | Diff of the original output against the replay's |
| `w` | Fold / unfold the reasoning |
| `f` | List the findings and follow one: only the steps it rests on are walked, plus the steps those read from |
| `x` | Stop following |
| `l` | List the steps, by stage, with what has been replayed |
| `c` | Print the command as it would run on this workstation, ready to copy |
| `h` | Check the evidence hashes |
| `!` | A shell with the replay's variables set (`CASE`, `EVIDENCE`, `OUT`, the mount points) |
| `a` | Run all the remaining steps |
| `?` / `q` | Help / quit, with a summary |

Keys are single presses on a terminal. What was replayed is remembered per replay folder: `--resume` continues after the last completed step, and a later session shows the earlier results. Quitting writes `replay_report.md` to the replay folder: the environment, the hash check, the totals, and one row per step.

Other options: `--from N --to N`, `--only N,N`, `--stage Analyze`, `--yes` (unattended), `--verify-only` (hashes, then exit; status 1 on a mismatch or a missing file), `--expand`, `--scroll` (do not clear the screen between steps), `--ascii`, `--no-color`.

## What each step shows

- **The reasoning before it.** Everything recorded between the previous command and this one: the agent's narration (`WHY`), the director's stage decisions and work order (`DIRECTOR`, `DECISION`, `STAGE`), hypotheses and reviewer verdicts (`REVIEWER`), findings (`FINDING`), indicators, items settled without a finding (`SETTLED`), corrections, and refusals that explain the next step (`REFUSED`).
- **The command.** The tool and the parameters it was called with, and the external command lines it ran, exactly as they ran.
- **What it returned at the time.** Exit code, line count, the SHA-256 of its output, the tables it wrote and their row counts.
- **What it needs.** A step that reads what an earlier step wrote (a query over a parsed table) names that step and says whether it has been run in this replay folder.
- **What it follows from, and which findings rest on it.**
- **A one-line description of the tool**, taken from TRUDI's own tool documentation.

After the last command the script prints the closing reasoning and the standing findings, each with the steps it rests on.

## Two ways to run a step

| Mode | What runs | Needs |
|------|-----------|-------|
| `trudi` | The TRUDI tool is called again with the recorded parameters. Complete: it covers tools that work in Python, such as `read.output` queries, the pattern of `strings.grep`, the device inventory and the chat export. | A TRUDI checkout (`--trudi DIR`, `--python PATH`) |
| `native` | The recorded external command lines are run directly. A tool with no external command cannot be run, and a tool that filters a command's output in Python is run unfiltered and not compared. | Only the forensic binaries |

`--mode auto` (the default) uses `trudi` when a checkout is found and `native` otherwise.

A replayed tool call runs the tool function directly: no agent, no director and no gates. It writes to its own trace and cache under the replay folder, so a replay never touches a live investigation.

## Comparing with the original run

| Verdict | Meaning |
|---------|---------|
| ✓ identical | The SHA-256 of the output equals the recorded one. In `trudi` mode the comparison is repeated with relocated paths mapped back, so output that prints a path still matches after relocation. |
| ✓ same tables | The console text differs (parsers print run times), but the step wrote the same output tables with the same row counts. |
| ≠ differs | The step ran and returned something else. Compare `<replay folder>/steps/` with the original output. |
| ✗ failed | The step failed, or exited differently from the original run. |

A step that failed originally and fails again counts as a match. The status of every step is appended to `<replay folder>/replay_status.tsv`.

## Running it somewhere else

The script text is the record: commands are written with the paths they had. Relocation happens at run time.

| Option or variable | Default | |
|--------------------|---------|---|
| `--case DIR` / `CASE` | the original case folder | |
| `--evidence DIR` / `EVIDENCE` | `<case>/evidence` | Read only |
| `--out DIR` / `OUT` | `<case>/replay` | Everything the replay writes. The original `analysis/`, `exports/` and `reports/` are mapped into it, so nothing is overwritten. It must not be inside the evidence. |
| `MNT_…` | each mount point the investigation used | For example `MNT_VANKO=/mnt/other ./…_replay.sh`. `--help` lists them. |
| `--map FROM=TO` | | Any other path prefix |

Mount steps are part of the record and are replayed like any other step. A parser that names its output folder by run time (RECmd) writes to a different folder on replay; a later step that reads from the original folder is pointed at the replay's own and says so.

## What is not replayed

- **Model calls.** `reason.*` and `dair.*` are not deterministic. Their recorded conclusions are shown as annotations.
- **Recording calls.** Findings, indicators, dispositions, decisions and recommendations are shown from their own trace entries.
- **Live queries.** `live.*` and `velo.*` answered for one moment on one system. They are shown, not re-run. `enrich.*` lookups are re-run and flagged, because the service may answer differently.
- **Shell commands the agent typed itself.** Shown and offered at the prompt; an unattended run skips them unless `--include-shell` is given.
- **A parameter that was redacted or too long to record.** Passwords and keys are never written to the trace. Such a step falls back to its external command, or is shown only.

## What the trace records for this

On every `tool_call` entry (`core/executor.py`, `core/middleware.py`, `core/execution_log.py`):

| Field | |
|-------|---|
| `argv` (`argv_more`) | The exact argument vector(s). `cmd` is the same joined by spaces for display and cannot be split back when an argument holds a space. |
| `cwd`, `env`, `stdout_file` | Working directory, environment overrides (secret-looking values redacted), and the file stdout was redirected to. |
| `stdout_sha256` | Hash of the complete stdout. For a tool that works in Python, of the text it recorded. |
| `argv_filtered` | The recorded output is the tool's filtered result, not the command's raw output. |
| `mcp_args` | The parameters the tool was called with, without the narration. |
| `mcp_call` | One id shared by every entry a single tool call wrote. |

**Older traces.** A trace written before these fields existed still gets a script. Its commands are rebuilt from the display string and marked `LEGACY`: an argument that contains a space may be split wrongly, so check those steps before running them. Tools that work inside TRUDI are shown but cannot be re-run from such a trace.

`TRUDI_REPLAY_SCRIPT=0` turns the script off; `TRUDI_REPLAY_REFRESH_SECONDS` changes the refresh interval.
