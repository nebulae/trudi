# ════════════════════════════════════════════════════════════════════════════
# TRUDI replay runtime — embedded verbatim in every generated replay script
# (tools/_replay.py). Plain bash 4.4+ and coreutils; no other dependency.
# The generated data (steps, findings, hashes) follows this block.
# ════════════════════════════════════════════════════════════════════════════
declare -a STEP_CALL STEP_STAGE STEP_TOOL STEP_KIND STEP_TITLE STEP_TRUDI STEP_NATIVE STEP_SUDO
declare -a STEP_RUN STEP_OK STEP_WHEN STEP_ELAPSED STEP_LINES STEP_ORIGFULL STEP_FOLLOWS STEP_FIND
declare -a STEP_HL STEP_HAY STEP_NEEDS STATUS TOOK F_ID F_TIER F_TEXT F_STEPS
MODE=auto; ASSUME_YES=0; DRY=0; LIST=0; FROM=1; TO=0; ONLY=""; STAGE_FILTER=""; SEARCH=""
DO_HASH=auto; HASH_ONLY=0; INCLUDE_SHELL=0; RESUME=0; PREVIEW=24; SCROLL=0; ASCII=0; EXPAND=0
FOLLOW=0; FINDING_OPT=""; INTERACTIVE=0; HASH_DONE=0; PREREQ=""

usage() {
  cat <<'__USAGE__'
Replay a TRUDI investigation step by step.

RUNNING
  (no option)         interactive: a home screen, then one step per screen
  --list              table of the steps, then exit       (--search TEXT narrows it)
  --dry-run           print every step and its reasoning; run nothing
  --yes               run every step without asking (shell steps the agent typed
                      itself are skipped unless --include-shell)
  --verify-only       check the recorded evidence hashes and exit

WHICH STEPS
  --from N / --to N   a range of steps
  --only N[,N…]       just these steps
  --stage NAME        the steps of one stage (Verify, Scope, Collect, Analyze …)
  --finding ID        the steps one finding rests on (for example F-265)
  --resume            continue after the last step completed in this replay folder

HOW A STEP RUNS
  --mode auto|trudi|native
                      trudi  = call the TRUDI tool again with the recorded parameters
                               (complete; needs a TRUDI checkout)
                      native = run the recorded external command lines only
                      auto   = trudi when available, else native          [default]
  --hash / --no-hash  check the evidence hashes first in an unattended run

WHERE THINGS ARE
  --case DIR          the case folder on this workstation      [$CASE]
  --evidence DIR      the evidence folder                      [$EVIDENCE]
  --out DIR           where the replay writes                  [$OUT]
  --trudi DIR         the TRUDI checkout                       [$TRUDI_HOME]
  --python PATH       the Python that runs TRUDI               [$TRUDI_PY]
  --map FROM=TO       remap any other path prefix (repeatable)

DISPLAY
  --preview N         lines of each step's output to show      [24]
  --expand            never fold long reasoning blocks
  --scroll            do not clear the screen between steps
  --ascii             plain ASCII, no box-drawing characters
  --no-color          (or NO_COLOR=1)

KEYS at a step
  Enter   run the step (or go on, once it has run)      r   run it again
  n / p   next / previous step, without running          s   skip (recorded as skipped)
  g N     go to step N                                   / T search the steps for T
  o       the original output                            v   the replay's full output
  d       diff: original output against the replay's     w   fold / unfold the reasoning
  f       findings — follow one through its steps        x   stop following
  l       list the steps                                 c   the command, ready to copy
  h       check the evidence hashes                      !   a shell with the replay's variables
  a       run all the remaining steps                    ?   this help          q   quit
__USAGE__
  local i
  [ "${#MOUNT_FROM[@]}" -gt 0 ] && printf '\nMOUNT POINTS (set the variable to relocate one)\n'
  for i in "${!MOUNT_FROM[@]}"; do
    printf '  %-22s %s=%s\n' "${MOUNT_FROM[$i]}" "${MOUNT_VAR[$i]}" "${MOUNT_TO[$i]}"
  done
}

EXTRA_FROM=(); EXTRA_TO=()
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --list) LIST=1 ;;
      --dry-run) DRY=1; EXPAND=1; SCROLL=1 ;;
      --yes|-y) ASSUME_YES=1; SCROLL=1 ;;
      --from) FROM=$2; DO_HASH_DEFAULT=no; shift ;;
      --to) TO=$2; shift ;;
      --only) ONLY=",$2,"; DO_HASH_DEFAULT=no; shift ;;
      --stage) STAGE_FILTER=$2; DO_HASH_DEFAULT=no; shift ;;
      --finding) FINDING_OPT=$2; DO_HASH_DEFAULT=no; shift ;;
      --search) SEARCH=${2,,}; shift ;;
      --resume) RESUME=1; DO_HASH_DEFAULT=no ;;
      --mode) MODE=$2; shift ;;
      --hash) DO_HASH=yes ;;
      --no-hash) DO_HASH=no ;;
      --verify-only) HASH_ONLY=1; SCROLL=1 ;;
      --include-shell) INCLUDE_SHELL=1 ;;
      --case) CASE=$2; shift ;;
      --evidence) EVIDENCE=$2; EVIDENCE_SET=1; shift ;;
      --out) OUT=$2; OUT_SET=1; shift ;;
      --trudi) TRUDI_HOME=$2; shift ;;
      --python) TRUDI_PY=$2; shift ;;
      --map) EXTRA_FROM+=("${2%%=*}"); EXTRA_TO+=("${2#*=}"); shift ;;
      --preview) PREVIEW=$2; shift ;;
      --expand) EXPAND=1 ;;
      --scroll) SCROLL=1 ;;
      --ascii) ASCII=1 ;;
      --no-color) NO_COLOR=1 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
    esac
    shift
  done
  [ "$TO" -gt 0 ] 2>/dev/null || TO=$N_STEPS
  if [ "$DO_HASH" = auto ]; then DO_HASH=${DO_HASH_DEFAULT:-yes}; fi
  case "$MODE" in auto|trudi|native) ;; *) echo "--mode must be auto, trudi or native" >&2; exit 2 ;; esac
}

# ── look ─────────────────────────────────────────────────────────────────────
look() {
  if [ -z "${NO_COLOR:-}" ] && { [ -t 1 ] || [ -n "${FORCE_COLOR:-}" ]; }; then
    C_0=$'\e[0m'; C_B=$'\e[1m'; C_DIM=$'\e[2m'; C_IT=$'\e[3m'; C_UL=$'\e[4m'
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[94m'; C_MAG=$'\e[35m'; C_CYN=$'\e[36m'
    C_WHT=$'\e[97m'; C_GRY=$'\e[90m'
    B_GRN=$'\e[1;30;42m'; B_YEL=$'\e[1;30;43m'; B_RED=$'\e[1;97;41m'; B_BLU=$'\e[1;97;44m'
    B_MAG=$'\e[1;97;45m'; B_GRY=$'\e[30;47m'; B_CYN=$'\e[1;30;46m'
    export GREP_COLORS='ms=1;30;43'
  else
    C_0=; C_B=; C_DIM=; C_IT=; C_UL=; C_RED=; C_GRN=; C_YEL=; C_BLU=; C_MAG=; C_CYN=; C_WHT=; C_GRY=
    B_GRN=; B_YEL=; B_RED=; B_BLU=; B_MAG=; B_GRY=; B_CYN=
  fi
  if [ "$ASCII" = 1 ] || ! locale charmap 2>/dev/null | grep -qi 'utf-\?8'; then
    G_V='|'; G_TL='+'; G_BL='+'; G_ML='+'; G_H='-'; G_OK='ok'; G_NE='!='; G_BAD='XX'; G_DOT='-'
    G_BAR='|'; G_ARROW='>'; G_FULL='='; G_EMPTY='.'; G_RET='Enter'; G_ELL='...'; G_HERE='->'; G_CUR='>'
    SPIN=('|' '/' '-' '\'); G_BLOCK='#'
  else
    G_V='│'; G_TL='┌'; G_BL='└'; G_ML='├'; G_H='─'; G_OK='✓'; G_NE='≠'; G_BAD='✗'; G_DOT='·'
    G_BAR='▌'; G_ARROW='▸'; G_FULL='━'; G_EMPTY='─'; G_RET='⏎'; G_ELL='…'; G_HERE='↳'; G_CUR='▶'
    SPIN=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'); G_BLOCK='█'
  fi
  local cols
  cols=${COLUMNS:-$(tput cols 2>/dev/null || echo 100)}
  [ "$cols" -gt 0 ] 2>/dev/null || cols=100
  W=$((cols - 2)); [ "$W" -gt 112 ] && W=112; [ "$W" -lt 64 ] && W=64
  RC=$C_GRY
  return 0
}
say() { printf '%s\n' "$*"; }
rep() { local s; printf -v s '%*s' "$2" ''; REPLY=${s// /$1}; }          # rep CHAR N → REPLY
cls() { if [ "$INTERACTIVE" = 1 ] && [ "$SCROLL" = 0 ] && [ -t 1 ]; then printf '\e[H\e[2J'; else say ""; fi; }
stage_color() {
  case "${1,,}" in
    verify|triage) SC=$C_BLU ;; scope|scan) SC=$C_CYN ;; collect|contain) SC=$C_GRN ;;
    analyze|eradicate) SC=$C_MAG ;; recommend|recover) SC=$C_YEL ;; debrief|report) SC=$C_WHT ;;
    *) SC=$C_GRY ;;
  esac
}
stage_blurb() {
  case "${1,,}" in
    verify|triage) REPLY="is the detection a real incident, and how much does it matter?" ;;
    scope|scan) REPLY="where does the incident reach? indicators swept across all the evidence" ;;
    collect|contain) REPLY="collect and preserve the evidence, most volatile first" ;;
    analyze|eradicate) REPLY="what happened, and how did they get in?" ;;
    recommend|recover) REPLY="response recommendations — nothing is performed" ;;
    debrief|report) REPLY="closure: synthesis, final checks, the report" ;;
    *) REPLY="" ;;
  esac
}
tier_badge() {  # TIER → REPLY (a coloured badge)
  case "$1" in
    CONFIRMED) REPLY="${B_GRN} CONFIRMED ${C_0}" ;; LIKELY) REPLY="${B_YEL} LIKELY ${C_0}" ;;
    SUSPECTED) REPLY="${B_MAG} SUSPECTED ${C_0}" ;; *) REPLY="${B_GRY} ${1:-?} ${C_0}" ;;
  esac
}
tint() {  # highlight tiers and step references inside a line → REPLY
  local s=$1
  s=${s//\[CONFIRMED\]/"${C_GRN}${C_B}[CONFIRMED]${C_0}"}
  s=${s//\[LIKELY\]/"${C_YEL}${C_B}[LIKELY]${C_0}"}
  s=${s//\[SUSPECTED\]/"${C_MAG}${C_B}[SUSPECTED]${C_0}"}
  s=${s//\(step /"${C_B}(step "}; s=${s//\[malicious\]/"${C_RED}${C_B}[malicious]${C_0}"}
  s=${s//\[suspicious\]/"${C_YEL}[suspicious]${C_0}"}
  REPLY=$s
}
rl() { printf ' %s%s%s  %s\n' "$RC" "$G_V" "$C_0" "$*"; }                 # a line on the card's rail
bar() {  # bar CORNER LEFT_PLAIN LEFT_SHOWN RIGHT_PLAIN RIGHT_SHOWN
  local n=$((W - ${#2} - ${#4} - 6)); [ "$n" -lt 3 ] && n=3
  rep "$G_H" "$n"
  printf ' %s%s%s%s %s %s%s%s %s\n' "$RC" "$1" "$G_H" "$C_0" "$3" "$RC" "$REPLY" "$C_0" "$5"
}

# note LABEL  (body on stdin) — one block of recorded reasoning
note() {
  local label=$1 color title="" max=0 line n=0 lines=()
  while IFS= read -r line || [ -n "$line" ]; do lines+=("$line"); done
  case "$label" in
    WHY) color=$C_CYN; title="WHY $G_DOT the agent's note" ;;
    OPERATOR) color=$C_CYN; title="OPERATOR $G_DOT what the operator said" ;;
    PROBE) color=$C_CYN; title="PROBE $G_DOT an exploratory look" ;;
    DIRECTOR) color=$C_BLU; title="DIRECTOR $G_DOT stage and work order"; max=6 ;;
    DECISION) color=$C_YEL; title="DECISION" ;;
    STAGE) color=$C_YEL; title="STAGE CHANGE" ;;
    REVIEWER|REVIEW) color=$C_GRY; title="REVIEWER $G_DOT model call, recorded, not re-run"; max=6 ;;
    FINDING) color=$C_MAG; title="FINDING" ;;
    INDICATOR) color=$C_RED; title="INDICATOR"; max=4 ;;
    SETTLED) color=$C_GRY; title="SETTLED without a finding"; max=4 ;;
    RECOMMEND) color=$C_GRN; title="RECOMMENDATION $G_DOT not performed"; max=4 ;;
    REFUSED) color=$C_RED; title="REFUSED" ;;
    CORRECTION) color=$C_RED; title="CORRECTION $G_DOT the agent changed its mind" ;;
    ABANDONED|RETRACTED) color=$C_RED; title=$label ;;
    QUESTION) color=$C_WHT; title="THE QUESTION" ;;
    *) color=$C_GRY; title=$label ;;
  esac
  printf ' %s%s%s %s%s\n' "$color" "$C_B" "$G_BAR" "$title" "$C_0"
  for line in "${lines[@]}"; do
    n=$((n + 1))
    if [ "$EXPAND" = 0 ] && [ "$max" -gt 0 ] && [ "${#lines[@]}" -gt $((max + 2)) ] && [ "$n" -gt "$max" ]; then
      printf ' %s%s%s %s%s %d more lines %s w unfolds%s\n' "$color" "$G_BAR" "$C_0" "$C_DIM" "$G_ELL" \
        "$(( ${#lines[@]} - max ))" "$G_DOT" "$C_0"
      FOLDED=1; break
    fi
    tint "$line"
    case "$label" in
      DIRECTOR|REVIEWER|REVIEW|SETTLED) printf ' %s%s%s %s%s%s\n' "$color" "$G_BAR" "$C_0" "$C_DIM" "$REPLY" "$C_0" ;;
      *) printf ' %s%s%s %s\n' "$color" "$G_BAR" "$C_0" "$REPLY" ;;
    esac
  done
  say ""
}

# ── path maps: the record keeps the original paths; these relocate them at run time ──
MAP_FROM=(); MAP_TO=(); MAP_ARGS=()
build_maps() {
  local i
  MAP_FROM=(); MAP_TO=(); MAP_ARGS=()
  for i in "${!EXTRA_FROM[@]}"; do MAP_FROM+=("${EXTRA_FROM[$i]}"); MAP_TO+=("${EXTRA_TO[$i]}"); done
  if [ -n "$ORIG_CASE" ]; then
    MAP_FROM+=("$ORIG_CASE/evidence"); MAP_TO+=("$EVIDENCE")
    MAP_FROM+=("$ORIG_CASE/analysis"); MAP_TO+=("$OUT/analysis")
    MAP_FROM+=("$ORIG_CASE/exports");  MAP_TO+=("$OUT/exports")
    MAP_FROM+=("$ORIG_CASE/reports");  MAP_TO+=("$OUT/reports")
    MAP_FROM+=("$ORIG_CASE");          MAP_TO+=("$CASE")
  fi
  for i in "${!MOUNT_FROM[@]}"; do MAP_FROM+=("${MOUNT_FROM[$i]}"); MAP_TO+=("${MOUNT_TO[$i]}"); done
  for i in "${!MAP_FROM[@]}"; do MAP_ARGS+=(--map "${MAP_FROM[$i]}=${MAP_TO[$i]}"); done
}
# remap STRING → REPLY. Two passes through placeholders, so a replacement is never re-replaced.
remap() {
  local s=$1 i
  for i in "${!MAP_FROM[@]}"; do
    [ "${MAP_FROM[$i]}" = "${MAP_TO[$i]}" ] && continue
    s=${s//"${MAP_FROM[$i]}"/$'\x01'"$i"$'\x02'}
  done
  for i in "${!MAP_FROM[@]}"; do s=${s//$'\x01'"$i"$'\x02'/"${MAP_TO[$i]}"}; done
  REPLY=$s
}
sha_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
now_ms() { if [ -n "${EPOCHREALTIME:-}" ]; then local t=${EPOCHREALTIME/[.,]/}; REPLY=$((t / 1000)); else REPLY=$(( $(date +%s) * 1000 )); fi; }
fmt_ms() { local ms=$1; if [ "$ms" -lt 60000 ]; then printf -v REPLY '%d.%d s' $((ms / 1000)) $((ms % 1000 / 100)); else printf -v REPLY '%d min %d s' $((ms / 60000)) $((ms % 60000 / 1000)); fi; }

# ── the card: one step ───────────────────────────────────────────────────────
CARD_LABEL=""
c_row() {  # c_row LABEL TEXT [dim]
  local lab=$1; [ "$lab" = "$CARD_LABEL" ] && lab=""; CARD_LABEL=$1
  if [ "${3:-}" = dim ]; then rl "$(printf '%s%-11s%s %s%s%s' "$C_GRY" "$lab" "$C_0" "$C_DIM" "$2" "$C_0")"
  else rl "$(printf '%s%-11s%s %s' "$C_GRY" "$lab" "$C_0" "$2")"; fi
}
c_doc() { local d=$1; [ "${#d}" -gt $((W - 6)) ] && d="${d:0:$((W - 7))}$G_ELL"; rl "${C_DIM}${C_IT}${d}${C_0}"; rl ""; }
ran_here() { case "${STATUS[$1]:-}" in match|ran|differs) return 0 ;; *) return 1 ;; esac; }
c_needs() {  # the earlier steps whose output this one reads
  local s
  for s in "$@"; do
    if ran_here "$s"; then c_row "needs" "step $s $G_DOT ${STEP_TOOL[$s]} ${C_GRN}${G_OK} run in this replay${C_0}"
    else c_row "needs" "${C_YEL}step $s $G_DOT ${STEP_TOOL[$s]} — not run in this replay folder yet; this step reads its output (g $s goes there)${C_0}"; fi
  done
}
c_params() {
  local k v w=0 i ks=() vs=()
  while IFS=$'\t' read -r k v || [ -n "$k" ]; do ks+=("$k"); vs+=("$v"); [ "${#k}" -gt "$w" ] && w=${#k}; done
  for i in "${!ks[@]}"; do
    rl "$(printf '%s%-*s%s  %s' "$C_CYN" "$w" "${ks[$i]}" "$C_0" "${vs[$i]}")"
    remap "${vs[$i]}"
    [ "$REPLY" = "${vs[$i]}" ] || rl "$(printf '%-*s  %s%s here: %s%s' "$w" "" "$C_GRN" "$G_HERE" "$REPLY" "$C_0")"
  done
  rl ""
}
hl_cmd() {  # colour one command line → REPLY
  local toks tok out="" head=1
  read -ra toks <<< "$1"
  for tok in "${toks[@]}"; do
    if [ "$head" = 1 ]; then
      case "$tok" in
        sudo|env|timeout|nice) out+="${C_YEL}${tok}${C_0} " ;;
        *=*) out+="${C_GRY}${tok}${C_0} " ;;
        *) out+="${C_B}${C_WHT}${tok}${C_0} "; head=0 ;;
      esac
    else
      case "$tok" in
        -*) out+="${C_CYN}${tok}${C_0} " ;;
        \;|\||\&\&|\>|\>\>|2\>\&1) out+="${C_YEL}${tok}${C_0} "; head=1 ;;
        *) out+="${tok} " ;;
      esac
    fi
  done
  REPLY=${out% }
}
c_cmds() {  # c_cmds KIND ; command lines on stdin (a line starting with two spaces is an annotation)
  local kind=$1 line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "  "*) rl "  ${C_DIM}${line#  }${C_0}" ;;
      *) if [ "$kind" = internal ]; then rl "${C_GRY}trudi${C_0} ${C_DIM}${line}${C_0}"
         else hl_cmd "$line"; rl "${C_GRN}${C_B}\$${C_0} $REPLY"
              remap "$line"; [ "$REPLY" = "$line" ] || rl "  ${C_GRN}${G_HERE} here: ${REPLY}${C_0}"; fi ;;
    esac
  done
  rl ""
}
c_orig() {  # c_orig ok|bad|sub TEXT
  case "$1" in
    ok) c_row originally "${C_GRN}${G_OK}${C_0} $2" ;;
    bad) c_row originally "${C_RED}${G_BAD} FAILED${C_0} $2" ;;
    *) c_row originally "  $2" dim ;;
  esac
}
c_follows() { local s out=""; for s in "$@"; do out+="step $s $G_DOT "; done; c_row "follows" "${out% $G_DOT }"; }
c_supports() {
  local i room=$((W - 34))
  for i in "$@"; do
    tier_badge "${F_TIER[$i]}"
    c_row supports "$REPLY ${C_B}${F_ID[$i]}${C_0} ${F_TEXT[$i]:0:$room}$G_ELL"
  done
}
c_flag() { c_row "note" "${C_YEL}$1${C_0}"; }

counts() {  # → CNT_MATCH CNT_DIFF CNT_BAD CNT_SKIP CNT_OTHER
  local n k; CNT_MATCH=0; CNT_DIFF=0; CNT_BAD=0; CNT_SKIP=0; CNT_OTHER=0
  for ((n = 1; n <= N_STEPS; n++)); do
    k=${STATUS[$n]:-}
    case "$k" in match|ran) CNT_MATCH=$((CNT_MATCH + 1)) ;; differs) CNT_DIFF=$((CNT_DIFF + 1)) ;;
      failed|interrupted) CNT_BAD=$((CNT_BAD + 1)) ;; skipped) CNT_SKIP=$((CNT_SKIP + 1)) ;;
      "") ;; *) CNT_OTHER=$((CNT_OTHER + 1)) ;; esac
  done
}
STAGES=()
stage_list() { local n s last=""; STAGES=(); for ((n = 1; n <= N_STEPS; n++)); do s=${STEP_STAGE[$n]}
  [ -n "$s" ] && [ "$s" != "$last" ] && { STAGES+=("$s:$n"); last=$s; }; done; }
header() {  # the strip above every step
  local n=$1 i s crumb="" done_n=$(( (n - 1) * 40 / (N_STEPS > 0 ? N_STEPS : 1) )) right
  counts
  right="${C_GRN}${G_OK} ${CNT_MATCH}${C_0}  ${C_YEL}${G_NE} ${CNT_DIFF}${C_0}  ${C_RED}${G_BAD} ${CNT_BAD}${C_0}  ${C_GRY}skipped ${CNT_SKIP}${C_0}"
  printf ' %sTRUDI replay%s %s %s%s%s    %s' "$C_B" "$C_0" "$G_DOT" "$C_B" "$CASE_ID" "$C_0" "$right"
  [ "$FOLLOW" -gt 0 ] && printf '    %s following %s %s' "$B_MAG" "${F_ID[$FOLLOW]}" "$C_0"
  [ -n "$STAGE_FILTER" ] && printf '    %s stage %s %s' "$B_BLU" "$STAGE_FILTER" "$C_0"
  printf '\n '
  for i in "${!STAGES[@]}"; do
    s=${STAGES[$i]}; local name=${s%%:*} from=${s##*:} next=$((N_STEPS + 1))
    [ $((i + 1)) -lt "${#STAGES[@]}" ] && next=${STAGES[$((i + 1))]##*:}
    stage_color "$name"
    if [ "$n" -ge "$from" ] && [ "$n" -lt "$next" ]; then crumb+="${SC}${C_B}${C_UL}${name}${C_0}"
    else crumb+="${C_GRY}${name}${C_0}"; fi
    [ $((i + 1)) -lt "${#STAGES[@]}" ] && crumb+=" ${C_GRY}${G_ARROW}${C_0} "
  done
  printf '%s\n ' "$crumb"
  rep "$G_FULL" "$done_n"; printf '%s%s%s' "$C_CYN" "$REPLY" "$C_0"
  rep "$G_EMPTY" $((40 - done_n)); printf '%s%s%s' "$C_GRY" "$REPLY" "$C_0"
  printf '  step %s%d%s of %d\n\n' "$C_B" "$n" "$C_0" "$N_STEPS"
}
status_badge() {  # STATUS → REPLY
  case "${1:-}" in
    match) REPLY="${B_GRN} ${G_OK} MATCH ${C_0}" ;;
    ran) REPLY="${B_CYN} ${G_OK} RAN ${C_0}" ;;
    differs) REPLY="${B_YEL} ${G_NE} DIFFERS ${C_0}" ;;
    failed) REPLY="${B_RED} ${G_BAD} FAILED ${C_0}" ;;
    interrupted) REPLY="${B_RED} INTERRUPTED ${C_0}" ;;
    unavailable) REPLY="${B_GRY} NOT RUN HERE ${C_0}" ;;
    skipped) REPLY="${B_GRY} SKIPPED ${C_0}" ;;
    record) REPLY="${B_GRY} RECORD ONLY ${C_0}" ;;
    *) REPLY="" ;;
  esac
}
show_step() {
  local n=$1 left right prev=$(( $1 - 1 ))
  cls
  [ "$INTERACTIVE" = 1 ] && header "$n"
  stage_color "${STEP_STAGE[$n]}"
  local banner=0
  if [ "$prev" -lt 1 ] || [ "${STEP_STAGE[$prev]}" != "${STEP_STAGE[$n]}" ] || [ "$n" = "$FIRST_SHOWN" ]; then banner=1; fi
  if [ -n "${STEP_STAGE[$n]}" ] && [ "$banner" = 1 ]; then
    stage_blurb "${STEP_STAGE[$n]}"
    printf ' %s%s STAGE: %s %s %s%s%s\n\n' "$SC" "$C_B" "${STEP_STAGE[$n]}" "$C_0" "$C_DIM" "$REPLY" "$C_0"
  fi
  FOLDED=0
  "why_$n"
  RC=$SC; CARD_LABEL=""
  left="Step $n of $N_STEPS $G_DOT ${STEP_TOOL[$n]}"
  right="${STEP_STAGE[$n]:+${STEP_STAGE[$n]} $G_DOT }call ${STEP_CALL[$n]} $G_DOT ${STEP_WHEN[$n]}${STEP_ELAPSED[$n]:+ $G_DOT took ${STEP_ELAPSED[$n]}}"
  bar "$G_TL" "$left" "${C_B}Step $n${C_0} of $N_STEPS $G_DOT ${C_B}${C_WHT}${STEP_TOOL[$n]}${C_0}" "$right" "${C_GRY}${right}${C_0}"
  "card_$n"
  status_badge "${STATUS[$n]:-}"
  if [ -n "$REPLY" ]; then rl "$(printf '%s%-11s%s %s' "$C_GRY" "this replay" "$C_0" "$REPLY${TOOK[$n]:+  ${C_DIM}${TOOK[$n]}${C_0}}")"; fi
  rep "$G_H" 3; printf ' %s%s%s%s\n' "$RC" "$G_BL" "$REPLY" "$C_0"
  RC=$C_GRY
}

# ── evidence hashes ──────────────────────────────────────────────────────────
HASH_OK=0; HASH_BAD=0; HASH_MISSING=0; HASH_NONE=0
hashcheck() {
  local algo=$1 want=$2 path got
  remap "$3"; path=$REPLY
  if [ ! -e "$path" ]; then
    printf '   %s%s MISSING %s  %-6s %s\n' "$C_RED" "$G_BAD" "$C_0" "$algo" "$path"; HASH_MISSING=$((HASH_MISSING + 1)); return
  fi
  [ -t 1 ] && printf '   %s%s hashing%s  %-6s %s' "$C_GRY" "$G_ELL" "$C_0" "$algo" "$path"
  got=$("${algo}sum" "$path" 2>/dev/null | cut -d' ' -f1)
  [ -t 1 ] && printf '\r\e[K'
  if [ "$got" = "$want" ]; then
    printf '   %s%s OK%s        %-6s %s  %s%s%s\n' "$C_GRN" "$G_OK" "$C_0" "$algo" "$path" "$C_GRY" "${got:0:16}$G_ELL" "$C_0"; HASH_OK=$((HASH_OK + 1))
  else
    printf '   %s%s MISMATCH%s  %-6s %s\n              recorded %s\n              now      %s\n' "$C_RED" "$G_BAD" "$C_0" "$algo" "$path" "$want" "$got"
    HASH_BAD=$((HASH_BAD + 1))
  fi
}
manifests() {
  local f a
  for f in "$EVIDENCE"/*.sha256 "$EVIDENCE"/_chain_of_custody*; do
    [ -f "$f" ] || continue
    case "$f" in *sha256*) ;; *) continue ;; esac
    say "   Hash manifest beside the evidence: $f"
    if [ "$INTERACTIVE" = 0 ]; then say "   ${C_DIM}not checked automatically; run: (cd \"$EVIDENCE\" && sha256sum -c \"$f\")${C_0}"; continue; fi
    printf '   Check every file in it now? This reads all of the evidence. [y/N] '
    IFS= read -r a || a=n
    case "$a" in y|Y) ( cd "$EVIDENCE" && sha256sum -c --quiet "$f" ) && say "   ${C_GRN}${G_OK} manifest OK${C_0}" || say "   ${C_RED}${G_BAD} the manifest check reported differences${C_0}" ;; esac
  done
}
hash_screen() {
  HASH_OK=0; HASH_BAD=0; HASH_MISSING=0
  say " ${C_B}Evidence integrity${C_0} ${C_DIM}$G_DOT the hashes the investigation recorded, computed again here${C_0}"
  say ""
  verify_evidence
  if [ "$HASH_NONE" = 1 ]; then say "   ${C_YEL}No evidence hash was recorded in this trace, so there is nothing to verify against.${C_0}"; fi
  manifests
  say ""
  if [ "$HASH_NONE" = 1 ]; then HASH_DONE=1; return 0; fi
  if [ "$HASH_BAD" -gt 0 ] || [ "$HASH_MISSING" -gt 0 ]; then
    say "   ${B_RED} ${G_BAD} EVIDENCE DIFFERS ${C_0} recorded hashes checked: $HASH_OK ok, $HASH_BAD mismatched, $HASH_MISSING file(s) missing"
  else
    say "   ${B_GRN} ${G_OK} EVIDENCE VERIFIED ${C_0} recorded hashes checked: $HASH_OK ok, $HASH_BAD mismatched, $HASH_MISSING file(s) missing"
  fi
  HASH_DONE=1
}

# ── running a step (these run in a background subshell; results go to files) ──
have_trudi() { [ -f "$TRUDI_HOME/tools/trudi_replay.py" ] && command -v "$TRUDI_PY" >/dev/null 2>&1; }
use_trudi() {
  [ "${STEP_TRUDI[$1]}" = 1 ] || return 1
  case "$MODE" in
    native) return 1 ;;
    trudi) have_trudi && return 0; echo "--mode trudi, but TRUDI is not at $TRUDI_HOME (or $TRUDI_PY is missing)."; return 1 ;;
    *) have_trudi ;;
  esac
}
verdict() { printf '%s\t%s\n' "$1" "$2" >> "$OUT/steps/$VN.verdict"; }       # verdict ok|diff|bad|info TEXT
trudi_call() {  # STEP TOOL EXPECT_JSON ; parameters as JSON on stdin
  local n=$1 tool=$2 expect=$3
  if [ "${COPY:-0}" = 1 ]; then
    local text; text=$(cat); remap "$text"
    say "   ${C_DIM}# TRUDI tool ${tool}, called with:${C_0}"; printf '%s\n' "$REPLY" | sed 's/^/   /'
    say ""; say "   ${C_DIM}# from a shell:${C_0}"
    say "   cd $(printf '%q' "$CASE") && TRUDI_CACHE_DIR=$(printf '%q' "$OUT/.trudi-cache") PYTHONPATH=$(printf '%q' "$TRUDI_HOME") $(printf '%q' "$TRUDI_PY") -m tools.trudi_replay call --tool $tool --step $n --out $(printf '%q' "$OUT") < params.json"
    return
  fi
  mkdir -p "$OUT/analysis" "$OUT/exports" "$OUT/.trudi-cache"
  ( cd "$CASE" 2>/dev/null || cd "$OUT"
    TRUDI_CACHE_DIR="$OUT/.trudi-cache" PYTHONPATH="$TRUDI_HOME${PYTHONPATH:+:$PYTHONPATH}" \
      "$TRUDI_PY" -m tools.trudi_replay call --tool "$tool" --step "$n" --out "$OUT" \
        --case-id "$CASE_ID" --expect "$expect" "${MAP_ARGS[@]}" )
  [ -f "$OUT/steps/$n.status" ] || { echo failed > "$OUT/steps/$n.status"; VN=$n verdict bad "The TRUDI call did not complete."; }
}
NATIVE_RESULT=
native_begin() { [ "${COPY:-0}" = 1 ] && return; VN=$1; NATIVE_RESULT=match; : > "$OUT/steps/$1.out"; : > "$OUT/steps/$1.raw"; }
native_end() { [ "${COPY:-0}" = 1 ] && return; echo "$NATIVE_RESULT" > "$OUT/steps/$1.status"; }
native() {  # STEP SEQ [--sha H] [--exit N] [--cwd D] [--env K=V]… [--stdout-file F] [--append] [--legacy] [--filtered] -- ARGV…
  local n=$1 seq=$2; shift 2
  local want_sha="" want_exit="" cwd="" sfile="" append=0 legacy=0 filtered=0 envs=() argv=() a
  while [ $# -gt 0 ]; do
    case "$1" in
      --sha) want_sha=$2; shift ;; --exit) want_exit=$2; shift ;; --cwd) remap "$2"; cwd=$REPLY; shift ;;
      --env) envs+=("$2"); shift ;; --stdout-file) remap "$2"; sfile=$REPLY; shift ;;
      --append) append=1 ;; --legacy) legacy=1 ;; --filtered) filtered=1 ;; --) shift; break ;;
    esac; shift
  done
  for a in "$@"; do remap "$a"; argv+=("$REPLY"); done
  local out="$OUT/steps/$n.$seq.stdout" err="$OUT/steps/$n.$seq.stderr" rc got line
  printf -v line '%q ' "${argv[@]}"
  if [ "${COPY:-0}" = 1 ]; then
    [ -n "$cwd" ] && say "   cd $(printf '%q' "$cwd")"
    say "   ${envs[*]:+env ${envs[*]} }${line% }${sfile:+ > $(printf '%q' "$sfile")}"; return
  fi
  for a in "${argv[@]}"; do case "$a" in "$OUT"/*) mkdir -p "$(dirname "$a")" 2>/dev/null ;; esac; done
  [ "$seq" -gt 1 ] && printf '\n' >> "$OUT/steps/$n.out"
  printf '$ %s\n' "${line% }" >> "$OUT/steps/$n.out"
  [ "$legacy" = 1 ] && verdict info "LEGACY command line: its arguments were rebuilt from a display string."
  if ! command -v "${argv[0]}" >/dev/null 2>&1; then
    verdict bad "${argv[0]} is not installed on this workstation."; NATIVE_RESULT=unavailable; return
  fi
  [ -n "$sfile" ] && { mkdir -p "$(dirname "$sfile")"; out=$sfile; }
  (
    [ -n "$cwd" ] && { cd "$cwd" || exit 97; } || cd "$CASE" 2>/dev/null || true
    if [ "${#envs[@]}" -gt 0 ]; then
      if [ "$append" = 1 ]; then env "${envs[@]}" "${argv[@]}" >>"$out" 2>"$err" </dev/null
      else env "${envs[@]}" "${argv[@]}" >"$out" 2>"$err" </dev/null; fi
    else
      if [ "$append" = 1 ]; then "${argv[@]}" >>"$out" 2>"$err" </dev/null
      else "${argv[@]}" >"$out" 2>"$err" </dev/null; fi
    fi
  )
  rc=$?
  if [ -z "$sfile" ]; then cat "$out" >> "$OUT/steps/$n.out"; cat "$out" >> "$OUT/steps/$n.raw"
  else printf '(stdout written to %s)\n' "$out" >> "$OUT/steps/$n.out"; fi
  [ -s "$err" ] && { printf 'stderr:\n' ; head -n 8 "$err"; } >> "$OUT/steps/$n.out"
  got=$(sha_of "$out")
  if [ "$filtered" = 1 ]; then
    verdict info "command $seq: exit $rc. TRUDI filtered this output itself (see the parameters), so this raw output is not what the investigation read; --mode trudi repeats the filtered result."
    [ "$rc" = 0 ] || NATIVE_RESULT=failed
    [ "$NATIVE_RESULT" = match ] && NATIVE_RESULT=ran
  elif [ -n "$want_exit" ] && [ "$rc" != "$want_exit" ]; then
    verdict bad "command $seq: exit $rc — the original run exited $want_exit"; NATIVE_RESULT=failed
  elif [ -n "$want_sha" ] && [ "$append" = 0 ] && [ "$got" = "$want_sha" ]; then
    verdict ok "command $seq: output identical to the original run (sha256 ${got:0:16}$G_ELL)"
  elif [ -n "$want_sha" ] && [ "$append" = 0 ]; then
    verdict diff "command $seq: output differs from the original run (sha256 ${got:0:16}$G_ELL now, ${want_sha:0:16}$G_ELL recorded)"
    verdict info "A difference is not always a problem: output that prints paths, run times or today's date changes between runs."
    [ "$NATIVE_RESULT" = match ] && NATIVE_RESULT=differs
  else
    verdict info "command $seq: exit $rc, as in the original run; no output hash was recorded to compare."
    [ "$NATIVE_RESULT" = match ] && NATIVE_RESULT=ran
  fi
  return 0
}
shell_step() {  # STEP EXPECT_EXIT ; command text on stdin
  local n=$1 want=$2 text rc; VN=$n
  text=$(cat); remap "$text"; text=$REPLY
  if [ "${COPY:-0}" = 1 ]; then printf '%s\n' "$text" | sed 's/^/   /'; return; fi
  ( cd "$CASE" 2>/dev/null || true; bash -c "$text" >"$OUT/steps/$n.out" 2>&1 </dev/null )
  rc=$?
  cp "$OUT/steps/$n.out" "$OUT/steps/$n.raw" 2>/dev/null
  if [ "$rc" = "$want" ]; then verdict info "exit $rc, as in the original run."; echo ran > "$OUT/steps/$n.status"
  else verdict bad "exit $rc — the original run exited $want"; echo failed > "$OUT/steps/$n.status"; fi
}
not_runnable() { [ "${COPY:-0}" = 1 ] && { say "   ${C_DIM}(nothing to run: this step is a record only)${C_0}"; return; }; VN=$1; verdict info "Shown for the record; it cannot be re-run from this trace."; echo record > "$OUT/steps/$1.status"; }
needs_trudi() { [ "${COPY:-0}" = 1 ] && { say "   ${C_DIM}(this tool works inside TRUDI; there is no external command)${C_0}"; return; }; VN=$1; verdict bad "This tool works inside TRUDI and has no external command. Point --trudi at a TRUDI checkout to repeat it."; echo unavailable > "$OUT/steps/$1.status"; }

# Tool output is evidence-derived text: control characters never reach the terminal.
clean_out() { LC_ALL=C tr -d '\000-\010\013-\037\177'; }
# On a terminal long lines are cut to the card's width (v shows them whole); piped output is never cut.
fit() { if [ -t 1 ]; then cut -c1-"$1"; else cat; fi; }
killtree() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do killtree "$c"; done; kill -TERM "$1" 2>/dev/null; }
hl_out() {  # highlight the step's search terms in its output (stdin → stdout)
  local re=$1
  if [ -n "$re" ] && [ -n "$C_0" ] && { printf '' | grep -E -e "$re" >/dev/null 2>&1; [ $? -lt 2 ]; }; then
    grep --color=always -i -E -e "$re" -e '$'
  else cat; fi
}
load_status() {  # what earlier sessions in this replay folder already ran
  local a b c d e
  [ -f "$OUT/replay_status.tsv" ] || return 0
  while IFS=$'\t' read -r a b c d e; do
    [ "$a" -ge 1 ] 2>/dev/null && [ "$a" -le "$N_STEPS" ] && [ "${STEP_CALL[$a]}" = "$b" ] && STATUS[$a]=$d
  done < "$OUT/replay_status.tsv"
}
set_status() { STATUS[$1]=$2; printf '%s\t%s\t%s\t%s\t%s\n' "$1" "${STEP_CALL[$1]}" "${STEP_TOOL[$1]}" "$2" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$OUT/replay_status.tsv"; }
run_step() {
  local n=$1 pid t0 ms i=0 st
  mkdir -p "$OUT/steps"
  rm -f "$OUT/steps/$n.status" "$OUT/steps/$n.verdict" "$OUT/steps/$n.out" "$OUT/steps/$n.raw" "$OUT/steps/$n.log"
  if [ "${STEP_SUDO[$n]}" = 1 ] && [ -t 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo -n true 2>/dev/null || { say " ${C_YEL}This step uses sudo.${C_0}"; sudo -v || true; }
  fi
  now_ms; t0=$REPLY
  ( VN=$n; "run_$n" ) > "$OUT/steps/$n.log" 2>&1 &
  pid=$!
  INTERRUPTED=0
  trap 'INTERRUPTED=1; killtree "$pid"' INT
  if [ -t 1 ] && [ "$INTERACTIVE" = 1 ]; then
    while kill -0 "$pid" 2>/dev/null; do
      now_ms; fmt_ms $((REPLY - t0))
      printf '\r %s%s%s running %s%s%s  %s%s  %sCtrl-C stops it%s ' "$C_CYN" "${SPIN[$((i % ${#SPIN[@]}))]}" "$C_0" \
        "$C_B" "${STEP_TOOL[$n]}" "$C_0" "$REPLY" "${STEP_ELAPSED[$n]:+ (took ${STEP_ELAPSED[$n]} originally)}" "$C_DIM" "$C_0"
      i=$((i + 1)); sleep 0.1
    done
    printf '\r\e[K'
  fi
  wait "$pid" 2>/dev/null
  trap - INT
  now_ms; ms=$((REPLY - t0)); fmt_ms "$ms"; TOOK[$n]=$REPLY
  if [ "$INTERRUPTED" = 1 ]; then st=interrupted
  elif [ -f "$OUT/steps/$n.status" ]; then st=$(cat "$OUT/steps/$n.status")
  else st=failed; fi
  set_status "$n" "$st"
  printf '%s\n' "$n" > "$OUT/.replay_position"
  render_result "$n"
}
orig_text() {  # the original output of step N → file path in REPLY (returns 1 when it is not available whole)
  local n=$1 f all=1 dst="$OUT/steps/$1.orig" any=0
  : > "$dst"
  while IFS= read -r f; do
    [ -n "$f" ] || continue; any=1
    if [ -r "$f" ]; then cat "$f" >> "$dst"; else all=0; fi
  done < <("origfiles_$n")
  if [ "$any" = 1 ] && [ "$all" = 1 ]; then REPLY=$dst; return 0; fi
  if [ "${STEP_ORIGFULL[$n]}" = 1 ]; then "orig_$n" > "$dst"; REPLY=$dst; return 0; fi
  return 1
}
diff_step() {  # diff_step N [MAXLINES]
  local n=$1 max=${2:-0} new="$OUT/steps/$1.raw" tmp="$OUT/steps/$1.diff"
  [ -s "$new" ] || new="$OUT/steps/$n.out"
  [ -f "$new" ] || { say " ${C_DIM}Run the step first.${C_0}"; return 1; }
  if ! orig_text "$n"; then
    say " ${C_DIM}The complete original output is not on this workstation (only its beginning travels in the script), so there is nothing to diff against. o shows that beginning.${C_0}"
    return 1
  fi
  diff -u --label "original run" --label "this replay" "$REPLY" "$new" > "$tmp" 2>/dev/null
  if [ ! -s "$tmp" ]; then say " ${C_GRN}${G_OK} no difference in the output text.${C_0}"; return 0; fi
  colour_diff() { local l; while IFS= read -r l; do case "$l" in
      '+++'*|'---'*) printf ' %s%s%s\n' "$C_B" "$l" "$C_0" ;; '+'*) printf ' %s%s%s\n' "$C_GRN" "$l" "$C_0" ;;
      '-'*) printf ' %s%s%s\n' "$C_RED" "$l" "$C_0" ;; '@@'*) printf ' %s%s%s\n' "$C_CYN" "$l" "$C_0" ;;
      *) printf ' %s\n' "$l" ;; esac; done; }
  if [ "$max" -gt 0 ]; then
    head -n "$max" "$tmp" | clean_out | cut -c1-$((W - 2)) | colour_diff
    [ "$(wc -l < "$tmp")" -gt "$max" ] && say " ${C_DIM}${G_ELL} $(( $(wc -l < "$tmp") - max )) more diff lines $G_DOT d shows all${C_0}"
  elif [ -t 1 ] && [ "$INTERACTIVE" = 1 ] && command -v less >/dev/null 2>&1; then clean_out < "$tmp" | colour_diff | less -R
  else clean_out < "$tmp" | colour_diff; fi
  return 0
}
render_result() {
  local n=$1 f="$OUT/steps/$1.out" total kind text st=${STATUS[$1]:-} right
  RC=$C_GRY
  total=0; [ -f "$f" ] && total=$(wc -l < "$f")
  right="$total lines $G_DOT ${TOOK[$n]:-}${STEP_ELAPSED[$n]:+ (took ${STEP_ELAPSED[$n]} originally)}"
  bar "$G_TL" "output" "${C_B}output${C_0}" "$right" "${C_GRY}${right}${C_0}"
  if [ -s "$f" ]; then
    head -n "$PREVIEW" "$f" | clean_out | fit $((W - 12)) | hl_out "${STEP_HL[$n]}" | \
      awk -v rail=" ${RC}${G_V}${C_0}" -v dim="$C_GRY" -v off="$C_0" '{printf "%s %s%4d%s  %s\n", rail, dim, NR, off, $0}'
    [ "$total" -gt "$PREVIEW" ] && rl "${C_DIM}      ${G_ELL} $((total - PREVIEW)) more lines $G_DOT v shows all${C_0}"
  else rl "${C_DIM}(no output)${C_0}"; fi
  if [ -s "$OUT/steps/$n.log" ] && { [ "$st" = failed ] || [ "$st" = unavailable ] || [ ! -s "$f" ]; }; then
    rl ""; head -n 10 "$OUT/steps/$n.log" | clean_out | cut -c1-$((W - 6)) | while IFS= read -r text; do rl "${C_RED}${text}${C_0}"; done
  fi
  rl ""
  if [ -f "$OUT/steps/$n.verdict" ]; then
    while IFS=$'\t' read -r kind text; do
      case "$kind" in
        ok) rl "${C_GRN}${G_OK}${C_0} $text" ;; diff) rl "${C_YEL}${G_NE}${C_0} $text" ;;
        bad) rl "${C_RED}${G_BAD}${C_0} $text" ;; *) rl "${C_DIM}${G_DOT} ${text}${C_0}" ;;
      esac
    done < "$OUT/steps/$n.verdict"
  fi
  if [ "$st" = failed ] || [ "$st" = differs ]; then
    local need
    for need in ${STEP_NEEDS[$n]}; do
      ran_here "$need" || rl "${C_YEL}! this step reads the output of step $need (${STEP_TOOL[$need]}), which has not been run in this replay folder. Run it first: g $need${C_0}"
    done
  fi
  status_badge "$st"
  printf ' %s%s%s%s %s' "$RC" "$G_BL" "$G_H" "$C_0" "$REPLY"
  case "$st" in
    match) say "  ${C_GRN}the same result as the original run${C_0}" ;;
    ran) say "  ${C_DIM}ran as it did originally; nothing recorded to compare the output with${C_0}" ;;
    differs) say "  ${C_YEL}ran, but returned different output${C_0}" ;;
    failed) say "  ${C_RED}failed, or exited differently from the original run${C_0}" ;;
    interrupted) say "  ${C_RED}stopped with Ctrl-C${C_0}" ;;
    unavailable) say "  ${C_DIM}could not run here (tool or TRUDI missing)${C_0}" ;;
    *) say "" ;;
  esac
  if [ "$st" = differs ]; then say ""; diff_step "$n" 14 || true; fi
}

# ── lists ────────────────────────────────────────────────────────────────────
selected() {
  local n=$1
  [ "$n" -ge "$FROM" ] && [ "$n" -le "$TO" ] || return 1
  [ -z "$ONLY" ] || case "$ONLY" in *",$n,"*) ;; *) return 1 ;; esac
  [ -z "$STAGE_FILTER" ] || [ "${STEP_STAGE[$n],,}" = "${STAGE_FILTER,,}" ] || return 1
  return 0
}
list_steps() {  # list_steps [CURRENT]
  local n cur=${1:-0} mark st last="" room=$((W - 46)) shown=0
  printf ' %s%5s  %-5s %-9s %-22s %s%s\n' "$C_B" step call when tool "command" "$C_0"
  for ((n = 1; n <= N_STEPS; n++)); do
    selected "$n" || continue
    [ -z "$SEARCH" ] || case "${STEP_HAY[$n]}" in *"$SEARCH"*) ;; *) continue ;; esac
    if [ "${STEP_STAGE[$n]}" != "$last" ] && [ -n "${STEP_STAGE[$n]}" ]; then
      last=${STEP_STAGE[$n]}; stage_color "$last"; printf ' %s%s%s %s%s\n' "$SC" "$C_B" "$G_BAR" "$last" "$C_0"
    fi
    case "${STATUS[$n]:-}" in
      match|ran) st="${C_GRN}${G_OK}${C_0}" ;; differs) st="${C_YEL}${G_NE}${C_0}" ;;
      failed|interrupted) st="${C_RED}${G_BAD}${C_0}" ;; skipped) st="${C_GRY}-${C_0}" ;; *) st=" " ;;
    esac
    mark=" "; [ "$n" = "$cur" ] && mark="${C_CYN}${G_CUR}${C_0}"
    printf ' %s%s%4d  %-5s %s%-9s%s %s%-22s%s %s%s%s%s%s\n' "$mark" "$st" "$n" "${STEP_CALL[$n]}" "$C_GRY" "${STEP_WHEN[$n]}" "$C_0" \
      "$C_B" "${STEP_TOOL[$n]:0:22}" "$C_0" \
      "$([ "${STEP_OK[$n]}" = 1 ] || printf '%s%s failed originally%s ' "$C_RED" "$G_BAD" "$C_0")" \
      "$([ "${STEP_RUN[$n]}" = 1 ] || printf '%s(record only)%s ' "$C_GRY" "$C_0")" \
      "$C_DIM" "${STEP_TITLE[$n]:0:$room}" "$C_0"
    shown=$((shown + 1))
  done
  say " ${C_DIM}$shown step(s)${SEARCH:+ matching \"$SEARCH\"}${C_0}"
}
paged() { if [ -t 1 ] && [ "$INTERACTIVE" = 1 ] && command -v less >/dev/null 2>&1; then "$@" | less -R -F -X; else "$@"; fi; }
list_findings() {
  local i room=$((W - 8))
  [ "$N_FINDINGS" -gt 0 ] || { say " ${C_DIM}No finding was recorded in this trace.${C_0}"; return; }
  say " ${C_B}Findings${C_0} ${C_DIM}$G_DOT what the investigation concluded, and the steps each one rests on${C_0}"
  say ""
  for ((i = 1; i <= N_FINDINGS; i++)); do
    tier_badge "${F_TIER[$i]}"
    printf ' %s%2d%s  %s %s%s%s\n' "$C_B" "$i" "$C_0" "$REPLY" "$C_B" "${F_ID[$i]}" "$C_0"
    printf '     %s%s\n' "${F_TEXT[$i]:0:$room}" "$( [ "${#F_TEXT[$i]}" -gt "$room" ] && printf '%s' "$G_ELL")"
    printf '     %ssteps: %s%s\n\n' "$C_GRY" "${F_STEPS[$i]:-none recorded}" "$C_0"
  done
}
follow() {  # follow INDEX|ID → restrict the walk to one finding's steps
  local q=$1 i idx=0
  for ((i = 1; i <= N_FINDINGS; i++)); do
    if [ "$q" = "$i" ] || [ "${q,,}" = "${F_ID[$i],,}" ] || [ "f-${q,,}" = "${F_ID[$i],,}" ]; then idx=$i; break; fi
  done
  [ "$idx" -gt 0 ] || { say " ${C_RED}No finding \"$q\".${C_0}"; return 1; }
  [ -n "${F_STEPS[$idx]}" ] || { say " ${C_YEL}${F_ID[$idx]} cites no step that is in this script.${C_0}"; return 1; }
  FOLLOW=$idx; ONLY=",${F_STEPS[$idx]},"; FROM=1; TO=$N_STEPS
  # the steps those steps read from come along, so the walk works on its own
  local grew=1 s need extra=""
  while [ "$grew" = 1 ]; do
    grew=0
    for s in ${ONLY//,/ }; do
      for need in ${STEP_NEEDS[$s]:-}; do
        case "$ONLY" in *",$need,"*) ;; *) ONLY="$ONLY$need,"; extra="$extra $need"; grew=1 ;; esac
      done
    done
  done
  PREREQ=$extra
  cls
  tier_badge "${F_TIER[$idx]}"
  say " ${C_B}Following ${F_ID[$idx]}${C_0} $REPLY"
  say ""
  "finding_$idx" | while IFS= read -r i; do say "   $i"; done
  say ""
  say " ${C_DIM}Only the ${C_0}$(printf '%s' "${F_STEPS[$idx]}" | tr ',' '\n' | wc -l)${C_DIM} steps it rests on are walked: ${F_STEPS[$idx]}.${C_0}"
  [ -n "$PREREQ" ] && say " ${C_DIM}Plus the steps they read from:${PREREQ}.${C_0}"
  say " ${C_DIM}x stops following.${C_0}"
  return 0
}
first_selected() { local n; for ((n = ${1:-1}; n <= N_STEPS; n++)); do selected "$n" && { REPLY=$n; return 0; }; done; return 1; }
prev_selected() { local n; for ((n = $1 - 1; n >= 1; n--)); do selected "$n" && { REPLY=$n; return 0; }; done; return 1; }
search_from() {  # search_from N TERM → REPLY (next matching step after N, wrapping)
  local n i t=${2,,}
  for ((i = 1; i <= N_STEPS; i++)); do
    n=$(( ($1 + i - 1) % N_STEPS + 1 ))
    case "${STEP_HAY[$n]}" in *"$t"*) REPLY=$n; return 0 ;; esac
  done
  return 1
}

# ── summary ──────────────────────────────────────────────────────────────────
tally() {
  local n k title
  counts
  say ""
  say " ${C_B}Replay summary${C_0} ${C_DIM}$G_DOT $CASE_ID${C_0}"
  say ""
  printf '   %s %3d %s  the same result as the original run\n' "$B_GRN" "$CNT_MATCH" "$C_0"
  printf '   %s %3d %s  ran, but returned different output\n' "$B_YEL" "$CNT_DIFF" "$C_0"
  printf '   %s %3d %s  failed, exited differently, or were interrupted\n' "$B_RED" "$CNT_BAD" "$C_0"
  printf '   %s %3d %s  skipped\n' "$B_GRY" "$CNT_SKIP" "$C_0"
  [ "$CNT_OTHER" -gt 0 ] && printf '   %s %3d %s  shown for the record, or could not run here\n' "$B_GRY" "$CNT_OTHER" "$C_0"
  for ((n = 1; n <= N_STEPS; n++)); do
    k=${STATUS[$n]:-}
    case "$k" in differs|failed|interrupted)
      status_badge "$k"; title=${STEP_TITLE[$n]}
      printf '\n   %s step %d %s %s%s%s %s%s%s' "$REPLY" "$n" "$G_DOT" "$C_B" "${STEP_TOOL[$n]}" "$C_0" "$C_DIM" "${title:0:$((W - 50))}" "$C_0" ;;
    esac
  done
  say ""; say ""
  if [ -d "$OUT/steps" ]; then
    say " ${C_DIM}per-step output  $OUT/steps/${C_0}"
    say " ${C_DIM}status log       $OUT/replay_status.tsv${C_0}"
    write_report && say " ${C_DIM}report           $OUT/replay_report.md${C_0}"
  fi
  return 0
}
write_report() {
  local n f="$OUT/replay_report.md"
  {
    printf '# Replay of %s\n\n' "$CASE_ID"
    printf 'Replayed %s on `%s` by `%s`.\n\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname 2>/dev/null)" "${USER:-unknown}"
    printf '| | |\n|---|---|\n| Original investigation | %s to %s UTC |\n| Script generated | %s |\n| Evidence | `%s` |\n| Replay output | `%s` |\n| Mode | %s |\n' \
      "$STARTED" "$ENDED" "$GENERATED" "$EVIDENCE" "$OUT" "$MODE"
    if [ "$HASH_DONE" = 1 ]; then printf '| Evidence hashes | %d ok, %d mismatched, %d missing |\n' "$HASH_OK" "$HASH_BAD" "$HASH_MISSING"
    else printf '| Evidence hashes | not checked in this session |\n'; fi
    printf '\n| Result | Steps |\n|---|---|\n| Same as the original run | %d |\n| Different output | %d |\n| Failed or interrupted | %d |\n| Skipped | %d |\n| Not replayed | %d |\n' \
      "$CNT_MATCH" "$CNT_DIFF" "$CNT_BAD" "$CNT_SKIP" "$(( N_STEPS - CNT_MATCH - CNT_DIFF - CNT_BAD - CNT_SKIP ))"
    printf '\n| Step | Call | Stage | Tool | Result | Time |\n|---|---|---|---|---|---|\n'
    for ((n = 1; n <= N_STEPS; n++)); do
      printf '| %d | %s | %s | %s | %s | %s |\n' "$n" "${STEP_CALL[$n]}" "${STEP_STAGE[$n]}" "${STEP_TOOL[$n]}" "${STATUS[$n]:-not replayed}" "${TOOK[$n]:-}"
    done
  } > "$f" 2>/dev/null
}

# ── home screen ──────────────────────────────────────────────────────────────
check_line() { if [ "$1" = ok ]; then printf '   %s%s%s %-15s %s\n' "$C_GRN" "$G_OK" "$C_0" "$2" "$3"; elif [ "$1" = warn ]; then printf '   %s!%s %-15s %s\n' "$C_YEL" "$C_0" "$2" "$3"; else printf '   %s%s%s %-15s %s\n' "$C_RED" "$G_BAD" "$C_0" "$2" "$3"; fi; }
home() {
  local i n s b missing="" present=0 nc=0 nl=0 ns=0 name cnt width
  cls
  say " ${C_B}${C_WHT}TRUDI investigation replay${C_0} $G_DOT ${C_B}$CASE_ID${C_0}"
  rep "$G_H" "$W"; say " ${C_GRY}${REPLY}${C_0}"
  if [ -n "$QUESTION" ]; then printf '%s\n' "$QUESTION" | note QUESTION; fi
  for ((i = 1; i <= N_FINDINGS; i++)); do
    case "${F_TIER[$i]}" in CONFIRMED) nc=$((nc + 1)) ;; LIKELY) nl=$((nl + 1)) ;; *) ns=$((ns + 1)) ;; esac
  done
  say " ${C_B}The investigation${C_0}"
  say "   $STARTED ${G_ARROW} $ENDED UTC${DURATION:+  ($DURATION)}"
  say "   ${C_B}$N_STEPS${C_0} commands, ${C_B}$N_RUNNABLE${C_0} of them can be run again here $G_DOT ${C_B}$N_FINDINGS${C_0} findings: ${C_GRN}$nc confirmed${C_0}, ${C_YEL}$nl likely${C_0}, ${C_MAG}$ns suspected or other${C_0}"
  [ -n "$PROFILE" ] && say "   ${C_DIM}TRUDI $PROFILE${C_0}"
  [ "$LEGACY" = 1 ] && say "   ${C_YEL}Older trace: commands marked LEGACY were rebuilt from a display string; check them before running.${C_0}"
  say ""
  for i in "${!STAGES[@]}"; do
    name=${STAGES[$i]%%:*}; s=${STAGES[$i]##*:}; n=$((N_STEPS + 1))
    [ $((i + 1)) -lt "${#STAGES[@]}" ] && n=${STAGES[$((i + 1))]##*:}
    cnt=$((n - s)); width=$(( cnt * 40 / (N_STEPS > 0 ? N_STEPS : 1) + 1 ))
    stage_color "$name"; rep "$G_BLOCK" "$width"
    printf '   %s%-10s%s %s%s%s %d  %ssteps %d-%d%s\n' "$SC" "$name" "$C_0" "$SC" "$REPLY" "$C_0" "$cnt" "$C_GRY" "$s" "$((n - 1))" "$C_0"
  done
  say ""
  say " ${C_B}This workstation${C_0}"
  if [ -d "$EVIDENCE" ]; then check_line ok evidence "$EVIDENCE"; else check_line bad evidence "$EVIDENCE — not found (set --evidence DIR)"; fi
  check_line ok "replay output" "$OUT ${C_DIM}(the original analysis is never overwritten)${C_0}"
  if have_trudi; then check_line ok TRUDI "$TRUDI_HOME ${C_DIM}— tools are called again with their recorded parameters${C_0}"
  else check_line warn TRUDI "not found at $TRUDI_HOME — only external command lines can run (--trudi DIR)"; fi
  for i in "${!MOUNT_TO[@]}"; do
    if mountpoint -q "${MOUNT_TO[$i]}" 2>/dev/null; then check_line ok "mount point" "${MOUNT_TO[$i]} ${C_DIM}is mounted${C_0}"
    elif [ "${MOUNT_STEP[$i]:-0}" -gt 0 ]; then check_line warn "mount point" "${MOUNT_TO[$i]} is not mounted ${C_DIM}— step ${MOUNT_STEP[$i]} mounts it; ${MOUNT_VAR[$i]}=… points it elsewhere${C_0}"
    else check_line warn "mount point" "${MOUNT_TO[$i]} is not mounted ${C_DIM}— ${MOUNT_VAR[$i]}=… points it elsewhere${C_0}"; fi
  done
  for b in "${BINARIES[@]}"; do if command -v "$b" >/dev/null 2>&1; then present=$((present + 1)); else missing+=" $b"; fi; done
  if [ -n "$missing" ]; then check_line bad "tools missing" "${missing# } ${C_DIM}($present others present)${C_0}"
  elif [ "$present" -gt 0 ]; then check_line ok "tools" "all $present external tools the investigation used are installed"; fi
  if [ "$HASH_DONE" = 1 ]; then
    if [ "$HASH_BAD" -gt 0 ] || [ "$HASH_MISSING" -gt 0 ]; then check_line bad "evidence hash" "$HASH_OK ok, $HASH_BAD mismatched, $HASH_MISSING missing"
    else check_line ok "evidence hash" "$HASH_OK recorded hashes verified"; fi
  elif [ "$N_HASH_FILES" -gt 0 ]; then check_line warn "evidence hash" "not checked yet ${C_DIM}— h checks the $N_HASH_FILES file(s) the investigation hashed${C_0}"
  else check_line warn "evidence hash" "none was recorded in this trace"; fi
  say ""
}
keys_line() {  # the prompt under a step
  local n=$1 main
  if [ -n "${STATUS[$n]:-}" ]; then main="${C_B}${G_RET}${C_0} next  ${C_B}r${C_0} run again  ${C_B}v${C_0} output  ${C_B}d${C_0} diff"
  elif [ "${STEP_RUN[$n]}" = 1 ]; then main="${C_B}${C_GRN}${G_RET} run${C_0}  ${C_B}n${C_0} next  ${C_B}s${C_0} skip"
  else main="${C_B}${G_RET}${C_0} next ${C_DIM}(record only)${C_0}"; fi
  printf '\n %s  %sp%s back  %so%s original  %s/%s search  %sf%s findings  %sl%s list  %s?%s help  %sq%s quit %s%s%s ' \
    "$main" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_CYN" "$G_ARROW" "$C_0"
}
KEY=""; ARG=""
getkey() {  # one key on a terminal (arrows included); one line otherwise → KEY ARG
  local k rest
  ARG=""
  if [ -t 0 ]; then
    IFS= read -rsn1 k || { KEY=q; return; }
    if [ "$k" = $'\e' ]; then
      IFS= read -rsn2 -t 0.05 rest || rest=""
      case "$rest" in '[A'|'[D') k=p ;; '[B'|'[C') k=n ;; *) k="" ;; esac
    fi
    case "$k" in
      g|G) printf 'go to step: '; IFS= read -r ARG || ARG="" ;;
      /) printf 'search for: '; IFS= read -r ARG || ARG="" ;;
      [0-9]) printf 'go to step: %s' "$k"; IFS= read -r rest || rest=""; ARG="$k$rest"; k=g ;;
      *) printf '\n' ;;
    esac
    KEY=$k
  else
    IFS= read -r k || { KEY=q; return; }
    case "$k" in /*) KEY=/; ARG=${k#/}; ARG=${ARG# } ;; *" "*) KEY=${k%% *}; ARG=${k#* } ;; *) KEY=$k ;; esac
  fi
}
pause() { [ "$INTERACTIVE" = 1 ] || return 0; printf '\n %s%s%s to go on ' "$C_B" "$G_RET" "$C_0"; local a; IFS= read -r a || true; }
show_original() {
  local n=$1
  say ""
  if orig_text "$n" && [ -s "$REPLY" ]; then
    say " ${C_B}Original output${C_0} ${C_DIM}$G_DOT step $n $G_DOT complete${C_0}"
    if [ -t 1 ] && [ "$(wc -l < "$REPLY")" -gt 40 ] && command -v less >/dev/null 2>&1; then clean_out < "$REPLY" | hl_out "${STEP_HL[$n]}" | less -R
    else clean_out < "$REPLY" | hl_out "${STEP_HL[$n]}" | sed 's/^/   /'; fi
  else
    say " ${C_B}Original output${C_0} ${C_DIM}$G_DOT step $n $G_DOT the beginning only (the full text stayed with the original case)${C_0}"
    "orig_$n" | clean_out | hl_out "${STEP_HL[$n]}" | sed 's/^/   /'
    while IFS= read -r REPLY; do [ -n "$REPLY" ] && say "   ${C_DIM}full original output was at $REPLY${C_0}"; done < <("origfiles_$n")
  fi
}
copy_cmd() {  # the step as it would run here, printed instead of executed
  local n=$1
  say ""
  say " ${C_B}Ready to copy${C_0} ${C_DIM}$G_DOT step $n as it would run on this workstation${C_0}"
  say ""
  ( COPY=1; "run_$n" )
}
subshell() {
  say ""
  say " ${C_B}A shell with the replay's variables${C_0} ${C_DIM}(CASE, EVIDENCE, OUT, ${MOUNT_VAR[*]:-}) $G_DOT exit returns here${C_0}"
  local i; for i in "${!MOUNT_VAR[@]}"; do export "${MOUNT_VAR[$i]}=${MOUNT_TO[$i]}"; done
  ( cd "$CASE" 2>/dev/null || true; CASE=$CASE EVIDENCE=$EVIDENCE OUT=$OUT PS1="(replay $CASE_ID) \w \$ " "${SHELL:-bash}" -i ) </dev/tty || true
}
help_screen() { cls; usage | sed -n '/^KEYS/,$p'; }

main() {
  DO_HASH_DEFAULT=yes
  parse_args "$@"
  [ -n "${EVIDENCE_SET:-}" ] || EVIDENCE="$CASE/evidence"
  [ -n "${OUT_SET:-}" ] || OUT="$CASE/replay"
  if [ "$ASSUME_YES" = 0 ] && [ "$DRY" = 0 ] && [ "$LIST" = 0 ] && [ "$HASH_ONLY" = 0 ]; then INTERACTIVE=1; fi
  look
  build_maps
  stage_list
  if [ -n "$FINDING_OPT" ]; then
    INTERACTIVE_SAVE=$INTERACTIVE; INTERACTIVE=0
    follow "$FINDING_OPT" >/dev/null || { follow "$FINDING_OPT"; exit 2; }
    INTERACTIVE=$INTERACTIVE_SAVE
  fi
  if [ "$LIST" = 1 ]; then list_steps; exit 0; fi
  if [ "$DRY" = 0 ]; then
    mkdir -p "$OUT/steps" || { echo "cannot write to $OUT (use --out DIR)" >&2; exit 1; }
    case "$OUT" in "$EVIDENCE"|"$EVIDENCE"/*) echo "The replay folder must not be inside the evidence." >&2; exit 1 ;; esac
  fi
  load_status
  if [ "$HASH_ONLY" = 1 ]; then hash_screen; [ "$HASH_BAD" = 0 ] && [ "$HASH_MISSING" = 0 ]; exit $?; fi
  if [ "$INTERACTIVE" = 1 ] && [ ! -t 0 ] && [ -z "${TRUDI_REPLAY_KEYS:-}" ]; then
    echo "Not a terminal. Use --yes to run unattended, --dry-run to print, or --list." >&2; exit 2
  fi
  START=$FROM
  if [ "$RESUME" = 1 ] && [ -f "$OUT/.replay_position" ]; then START=$(( $(cat "$OUT/.replay_position") + 1 )); fi

  local n key
  # ── unattended and dry runs: straight through ──
  if [ "$INTERACTIVE" = 0 ]; then
    home
    if [ "$DRY" = 1 ]; then say " ${C_DIM}(dry run: nothing is executed; the evidence hash check is skipped)${C_0}"
    elif [ "$DO_HASH" = yes ]; then hash_screen; fi
    first_selected "$START" && FIRST_SHOWN=$REPLY || FIRST_SHOWN=0
    for ((n = START; n <= TO; n++)); do
      selected "$n" || continue
      show_step "$n"
      [ "$DRY" = 1 ] && continue
      if [ "${STEP_KIND[$n]}" = shell ] && [ "$INCLUDE_SHELL" = 0 ]; then
        say " ${C_DIM}(a shell step the agent typed itself: skipped in an unattended run; --include-shell runs it)${C_0}"; set_status "$n" skipped
      else run_step "$n"; fi
    done
    say ""; rep "$G_H" "$W"; say " ${C_GRY}${REPLY}${C_0}"
    say " ${C_B}After the last command${C_0}"; say ""
    closing
    [ "$FOLLOW" = 0 ] && [ "$DRY" = 1 ] && list_findings
    [ "$DRY" = 1 ] || tally
    exit 0
  fi

  # ── interactive: home screen ──
  FIRST_SHOWN=0
  while :; do
    home
    if [ "$RESUME" = 1 ] && [ "$START" -gt 1 ]; then say " ${C_CYN}Resuming at step $START.${C_0}"; fi
    printf ' %s%s%s start  %sh%s check evidence hashes  %sf%s follow a finding  %sl%s list the steps  %sg%s go to a step  %s?%s help  %sq%s quit %s%s%s ' \
      "$C_B$C_GRN" "$G_RET" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_B" "$C_0" "$C_CYN" "$G_ARROW" "$C_0"
    getkey
    case "$KEY" in
      ""|r|R|y|Y) break ;;
      h|H) say ""; hash_screen; pause ;;
      f|F) say ""; list_findings; printf ' follow which one (number or id, Enter for none)? '; IFS= read -r key || key=""
           [ -n "$key" ] && { follow "$key" && { pause; break; } || pause; } ;;
      l|L) say ""; paged list_steps; pause ;;
      g|G) if [ "$ARG" -ge 1 ] 2>/dev/null && [ "$ARG" -le "$N_STEPS" ]; then START=$ARG; break; fi ;;
      \?) help_screen; pause ;;
      q|Q) exit 0 ;;
    esac
  done

  first_selected "$START" || first_selected 1 || { say " No step selected."; exit 0; }
  n=$REPLY
  local redraw=1 term=""
  while :; do
    if [ "$n" -gt "$N_STEPS" ] || ! first_selected "$n"; then break; fi
    n=$REPLY
    [ "$redraw" = 1 ] && show_step "$n"
    redraw=1
    if [ "$ASSUME_YES" = 1 ]; then
      if [ "${STEP_KIND[$n]}" = shell ] && [ "$INCLUDE_SHELL" = 0 ]; then set_status "$n" skipped; else run_step "$n"; fi
      n=$((n + 1)); continue
    fi
    keys_line "$n"
    getkey
    case "$KEY" in
      "") if [ -n "${STATUS[$n]:-}" ] || [ "${STEP_RUN[$n]}" != 1 ]; then n=$((n + 1)); else say ""; run_step "$n"; redraw=0; fi ;;
      r|R) say ""; run_step "$n"; redraw=0 ;;
      n|N) n=$((n + 1)) ;;
      p|P|b|B) prev_selected "$n" && n=$REPLY ;;
      s|S) set_status "$n" skipped; n=$((n + 1)) ;;
      o|O) show_original "$n"; redraw=0 ;;
      v|V) if [ -s "$OUT/steps/$n.out" ]; then
             if [ -t 1 ] && command -v less >/dev/null 2>&1; then clean_out < "$OUT/steps/$n.out" | hl_out "${STEP_HL[$n]}" | less -R
             else say ""; clean_out < "$OUT/steps/$n.out" | hl_out "${STEP_HL[$n]}" | sed 's/^/   /'; fi
           else say " ${C_DIM}Run the step first.${C_0}"; fi; redraw=0 ;;
      d|D) say ""; diff_step "$n" || true; redraw=0 ;;
      w|W) EXPAND=$((1 - EXPAND)) ;;
      c|C) copy_cmd "$n"; redraw=0 ;;
      \!) subshell ;;
      g|G) if [ "$ARG" -ge 1 ] 2>/dev/null && [ "$ARG" -le "$N_STEPS" ]; then n=$ARG
           else say " ${C_YEL}a step number from 1 to $N_STEPS${C_0}"; redraw=0; fi ;;
      /) [ -n "$ARG" ] && term=$ARG
         if [ -z "$term" ]; then say " ${C_YEL}/ followed by the text to look for${C_0}"; redraw=0
         elif search_from "$n" "$term"; then n=$REPLY; FROM=1; TO=$N_STEPS
         else say " ${C_YEL}no step mentions \"$term\"${C_0}"; redraw=0; fi ;;
      f|F) say ""; list_findings; printf ' follow which one (number or id, Enter for none)? '; IFS= read -r key || key=""
           if [ -n "$key" ] && follow "$key"; then pause; first_selected 1 && n=$REPLY; fi ;;
      x|X) FOLLOW=0; ONLY=""; STAGE_FILTER="" ;;
      l|L) say ""; paged list_steps "$n"; pause ;;
      h|H) say ""; hash_screen; pause ;;
      a|A) ASSUME_YES=1; SCROLL=1; redraw=0
           if [ -n "${STATUS[$n]:-}" ]; then n=$((n + 1)); redraw=1; fi ;;
      \?) help_screen; pause ;;
      q|Q) break ;;
      *) say " ${C_DIM}? lists the keys${C_0}"; redraw=0 ;;
    esac
  done

  cls
  if [ "$n" -gt "$N_STEPS" ] || ! first_selected "$n"; then
    say " ${C_B}After the last command${C_0}"; say ""
    EXPAND=1; closing
  fi
  tally
}
