#!/usr/bin/env bash
# Step runner used by the q*.sh demonstration scripts. Sourced, not executed.
#
#   title  "<Qn - title>" "<introduction>"
#   step   "<title>" "<what the audience should see>" "<command>" ["<command>"...]
#   expect "<regex>" ["<regex>"...]   checks the output of the step just run (see below)
#   check  "<title>" "<what to look at>"   a numbered step with nothing to run (a user interface to look at)
#   pause  "<message>"                     an optional, unnumbered hint
#
# Each step shows its title, the expected result and the exact commands, waits for Enter (unless AUTO=1), runs the
# commands, then checks the output: every extended regular expression given to `expect` must match a line that comes
# after the line matched by the previous one; an expression starting with "!" must match no line at all.
# "./qN.sh 3" runs only step 3, "./qN.sh 3-" runs from step 3 to the end.
# When RESULTS_FILE is set, one line per step is appended to it (used by bin/acceptance).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$DEMO" || exit 2
[[ -t 1 ]] && export CERTGUARD_COLOR=1        # keep colours when step output goes through tee

STEP_FILTER="${1:-}"
_n=0; _q=""; _title=""; _ran=""; _failures=0
_out=$(mktemp "${TMPDIR:-/tmp}/certguard-step.XXXXXX")
trap 'rm -f "$_out" "$_out".*; [[ $_failures -eq 0 ]] || exit 1' EXIT

_selected() {
  [[ -z "$STEP_FILTER" ]] && return 0
  if [[ "$STEP_FILTER" == *- ]]; then (( _n >= ${STEP_FILTER%-} )); else (( _n == STEP_FILTER )); fi
}
_record() { # verdict detail
  [[ -n "${RESULTS_FILE:-}" ]] && printf '%s\t%s\t%s\t%s\t%s\n' "$_q" "$_n" "$1" "$_title" "$2" >> "$RESULTS_FILE"
  return 0
}

title() {
  _q="${1%% *}"
  printf '\n%s%s%s\n%s\n' "$B" "$1" "$OFF" "$(printf '%.0s=' $(seq 1 ${#1}))"
  [[ -n "${2:-}" ]] && say "$2"
  return 0
}

step() {
  _n=$((_n+1)); _title="$1"; _ran=""; local expect_text="$2"; shift 2
  _selected || return 0
  printf '\n%sStep %d - %s%s\n' "$CYN$B" "$_n" "$_title" "$OFF"
  [[ -n "$expect_text" ]] && note "Expected: $expect_text"
  for c in "$@"; do printf '%s$ %s%s\n' "$CYN" "$c" "$OFF"; done
  if [[ "${AUTO:-0}" != 1 ]]; then
    read -r -p "  [Enter] run   [s] skip > " ans
    [[ "$ans" == s ]] && { _record SKIPPED ""; return 0; }
  fi
  { for c in "$@"; do eval "$c"; done; } 2>&1 | tee "$_out"
  _ran=1
  return 0   # a rejection is often the expected result: the verdict comes from `expect`
}

expect() {
  [[ -n "$_ran" ]] || return 0          # step skipped or not selected
  _ran=""
  local p problem
  : > "$_out.pos"; : > "$_out.neg"
  for p in "$@"; do
    if [[ "$p" == '!'* ]]; then printf '%s\n' "${p#!}" >> "$_out.neg"; else printf '%s\n' "$p" >> "$_out.pos"; fi
  done
  problem=$(sed "s/$(printf '\033')\[[0-9;]*m//g" "$_out" | awk -v pf="$_out.pos" -v nf="$_out.neg" '
    BEGIN { while ((getline l < pf) > 0) pos[++n] = l; while ((getline l < nf) > 0) neg[++m] = l; i = 1 }
    { for (k = 1; k <= m; k++) if (bad == "" && $0 ~ neg[k]) bad = neg[k]
      if (i <= n && $0 ~ pos[i]) i++ }
    END { if (bad != "") print "unexpected: " bad; else if (i <= n) print "missing: " pos[i] }')
  if [[ -z "$problem" ]]; then
    printf '  %s✔ as expected%s\n' "$GRN" "$OFF"; _record PASS ""
  else
    printf '  %s✘ not as expected%s (%s)\n' "$RED" "$OFF" "$problem"; _record FAIL "$problem"
    _failures=$((_failures+1))
  fi
  return 0
}

check() {
  _n=$((_n+1)); _title="$1"
  _selected || return 0
  printf '\n%sStep %d - %s%s\n' "$CYN$B" "$_n" "$_title" "$OFF"
  printf '%s👉 %s%s\n' "$YEL" "$2" "$OFF"
  _record MANUAL "$2"
  [[ "${AUTO:-0}" == 1 ]] || read -r -p "  [Enter] continue > " _
  return 0
}

pause() {
  _selected || return 0
  printf '\n%s👉 %s%s\n' "$YEL" "$1" "$OFF"
  [[ "${AUTO:-0}" == 1 ]] || read -r -p "  [Enter] continue > " _
  return 0
}
