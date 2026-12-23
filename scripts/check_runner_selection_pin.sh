#!/usr/bin/env bash
#
# Keep every call of the shared runner selection on a devops-modules revision
# that checks repository visibility first.
#
# WHY. The CI workflows here choose their runners through devops-modules'
# reusable workflow `.github/workflows/reusable-choose-runner.yml`, pinned by
# commit. It resolves a job's `runs-on` from two inputs: the repository's
# visibility and the organisation's runner-mode variable, `CI_RUNNER_MODE`.
# Before devops-modules 146ea35853f859bcf78cc5da7fa53705a825da30 the variable
# came first and visibility decided only while the variable was unset, so a
# variable set to `self-hosted` for the organisation's private repositories
# also moved this public repository's jobs off the GitHub-hosted runner each
# call names as `preferred` and onto its self-hosted `fallback` labels. From
# that revision on, a public repository gets `preferred` whatever the variable
# says, and `fallback` applies only to a private one. A pin from before that
# revision brings the old order back with no other change here, so this check
# refuses one.
#
# WHAT IS CHECKED. Every line of `.github/workflows` that names
# `reusable-choose-runner` outside a YAML comment must be a single-line
# `uses:` of
#   metacraft-labs/devops-modules/.github/workflows/reusable-choose-runner.yml@<commit>
# whose <commit> is listed in `allowed` below. A branch or a tag is refused:
# it can move to a revision with the old order with no change here.
#
# `allowed` lists the revisions whose `reusable-choose-runner.yml` was read and
# found to check visibility first. Each one listed carries that file byte for
# byte as at 146ea358 (git blob 06972b68dd9fb0c2a63311bcf5d2e764d212282f). To
# move the pin, read the file at the new revision (its first decision must
# send a public repository, `github.event.repository.private` false, to
# `preferred`) and list the revision here in the same commit.
#
# ANTI-VACUITY. A check that sees nothing must not read as "all pinned":
#   * NEGATIVE CONTROL: before the tree is read, the line classifier must
#     accept a listed pin (bare, and quoted with a trailing comment), refuse
#     the older pin cd73eba7, a branch, and the selection named outside a
#     `uses:`, and pass over a comment;
#   * `.github/workflows` must hold a workflow, `grep` must not fail outright,
#     and at least PIN_FLOOR pinned calls must be found. A call reformatted out
#     of the classifier's reach fails as unreadable instead of passing unseen.
#
# Run it with:  bash scripts/check_runner_selection_pin.sh   (`just lint` does)
# Exit 0: every call is pinned to a listed revision. Exit 1: at least one is
# not (each printed as path:line:text, with the reason), or the scan or its
# negative control failed.
set -euo pipefail

cd "$(dirname "$0")/.."

# Five pinned calls (one in ci.yml, four in ci-reprobuild.yml) when this check
# was added. A floor, not a pin.
PIN_FLOOR=1

selection='metacraft-labs/devops-modules/.github/workflows/reusable-choose-runner.yml'

# devops-modules revisions whose runner selection checks repository visibility
# first: full commits, lower case.
allowed=(
  # The first, where visibility moved ahead of the variable (2026-10-28).
  146ea35853f859bcf78cc5da7fa53705a825da30
  # `dev` as read on 2026-12-23 (committed 2026-12-11).
  d23a2edd79e82d5812a1a161e88fa3c46dddb00b
)

# A single-line `uses:`, optionally a sequence item, its value optionally
# quoted. The second group is the value.
uses_re="^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*[\"']?([^\"'[:space:]]+)[\"']?[[:space:]]*\$"

# classify <text>: `ok`, `comment`, or `bad: <reason>` for one line of a
# workflow that names the runner selection.
classify() {
  local text value ref listed
  # A YAML comment starts at a `#` that begins the line or follows a blank;
  # a `uses:` value never holds one.
  text=$(sed -E 's/(^|[[:space:]])#.*$//' <<<"$1")
  if ! grep -q -i -e 'reusable-choose-runner' <<<"$text"; then
    echo comment
    return
  fi
  if ! [[ $text =~ $uses_re ]]; then
    echo "bad: names the runner selection outside a single-line \`uses:\`"
    return
  fi
  value=$(tr '[:upper:]' '[:lower:]' <<<"${BASH_REMATCH[2]}")
  if [[ $value != "$selection@"* ]]; then
    echo "bad: \`$value\` is not devops-modules' runner selection at a commit"
    return
  fi
  ref=${value#"$selection@"}
  if ! [[ $ref =~ ^[0-9a-f]{40}$ ]]; then
    echo "bad: pinned to \`$ref\`, a ref that can move; pin a listed commit"
    return
  fi
  for listed in "${allowed[@]}"; do
    if [[ $ref == "$listed" ]]; then
      echo ok
      return
    fi
  done
  echo "bad: pinned to $ref, not listed as checking repository visibility first"
}

# negative_control: the classifier must say yes, no and "not a call".
negative_control() {
  local sample expected verdict failed=0
  local -a samples=(
    "ok|    uses: $selection@${allowed[0]}"
    "ok|    uses: \"$selection@${allowed[${#allowed[@]} - 1]}\" # dev"
    "bad|    uses: $selection@cd73eba732b9190499ec78e1e65b0dd784507440"
    "bad|    uses: $selection@dev"
    "bad|    with: { selection: $selection@${allowed[0]} }"
    "comment|  # reusable-choose-runner is pinned by commit"
  )
  for sample in "${samples[@]}"; do
    expected=${sample%%|*}
    verdict=$(classify "${sample#*|}")
    if [[ ${verdict%%:*} != "$expected" ]]; then
      echo "check_runner_selection_pin: negative control: expected" \
        "$expected, got '$verdict' for: ${sample#*|}" >&2
      failed=1
    fi
  done
  return "$failed"
}

if ! negative_control; then
  echo "check_runner_selection_pin: the classifier failed its negative control;" \
    "nothing was checked" >&2
  exit 1
fi

shopt -s nullglob
workflows=(.github/workflows/*.yml .github/workflows/*.yaml)
shopt -u nullglob
if ((${#workflows[@]} == 0)); then
  echo "check_runner_selection_pin: no workflow under .github/workflows;" \
    "nothing was checked" >&2
  exit 1
fi

status=0
matches=$(grep -r -n -i -I -e 'reusable-choose-runner' .github/workflows) ||
  status=$?
if ((status > 1)); then
  echo "check_runner_selection_pin: grep failed (exit $status)" >&2
  exit 1
fi

pinned=0
failed=0
while IFS= read -r match; do
  [[ -n $match ]] || continue
  # path:line:text; neither the path nor the line number holds a colon.
  text=${match#*:}
  text=${text#*:}
  verdict=$(classify "$text")
  case $verdict in
  ok) pinned=$((pinned + 1)) ;;
  comment) ;;
  *)
    printf '%s\n  %s\n' "$match" "$verdict"
    failed=1
    ;;
  esac
done <<<"$matches"

if ((failed)); then
  echo "check_runner_selection_pin: a call of the shared runner selection is" \
    "not pinned to a revision that checks repository visibility first" \
    "(see this script's header)" >&2
  exit 1
fi
if ((pinned < PIN_FLOOR)); then
  echo "check_runner_selection_pin: $pinned pinned call(s) found, fewer than" \
    "$PIN_FLOOR; if the workflows no longer use the shared runner selection," \
    "retire this check" >&2
  exit 1
fi
echo "check_runner_selection_pin: $pinned call(s) pinned to a revision that" \
  "checks repository visibility first"
