#!/usr/bin/env bash
# Composite-action runner for remmap-check. Uses the bundled zero-dependency Python client.
set -uo pipefail
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then echo "::error::remmap-check action needs Python 3.10+ on the runner"; exit 2; fi

OUT_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_DIR"' EXIT
export PYTHONPATH="$RC_ACTION_PATH/python/src${PYTHONPATH:+:$PYTHONPATH}"

case "${RC_COMMAND:-audit}" in
  audit)
    if [ -z "${RC_TARGET:-}" ]; then echo "::error::input 'target' is required for command=audit"; exit 2; fi
    "$PY" -m remmap_check audit "$RC_TARGET" --json --min-score "${RC_MIN_SCORE:-0}" --endpoint "${RC_ENDPOINT:-https://check.remmap.com}" > "$OUT_DIR/result.json"
    code=$?
    ;;
  fix)
    args=(fix --surface "${RC_SURFACE:-auto}" --dry-run --json --endpoint "${RC_ENDPOINT:-https://check.remmap.com}")
    [ -n "${RC_TARGET:-}" ] && args+=("$RC_TARGET")
    "$PY" -m remmap_check "${args[@]}" > "$OUT_DIR/result.json"
    code=$?
    ;;
  *) echo "::error::input 'command' must be audit or fix"; exit 2 ;;
esac

cat "$OUT_DIR/result.json"
if [ "$code" -eq 2 ]; then echo "::error::remmap-check failed (input, network or service error)"; exit 2; fi

eval "$("$PY" - "$OUT_DIR/result.json" "${RC_COMMAND:-audit}" "${RC_MIN_SCORE:-0}" <<'PYEOF'
import json, shlex, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
cmd, min_score = sys.argv[2], float(sys.argv[3])
src = data.get("plan", {}) if cmd == "fix" else data
score = src.get("score")
grade = src.get("grade") or ""
if isinstance(score, (int, float)) and not isinstance(score, bool):
    passed = score >= min_score
    score_s = str(score)
else:
    passed = True if cmd == "fix" else False
    score_s = ""
print("SCORE=" + shlex.quote(score_s))
print("GRADE=" + shlex.quote(str(grade)))
print("PASSED=" + ("true" if passed else "false"))
PYEOF
)"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  { echo "score=$SCORE"; echo "grade=$GRADE"; echo "passed=$PASSED"; } >> "$GITHUB_OUTPUT"
fi
echo "score=$SCORE" >> "$OUT_DIR/o"; echo "grade=$GRADE"; echo "passed=$PASSED"

summary="RemMap Check: score=${SCORE:-n/a} grade=${GRADE:-n/a} passed=$PASSED (min-score ${RC_MIN_SCORE:-0})"
echo "$summary"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$summary" >> "$GITHUB_STEP_SUMMARY"

if [ "$PASSED" != "true" ]; then
  if [ "${RC_FAIL_ON_BELOW:-true}" = "true" ]; then
    echo "::error::score $SCORE is below min-score ${RC_MIN_SCORE:-0}"
    exit 1
  fi
  echo "::warning::score $SCORE is below min-score ${RC_MIN_SCORE:-0} (fail-on-below=false)"
fi
exit 0
