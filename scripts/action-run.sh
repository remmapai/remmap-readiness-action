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

MODE="${RC_MODE:-readiness}"
case "$MODE" in
  readiness|baseline|both) ;;
  *) echo "::error::input 'mode' must be readiness, baseline, or both"; exit 2 ;;
esac

SCORE=""
GRADE=""
PASSED="true"
BASELINE_VERDICT=""
BASELINE_ATTESTATION=""
BASELINE_BADGE_URL=""

if [ "$MODE" = "readiness" ] || [ "$MODE" = "both" ]; then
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
fi

if [ "$MODE" = "baseline" ] || [ "$MODE" = "both" ]; then
  if [ -z "${RC_TARGET:-}" ]; then echo "::error::input 'target' is required for mode=$MODE"; exit 2; fi
  b_args=(baseline "$RC_TARGET" --json --endpoint "${RC_BASELINE_ENDPOINT:-https://remmap.com}")
  [ -n "${RC_BASELINE_QUERY:-}" ] && b_args+=(--query "$RC_BASELINE_QUERY")
  "$PY" -m remmap_check "${b_args[@]}" > "$OUT_DIR/baseline.json"
  bcode=$?
  cat "$OUT_DIR/baseline.json"
  if [ "$bcode" -eq 2 ]; then echo "::error::remmap baseline check failed (input, network or service error)"; exit 2; fi
  eval "$("$PY" - "$OUT_DIR/baseline.json" <<'PYEOF'
import json, shlex, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
verdict = str(data.get("verdict") or "fail").lower()
att = data.get("attestation") or {}
badge = str(att.get("badge_url") or "")
print("BASELINE_VERDICT=" + shlex.quote(verdict))
print("BASELINE_ATTESTATION=" + shlex.quote(json.dumps(att, separators=(",", ":"))))
print("BASELINE_BADGE_URL=" + shlex.quote(badge))
PYEOF
  )"
  if [ "$BASELINE_VERDICT" = "fail" ]; then PASSED="false"; fi
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "score=$SCORE"
    echo "grade=$GRADE"
    echo "passed=$PASSED"
    if [ -n "$BASELINE_VERDICT" ]; then
      echo "baseline-verdict=$BASELINE_VERDICT"
      echo "baseline-attestation=$BASELINE_ATTESTATION"
      echo "baseline-badge-url=$BASELINE_BADGE_URL"
    fi
  } >> "$GITHUB_OUTPUT"
fi
echo "score=$SCORE" >> "$OUT_DIR/o"; echo "grade=$GRADE"; echo "passed=$PASSED"
[ -n "$BASELINE_VERDICT" ] && echo "baseline-verdict=$BASELINE_VERDICT"

summary="RemMap ($MODE): score=${SCORE:-n/a} grade=${GRADE:-n/a} baseline=${BASELINE_VERDICT:-n/a} passed=$PASSED (min-score ${RC_MIN_SCORE:-0})"
echo "$summary"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$summary" >> "$GITHUB_STEP_SUMMARY"

if [ "$PASSED" != "true" ]; then
  if [ "${RC_FAIL_ON_BELOW:-true}" = "true" ]; then
    echo "::error::RemMap check did not pass (score=${SCORE:-n/a}, baseline=${BASELINE_VERDICT:-n/a})"
    exit 1
  fi
  echo "::warning::RemMap check did not pass (fail-on-below=false)"
fi
exit 0
