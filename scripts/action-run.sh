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
  readiness|baseline|both|lint|all) ;;
  *) echo "::error::input 'mode' must be readiness, baseline, both, lint, or all"; exit 2 ;;
esac
FAIL_ON="$(printf '%s' "${RC_FAIL_ON:-high}" | tr '[:upper:]' '[:lower:]')"
case "$FAIL_ON" in
  critical|high|medium|low|none) ;;
  *) echo "::error::input 'fail-on' must be critical, high, medium, low, or none"; exit 2 ;;
esac
SARIF_FILE="${RC_SARIF_FILE:-remmap.sarif}"
LINT_PATH="${RC_PATH:-.}"

SCORE=""
GRADE=""
PASSED="true"
BASELINE_VERDICT=""
BASELINE_ATTESTATION=""
BASELINE_BADGE_URL=""

if [ "$MODE" = "readiness" ] || [ "$MODE" = "both" ] || [ "$MODE" = "all" ]; then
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

if [ "$MODE" = "baseline" ] || [ "$MODE" = "both" ] || [ "$MODE" = "all" ]; then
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


LINT_COUNTS=""
LINT_FAILED="false"
if [ "$MODE" = "lint" ] || [ "$MODE" = "all" ]; then
  if [ ! -e "$LINT_PATH" ]; then echo "::error::input 'path' not found: $LINT_PATH"; exit 2; fi
  "$PY" -m remmap_check lint "$LINT_PATH" --json --fail-on none > "$OUT_DIR/lint.json"
  lcode=$?
  "$PY" - "$OUT_DIR/lint.json" "$LINT_PATH" <<'PYEOF'
import json, os, sys
p, lp = sys.argv[1], sys.argv[2]
prefix = os.path.normpath(lp).replace(os.sep, '/')
if os.path.isdir(lp) and not os.path.isabs(lp) and prefix not in ('.', ''):
    r = json.load(open(p, encoding='utf-8'))
    for f in r['findings']:
        f['path'] = prefix.rstrip('/') + '/' + f['path']
    for f in r.get('files', []):
        f['path'] = prefix.rstrip('/') + '/' + f['path']
    json.dump(r, open(p, 'w', encoding='utf-8'))
PYEOF
  if [ "$lcode" -eq 2 ]; then cat "$OUT_DIR/lint.json"; echo "::error::remmap lint failed (input error)"; exit 2; fi
  "$PY" -m remmap_check lint "$LINT_PATH" --fail-on none || true
  LINT_COUNTS="$("$PY" -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["counts"], separators=(",", ":")))' "$OUT_DIR/lint.json")"
  if "$PY" -c 'import json,sys; sys.path.insert(0, sys.argv[2]); from remmap_check import lint; r=json.load(open(sys.argv[1])); sys.exit(0 if lint.at_or_above(r["findings"], sys.argv[3]) else 1)' "$OUT_DIR/lint.json" "$RC_ACTION_PATH/python/src" "$FAIL_ON"; then
    LINT_FAILED="true"
  fi
  "$PY" - "$OUT_DIR/lint.json" <<'PYEOF'
import json, sys
r = json.load(open(sys.argv[1], encoding='utf-8'))
level = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'notice'}
for f in r['findings'][:50]:
    msg = f['message'].replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print('::' + level[f['severity']] + ' file=' + f['path'] + ',line=' + str(f['line']) + ',title=' + f['rule_id'] + '::' + msg)
PYEOF
fi

CANARY=""
if [ "$(printf '%s' "${RC_A2A_CANARY:-false}" | tr '[:upper:]' '[:lower:]')" = "true" ]; then
  "$PY" - "${RC_A2A_ENDPOINT:-https://remmap.com/a2a}" > "$OUT_DIR/canary.json" <<'PYEOF' || true
import json, os, sys, urllib.request
sys.path.insert(0, os.path.join(os.environ['RC_ACTION_PATH'], 'python', 'src'))
from remmap_check import client as _client
endpoint = sys.argv[1]
body = json.dumps({'jsonrpc': '2.0', 'id': 'remmap-canary', 'method': 'echo', 'params': {'message': 'remmap-readiness-action canary'}}).encode()
out = {'endpoint': endpoint, 'ok': False, 'detail': ''}
try:
    req = urllib.request.Request(endpoint, data=body, headers={'Content-Type': 'application/json', 'User-Agent': 'remmap-readiness-action/0.3.0 (+https://remmap.com)'})
    with urllib.request.urlopen(req, timeout=20, context=_client._ssl_context()) as resp:
        data = json.loads(resp.read().decode('utf-8'))
    result = data.get('result') or {}
    state = ((result.get('status') or {}).get('state') or '')
    out['ok'] = bool(result) and state in ('completed', '')
    out['detail'] = 'handshake state=' + (state or 'n/a')
except Exception as exc:
    out['detail'] = (type(exc).__name__ + ': ' + str(exc))[:200]
print(json.dumps(out))
PYEOF
  CANARY="$("$PY" -c 'import json,sys; print("pass" if json.load(open(sys.argv[1]))["ok"] else "fail")' "$OUT_DIR/canary.json")"
  echo "A2A canary: $CANARY"
fi

FINDINGS_COUNT="$("$PY" - "$OUT_DIR" "$SARIF_FILE" "${RC_TARGET:-}" "${RC_COMMAND:-audit}" <<'PYEOF'
import json, os, sys
sys.path.insert(0, os.path.join(os.environ['RC_ACTION_PATH'], 'python', 'src'))
from remmap_check import lint
d, sarif_file, target, command = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
runs = []
def load(name):
    p = os.path.join(d, name)
    try:
        return json.load(open(p, encoding='utf-8'))
    except Exception:
        return None
lj = load('lint.json')
if lj is not None:
    runs.extend(lint.lint_to_sarif(lj)['runs'])
rj = load('result.json')
if rj is not None and command != 'fix' and isinstance(rj, dict) and 'checks' in rj:
    runs.extend(lint.audit_to_sarif(rj)['runs'])
bj = load('baseline.json')
if bj is not None:
    runs.extend(lint.baseline_to_sarif(bj, target)['runs'])
cj = load('canary.json')
if cj is not None:
    rule = {'id': 'RMM-A2A-CANARY', 'name': 'A2ACanaryHandshake', 'shortDescription': {'text': 'A2A echo handshake with remmap.com'},
            'defaultConfiguration': {'level': 'warning'}, 'properties': {'tags': ['a2a', 'interop']}}
    results = [] if cj.get('ok') else [{'ruleId': 'RMM-A2A-CANARY', 'level': 'warning', 'message': {'text': 'A2A canary handshake failed: ' + str(cj.get('detail', ''))}}]
    runs.append({'tool': {'driver': {'name': 'RemMap', 'version': lint.LINT_VERSION, 'informationUri': 'https://remmap.com/a2a', 'rules': [rule]}}, 'results': results})
doc = {'$schema': lint.SARIF_SCHEMA, 'version': '2.1.0', 'runs': runs or lint.lint_to_sarif({'findings': [], 'version': lint.LINT_VERSION})['runs']}
parent = os.path.dirname(os.path.abspath(sarif_file))
os.makedirs(parent, exist_ok=True)
with open(sarif_file, 'w', encoding='utf-8') as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write('\n')
print(sum(len(r.get('results') or []) for r in doc['runs']))
PYEOF
)"

if [ "$LINT_FAILED" = "true" ]; then
  PASSED="false"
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
    echo "sarif-file=$SARIF_FILE"
    echo "findings-count=$FINDINGS_COUNT"
    [ -n "$LINT_COUNTS" ] && echo "lint-findings=$LINT_COUNTS"
    [ -n "$CANARY" ] && echo "a2a-canary=$CANARY"
  } >> "$GITHUB_OUTPUT"
fi
echo "score=$SCORE" >> "$OUT_DIR/o"; echo "grade=$GRADE"; echo "passed=$PASSED"
[ -n "$BASELINE_VERDICT" ] && echo "baseline-verdict=$BASELINE_VERDICT"

summary="RemMap ($MODE): score=${SCORE:-n/a} grade=${GRADE:-n/a} baseline=${BASELINE_VERDICT:-n/a} lint=${LINT_COUNTS:-n/a} findings=$FINDINGS_COUNT sarif=$SARIF_FILE passed=$PASSED (min-score ${RC_MIN_SCORE:-0})"
echo "$summary"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "$summary" >> "$GITHUB_STEP_SUMMARY"

if [ "$LINT_FAILED" = "true" ]; then
  echo "::error::RemMap lint found issues at or above '$FAIL_ON' in $LINT_PATH (see $SARIF_FILE)"
  exit 1
fi
if [ "$CANARY" = "fail" ]; then
  echo "::warning::A2A canary handshake failed"
fi
if [ "$PASSED" != "true" ]; then
  if [ "${RC_FAIL_ON_BELOW:-true}" = "true" ]; then
    echo "::error::RemMap check did not pass (score=${SCORE:-n/a}, baseline=${BASELINE_VERDICT:-n/a})"
    exit 1
  fi
  echo "::warning::RemMap check did not pass (fail-on-below=false)"
fi
exit 0
