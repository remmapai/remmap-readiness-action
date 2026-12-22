#!/usr/bin/env bash
# Optional RemMap threat-feed gate: fails when advisories at or above THREAT_FAIL_ON mention THREAT_PACKAGE.
set -uo pipefail
level="${THREAT_FAIL_ON:-none}"
[ "$level" = "none" ] && { echo "threat gate disabled"; exit 0; }
url="https://remmap.com/threats.json"
body="$(curl -fsSL --max-time 30 "$url")" || { echo "::warning::RemMap threat feed unreachable; gate skipped"; exit 0; }
count="$(printf '%s' "$body" | LEVEL="$level" PKG="${THREAT_PACKAGE:-}" node -e '
let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const order=["unknown","low","medium","high","critical"];
const min=order.indexOf(process.env.LEVEL);const pkg=(process.env.PKG||"").toLowerCase();
const f=JSON.parse(s).advisories||[];const m=f.filter(a=>order.indexOf(String(a.severity||"unknown").toLowerCase())>=min&&(!pkg||(String(a.package||"")+" "+String(a.title||"")).toLowerCase().includes(pkg)));
for(const a of m.slice(0,20))console.error(`[${a.severity}] ${a.id} ${a.title}`);console.log(m.length);});')"
echo "RemMap threat feed: $count advisories at or above $level"
[ "${count:-0}" -gt 0 ] && exit 1 || exit 0
