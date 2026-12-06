#!/usr/bin/env bash
# Walks one assessment through the whole workflow with curl, showing the
# guard rails on the way. Needs go, curl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."

out="$(mktemp)"
go build -o "$out.bin" ./cmd/riskd
"$out.bin" -demo -addr 127.0.0.1:8089 >"$out" 2>/dev/null &
pid=$!
trap 'kill $pid 2>/dev/null; rm -f "$out" "$out.bin"' EXIT
for _ in $(seq 50); do grep -q RISKD "$out" && break; sleep 0.1; done
sleep 0.3
# shellcheck disable=SC1090
source "$out"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
call() { # call TOKEN METHOD PATH [REV] [JSON]
  local tok=$1 m=$2 p=$3 rev=${4:-} body=${5:-}
  local args=(-s -w '\n%{http_code}' -X "$m" -H "Authorization: Bearer $tok")
  [[ -n $rev ]] && args+=(-H "If-Match: \"$rev\"")
  [[ -n $body ]] && args+=(-H 'Content-Type: application/json' -d "$body")
  local res; res=$(curl "${args[@]}" "$RISKD$p")
  BODY=$(sed '$d' <<<"$res"); CODE=$(tail -n1 <<<"$res")
  echo "HTTP $CODE"; jq -c '.' <<<"$BODY" | cut -c1-300
}
rev() { jq -r .rev <<<"$BODY"; }

step "Assessor creates an Article 9 assessment"
call "$TOKEN_ASSESSOR" POST /v1/assessments "" \
  '{"system_id":"cv-screener","title":"CV screening model","framework_refs":["EU-AI-Act:Art9","ISO42001:6.1.2"]}'
ID=$(jq -r .id <<<"$BODY"); REV=$(rev)

step "Submit too early: refused with every missing item"
call "$TOKEN_ASSESSOR" POST "/v1/assessments/$ID/submit" "$REV"

step "Add a risk, then the vulnerable-groups note"
call "$TOKEN_ASSESSOR" POST "/v1/assessments/$ID/risks" "$REV" '{
  "hazard":"Model ranks candidates lower by age proxy features",
  "source":"intended_use","affected_groups":["job applicants"],
  "inherent":{"likelihood":4,"severity":4},
  "mitigations":[{"type":"design","description":"Remove graduation year and age proxies","owner":"ml-team"},
                 {"type":"control","description":"Quarterly disparate-impact test","owner":"risk-team"}],
  "residual":{"likelihood":2,"severity":3}}'
REV=$(rev)
call "$TOKEN_ASSESSOR" PUT "/v1/assessments/$ID" "$REV" \
  '{"title":"CV screening model","vulnerable_groups_note":"Not aimed at minors; older applicants considered in risk 1."}'
REV=$(rev)

step "Stale write (old rev) is refused"
call "$TOKEN_ASSESSOR" POST "/v1/assessments/$ID/submit" "$((REV-1))"

step "Submit for review"
call "$TOKEN_ASSESSOR" POST "/v1/assessments/$ID/submit" "$REV"; REV=$(rev)

step "Editing while in review is refused"
call "$TOKEN_ASSESSOR" PUT "/v1/assessments/$ID" "$REV" '{"title":"sneaky change","vulnerable_groups_note":"x"}'

step "Assessor (who also holds risk_owner) tries to sign their own work"
call "$TOKEN_ASSESSOR" POST "/v1/assessments/$ID/signoffs" "$REV" '{"role":"risk_owner","decision":"approve"}'

step "Other tenant cannot see it"
call "$TOKEN_OTHER_TENANT" GET "/v1/assessments/$ID"

step "Risk owner and compliance approve"
call "$TOKEN_RISK_OWNER" POST "/v1/assessments/$ID/signoffs" "$REV" '{"role":"risk_owner","decision":"approve","comment":"Residual 6 accepted"}'
REV=$(rev)
call "$TOKEN_COMPLIANCE" POST "/v1/assessments/$ID/signoffs" "$REV" '{"role":"compliance","decision":"approve"}'
jq '{state, version, rev, sign_offs: [.sign_offs[] | {role, user_id, content_hash: .content_hash[0:12]}]}' <<<"$BODY"
REV=$(rev)

step "Post-market finding: risk owner reopens (version 2)"
call "$TOKEN_RISK_OWNER" POST "/v1/assessments/$ID/reopen" "$REV" '{"reason":"Monitoring flagged drift in rejection rate for 50+ applicants"}'

step "Auditor reads the trail and verifies the hash chain"
call "$TOKEN_AUDITOR" GET "/v1/assessments/$ID/audit"
jq -r '.items[] | "\(.seq)\t\(.actor)\t\(.action)\t\(.from_state // "-") -> \(.to_state)\tv\(.version)\t\(.hash[0:12])"' <<<"$BODY"
call "$TOKEN_AUDITOR" GET /v1/audit/verify
