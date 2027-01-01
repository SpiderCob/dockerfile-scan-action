#!/usr/bin/env bash
set -euo pipefail

SEV_RANK() {
  case "$1" in CRITICAL) echo 0 ;; HIGH) echo 1 ;; MEDIUM) echo 2 ;; LOW) echo 3 ;; *) echo 99 ;; esac
}

FAIL_RANK=$(SEV_RANK "${FAIL_ON:-HIGH}")
WORST_RANK=99
WORST_SEV="NONE"
TOTAL_FINDINGS=0
SHOULD_FAIL=false
COMMENT_LINES=()
FAILED_FILES=0

echo "🔍 SpiderCob Dockerfile Scanner"
echo "   Searching: ${SEARCH_PATH:-.}"
echo "   Fail on:   ${FAIL_ON:-HIGH}"
echo ""

DISCOVERED_FILE=$(mktemp)
FIND_ERRORS=$(mktemp)
RESPONSE_FILE=$(mktemp)
trap 'rm -f "$DISCOVERED_FILE" "$FIND_ERRORS" "$RESPONSE_FILE"' EXIT

discovery_failed() {
  echo "::error::Scan did not complete: $1"
  {
    echo "risk_level=INCOMPLETE"
    echo "findings_count=unknown"
    echo "comment_body<<SPIDERCOB_EOF"
    echo "## 🕸️ SpiderCob Dockerfile Security Scan"
    echo ""
    echo "❌ **The scan did not complete:** $1"
    echo "SPIDERCOB_EOF"
  } >> "$GITHUB_OUTPUT"
  exit 1
}

# Find all Dockerfiles
if [ ! -e "${SEARCH_PATH:-.}" ]; then
  discovery_failed "path '${SEARCH_PATH}' does not exist. Set the 'path' input to a directory in the repository, and run actions/checkout before this action."
fi

# -H follows a symlinked search path
if ! find -H "${SEARCH_PATH:-.}" \
  \( -path "*/node_modules" -o -path "*/.git" -o -path "*/vendor" \) -prune -o \
  \( -name "Dockerfile" -o -name "*.dockerfile" -o -name "Dockerfile.*" \) \
  ! -name "*.dockerignore" \
  ! -exec test -d {} \; \
  ! -path "*/node_modules/*" ! -path "*/.git/*" ! -path "*/vendor/*" -print \
  > "$DISCOVERED_FILE" 2> "$FIND_ERRORS"; then
  discovery_failed "could not search '${SEARCH_PATH:-.}' ($(head -n 1 "$FIND_ERRORS")). Check the permissions of the 'path' directory and its subdirectories."
fi

sort -o "$DISCOVERED_FILE" "$DISCOVERED_FILE"
mapfile -t DOCKERFILES < "$DISCOVERED_FILE"

if [ ${#DOCKERFILES[@]} -eq 0 ]; then
  echo "ℹ No Dockerfiles found in ${SEARCH_PATH:-.}"
  echo "risk_level=NONE" >> "$GITHUB_OUTPUT"
  echo "findings_count=0" >> "$GITHUB_OUTPUT"
  exit 0
fi

echo "Found ${#DOCKERFILES[@]} Dockerfile(s)"
echo ""

COMMENT_LINES+=("## 🕸️ SpiderCob Dockerfile Security Scan")
COMMENT_LINES+=("")

# Exits non-zero unless stdin is a complete scan result
VALIDATE_RESPONSE='
import sys, json
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
def require(ok):
    if not ok:
        sys.exit(1)
d = json.load(sys.stdin)
require(d["risk_level"] in LEVELS + ("NONE",))
require(isinstance(d["findings"], list))
for f in d["findings"]:
    require(f["severity"] in LEVELS)
    require(isinstance(f.get("title", ""), str))
'

scan_failed() {
  FAILED_FILES=$((FAILED_FILES + 1))
  echo "::error::Scan did not complete for $DFILE: $1"
  COMMENT_LINES+=("### ❌ \`$DFILE\`")
  COMMENT_LINES+=("**Scan did not complete:** $1")
  COMMENT_LINES+=("")
}

for DFILE in "${DOCKERFILES[@]}"; do
  echo "── Scanning: $DFILE"

  if [ -z "${SPIDERCOB_TOKEN:-}" ]; then
    scan_failed "no API token. Set the 'token' input, e.g. token: \${{ secrets.SPIDERCOB_TOKEN }} (secrets are not available to pull requests from forks)."
    continue
  fi

  # The API only accepts certain upload names, so always send "Dockerfile"
  UPLOAD_PATH=${DFILE//\\/\\\\}
  UPLOAD_PATH=${UPLOAD_PATH//\"/\\\"}

  CURL_STATUS=0
  HTTP_CODE=$(curl -s --connect-timeout 10 --max-time 60 \
    -o "$RESPONSE_FILE" -w '%{http_code}' \
    -X POST "${API_URL:-https://spidercob.com}/api/scans/dockerfile" \
    -H "Authorization: Bearer ${SPIDERCOB_TOKEN}" \
    -F "file=@\"${UPLOAD_PATH}\";filename=Dockerfile" 2>/dev/null) || CURL_STATUS=$?

  if [ "$CURL_STATUS" -eq 28 ]; then
    scan_failed "the API request timed out. Re-run the job, or check that 'api-url' is reachable from the runner."
    continue
  elif [ "$CURL_STATUS" -ne 0 ]; then
    scan_failed "the API request failed (curl exit $CURL_STATUS). Check 'api-url' and the runner's network access."
    continue
  fi

  case "$HTTP_CODE" in
    200) ;;
    401|403) scan_failed "the API rejected the token (HTTP $HTTP_CODE). Check the SPIDERCOB_TOKEN secret."; continue ;;
    429) scan_failed "the API rate limit was exceeded (HTTP 429). Re-run the job later."; continue ;;
    *) scan_failed "the API returned HTTP $HTTP_CODE. Check 'api-url' and that the file is a valid Dockerfile under 512 KB, or re-run the job."; continue ;;
  esac

  if ! python3 -c "$VALIDATE_RESPONSE" < "$RESPONSE_FILE" 2>/dev/null; then
    scan_failed "the API returned a malformed response. Check that 'api-url' points to a SpiderCob API, or re-run the job."
    continue
  fi
  RESULT=$(cat "$RESPONSE_FILE")

  RISK=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('risk_level','NONE'))")
  VERDICT=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('verdict','ALLOW'))")
  SCORE=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('threat_score',0))")
  COUNT=$(echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('findings',[])))")
  TOTAL_FINDINGS=$((TOTAL_FINDINGS + COUNT))

  ICON="✅"
  [[ "$VERDICT" == "REVIEW" ]] && ICON="⚠️"
  [[ "$VERDICT" == "BLOCK" ]]  && ICON="🚨"

  echo "  $ICON Risk: $RISK | Score: $SCORE/100 | Findings: $COUNT"

  # Build comment section for this file
  COMMENT_LINES+=("### $ICON \`$DFILE\`")
  COMMENT_LINES+=("| | |")
  COMMENT_LINES+=("|-|-|")
  COMMENT_LINES+=("| Risk | **$RISK** |")
  COMMENT_LINES+=("| Verdict | $VERDICT |")
  COMMENT_LINES+=("| Threat Score | $SCORE/100 |")
  COMMENT_LINES+=("| Findings | $COUNT |")
  COMMENT_LINES+=("")

  if [ "$COUNT" -gt 0 ]; then
    COMMENT_LINES+=("<details><summary>View findings</summary>")
    COMMENT_LINES+=("")
    COMMENT_LINES+=("| Severity | Rule | Title | Line |")
    COMMENT_LINES+=("| --- | --- | --- | --- |")

    while IFS= read -r FINDING; do
      SEV=$(echo "$FINDING"  | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('severity','?'))")
      RULE=$(echo "$FINDING" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('rule_id','?'))")
      TITLE=$(echo "$FINDING"| python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('title','?')[:80])")
      LINE=$(echo "$FINDING" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('line',0))")
      COMMENT_LINES+=("| $SEV | $RULE | $TITLE | $LINE |")
      echo "    [$SEV] $RULE — $TITLE (line $LINE)"
    done < <(echo "$RESULT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
for f in d.get('findings', []):
    print(json.dumps(f))
")

    COMMENT_LINES+=("")
    COMMENT_LINES+=("</details>")
    COMMENT_LINES+=("")
  fi

  # Track worst severity
  FILE_RANK=$(SEV_RANK "$RISK")
  if [ "$FILE_RANK" -lt "$WORST_RANK" ]; then
    WORST_RANK=$FILE_RANK
    WORST_SEV=$RISK
  fi

  # Check if we should fail
  if [ "$FILE_RANK" -le "$FAIL_RANK" ] && [ "$RISK" != "NONE" ]; then
    SHOULD_FAIL=true
  fi
done

RISK_OUTPUT=$WORST_SEV
COUNT_OUTPUT=$TOTAL_FINDINGS
if [ "$FAILED_FILES" -gt 0 ]; then
  RISK_OUTPUT=INCOMPLETE
  COUNT_OUTPUT=unknown
  # Insert below the heading
  COMMENT_LINES=("${COMMENT_LINES[@]:0:2}"
    "❌ **The scan did not complete:** $FAILED_FILES of ${#DOCKERFILES[@]} Dockerfile(s) could not be scanned. This is not a pass."
    ""
    "${COMMENT_LINES[@]:2}")
fi

echo ""
echo "══════════════════════════════════════"
echo "  Total findings : $COUNT_OUTPUT"
echo "  Worst severity : $RISK_OUTPUT"
if [ "$FAILED_FILES" -gt 0 ]; then
  echo "  Not scanned    : $FAILED_FILES of ${#DOCKERFILES[@]}"
fi
echo "══════════════════════════════════════"

# Write GitHub outputs
echo "risk_level=$RISK_OUTPUT"      >> "$GITHUB_OUTPUT"
echo "findings_count=$COUNT_OUTPUT" >> "$GITHUB_OUTPUT"

COMMENT_LINES+=("---")
COMMENT_LINES+=("*Powered by [SpiderCob](https://spidercob.com) • [View full report](https://spidercob.com/dashboard)*")

# Write comment body (escape newlines for GitHub output)
COMMENT_BODY=$(printf '%s\n' "${COMMENT_LINES[@]}")
{
  echo "comment_body<<SPIDERCOB_EOF"
  echo "$COMMENT_BODY"
  echo "SPIDERCOB_EOF"
} >> "$GITHUB_OUTPUT"

if [ "$SHOULD_FAIL" = true ]; then
  echo ""
  echo "❌ Failing: found issues at or above ${FAIL_ON} severity"
fi

if [ "$FAILED_FILES" -gt 0 ]; then
  echo ""
  echo "❌ Failing: the scan did not complete ($FAILED_FILES of ${#DOCKERFILES[@]} Dockerfile(s) not scanned)"
fi

if [ "$SHOULD_FAIL" = true ] || [ "$FAILED_FILES" -gt 0 ]; then
  exit 1
fi

echo "✅ All Dockerfiles passed the ${FAIL_ON} threshold"
