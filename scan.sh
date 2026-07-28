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

echo "🔍 SpiderCob Dockerfile Scanner"
echo "   Searching: ${SEARCH_PATH:-.}"
echo "   Fail on:   ${FAIL_ON:-HIGH}"
echo ""

# Find all Dockerfiles
mapfile -t DOCKERFILES < <(find "${SEARCH_PATH:-.}" \
  \( -name "Dockerfile" -o -name "*.dockerfile" -o -name "Dockerfile.*" \) \
  ! -path "*/node_modules/*" ! -path "*/.git/*" ! -path "*/vendor/*" 2>/dev/null | sort)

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

for DFILE in "${DOCKERFILES[@]}"; do
  echo "── Scanning: $DFILE"

  RESULT=$(curl -sf \
    -X POST "${API_URL:-https://spidercob.com}/api/scans/dockerfile" \
    -H "Authorization: Bearer ${SPIDERCOB_TOKEN}" \
    -F "file=@${DFILE}" 2>/dev/null) || {
    echo "  ⚠ API call failed for $DFILE (check SPIDERCOB_TOKEN)"
    continue
  }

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

echo ""
echo "══════════════════════════════════════"
echo "  Total findings : $TOTAL_FINDINGS"
echo "  Worst severity : $WORST_SEV"
echo "══════════════════════════════════════"

# Write GitHub outputs
echo "risk_level=$WORST_SEV"         >> "$GITHUB_OUTPUT"
echo "findings_count=$TOTAL_FINDINGS" >> "$GITHUB_OUTPUT"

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
  exit 1
fi

echo "✅ All Dockerfiles passed the ${FAIL_ON} threshold"
