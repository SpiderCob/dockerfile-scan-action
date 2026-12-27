# SpiderCob Code Review Template — dockerfile-scan-action

Code review checklist for `SpiderCob/dockerfile-scan-action`, used when reviewing bot-authored and human PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks (`dockerfile-scan-action`)

### Lint and Smoke Verification
- **Shell lint**:
  ```bash
  bash -n scan.sh && shellcheck -S warning scan.sh
  ```
- **Tests** (run `scan.sh` against a local stub API):
  ```bash
  python3 -m unittest discover -s tests -v
  ```
- **Local smoke run** (exits 1 as incomplete without a real token):
  ```bash
  mkdir -p /tmp/df && printf 'FROM python:3.8\n' > /tmp/df/Dockerfile
  GITHUB_OUTPUT=/tmp/gh_out FAIL_ON=HIGH SEARCH_PATH=/tmp/df SPIDERCOB_TOKEN=dummy ./scan.sh
  ```
- Validate `action.yml` is well-formed YAML and that any changes to inputs or outputs are reflected in both `scan.sh` and `README.md`.

### GitHub Action Interface (`action.yml`)
- Preserve backwards compatibility for inputs (`token`, `fail-on`, `path`, `api-url`) and outputs (`risk-level` -> `steps.scan.outputs.risk_level`, `findings-count` -> `steps.scan.outputs.findings_count`).
- Pass all untrusted inputs and step outputs through `env:` (never interpolate `${{ inputs.* }}` or `${{ steps.*.outputs.* }}` directly inside `run:` or `script:` blocks) to prevent GitHub Actions expression injection.
- Pin third-party actions (e.g. `actions/github-script@v7`) deliberately and review any version bumps or permission requirements (`pull-requests: write` for PR comments).
- Check step ordering and `if:` conditions on `Post PR comment` — note that when `scan.sh` exits non-zero (`SHOULD_FAIL=true`), subsequent steps without `if: always()` do not run; confirm any change to exit or commenting behavior is intentional.

### Shell Script Safety (`scan.sh`)
- Keep `set -euo pipefail` intact and guard optional env vars with defaults (note `${FAIL_ON}` is expanded under `set -u` and must be set when running locally).
- Quote all file paths and variables (`"$DFILE"`, `"${SEARCH_PATH:-.}"`) so paths with spaces or special characters do not break `find`, `curl`, or output formatting.
- Verify Dockerfile discovery patterns (`Dockerfile`, `*.dockerfile`, `Dockerfile.*`) and exclusions (`node_modules`, `.git`, `vendor`) do not unintentionally skip or over-match files.
- Never echo or log `SPIDERCOB_TOKEN` (including in `curl` verbose/error output).
- Check `GITHUB_OUTPUT` multiline writing (`comment_body<<SPIDERCOB_EOF`) so finding content cannot break the heredoc delimiter or corrupt Markdown tables.

### API and Severity Logic (`scan.sh`)
- Verify requests to `${API_URL:-https://spidercob.com}/api/scans/dockerfile` handle HTTP errors, timeouts, and malformed JSON safely; be explicit about fail-open vs. fail-closed behavior when an API call fails.
- Check `SEV_RANK` (`CRITICAL=0`, `HIGH=1`, `MEDIUM=2`, `LOW=3`, fallback `99`) and `WORST_RANK`/`SHOULD_FAIL` boundary logic (`FILE_RANK -le FAIL_RANK` and `RISK != "NONE"`) across multi-Dockerfile scans and invalid `FAIL_ON` values.
- Ensure `python3` JSON parsing handles missing or unexpected keys (`risk_level`, `verdict`, `threat_score`, `findings[].{severity,rule_id,title,line}`) without crashing `scan.sh`.
