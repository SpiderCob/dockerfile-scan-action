# SpiderCob Dockerfile Scan Action

Automatically scan Dockerfiles in your repo for:
- **EOL base images** (python:3.8, node:14, ubuntu:20.04…)
- **Known CVEs** in base images
- **Hardcoded secrets** in ENV/ARG
- **Root execution** (missing USER instruction)
- **Supply-chain risks** (curl|bash, unpinned images, ADD with URL)
- **COPY . .** (leaks entire build context into image)
- 15+ additional rules

Posts findings as a PR comment. Fails the check at your chosen severity threshold, or if the scan could not be completed.

## Usage

```yaml
# .github/workflows/security.yml
name: Security

on: [push, pull_request]

jobs:
  dockerfile:
    name: Dockerfile Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan Dockerfiles
        uses: SpiderCob/dockerfile-scan-action@v1
        with:
          token: ${{ secrets.SPIDERCOB_TOKEN }}
          fail-on: HIGH        # CRITICAL | HIGH | MEDIUM | LOW
          path: .              # directory to search (default: repo root)
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `token` | ✅ | — | SpiderCob API token — get one at [spidercob.com](https://spidercob.com/dashboard) |
| `fail-on` | — | `HIGH` | Minimum severity to fail: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `path` | — | `.` | Directory to search for Dockerfiles |
| `api-url` | — | `https://spidercob.com` | Override for self-hosted deployments |

## Outputs

| Output | Description |
|---|---|
| `risk-level` | Highest risk level found (`CRITICAL`, `HIGH`, etc.), or `INCOMPLETE` |
| `findings-count` | Total number of findings across all Dockerfiles, or `unknown` |

## Incomplete scans

The step fails, whatever `fail-on` is set to, if any Dockerfile cannot be scanned: missing or rejected token, HTTP error, timeout (60 seconds per file) or malformed API response. `risk-level` is then `INCOMPLETE`, `findings-count` is `unknown`, and the log and PR comment say which files were not scanned and why.

The same applies if `path` does not exist or it, or one of its subdirectories, cannot be read (`node_modules`, `.git` and `vendor` are not searched). A readable directory with no Dockerfiles passes.

GitHub does not pass secrets to workflows triggered by pull requests from forks, so scans of those pull requests fail.

## PR Comment Example

The action automatically posts a findings summary on every PR:

```
🕸️ SpiderCob Dockerfile Security Scan

### 🚨 `Dockerfile`
| | |
|-|-|
| Risk | CRITICAL |
| Verdict | BLOCK |
| Threat Score | 80/100 |
| Findings | 4 |

<details><summary>View findings</summary>

| Severity | Rule | Title | Line |
| --- | --- | --- | --- |
| CRITICAL | DF004 | COPY . copies entire build context | 12 |
| HIGH | DF016 | Base image python:3.8-slim — EOL since 3.8 → upgrade to 3.12 | 0 |
| HIGH | DF014 | No USER instruction — container runs as root | 0 |
| MEDIUM | DF002 | Base image pinned to :latest | 1 |

</details>
```

## Setup

1. Get a free API token at [spidercob.com](https://spidercob.com)
2. Add `SPIDERCOB_TOKEN` to your repo secrets
3. Add the workflow above

No Docker socket needed. No heavy runners. Scans complete in seconds.
