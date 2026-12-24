# RemMap Readiness Action

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)
GitHub Action that checks how ready a website, API, MCP server, A2A agent card or code repository is for AI agents, using [RemMap Check](https://check.remmap.com). It can also gate a workflow on advisories from the [RemMap AI & MCP Security Threat Feed](https://remmap.com/threats).

The Action bundles zero-dependency Python and Node clients. All scores, grades and fix files come from the RemMap Check service; the clients contain no scoring logic.

## Usage

```yaml
name: Agent readiness
on: [push, pull_request]

jobs:
  remmap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: remmapai/remmap-readiness-action@v1
        with:
          target: example.com
          min-score: "70"
          threat-fail-on: critical   # optional: fail when critical AI/MCP advisories match
          threat-package: mcp        # optional filter
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `target` | `""` | Public domain or URL to check. Optional for `command: fix` with a starter surface. |
| `surface` | `auto` | Surface for `command: fix`: `auto`, `website`, `api`, `mcp`, `a2a` or `repo`. |
| `min-score` | `0` | Minimum acceptable score (0-100). |
| `fail-on-below` | `true` | Fail the job when the score is below `min-score`. |
| `command` | `audit` | `audit`, or `fix` to preview fix files (dry run). |
| `endpoint` | `https://check.remmap.com` | RemMap Check base URL. |
| `threat-fail-on` | `none` | Threat-feed gate: `none`, `critical`, `high`, `medium` or `low`. |
| `threat-package` | `""` | Package or keyword the threat-feed gate filters on (for example `mcp`). |

## Outputs

| Output | Description |
|---|---|
| `score` | Score returned by RemMap Check (empty if none). |
| `grade` | Grade returned by RemMap Check (empty if none). |
| `passed` | `true` if the score meets `min-score`. |

The runner needs Python 3.10 or newer, which GitHub-hosted runners provide. If the threat feed cannot be reached, the threat gate logs a warning and is skipped.

## Preview fix files

```yaml
      - uses: remmapai/remmap-readiness-action@v1
        with:
          command: fix
          surface: repo
```

## Development

```bash
python3 -m unittest discover -s tests/python -p 'test_*.py'
node --test tests/node/
python3 tests/action_smoke.py
```

Command-line and SDK packages for the same clients live in [remmap-cli](https://github.com/remmapai/remmap-cli).

## Links

- RemMap: https://remmap.com
- Source: https://github.com/remmapai/remmap-readiness-action
- X: [@remmapai](https://x.com/remmapai)
- Contact: contact@remmap.com

## License

MIT. See [LICENSE](LICENSE).

## Baseline Security Mode

Set mode: baseline (or mode: both) to run RemMap's one-call Baseline Security Check (https://remmap.com/api/baseline-check) and output baseline-verdict, baseline-attestation, and baseline-badge-url:

    - uses: remmapai/remmap-readiness-action@v1
      with:
        target: https://example.com
        mode: baseline


## Offline lint mode (v0.3.0)

Set mode: lint to scan the checked-out repository for risky A2A Agent Cards, MCP server configurations and agent instruction files (SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules/*.mdc). Lint runs entirely on the runner and does not call any service. mode: all runs readiness, baseline and lint together.

```yaml
name: RemMap lint
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  remmap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: remmap
        uses: remmapai/remmap-readiness-action@v1
        with:
          mode: lint
          path: "."
          fail-on: high
          sarif-file: remmap.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.remmap.outputs.sarif-file }}
```

Every mode writes a SARIF v2.1.0 report, so readiness and baseline results can be uploaded to GitHub code scanning the same way. Lint findings are also emitted as workflow annotations on the affected files and lines.

### Additional inputs

| Input | Default | Description |
|---|---|---|
| mode | readiness | Also accepts lint (offline static lint) and all (readiness + baseline + lint). |
| path | . | Directory or file to lint (mode: lint or all). |
| sarif-file | remmap.sarif | Where to write the SARIF v2.1.0 report. |
| fail-on | high | Lint gate: critical, high, medium, low, or none (report only). |
| a2a-canary | false | Send a harmless A2A echo handshake to https://remmap.com/a2a and record the result. |

### Additional outputs

| Output | Description |
|---|---|
| sarif-file | Path of the SARIF report written by the run. |
| findings-count | Number of findings in the SARIF report. |
| lint-findings | JSON counts of lint findings by severity. |
| a2a-canary | pass or fail when a2a-canary is true. |

### Lint rules

| Rule | Severity | What it flags |
|---|---|---|
| RMM-A2A-001 | high | Agent Card declares no authentication |
| RMM-A2A-002 | medium / low | No OAuth 2.x or OpenID Connect scheme, or no Protected Resource Metadata hint |
| RMM-A2A-003 | high | Plain http:// URL in an Agent Card |
| RMM-A2A-004 | high | Agent Card URL targets a loopback, private, link-local, Tailscale or .local host |
| RMM-A2A-005 | medium | Wildcard or overly broad capabilities, scopes or skill access |
| RMM-A2A-006 | high | Override, concealment or exfiltration directives in skill descriptions |
| RMM-A2A-007 | high | Hidden or bidirectional Unicode characters in an Agent Card |
| RMM-A2A-008 | low | Agent Card is not valid JSON |
| RMM-MCP-001 | critical | Hardcoded token, key or password in MCP env, headers or args |
| RMM-MCP-002 | high | Remote MCP server URL targets 0.0.0.0, loopback, private, Tailscale or .local hosts |
| RMM-MCP-003 | medium | Unpinned package run through npx, uvx, bunx or pipx |
| RMM-MCP-004 | high | MCP server launched through a shell or with shell metacharacters |
| RMM-MCP-005 | high | Tool-poisoning or prompt-injection directive in MCP configuration |
| RMM-MCP-006 | medium | Remote MCP server URL uses plain http:// |
| RMM-MCP-007 | high | Hidden or bidirectional Unicode characters in MCP configuration |
| RMM-MCP-008 | low | MCP configuration is not valid JSON |
| RMM-SKILL-001 | high | Hidden or bidirectional Unicode characters in instruction files |
| RMM-SKILL-002 | high | Override or concealment directives (prompt injection) |
| RMM-SKILL-003 | critical | Credential access or exfiltration instructions |
| RMM-SKILL-004 | high | Download-and-execute instructions (curl piped to sh, base64 piped to bash) |

## pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/remmapai/remmap-cli
    rev: v0.3.0
    hooks:
      - id: remmap-lint
```
