# RemMap Readiness Action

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
