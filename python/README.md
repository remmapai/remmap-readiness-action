# remmap-check

Zero-dependency Python CLI and SDK for [RemMap Check](https://check.remmap.com). It is a thin client: all scores, grades and fix files come from the RemMap Check service.

Works across the surfaces AI agents use: websites, APIs/OpenAPI, MCP servers, A2A agent cards, and code repos/CLIs.

## Install

```bash
pip install remmap-check      # or: uvx remmap-check --help
```

## CLI

```bash
remmap-check audit example.com                      # human summary
remmap-check audit example.com --json --min-score 80 # exit 1 if score < 80
remmap-check fix example.com --surface auto --write ./fixes
remmap-check fix example.com --dry-run --json
remmap-check init --surface repo --name my-tool --write .
```

| Command | Purpose |
|---|---|
| `audit <target>` | Agent-readiness score and grade for a public domain or URL |
| `fix [target]` | Check -> Fix -> Verify plan with ready-to-write files |
| `init --surface S` | Starter files (AGENTS.md, SKILL.md, OpenAPI/MCP/A2A cards, checklists) |

Surfaces: `auto`, `website`, `api`, `mcp`, `a2a`, `repo`.

Exit codes: `0` success, `1` score below `--min-score`, `2` input/network/service error.

Files are only written under the `--write` directory: absolute paths, `..` segments and symlink escapes are refused.

## SDK

```python
from remmap_check import audit, fix, init_surface

report = audit("example.com")
plan = fix("example.com", surface="auto")
starter = init_surface("mcp", name="my-server")
```

## License

MIT
