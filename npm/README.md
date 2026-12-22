# @remmap/check

Zero-dependency Node.js CLI and SDK for [RemMap Check](https://check.remmap.com). It is a thin client: all scores, grades and fix files come from the RemMap Check service.

Works across the surfaces AI agents use: websites, APIs/OpenAPI, MCP servers, A2A agent cards, and code repos/CLIs. Requires Node 18+.

## Use

```bash
npx @remmap/check audit example.com
npx @remmap/check audit example.com --json --min-score 80
npx @remmap/check fix example.com --surface auto --write ./fixes
npx @remmap/check init --surface repo --name my-tool --write .
```

Exit codes: `0` success, `1` score below `--min-score`, `2` input/network/service error.

Files are only written under the `--write` directory: absolute paths, `..` segments and symlink escapes are refused.

## SDK

```js
import { audit, fix, initSurface } from "@remmap/check";

const report = await audit("example.com");
const plan = await fix("example.com", { surface: "auto" });
const starter = await initSurface("mcp", { name: "my-server" });
```

## License

MIT
