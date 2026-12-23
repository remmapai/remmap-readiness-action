"""Local mock of check.remmap.com for offline tests (stdlib only)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUDIT = {
    "schema": "remmap-check-audit/1",
    "brand": "RemMap Check",
    "url": "https://example.com/",
    "final_url": "https://example.com/",
    "domain": "example.com",
    "score": 72,
    "max_score": 100,
    "grade": "C",
    "checks": [
        {"id": "robots_txt", "name": "robots.txt", "pillar": "Access & discovery", "status": "pass", "finding": "HTTP 200"},
        {"id": "llms_txt", "name": "/llms.txt", "pillar": "Agent guidance", "status": "fail", "finding": "missing"},
    ],
}

PLAN_FILES = [
    {"path": "AGENTS.md", "surface": "repo", "purpose": "Agent instructions", "content": "# AGENTS.md\n"},
    {"path": "SKILL.md", "surface": "repo", "purpose": "Skill", "content": "# SKILL\n"},
    {"path": ".well-known/mcp.json", "surface": "mcp", "purpose": "MCP card", "content": "{\"name\": \"x\"}\n"},
]

EVIL_FILES = [
    {"path": "ok.md", "content": "fine\n"},
    {"path": "../escape.md", "content": "bad\n"},
]


class Handler(BaseHTTPRequestHandler):
    mode = "normal"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        self.server.requests.append((self.path, body))
        if Handler.mode == "http500":
            return self._send(500, {"error": "boom"})
        if self.path == "/api/audit":
            if "127.0.0.1" in str(body.get("url")) or "localhost" in str(body.get("url")):
                return self._send(400, {"error": "blocked target"})
            rep = dict(AUDIT)
            if body.get("url") == "low.example":
                rep["score"] = 40
            return self._send(200, rep)
        if self.path == "/api/baseline-check":
            return self._send(200, BASELINE)
        if self.path == "/v1/fix":
            files = EVIL_FILES if Handler.mode == "evil" else PLAN_FILES
            plan = {
                "schema": "remmap-check-fix/1",
                "mode": "live" if body.get("target") else "starter",
                "surface": body.get("surface", "auto"),
                "target": body.get("target"),
                "name": body.get("name", "my-agent-tool"),
                "files": files,
                "actions": [{"priority": 1, "surface": "repo", "step": "Add AGENTS.md"}],
                "verify": {"recheck_url": "https://check.remmap.com/v1/fix?target=<public-domain>"},
            }
            if body.get("target"):
                plan["score"] = 72
                plan["grade"] = "C"
            return self._send(200, plan)
        return self._send(404, {"error": "not found"})


BASELINE = {"tool": "remmap_baseline_check", "version": "1.0.0", "verdict": "warn", "target_kind": "url", "target_host": "example.com",
            "checks": [{"id": "tool_poisoning_unicode", "label": "Tool Poisoning & Hidden Unicode", "status": "pass", "summary": "ok", "findings": []},
                       {"id": "transport_ssrf_posture", "label": "Transport & SSRF Posture", "status": "warn", "summary": "HSTS missing",
                        "findings": [{"check": "hsts", "status": "warn", "finding": "Strict-Transport-Security header is missing.", "fix": "Add HSTS."}]}]}


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.requests = []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"
