"""Command-line interface for remmap-check.

Exit codes: 0 = success / score meets --min-score, 1 = score below --min-score,
2 = input, network or service error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, client, lint as lintmod
from .client import SURFACES, RemmapError

EXIT_OK = 0
EXIT_BELOW = 1
EXIT_ERROR = 2


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False)


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--endpoint", help="RemMap Check base URL (default: https://check.remmap.com, or $REMMAP_CHECK_ENDPOINT)")
    p.add_argument("--timeout", type=float, default=60.0, help="HTTP timeout in seconds (default: 60)")
    p.add_argument("--json", action="store_true", help="print deterministic JSON instead of a human summary")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # exit 2 with a clear message
        self.print_usage(sys.stderr)
        print(f"remmap-check: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="remmap-check", description="Thin client for RemMap Check: audit, fix and scaffold AI-agent readiness for websites, APIs, MCP servers, A2A agents and repos.")
    parser.add_argument("--version", action="version", version=f"remmap-check {__version__}")
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)

    a = sub.add_parser("audit", help="audit a public domain or URL")
    a.add_argument("target")
    a.add_argument("--min-score", type=float, default=None, help="exit 1 if the returned score is below this value")
    _add_common(a)
    _add_sarif(a)

    f = sub.add_parser("fix", help="get ready-to-write fix files for a target or surface")
    f.add_argument("target", nargs="?", default=None)
    f.add_argument("--surface", default="auto", choices=SURFACES)
    f.add_argument("--name")
    f.add_argument("--description")
    f.add_argument("--write", metavar="DIR", help="write returned files under DIR (never outside DIR)")
    f.add_argument("--dry-run", action="store_true", help="show what would be written without writing")
    f.add_argument("--no-overwrite", action="store_true", help="keep existing files instead of replacing them")
    _add_common(f)

    i = sub.add_parser("init", help="scaffold starter agent files (AGENTS.md, SKILL.md, OpenAPI/MCP/A2A cards)")
    i.add_argument("--surface", default="repo", choices=SURFACES)
    i.add_argument("--name")
    i.add_argument("--description")
    i.add_argument("--write", metavar="DIR", help="write starter files under DIR (default: current directory unless --dry-run)")
    i.add_argument("--dry-run", action="store_true", help="show what would be written without writing")
    i.add_argument("--no-overwrite", action="store_true", help="keep existing files instead of replacing them")
    _add_common(i)
    b = sub.add_parser("baseline", help="run RemMap Baseline Security Check on a public URL or local file")
    b.add_argument("target", help="public domain/URL or local JSON/text file path")
    b.add_argument("--query", default=None, help="optional threat-feed keyword or package")
    _add_common(b)
    _add_sarif(b)

    c = sub.add_parser("check", help="alias for audit")
    c.add_argument("target")
    c.add_argument("--min-score", type=float, default=None, help="exit 1 if the returned score is below this value")
    _add_common(c)
    _add_sarif(c)

    lt = sub.add_parser("lint", help="offline static lint of A2A Agent Cards, MCP configs and agent instruction files (no network)")
    lt.add_argument("path", nargs="?", default=".", help="repository directory or single file (default: current directory)")
    lt.add_argument("--fail-on", default="high", choices=lintmod.SEVERITIES + ["none"], help="exit 1 when a finding is at or above this severity (default: high; 'none' never fails)")
    lt.add_argument("--format", default=None, choices=["text", "json", "sarif"], help="output format (default: text)")
    lt.add_argument("--output", metavar="PATH", default=None, help="write the report to PATH instead of stdout")
    lt.add_argument("--json", action="store_true", help="same as --format json")
    lt.add_argument("--list-rules", action="store_true", help="list lint rule IDs, severities and guidance")
    return parser


def _add_sarif(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--format", default=None, choices=["text", "json", "sarif"], help="output format; 'sarif' emits SARIF v2.1.0 for GitHub code scanning")
    sp.add_argument("--output", metavar="PATH", default=None, help="write the report to PATH instead of stdout")


def _emit(text: str, output: Optional[str]) -> None:
    if output:
        Path(output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    else:
        print(text)


def _fmt(args: Any) -> str:
    f = getattr(args, "format", None)
    if f:
        return f
    return "json" if getattr(args, "json", False) else "text"


def _lint_text(report: Dict[str, Any], fail_on: str) -> str:
    lines = [f"RemMap lint: {report['target']} ({report['files_scanned']} file(s) scanned)"]
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper():<8}] {f['rule_id']} {f['path']}:{f['line']}: {f['message']}")
    c = report["counts"]
    lines.append(f"{len(report['findings'])} finding(s): critical={c['critical']} high={c['high']} medium={c['medium']} low={c['low']} (fail-on {fail_on})")
    return "\n".join(lines)


def _print_audit(report: Dict[str, Any], min_score: Optional[float]) -> None:
    target = report.get("domain") or report.get("final_url") or report.get("url") or ""
    print(f"RemMap Check: {target}")
    score = report.get("score")
    grade = report.get("grade")
    line = f"Score: {score}/{report.get('max_score', 100)}  Grade: {grade}"
    if min_score is not None:
        line += f"  (minimum {min_score:g})"
    print(line)
    checks = report.get("checks") or []
    for c in checks:
        if isinstance(c, dict):
            status = str(c.get("status", "")).upper()
            print(f"  [{status:<4}] {c.get('name', c.get('id', ''))}: {c.get('finding', '')}")
    failing = [c for c in checks if isinstance(c, dict) and c.get("status") != "pass"]
    if failing:
        print(f"{len(failing)} check(s) need attention. Get fix files: remmap-check fix {target}")


def _print_plan(plan: Dict[str, Any], written: Optional[List[Dict[str, str]]], dest: Optional[str]) -> None:
    head = f"RemMap Check fix plan: surface={plan.get('surface')} mode={plan.get('mode')}"
    if plan.get("target"):
        head += f" target={plan.get('target')}"
    print(head)
    if plan.get("score") is not None:
        print(f"Score: {plan.get('score')}  Grade: {plan.get('grade')}")
    files = plan.get("files") or []
    status = {w["path"]: w["status"] for w in (written or [])}
    print(f"Files ({len(files)}):")
    for fpath in files:
        p = fpath.get("path") if isinstance(fpath, dict) else str(fpath)
        extra = f"  [{status[p]}]" if p in status else ""
        purpose = fpath.get("purpose", "") if isinstance(fpath, dict) else ""
        print(f"  - {p}{extra}" + (f"  {purpose}" if purpose else ""))
    actions = plan.get("actions") or []
    if actions:
        print("Actions:")
        for act in actions:
            if isinstance(act, dict):
                print(f"  {act.get('priority', '-')}. {act.get('step', '')}")
    verify = plan.get("verify") or {}
    if isinstance(verify, dict) and verify.get("recheck_url"):
        print(f"Verify: {verify['recheck_url']}")
    if written is not None and dest:
        print(f"Destination: {dest}")


def _score_of(obj: Dict[str, Any]) -> Optional[float]:
    s = obj.get("score")
    if isinstance(s, bool) or not isinstance(s, (int, float)):
        return None
    return float(s)


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code in (0, None) else EXIT_ERROR
    if not args.command:
        parser.print_help()
        return EXIT_ERROR
    try:
        if args.command == "baseline":
            report = client.baseline_check(args.target, query=args.query, endpoint=args.endpoint, timeout=args.timeout)
            verdict = str(report.get("verdict") or "fail").lower()
            if _fmt(args) == "sarif":
                _emit(_dump(lintmod.baseline_to_sarif(report, args.target)), args.output)
            elif _fmt(args) == "json":
                _emit(_dump(report), args.output)
            else:
                print(f"RemMap Baseline: {report.get('target_host') or args.target}")
                print(f"Verdict: {verdict.upper()}")
                for c in (report.get("checks") or []):
                    print(f"  [{str(c.get('status') or '').upper()}] {c.get('label')}: {c.get('summary')}")
                att = report.get("attestation") or {}
                if att.get("signature"):
                    print(f"Attestation ({att.get('alg')}): {str(att.get('signature'))[:16]}...")
                    print(f"Badge: {att.get('badge_url')}")
            return EXIT_BELOW if verdict == "fail" else EXIT_OK

        if args.command == "lint":
            if args.list_rules:
                rows = [{"rule_id": k, **v} for k, v in sorted(lintmod.RULES.items())]
                if _fmt(args) in ("json", "sarif"):
                    _emit(_dump(rows), args.output)
                else:
                    _emit("\n".join(f"{r['rule_id']}  {r['severity']:<8}  {r['name']}: {r['help']}" for r in rows), args.output)
                return EXIT_OK
            try:
                report = lintmod.lint_path(args.path)
            except (FileNotFoundError, NotADirectoryError, PermissionError) as exc:
                raise RemmapError(str(exc))
            fmt = _fmt(args)
            if fmt == "sarif":
                _emit(_dump(lintmod.lint_to_sarif(report)), args.output)
            elif fmt == "json":
                _emit(_dump(report), args.output)
            else:
                _emit(_lint_text(report, args.fail_on), args.output)
            if args.output and fmt != "text":
                print(_lint_text(report, args.fail_on), file=sys.stderr)
            return EXIT_BELOW if lintmod.at_or_above(report["findings"], args.fail_on) else EXIT_OK

        if args.command in ("audit", "check"):
            if args.min_score is not None and not (0 <= args.min_score <= 100):
                raise RemmapError("--min-score must be between 0 and 100")
            report = client.audit(args.target, endpoint=args.endpoint, timeout=args.timeout)
            score = _score_of(report)
            below = args.min_score is not None and (score is None or score < args.min_score)
            if _fmt(args) == "sarif":
                _emit(_dump(lintmod.audit_to_sarif(report)), args.output)
            elif args.json:
                out = {**report}
                if args.min_score is not None:
                    out["min_score"] = args.min_score
                    out["passed"] = not below
                print(_dump(out))
            else:
                _print_audit(report, args.min_score)
                if below:
                    print(f"FAIL: score {score} is below minimum {args.min_score:g}")
            return EXIT_BELOW if below else EXIT_OK

        if args.command == "fix":
            if not args.target and args.surface == "website":
                raise RemmapError("fix needs a target for surface website (or use init --surface ...)")
            plan = client.fix(args.target, surface=args.surface, name=args.name, description=args.description, endpoint=args.endpoint, timeout=args.timeout)
        else:  # init
            plan = client.init_surface(args.surface, name=args.name, description=args.description, endpoint=args.endpoint, timeout=args.timeout)

        dest = args.write
        if args.command == "init" and dest is None and not args.dry_run:
            dest = "."
        written = None
        if dest is not None or args.dry_run:
            files = [f for f in (plan.get("files") or []) if isinstance(f, dict)]
            written = client.safe_write_files(files, dest or ".", dry_run=args.dry_run or dest is None, overwrite=not args.no_overwrite)
        if args.json:
            out: Dict[str, Any] = {"plan": plan, "dry_run": bool(args.dry_run), "destination": dest, "written": written or []}
            print(_dump(out))
        else:
            _print_plan(plan, written, dest)
            if written is None:
                print("No files written (pass --write DIR to write them, or --dry-run to preview).")
        return EXIT_OK
    except RemmapError as exc:
        if getattr(args, "json", False):
            print(_dump({"error": str(exc), "ok": False}))
        print(f"remmap-check: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_ERROR


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
