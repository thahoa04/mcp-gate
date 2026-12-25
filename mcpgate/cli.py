"""CLI entrypoint for ``mcp-gate`` (Stdio Proxy, Streamable HTTP/SSE Proxy, Config Audit/Wrap, X-Ray Inspector)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config_audit import (
    audit_mcp_config_file,
    render_config_audit_html,
    unwrap_mcp_config_dict,
    wrap_mcp_config_dict,
)
from .dashboard import load_events_jsonl, render_inspector_html, serve_live_inspector
from .http_proxy import run_http_proxy_cli
from .policy import GatePolicy
from .proxy import run_proxy_cli


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-gate",
        description="Zero-Dependency Local MCP Security Firewall (Stdio + Streamable HTTP/SSE + Config Auditor).",
    )
    parser.add_argument("--version", action="version", version=f"mcp-gate {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # 1. proxy (wrap any stdio MCP server)
    p_prx = sub.add_parser("proxy", help="Wrap any stdio MCP server behind MCP-Gate firewall.")
    p_prx.add_argument("--policy", default=None, help="Path to policy JSON file.")
    p_prx.add_argument("--log", default=None, help="Write JSONL telemetry audit log to path.")
    p_prx.add_argument("--resolve-dns", action="store_true", help="Enable TTL-cached DNS SSRF private-IP guard.")
    p_prx.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Downstream MCP server command after '--'.")

    # 2. http-proxy (Streamable HTTP + SSE reverse proxy)
    p_http = sub.add_parser("http-proxy", help="Run Streamable HTTP / SSE MCP reverse proxy firewall.")
    p_http.add_argument("--upstream", required=True, help="Upstream remote MCP URL (http:// or https://).")
    p_http.add_argument("--listen", default="127.0.0.1:8787", help="Local listen host:port (default 127.0.0.1:8787).")
    p_http.add_argument("--policy", default=None, help="Path to policy JSON file.")
    p_http.add_argument("--log", default=None, help="Write JSONL telemetry audit log to path.")
    p_http.add_argument("--resolve-dns", action="store_true", help="Enable TTL-cached DNS SSRF private-IP guard.")

    # 3. audit-config (static security audit of Claude/Cursor/VS Code/Antigravity MCP JSON)
    p_aud = sub.add_parser("audit-config", help="Audit an MCP client config JSON file for security risks (read-only).")
    p_aud.add_argument("config", help="Path to mcp_config.json / claude_desktop_config.json / .cursor/mcp.json.")
    p_aud.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report.")
    p_aud.add_argument("--html", default=None, help="Write standalone HTML audit report to path.")
    p_aud.add_argument(
        "--fail-on",
        choices=["critical", "high", "warn"],
        default=None,
        help="Exit with code 2 if findings at or above severity exist (CI gate).",
    )

    # 4. wrap (safe, idempotent config wrapper — never overwrites input without --in-place)
    p_wrap = sub.add_parser("wrap", help="Generate a wrapped MCP config with stdio servers routed via mcp-gate proxy.")
    p_wrap.add_argument("config", help="Path to source MCP config JSON.")
    p_wrap.add_argument("--out", default=None, help="Output file path (default: <config>.mcpgate.json).")
    p_wrap.add_argument("--in-place", action="store_true", help="Explicitly overwrite input config file in place.")
    p_wrap.add_argument("--policy", default=None, help="Policy JSON path passed to mcp-gate proxy.")
    p_wrap.add_argument("--log", default=None, help="Telemetry JSONL path passed to mcp-gate proxy.")
    p_wrap.add_argument("--bin", dest="mcpgate_bin", default="mcp-gate", help="Binary path/name (default: mcp-gate).")
    p_wrap.add_argument("--resolve-dns", action="store_true", help="Pass --resolve-dns to wrapped proxies.")

    # 5. unwrap (losslessly restore original MCP config)
    p_unw = sub.add_parser("unwrap", help="Losslessly unwrap mcp-gate proxy entries back to original server commands.")
    p_unw.add_argument("config", help="Path to wrapped MCP config JSON.")
    p_unw.add_argument("--out", default=None, help="Output file path (default: <config>.unwrapped.json).")
    p_unw.add_argument("--in-place", action="store_true", help="Explicitly overwrite input config file in place.")

    # 6. init-policy
    p_init = sub.add_parser("init-policy", help="Write a strict starter MCP-Gate policy.json.")
    p_init.add_argument("out", default="mcp_gate_policy.json", nargs="?")
    p_init.add_argument("--allow-root", action="append", default=[], help="Allowed filesystem root directory.")
    p_init.add_argument("--allow-domain", action="append", default=[], help="Allowed outbound domain.")
    p_init.add_argument("--resolve-dns", action="store_true", help="Enable TTL-cached DNS SSRF private-IP guard.")

    # 7. inspect
    p_ins = sub.add_parser("inspect", help="Render offline HTML report or launch localhost live X-Ray UI.")
    p_ins.add_argument("--log", required=True, help="Path to MCP-Gate JSONL audit log.")
    p_ins.add_argument("--html", default=None, help="Write standalone offline HTML report to path.")
    p_ins.add_argument("--port", type=int, default=8765, help="Port for localhost live inspector if --html omitted.")

    args = parser.parse_args(argv)

    if args.cmd == "proxy":
        cmd = list(args.server_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("Provide downstream MCP server command after '--', e.g.: mcp-gate proxy -- python3 server.py")
        return run_proxy_cli(cmd, policy_path=args.policy, log_path=args.log, resolve_dns=args.resolve_dns)

    if args.cmd == "http-proxy":
        return run_http_proxy_cli(
            args.upstream,
            listen=args.listen,
            policy_path=args.policy,
            log_path=args.log,
            resolve_dns=args.resolve_dns,
        )

    if args.cmd == "audit-config":
        report = audit_mcp_config_file(args.config)
        if args.html:
            Path(args.html).write_text(render_config_audit_html(report), encoding="utf-8")
        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(
                f"[MCP-Gate Config Audit] {report.config_path} | "
                f"Score: {report.score}/100 | Servers: {report.servers_total} ({report.wrapped_count} wrapped) | "
                f"Findings: {len(report.findings)}"
            )
            for f in report.findings:
                print(f"  [{f.severity:8s}] {f.server}: {f.code} — {f.detail}")
        if args.fail_on:
            ranks = {"warn": 1, "high": 2, "critical": 3}
            thresh = ranks[args.fail_on]
            if any(ranks.get(f.severity.lower(), 0) >= thresh for f in report.findings):
                return 2
        return 0

    if args.cmd == "wrap":
        src = Path(args.config)
        data = json.loads(src.read_text(encoding="utf-8"))
        wrapped, stats = wrap_mcp_config_dict(
            data,
            policy_path=args.policy,
            log_path=args.log,
            mcpgate_bin=args.mcpgate_bin,
            resolve_dns=args.resolve_dns,
        )
        dst = src if args.in_place else Path(args.out or f"{src.with_suffix('')}.mcpgate.json")
        dst.write_text(json.dumps(wrapped, indent=2) + "\n", encoding="utf-8")
        print(
            f"Wrapped {len(stats['wrapped'])} stdio server(s) "
            f"(already wrapped: {len(stats['already_wrapped'])}, remote advisories: {len(stats['remote_http_advisories'])}) -> {dst}"
        )
        return 0

    if args.cmd == "unwrap":
        src = Path(args.config)
        data = json.loads(src.read_text(encoding="utf-8"))
        unwrapped, stats = unwrap_mcp_config_dict(data)
        dst = src if args.in_place else Path(args.out or f"{src.with_suffix('')}.unwrapped.json")
        dst.write_text(json.dumps(unwrapped, indent=2) + "\n", encoding="utf-8")
        print(f"Unwrapped {len(stats['unwrapped'])} server(s) -> {dst}")
        return 0

    if args.cmd == "init-policy":
        pol = GatePolicy(
            allowed_roots=args.allow_root or [str(Path.cwd())],
            allowed_domains=args.allow_domain,
            resolve_dns_ssrf=args.resolve_dns,
            schema_lockfile="mcp_tools.lock.json",
            cache_read_tools_ttl_sec=30.0,
        )
        Path(args.out).write_text(json.dumps(pol.to_dict(), indent=2) + "\n", encoding="utf-8")
        print(f"Wrote strict starter policy -> {args.out}")
        return 0

    if args.cmd == "inspect":
        events = load_events_jsonl(args.log)
        if args.html:
            Path(args.html).write_text(render_inspector_html(events), encoding="utf-8")
            print(f"Wrote MCP-Gate X-Ray HTML ({len(events)} events) -> {args.html}")
            return 0
        serve_live_inspector(args.log, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
