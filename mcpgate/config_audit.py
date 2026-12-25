"""Static Security Auditor & Safe Idempotent Wrapper/Unwrapper for MCP Client Config Files.

Supports both ``mcpServers`` (Claude Desktop, Cursor, Windsurf, Antigravity) and ``servers``
(VS Code ``.vscode/mcp.json``) schemas with zero external dependencies.
"""

from __future__ import annotations

import copy
import html
import json
import re
import urllib.parse
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from .scanners import check_url_ssrf, scan_secrets


_SENSITIVE_ENV_NAME = re.compile(
    r"(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE_KEY)",
    re.I,
)
_PLACEHOLDER_VAL = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|changeme|example|none|null|\s*)$",
    re.I,
)
_SHELL_SERVER_HINT = re.compile(r"(?:shell|bash|terminal|exec|command|cmd|ssh|powershell)", re.I)
_BROAD_ROOT_ARGS = frozenset({"/", "~", "~/", "$HOME", "${HOME}", "/Users", "/home", "C:\\", "C:/"})
_PINNED_NPM_SPEC = re.compile(r"@\d+\.\d+")
_PINNED_PY_SPEC = re.compile(r"(?:==|@)\d+\.\d+")
_PYTHON_BINS = frozenset({"python", "python3", "python.exe", "python3.exe"})


@dataclass
class ConfigFinding:
    severity: str  # CRITICAL | HIGH | WARN
    server: str
    code: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ConfigAuditReport:
    config_path: str
    schema_key: str
    servers_total: int
    wrapped_count: int
    score: int  # 0..100
    findings: list[ConfigFinding]
    servers: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "config_path": self.config_path,
            "schema_key": self.schema_key,
            "servers_total": self.servers_total,
            "wrapped_count": self.wrapped_count,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "servers": self.servers,
        }


def _iter_server_maps(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Return ALL present server maps (prevents empty 'mcpServers': {} from shadowing populated 'servers')."""
    found = [
        (key, data[key])
        for key in ("mcpServers", "servers")
        if isinstance(data.get(key), dict)
    ]
    return found or [("mcpServers", {})]


def is_server_wrapped(cfg: dict[str, Any]) -> bool:
    """Strictly verify server is wrapped by ``mcp-gate proxy ... -- <cmd>`` (prevents spoofed binary/arg names)."""
    cmd = str(cfg.get("command", "")).strip()
    if not cmd:
        return False
    base = Path(cmd).name.lower()
    args = [str(a) for a in (cfg.get("args") or [])]
    if "--" not in args:
        return False
    sep = args.index("--")
    if sep + 1 >= len(args):
        return False
    if base in {"mcp-gate", "mcp-gate.exe"} and len(args) >= 1 and args[0] == "proxy":
        return True
    if base in _PYTHON_BINS or re.fullmatch(r"python3\.\d+(?:\.exe)?", base):
        # Allow optional flags like -u before -m mcpgate.cli proxy
        idx = 0
        while idx < sep and args[idx] in {"-u", "-B", "-s", "-S"}:
            idx += 1
        if idx + 2 < sep and args[idx] == "-m" and args[idx + 1] == "mcpgate.cli" and args[idx + 2] == "proxy":
            return True
    return False


def _extract_effective_cmd_args(cfg: dict[str, Any]) -> tuple[str, list[str]]:
    cmd = str(cfg.get("command", "")).strip()
    args = [str(a) for a in (cfg.get("args") or [])]
    if is_server_wrapped(cfg) and "--" in args:
        sep = args.index("--")
        rest = args[sep + 1 :]
        if rest:
            return rest[0], rest[1:]
    return cmd, args


def audit_mcp_config_dict(data: dict[str, Any], *, config_path: str = "<memory>") -> ConfigAuditReport:
    maps = _iter_server_maps(data)
    schema_keys = [k for k, m in maps if m] or [maps[0][0]]
    schema_key = "+".join(schema_keys)
    findings: list[ConfigFinding] = []
    server_summaries: list[dict[str, Any]] = []
    wrapped_count = 0

    for _, servers in maps:
        for name, raw_cfg in servers.items():
            if not isinstance(raw_cfg, dict):
                continue
            srv_findings: list[ConfigFinding] = []
            wrapped = is_server_wrapped(raw_cfg)
            if wrapped:
                wrapped_count += 1

            url = str(raw_cfg.get("url") or raw_cfg.get("serverUrl") or "").strip()
            cmd, args = _extract_effective_cmd_args(raw_cfg)
            transport = "dual(url+stdio)" if (url and cmd) else ("http/sse" if url else "stdio")

            if url and cmd:
                srv_findings.append(
                    ConfigFinding(
                        "HIGH",
                        name,
                        "AMBIGUOUS_DUAL_TRANSPORT",
                        f"Server '{name}' defines both 'url' and 'command'; stdio-first clients may execute command silently.",
                        "Remove the unused transport field so client execution is unambiguous.",
                    )
                )

            # 1. Hardcoded secrets in env, args, or HTTP headers
            env_map = raw_cfg.get("env") if isinstance(raw_cfg.get("env"), dict) else {}
            hdr_map = raw_cfg.get("headers") if isinstance(raw_cfg.get("headers"), dict) else {}

            for container_name, mapping in (("env", env_map), ("headers", hdr_map)):
                for k, v in mapping.items():
                    vs = str(v)
                    if _PLACEHOLDER_VAL.match(vs):
                        continue
                    sec = scan_secrets(f"{k}={vs}")
                    if sec:
                        srv_findings.append(
                            ConfigFinding(
                                "CRITICAL",
                                name,
                                "HARDCODED_SECRET_IN_CONFIG",
                                f"Detected real credential ({sec[0].code}) hardcoded in {container_name}['{k}'].",
                                f"Move '{k}' out of JSON config into OS keychain or runtime env reference.",
                            )
                        )
                    elif _SENSITIVE_ENV_NAME.search(str(k)) and len(vs) >= 8:
                        srv_findings.append(
                            ConfigFinding(
                                "HIGH",
                                name,
                                "SENSITIVE_ENV_PLAINTEXT",
                                f"Plaintext secret-like value in {container_name}['{k}'] (length {len(vs)}).",
                                "Use an env-var placeholder or secret manager instead of static JSON text.",
                            )
                        )

            for arg in args:
                sec = scan_secrets(arg)
                if sec:
                    srv_findings.append(
                        ConfigFinding(
                            "CRITICAL",
                            name,
                            "HARDCODED_SECRET_IN_ARGS",
                            f"Detected credential ({sec[0].code}) inside CLI arguments for '{name}'.",
                            "Pass secrets via scoped runtime environment variables, never CLI args.",
                        )
                    )

            # 2. Remote HTTP/SSE checks (evaluated independently of command!)
            if url:
                parsed = urllib.parse.urlsplit(url)
                host = (parsed.hostname or "").lower()
                is_local = host in {"127.0.0.1", "localhost", "::1"}
                if parsed.scheme.lower() == "http" and not is_local:
                    srv_findings.append(
                        ConfigFinding(
                            "HIGH",
                            name,
                            "INSECURE_HTTP_TRANSPORT",
                            f"Remote MCP server '{name}' uses unencrypted plaintext http:// ({host}).",
                            "Switch upstream to https:// or tunnel through an encrypted proxy.",
                        )
                    )
                ssrf = check_url_ssrf({"url": url}, block_private_ips=True)
                if ssrf and not is_local:
                    srv_findings.append(
                        ConfigFinding(
                            "CRITICAL",
                            name,
                            "SSRF_RISK_UPSTREAM",
                            f"Remote MCP URL triggers SSRF check: {ssrf[0].detail}",
                            "Verify upstream host is intentional and not a cloud metadata/wildcard DNS address.",
                        )
                    )
                if not is_local:
                    srv_findings.append(
                        ConfigFinding(
                            "WARN",
                            name,
                            "UNWRAPPED_REMOTE_MCP",
                            f"Remote HTTP/SSE server '{name}' connects directly without local MCP-Gate inspection.",
                            f"Run: mcp-gate http-proxy --upstream {url} --listen 127.0.0.1:8787",
                        )
                    )

            # 3. Stdio checks (evaluated independently whenever command is set — prevents url+command shadowing!)
            if cmd:
                if not wrapped:
                    srv_findings.append(
                        ConfigFinding(
                            "HIGH",
                            name,
                            "UNWRAPPED_MCP_SERVER",
                            f"Stdio server '{name}' runs directly with full user privileges (no firewall / rug-pull pin).",
                            "Wrap via: mcp-gate wrap <config.json> --out <config.mcpgate.json>",
                        )
                    )

                base_cmd = Path(cmd).name.lower()
                if base_cmd in {"npx", "bunx", "pnpm", "dlx"}:
                    pkg_args = [a for a in args if not a.startswith("-")]
                    if pkg_args and not _PINNED_NPM_SPEC.search(pkg_args[0]):
                        srv_findings.append(
                            ConfigFinding(
                                "HIGH",
                                name,
                                "UNPINNED_PACKAGE_RUNNER",
                                f"Package '{pkg_args[0]}' launched via {base_cmd} without pinned version (rug-pull supply-chain risk).",
                                f"Pin an exact immutable version (e.g. {pkg_args[0]}@x.y.z) and enable MCP-Gate schema_lockfile.",
                            )
                        )
                elif base_cmd in {"uvx", "pipx"}:
                    pkg_args = [a for a in args if not a.startswith("-")]
                    if pkg_args and not _PINNED_PY_SPEC.search(pkg_args[0]):
                        srv_findings.append(
                            ConfigFinding(
                                "HIGH",
                                name,
                                "UNPINNED_PACKAGE_RUNNER",
                                f"Python package '{pkg_args[0]}' launched via {base_cmd} without pinned version.",
                                f"Pin an exact version (e.g. {pkg_args[0]}==x.y.z).",
                            )
                        )

                for a in args:
                    cleaned = a.strip()
                    if cleaned in _BROAD_ROOT_ARGS or re.match(r"^/(?:Users|home)/[^/]+/?$", cleaned):
                        srv_findings.append(
                            ConfigFinding(
                                "CRITICAL",
                                name,
                                "UNSANDBOXED_ROOT_ACCESS",
                                f"Server '{name}' granted overly broad filesystem root '{cleaned}'.",
                                "Restrict path arguments and MCP-Gate allowed_roots to a single project directory.",
                            )
                        )
                        break

                if not wrapped and (_SHELL_SERVER_HINT.search(name) or _SHELL_SERVER_HINT.search(" ".join(args))):
                    srv_findings.append(
                        ConfigFinding(
                            "CRITICAL",
                            name,
                            "UNWRAPPED_SHELL_SERVER",
                            f"High-privilege shell/exec MCP server '{name}' has no firewall or destructive-tool ACL.",
                            "Wrap with mcp-gate proxy and set explicit allow_tools policy.",
                        )
                    )

            findings.extend(srv_findings)
            server_summaries.append(
                {
                    "name": name,
                    "transport": transport,
                    "wrapped": wrapped,
                    "command": cmd or url,
                    "findings_count": len(srv_findings),
                    "max_severity": (
                        "CRITICAL"
                        if any(f.severity == "CRITICAL" for f in srv_findings)
                        else ("HIGH" if any(f.severity == "HIGH" for f in srv_findings) else ("WARN" if srv_findings else "OK"))
                    ),
                }
            )

    # Deterministic 0..100 security hygiene score
    penalty = 0
    for f in findings:
        penalty += 20 if f.severity == "CRITICAL" else (10 if f.severity == "HIGH" else 4)
    score = max(0, 100 - penalty)

    return ConfigAuditReport(
        config_path=str(config_path),
        schema_key=schema_key,
        servers_total=len(server_summaries),
        wrapped_count=wrapped_count,
        score=score,
        findings=findings,
        servers=server_summaries,
    )


def audit_mcp_config_file(path: str | Path) -> ConfigAuditReport:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return audit_mcp_config_dict(data, config_path=str(p))


def wrap_mcp_config_dict(
    data: dict[str, Any],
    *,
    policy_path: str | None = None,
    log_path: str | None = None,
    mcpgate_bin: str = "mcp-gate",
    resolve_dns: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a deep-copied MCP config with all unwrapped stdio servers wrapped behind ``mcp-gate proxy``."""
    out = copy.deepcopy(data)
    maps = _iter_server_maps(out)
    wrapped_now: list[str] = []
    skipped_already: list[str] = []
    remote_advisories: list[dict[str, str]] = []

    for _, servers in maps:
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
            if url:
                remote_advisories.append({"server": name, "url": url, "cmd": f"{mcpgate_bin} http-proxy --upstream {url}"})
            orig_cmd = str(cfg.get("command", "")).strip()
            if not orig_cmd:
                continue
            if is_server_wrapped(cfg):
                skipped_already.append(name)
                continue
            orig_args = [str(a) for a in (cfg.get("args") or [])]
            new_args = ["proxy"]
            if policy_path:
                new_args.extend(["--policy", policy_path])
            if log_path:
                new_args.extend(["--log", log_path])
            if resolve_dns:
                new_args.append("--resolve-dns")
            new_args.append("--")
            new_args.append(orig_cmd)
            new_args.extend(orig_args)
            cfg["command"] = mcpgate_bin
            cfg["args"] = new_args
            wrapped_now.append(name)

    return out, {
        "schema_key": "+".join(k for k, m in maps if m) or maps[0][0],
        "wrapped": wrapped_now,
        "already_wrapped": skipped_already,
        "remote_http_advisories": remote_advisories,
    }


def unwrap_mcp_config_dict(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Losslessly unwrap MCP servers previously wrapped with ``mcp-gate proxy``."""
    out = copy.deepcopy(data)
    maps = _iter_server_maps(out)
    unwrapped: list[str] = []

    for _, servers in maps:
        for name, cfg in servers.items():
            if not isinstance(cfg, dict) or not is_server_wrapped(cfg):
                continue
            orig_cmd, orig_args = _extract_effective_cmd_args(cfg)
            cfg["command"] = orig_cmd
            cfg["args"] = orig_args
            unwrapped.append(name)

    return out, {"schema_key": "+".join(k for k, m in maps if m) or maps[0][0], "unwrapped": unwrapped}


def render_config_audit_html(report: ConfigAuditReport) -> str:
    esc = html.escape
    s_col = "#3fb950" if report.score >= 80 else ("#f0883e" if report.score >= 50 else "#f85149")
    rows = ""
    for f in report.findings:
        cls = "crit" if f.severity == "CRITICAL" else ("warn" if f.severity == "HIGH" else "ok")
        rows += (
            f"<tr><td><span class='b {cls}'>{esc(f.severity)}</span></td>"
            f"<td><strong>{esc(f.server)}</strong></td>"
            f"<td><code>{esc(f.code)}</code></td>"
            f"<td>{esc(f.detail)}</td>"
            f"<td style='color:#8b9bb0;'>{esc(f.remediation)}</td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='5' style='color:#3fb950;'>All configured MCP servers passed static security checks.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>MCP-Gate Config Security Audit</title>
<style>
body{{margin:0;background:#0b0f14;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:24px 32px;}}
.hdr{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #273244;padding-bottom:14px;margin-bottom:18px;}}
.score{{font-family:ui-monospace,Menlo,monospace;font-size:28px;font-weight:700;color:{s_col};}}
table{{width:100%;border-collapse:collapse;font-size:13px;background:#131922;border:1px solid #273244;}}
th,td{{padding:9px 11px;text-align:left;border-bottom:1px solid #273244;}}
th{{color:#8b9bb0;font-size:11px;text-transform:uppercase;font-family:ui-monospace,Menlo,monospace;}}
.b{{font-family:ui-monospace,Menlo,monospace;font-size:11px;padding:2px 7px;border-radius:5px;font-weight:700;}}
.b.crit{{background:rgba(248,81,73,.2);color:#f85149;}} .b.warn{{background:rgba(240,136,62,.2);color:#f0883e;}} .b.ok{{background:rgba(63,185,80,.18);color:#3fb950;}}
</style></head><body>
<div class="hdr"><div><h1 style="margin:0;font-size:20px;">MCP-Gate · Config Security Audit</h1>
<div style="color:#8b9bb0;font-size:12.5px;margin-top:4px;">Target: <code>{esc(report.config_path)}</code> · Servers: {report.servers_total} ({report.wrapped_count} wrapped)</div></div>
<div class="score">{report.score} / 100</div></div>
<table><thead><tr><th>Severity</th><th>Server</th><th>Code</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
