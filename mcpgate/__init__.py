"""MCP-Gate: Zero-Dependency Local MCP Security Firewall (Stdio + Streamable HTTP/SSE + Config Auditor)."""

__version__ = "0.2.0"

from .scanners import (
    Finding,
    scan_secrets,
    scan_cross_field_secrets,
    redact_secrets,
    scan_unicode_stego,
    scan_tool_poisoning,
    scan_indirect_injection,
    check_path_sandbox,
    check_url_ssrf,
    clear_dns_cache,
)
from .policy import (
    GatePolicy,
    GateDecision,
    MCPGateEngine,
    compute_tool_schema_hash,
)
from .proxy import StdioMCPProxy, run_proxy_cli
from .http_proxy import MCPGateHTTPProxy, run_http_proxy_cli
from .config_audit import (
    ConfigFinding,
    ConfigAuditReport,
    audit_mcp_config_dict,
    audit_mcp_config_file,
    wrap_mcp_config_dict,
    unwrap_mcp_config_dict,
)

__all__ = [
    "__version__",
    "Finding",
    "scan_secrets",
    "scan_cross_field_secrets",
    "redact_secrets",
    "scan_unicode_stego",
    "scan_tool_poisoning",
    "scan_indirect_injection",
    "check_path_sandbox",
    "check_url_ssrf",
    "clear_dns_cache",
    "GatePolicy",
    "GateDecision",
    "MCPGateEngine",
    "compute_tool_schema_hash",
    "StdioMCPProxy",
    "run_proxy_cli",
    "MCPGateHTTPProxy",
    "run_http_proxy_cli",
    "ConfigFinding",
    "ConfigAuditReport",
    "audit_mcp_config_dict",
    "audit_mcp_config_file",
    "wrap_mcp_config_dict",
    "unwrap_mcp_config_dict",
]
