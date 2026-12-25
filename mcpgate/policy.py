"""Policy Engine, Rug-Pull Schema Pinning, Loop Circuit Breaker & Token Budget Manager."""

from __future__ import annotations

import collections
import fnmatch
import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from .scanners import (
    MAX_JSON_DEPTH,
    Finding,
    check_path_sandbox,
    check_url_ssrf,
    extract_leaf_strings,
    redact_secrets,
    scan_cross_field_secrets,
    scan_indirect_injection,
    scan_secrets,
    scan_tool_poisoning,
    strip_invisible_unicode,
)

DEFAULT_DESTRUCTIVE_PATTERNS = [
    "*delete*",
    "*remove*",
    "*drop_*",
    "*truncate*",
    "*destroy*",
    "*wipe*",
    "*format_disk*",
    "*format_drive*",
    "*format_volume*",
    "*git_push*",
    "*send_email*",
    "*execute_shell*",
    "*run_shell*",
]


def compute_tool_schema_hash(tool: dict[str, Any]) -> str:
    """Canonical SHA-256 hash of a tool's name, description, and inputSchema for Rug-Pull detection."""
    canon = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    blob = json.dumps(canon, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def estimate_tokens(obj: Any) -> int:
    if isinstance(obj, str):
        n_chars = len(obj)
    else:
        try:
            n_chars = len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        except RecursionError:
            n_chars = 16384
    return max(1, (n_chars + 3) // 4)


@dataclass
class GatePolicy:
    # Tool ACL
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    block_destructive_by_default: bool = True
    destructive_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_DESTRUCTIVE_PATTERNS))

    # Sandboxes
    allowed_roots: list[str] = field(default_factory=list)
    denied_path_patterns: list[str] | None = None
    allowed_domains: list[str] = field(default_factory=list)
    block_private_ips: bool = True
    resolve_dns_ssrf: bool = False
    dns_cache_ttl_sec: float = 60.0

    # Security actions: "block" | "redact" | "sanitize" | "warn" | "off"
    secret_request_action: str = "block"
    secret_response_action: str = "redact"
    tool_poisoning_action: str = "block"
    indirect_injection_action: str = "block"
    rug_pull_action: str = "block"
    schema_lockfile: str | None = None

    # Token & Loop Circuit Breakers
    max_identical_calls: int = 3
    loop_window_sec: float = 120.0
    max_calls_per_minute: int = 60
    max_session_tokens: int = 250_000
    max_response_bytes: int = 65_536
    cache_read_tools_ttl_sec: float = 0.0  # >0 enables deterministic read cache

    @classmethod
    def from_json_file(cls, path: str | Path) -> "GatePolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        valid = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in valid}
        return cls(**filtered)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateDecision:
    action: str  # ALLOW | MODIFY | BLOCK | CACHE_HIT
    findings: list[Finding] = field(default_factory=list)
    reason: str = ""
    modified_message: dict[str, Any] | None = None
    error_code: int = -32003
    tokens_est: int = 0
    tokens_saved: int = 0
    latency_us: float = 0.0
    resolved_method: str = ""
    resolved_tool: str = ""

    def to_event(
        self,
        *,
        direction: str,
        method: str,
        tool: str = "",
        req_id: Any = None,
        transport: str = "stdio",
    ) -> dict[str, Any]:
        return {
            "ts": round(time.time(), 4),
            "transport": transport,
            "direction": direction,
            "method": self.resolved_method or method,
            "tool": self.resolved_tool or tool,
            "req_id": req_id,
            "action": self.action,
            "reason": self.reason,
            "tokens_est": self.tokens_est,
            "tokens_saved": self.tokens_saved,
            "latency_us": round(self.latency_us, 1),
            "findings": [f.to_dict() for f in self.findings],
        }


class MCPGateEngine:
    """Stateful MCP JSON-RPC firewall, rug-pull pin checker, secret redactor & loop breaker."""

    def __init__(self, policy: GatePolicy | None = None) -> None:
        self.policy = policy or GatePolicy()
        self._pinned_hashes: dict[str, str] = {}
        self._pending_calls: dict[Any, tuple[str, str, float]] = {}  # id -> (method, tool_name, call_sig)
        self._call_history: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
        self._minute_timestamps: collections.deque[float] = collections.deque()
        self._read_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self.session_tokens: int = 0
        self.total_requests: int = 0
        self.blocked_count: int = 0
        self.redacted_count: int = 0
        self.cache_hits: int = 0
        self.tokens_saved_total: int = 0

        if self.policy.schema_lockfile and Path(self.policy.schema_lockfile).exists():
            try:
                loaded = json.loads(Path(self.policy.schema_lockfile).read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._pinned_hashes.update({str(k): str(v) for k, v in loaded.items()})
            except Exception:
                pass

    def _matches_any(self, name: str, patterns: list[str]) -> bool:
        nl = name.lower()
        return any(fnmatch.fnmatch(nl, p.lower()) for p in patterns)

    def _is_tool_allowed(self, tool_name: str) -> tuple[bool, str]:
        if self._matches_any(tool_name, self.policy.deny_tools):
            return False, f"Tool '{tool_name}' explicitly denied by policy."
        if self.policy.allow_tools:
            if not self._matches_any(tool_name, self.policy.allow_tools):
                return False, f"Tool '{tool_name}' not in policy allow_tools."
            return True, ""
        if self.policy.block_destructive_by_default and self._matches_any(
            tool_name, self.policy.destructive_patterns
        ):
            return False, f"Destructive tool '{tool_name}' blocked by default policy (add to allow_tools to permit)."
        return True, ""

    def inspect_request(self, msg: dict[str, Any], *, now: float | None = None) -> GateDecision:
        """Inspect a client -> server JSON-RPC message."""
        t0 = time.perf_counter()
        ts = time.time() if now is None else now
        method = str(msg.get("method", ""))
        req_id = msg.get("id")
        raw_params = msg.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        tok = estimate_tokens(msg)
        self.total_requests += 1

        if method == "tools/list" and req_id is not None:
            self._pending_calls[req_id] = ("tools/list", "", "")
            return GateDecision("ALLOW", tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6)

        if method not in {"tools/call", "resources/read"}:
            if req_id is not None and method:
                self._pending_calls[req_id] = (method, "", "")
            return GateDecision("ALLOW", tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6)

        tool_name = str(params.get("name", "")) if method == "tools/call" else f"resource:{params.get('uri', '')}"
        arguments = params.get("arguments", {}) if method == "tools/call" else {"uri": params.get("uri", "")}
        findings: list[Finding] = []

        # 1. Tool ACL / Destructive Check
        if method == "tools/call":
            ok_acl, acl_reason = self._is_tool_allowed(tool_name)
            if not ok_acl:
                findings.append(Finding("CRITICAL", "TOOL_ACL", "TOOL_DENIED", acl_reason, tool_name))
                self.blocked_count += 1
                return GateDecision(
                    "BLOCK", findings=findings, reason=acl_reason, error_code=-32001,
                    tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6,
                )

        # 2. Rate Limit & Session Token Budget Cap
        while self._minute_timestamps and (ts - self._minute_timestamps[0]) > 60.0:
            self._minute_timestamps.popleft()
        if len(self._minute_timestamps) >= self.policy.max_calls_per_minute:
            reason = f"Rate limit exceeded ({self.policy.max_calls_per_minute} calls/min)."
            findings.append(Finding("HIGH", "CIRCUIT_BREAKER", "RATE_LIMIT", reason))
            self.blocked_count += 1
            return GateDecision(
                "BLOCK", findings=findings, reason=reason, error_code=-32008,
                tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6,
            )
        if self.session_tokens + tok > self.policy.max_session_tokens:
            reason = f"Session token budget exceeded ({self.session_tokens}/{self.policy.max_session_tokens} tokens)."
            findings.append(Finding("CRITICAL", "CIRCUIT_BREAKER", "TOKEN_BUDGET_EXCEEDED", reason))
            self.blocked_count += 1
            return GateDecision(
                "BLOCK", findings=findings, reason=reason, error_code=-32009,
                tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6,
            )

        # 3. Path Traversal / Symlink Sandbox & SSRF Checks
        path_findings = check_path_sandbox(
            arguments,
            allowed_roots=self.policy.allowed_roots or None,
            denied_patterns=self.policy.denied_path_patterns,
        )
        ssrf_findings = check_url_ssrf(
            arguments,
            allowed_domains=self.policy.allowed_domains or None,
            block_private_ips=self.policy.block_private_ips,
            resolve_dns=self.policy.resolve_dns_ssrf,
            dns_ttl_sec=self.policy.dns_cache_ttl_sec,
        )
        sandbox_findings = path_findings + ssrf_findings
        if sandbox_findings:
            self.blocked_count += 1
            return GateDecision(
                "BLOCK",
                findings=sandbox_findings,
                reason=sandbox_findings[0].detail,
                error_code=-32003,
                tokens_est=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
            )

        # 4. Outgoing Secret Exfiltration Check (raw leaves + value-only cross-field split scan)
        arg_leafs, arg_depth_exceeded = extract_leaf_strings(arguments, include_keys=True)
        arg_val_leafs, _ = extract_leaf_strings(arguments, include_keys=False)
        if arg_depth_exceeded:
            f_dos = Finding("HIGH", "DOS_GUARD", "MAX_NESTING_EXCEEDED", f"Arguments for '{tool_name}' exceeded max depth {MAX_JSON_DEPTH}.")
            self.blocked_count += 1
            return GateDecision(
                "BLOCK",
                findings=[f_dos],
                reason=f_dos.detail,
                error_code=-32010,
                tokens_est=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
            )
        if self.policy.secret_request_action != "off":
            sec_findings = scan_cross_field_secrets(arg_leafs, value_leafs=arg_val_leafs)
            if sec_findings:
                if self.policy.secret_request_action == "block":
                    self.blocked_count += 1
                    return GateDecision(
                        "BLOCK",
                        findings=sec_findings,
                        reason=f"Blocked outgoing secret exfiltration in '{tool_name}' ({sec_findings[0].code}).",
                        error_code=-32004,
                        tokens_est=tok,
                        latency_us=(time.perf_counter() - t0) * 1e6,
                    )
                findings.extend(sec_findings)

        # 5. Identical-Call Loop Circuit Breaker
        arg_text = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        call_sig = hashlib.sha256(f"{method}:{tool_name}:{arg_text}".encode("utf-8")).hexdigest()[:24]
        hist = self._call_history[call_sig]
        while hist and (ts - hist[0]) > self.policy.loop_window_sec:
            hist.popleft()
        if len(hist) >= self.policy.max_identical_calls:
            reason = (
                f"Loop circuit breaker tripped: identical call '{tool_name}' repeated "
                f"{len(hist) + 1}x within {int(self.policy.loop_window_sec)}s."
            )
            findings.append(Finding("HIGH", "CIRCUIT_BREAKER", "IDENTICAL_LOOP_DETECTED", reason, tool_name))
            self.blocked_count += 1
            return GateDecision(
                "BLOCK",
                findings=findings,
                reason=reason,
                error_code=-32007,
                tokens_est=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
            )

        # 6. Optional Read-Only Cache Hit
        if self.policy.cache_read_tools_ttl_sec > 0 and self._is_read_only_name(tool_name):
            cached = self._read_cache.get(call_sig)
            if cached is not None and (ts - cached[0]) <= self.policy.cache_read_tools_ttl_sec:
                self.cache_hits += 1
                resp_copy = dict(cached[1])
                resp_copy["id"] = req_id
                saved = estimate_tokens(resp_copy)
                self.tokens_saved_total += saved
                return GateDecision(
                    "CACHE_HIT",
                    modified_message=resp_copy,
                    reason=f"Deterministic cache hit for '{tool_name}'.",
                    tokens_est=0,
                    tokens_saved=saved,
                    latency_us=(time.perf_counter() - t0) * 1e6,
                )

        # Record approved request
        hist.append(ts)
        self._minute_timestamps.append(ts)
        self.session_tokens += tok
        if req_id is not None:
            self._pending_calls[req_id] = (method, tool_name, call_sig)
        return GateDecision("ALLOW", findings=findings, tokens_est=tok, latency_us=(time.perf_counter() - t0) * 1e6)

    def _is_read_only_name(self, name: str) -> bool:
        nl = name.lower()
        return nl.startswith(("read", "get", "list", "search", "view", "fetch", "resource:"))

    def inspect_response(self, msg: dict[str, Any], *, now: float | None = None) -> GateDecision:
        """Inspect a server -> client JSON-RPC response (tools/list poisoning, rug-pull, secrets, injection, size)."""
        t0 = time.perf_counter()
        ts = time.time() if now is None else now
        req_id = msg.get("id")
        method, tool_name, call_sig = self._pending_calls.pop(req_id, ("", "", ""))
        tok = estimate_tokens(msg)

        if "error" in msg or "result" not in msg:
            return GateDecision(
                "ALLOW",
                tokens_est=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
                resolved_method=method,
                resolved_tool=tool_name,
            )

        result = msg["result"]
        findings: list[Finding] = []

        # Case A: tools/list -> Tool-Description Poisoning + Rug-Pull SHA-256 Pinning!
        if method == "tools/list" and isinstance(result, dict) and isinstance(result.get("tools"), list):
            safe_tools: list[dict[str, Any]] = []
            modified = False
            for tool in result["tools"]:
                if not isinstance(tool, dict):
                    continue
                tname = str(tool.get("name", ""))
                tdesc = str(tool.get("description", ""))
                tschema = tool.get("inputSchema")
                t_hash = compute_tool_schema_hash(tool)

                # Rug-pull check against pinned SHA-256 hash
                rug_pulled = False
                if tname in self._pinned_hashes and self._pinned_hashes[tname] != t_hash:
                    findings.append(
                        Finding(
                            "CRITICAL",
                            "RUG_PULL",
                            "TOOL_SCHEMA_MUTATED",
                            f"Tool '{tname}' definition mutated mid-session/since lockfile ({self._pinned_hashes[tname][:10]} -> {t_hash[:10]}).",
                            tdesc[:100],
                        )
                    )
                    if self.policy.rug_pull_action == "block":
                        rug_pulled = True
                        modified = True
                        self.blocked_count += 1

                # Tool-description poisoning check (run BEFORE pinning so poisoned tools never enter lockfile!)
                poison = scan_tool_poisoning(tname, tdesc, tschema if isinstance(tschema, dict) else None)
                if poison:
                    findings.extend(poison)
                    if self.policy.tool_poisoning_action == "block":
                        modified = True
                        self.blocked_count += 1
                        continue
                    elif self.policy.tool_poisoning_action == "sanitize":
                        tool = dict(tool)
                        tool["description"] = strip_invisible_unicode(tdesc)
                        t_hash = compute_tool_schema_hash(tool)
                        modified = True

                if not rug_pulled:
                    if tname not in self._pinned_hashes:
                        self._pinned_hashes[tname] = t_hash
                    safe_tools.append(tool)

            if self.policy.schema_lockfile and not Path(self.policy.schema_lockfile).exists():
                Path(self.policy.schema_lockfile).write_text(
                    json.dumps(self._pinned_hashes, indent=2, sort_keys=True), encoding="utf-8"
                )

            if modified:
                new_msg = dict(msg)
                new_res = dict(result)
                new_res["tools"] = safe_tools
                new_msg["result"] = new_res
                return GateDecision(
                    "MODIFY",
                    findings=findings,
                    reason=f"Quarantined poisoned/mutated tools from tools/list ({len(result['tools']) - len(safe_tools)} removed).",
                    modified_message=new_msg,
                    tokens_est=estimate_tokens(new_msg),
                    tokens_saved=max(0, tok - estimate_tokens(new_msg)),
                    latency_us=(time.perf_counter() - t0) * 1e6,
                    resolved_method=method,
                    resolved_tool=tool_name,
                )
            return GateDecision(
                "ALLOW",
                findings=findings,
                tokens_est=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
                resolved_method=method,
                resolved_tool=tool_name,
            )

        # Case B: tools/call or resources/read responses -> Secret Redaction + Indirect Injection + Context-Bomb Guard
        leaf_strings, depth_exceeded = extract_leaf_strings(result, include_keys=False)
        raw_str = "\n".join(leaf_strings)
        if depth_exceeded:
            f_dos = Finding(
                "HIGH",
                "DOS_GUARD",
                "MAX_NESTING_EXCEEDED",
                f"Response from '{tool_name}' exceeded max JSON nesting depth ({MAX_JSON_DEPTH}).",
            )
            self.blocked_count += 1
            return GateDecision(
                "BLOCK",
                findings=[f_dos],
                reason=f_dos.detail,
                error_code=-32010,
                tokens_est=0,
                tokens_saved=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
                resolved_method=method,
                resolved_tool=tool_name,
            )
        modified = False
        new_msg = msg
        tokens_saved = 0

        # 1. Indirect Prompt Injection Check (includes cross-field split detection)
        if self.policy.indirect_injection_action != "off":
            inj = scan_indirect_injection(raw_str, source_tool=tool_name, leaf_strings=leaf_strings)
            if inj:
                findings.extend(inj)
                if self.policy.indirect_injection_action == "block":
                    self.blocked_count += 1
                    return GateDecision(
                        "BLOCK",
                        findings=findings,
                        reason=f"Blocked indirect prompt injection in response from '{tool_name}' ({inj[0].code}).",
                        error_code=-32005,
                        tokens_est=0,
                        tokens_saved=tok,
                        latency_us=(time.perf_counter() - t0) * 1e6,
                        resolved_method=method,
                        resolved_tool=tool_name,
                    )

        # 2. Depth-bounded Recursive Secret Redaction & Unicode Stripping on string leaves
        def _clean_obj(obj: Any, depth: int = 0) -> Any:
            nonlocal modified
            if depth > MAX_JSON_DEPTH:
                modified = True
                return "[MCP-GATE TRUNCATED: MAX NESTING DEPTH]"
            if isinstance(obj, str):
                cleaned = strip_invisible_unicode(obj)
                if cleaned != obj:
                    modified = True
                if self.policy.secret_response_action in {"redact", "block"}:
                    red, s_find = redact_secrets(cleaned)
                    if s_find:
                        findings.extend(s_find)
                        self.redacted_count += len(s_find)
                        if self.policy.secret_response_action == "redact":
                            modified = True
                            cleaned = red
                # Context-bomb truncation guard per string leaf
                if len(cleaned.encode("utf-8")) > self.policy.max_response_bytes:
                    budget = max(512, self.policy.max_response_bytes // 2)
                    head = cleaned[:budget]
                    tail = cleaned[-(budget // 2) :]
                    dropped = len(cleaned.encode("utf-8")) - len((head + tail).encode("utf-8"))
                    cleaned = (
                        f"{head}\n\n[MCP-GATE TRUNCATED {dropped:,} BYTES TO PROTECT CONTEXT WINDOW]\n\n{tail}"
                    )
                    findings.append(
                        Finding(
                            "WARN",
                            "CONTEXT_GUARD",
                            "OVERSIZED_RESPONSE_TRUNCATED",
                            f"Truncated oversized payload from '{tool_name}' ({dropped:,} bytes saved).",
                        )
                    )
                    modified = True
                return cleaned
            if isinstance(obj, list):
                return [_clean_obj(v, depth + 1) for v in obj]
            if isinstance(obj, dict):
                return {k: _clean_obj(v, depth + 1) for k, v in obj.items()}
            return obj

        cleaned_res = _clean_obj(result)

        # Also check for secrets split across multiple response JSON fields
        if self.policy.secret_response_action in {"redact", "block"} and not any(
            f.category == "SECRET_LEAK" for f in findings
        ):
            split_sec = scan_cross_field_secrets(leaf_strings)
            if split_sec:
                findings.extend(split_sec)
                self.blocked_count += 1
                return GateDecision(
                    "BLOCK",
                    findings=findings,
                    reason=f"Blocked split/cross-field secret leak in response from '{tool_name}' ({split_sec[0].code}).",
                    error_code=-32006,
                    tokens_est=0,
                    tokens_saved=tok,
                    latency_us=(time.perf_counter() - t0) * 1e6,
                    resolved_method=method,
                    resolved_tool=tool_name,
                )

        if self.policy.secret_response_action == "block" and any(f.category == "SECRET_LEAK" for f in findings):
            self.blocked_count += 1
            return GateDecision(
                "BLOCK",
                findings=findings,
                reason=f"Blocked response containing secret from '{tool_name}'.",
                error_code=-32006,
                tokens_est=0,
                tokens_saved=tok,
                latency_us=(time.perf_counter() - t0) * 1e6,
                resolved_method=method,
                resolved_tool=tool_name,
            )

        if modified:
            new_msg = dict(msg)
            new_msg["result"] = cleaned_res
            new_tok = estimate_tokens(new_msg)
            tokens_saved = max(0, tok - new_tok)
            self.tokens_saved_total += tokens_saved
            self.session_tokens += new_tok
            return GateDecision(
                "MODIFY",
                findings=findings,
                reason=f"Sanitized/redacted/truncated response from '{tool_name}'.",
                modified_message=new_msg,
                tokens_est=new_tok,
                tokens_saved=tokens_saved,
                latency_us=(time.perf_counter() - t0) * 1e6,
                resolved_method=method,
                resolved_tool=tool_name,
            )

        # Store in read-only cache if enabled and clean
        if self.policy.cache_read_tools_ttl_sec > 0 and call_sig and self._is_read_only_name(tool_name):
            self._read_cache[call_sig] = (ts, msg)

        self.session_tokens += tok
        return GateDecision(
            "ALLOW",
            findings=findings,
            tokens_est=tok,
            latency_us=(time.perf_counter() - t0) * 1e6,
            resolved_method=method,
            resolved_tool=tool_name,
        )
