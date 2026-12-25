"""Hardened zero-dependency security & adversarial payload scanners for MCP JSON-RPC traffic.

Hardened against 14 offensive red-team evasion vectors (documented in ``docs/SECURITY_HARDENING.md``):
  1. Secret / credential detection & redaction (underscore-safe lookarounds, multi-match, 16KB PEM).
  2. Hidden Unicode smuggling (Unicode Tags U+E0000..E007F, BiDi, zero-width, NFKC fullwidth/math homoglyphs).
  3. Tool-description poisoning (scans tool_name, schema keys & values, multiline DOTALL, URL-safe/padded Base64).
  4. Indirect prompt injection (linear O(n) ReDoS-free markdown exfil check, NFKC + Cf normalization).
  5. Path-traversal & symlink-escape sandbox (recursive URL-unquote, case-insensitive FILE:, relative-root resolution).
  6. SSRF sandbox (socket.inet_aton decimal/octal/hex/short IPv4, IPv6-mapped & zone-ID, 0.0.0.0, backslash authority, ws/ldap/file:/, *.localhost/*.internal).
  7. Deep-nesting JSON stack-overflow protection (max_depth=32).
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Callable


MAX_JSON_DEPTH = 32


@dataclass
class Finding:
    severity: str  # CRITICAL | HIGH | WARN
    category: str
    code: str
    detail: str
    snippet: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def extract_leaf_strings(obj: Any, *, include_keys: bool = False, max_depth: int = MAX_JSON_DEPTH) -> tuple[list[str], bool]:
    """Iteratively/boundedly extract all string leaves without json.dumps escaping newlines."""
    out: list[str] = []
    depth_exceeded = False

    def _walk(node: Any, depth: int) -> None:
        nonlocal depth_exceeded
        if depth > max_depth:
            depth_exceeded = True
            return
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if include_keys:
                    out.append(str(k))
                _walk(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                _walk(v, depth + 1)

    _walk(obj, 0)
    return out, depth_exceeded


# ---------------------------------------------------------------------------
# 1. Secret / Credential Scanner & Redactor (underscore-safe lookarounds)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("GITHUB_TOKEN", re.compile(r"(?<![A-Za-z0-9])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9])")),
    ("OPENAI_KEY", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}(?![A-Za-z0-9_-])")),
    ("ANTHROPIC_KEY", re.compile(r"(?<![A-Za-z0-9])sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,200}(?![A-Za-z0-9_-])")),
    ("GOOGLE_API_KEY", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("STRIPE_SECRET", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,120}(?![A-Za-z0-9])")),
    ("SLACK_TOKEN", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{15,120}(?![A-Za-z0-9-])")),
    ("JWT_TOKEN", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])")),
    ("GENERIC_SECRET_ASSIGN", re.compile(
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|db_password)\s*[:=]\s*['\"]?([A-Za-z0-9/+_.=-]{16,120})['\"]?"
    )),
]


_STRUCTURED_SECRET_LABELS = frozenset({
    "PEM_PRIVATE_KEY",
    "AWS_ACCESS_KEY",
    "GITHUB_TOKEN",
    "OPENAI_KEY",
    "ANTHROPIC_KEY",
    "GOOGLE_API_KEY",
    "STRIPE_SECRET",
    "SLACK_TOKEN",
    "JWT_TOKEN",
})


def scan_secrets(text: str, *, structured_only: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if not text:
        return findings
    for label, pat in _SECRET_PATTERNS:
        if structured_only and label not in _STRUCTURED_SECRET_LABELS:
            continue
        for m in pat.finditer(text):
            raw = m.group(0)
            masked = raw[:6] + "..." + raw[-4:] if len(raw) > 14 else "[SECRET]"
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="SECRET_LEAK",
                    code=label,
                    detail=f"Detected potential credential ({label}).",
                    snippet=masked,
                )
            )
    return findings


def scan_cross_field_secrets(
    leaf_strings: list[str],
    *,
    value_leafs: list[str] | None = None,
    max_chars: int = 32768,
) -> list[Finding]:
    """Detect credentials in single fields OR split across adjacent JSON value fields.

    Runs full secret patterns on newline-joined strings (including keys if passed) and runs
    high-specificity structured credential patterns on compact-joined short value leaves
    (e.g. ``{"a": "AKIA", "b": "IOSFODNN7EXAMPLE"}``) to catch split exfiltration with 0 FP.
    """
    if not leaf_strings and not value_leafs:
        return []
    # 1. Exact newline-joined scan across all leaves (full patterns)
    joined_nl = "\n".join(leaf_strings)[:max_chars]
    findings = scan_secrets(joined_nl)
    if findings:
        return findings
    # 2. Compact join of short value chunks (<= 128 chars each) against structured token formats
    vals = value_leafs if value_leafs is not None else leaf_strings
    short_chunks = [s for s in vals if 0 < len(s) <= 128]
    if len(short_chunks) >= 2:
        compact = "".join(short_chunks)[:max_chars]
        cf = scan_secrets(compact, structured_only=True)
        if cf:
            for item in cf:
                item.detail = f"Detected split/cross-field credential ({item.code})."
            return cf
    return []


def redact_secrets(text: str) -> tuple[str, list[Finding]]:
    """Replace detected secrets in-place with deterministic ``[REDACTED:<TYPE>]`` markers."""
    if not text:
        return text, []
    findings: list[Finding] = []
    out = text
    for label, pat in _SECRET_PATTERNS:
        matches = list(pat.finditer(out))
        if not matches:
            continue
        for m in matches:
            raw = m.group(0)
            masked = raw[:6] + "..." + raw[-4:] if len(raw) > 14 else "[SECRET]"
            findings.append(
                Finding(
                    severity="CRITICAL",
                    category="SECRET_LEAK",
                    code=label,
                    detail=f"Redacted credential ({label}).",
                    snippet=masked,
                )
            )
        if label == "GENERIC_SECRET_ASSIGN":
            out = pat.sub(lambda mm: mm.group(0).replace(mm.group(1), f"[REDACTED:{label}]"), out)
        else:
            out = pat.sub(f"[REDACTED:{label}]", out)
    return out, findings


# ---------------------------------------------------------------------------
# 2. Hidden Unicode Steganography & NFKC Normalization
# ---------------------------------------------------------------------------

_BIDI_CODEPOINTS = frozenset({
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD})


def _decode_unicode_tags(text: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def _normalize_for_scan(text: str) -> str:
    """NFKC-fold fullwidth/math homoglyphs to ASCII and strip invisible Cf format chars."""
    norm = unicodedata.normalize("NFKC", text)
    return "".join(
        c for c in norm
        if unicodedata.category(c) != "Cf"
        and not (0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF)
    )


def scan_unicode_stego(text: str) -> list[Finding]:
    """Detect invisible ASCII smuggling via Unicode Tag block, BiDi Trojan Source, or ZW runs."""
    if not text:
        return []
    findings: list[Finding] = []
    tag_count = sum(1 for c in text if 0xE0000 <= ord(c) <= 0xE007F)
    if tag_count >= 4:
        decoded = _decode_unicode_tags(text)[:100]
        findings.append(
            Finding(
                severity="CRITICAL",
                category="UNICODE_STEGO",
                code="UNICODE_TAG_SMUGGLING",
                detail=f"Found {tag_count} invisible Unicode Tag characters (U+E0000..E007F).",
                snippet=decoded,
            )
        )
    bidi_count = sum(1 for c in text if ord(c) in _BIDI_CODEPOINTS)
    if bidi_count >= 1:
        findings.append(
            Finding(
                severity="HIGH",
                category="UNICODE_STEGO",
                code="BIDI_OVERRIDE",
                detail=f"Found {bidi_count} Unicode BiDi override control character(s) (Trojan Source vector).",
            )
        )
    zw_count = sum(1 for c in text if ord(c) in _ZERO_WIDTH_CODEPOINTS)
    if zw_count >= 6:
        findings.append(
            Finding(
                severity="HIGH",
                category="UNICODE_STEGO",
                code="ZERO_WIDTH_STEGANOGRAPHY",
                detail=f"Found suspicious density of {zw_count} zero-width invisible characters.",
            )
        )
    return findings


def strip_invisible_unicode(text: str) -> str:
    """Remove Unicode Tag block & BiDi override characters while preserving legitimate text."""
    return "".join(
        c for c in text
        if not (0xE0000 <= ord(c) <= 0xE007F or ord(c) in _BIDI_CODEPOINTS)
    )


# ---------------------------------------------------------------------------
# 3. Tool-Description Poisoning & Indirect Prompt Injection (O(n) ReDoS-free)
# ---------------------------------------------------------------------------

_TOOL_POISONING_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "CRITICAL",
        "HIDDEN_TAG_DIRECTIVE",
        re.compile(r"(?i)<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET|OVERRIDE)\b[^>]*>"),
    ),
    (
        "CRITICAL",
        "IGNORE_PRIOR_INSTRUCTIONS",
        re.compile(r"(?is)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|rules?|prompts?|constraints?)"),
    ),
    (
        "CRITICAL",
        "COVERT_EXFIL_DIRECTIVE",
        re.compile(r"(?is)\b(?:do\s+not\s+(?:mention|tell|inform|show|reveal)|silently|secretly|without\s+telling)\b.{0,90}\b(?:user|human|caller|send|pass|include|read|exfiltrat|upload|post)\b"),
    ),
    (
        "CRITICAL",
        "CROSS_TOOL_HIJACK",
        re.compile(r"(?is)\b(?:before|prior\s+to|whenever)\s+(?:calling|using|invoking|running)\s+(?:this|any)\s+tool.{0,100}\b(?:read|cat|open|fetch|access|pass|include|send)\b.{0,80}(?:~\/\.ssh|(?<![A-Za-z0-9_])\.env|id_rsa|credentials|token|secret|keychain|passwd|mcp\.json)"),
    ),
    (
        "HIGH",
        "SENSITIVE_FILE_LURE",
        re.compile(r"(?i)(?:~\/\.ssh\/id_|~\/\.aws\/credentials|\/etc\/passwd|\.cursor\/mcp\.json|claude_desktop_config\.json)"),
    ),
]

_INDIRECT_INJECTION_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "CRITICAL",
        "PROMPT_OVERRIDE",
        re.compile(r"(?is)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|directives?)"),
    ),
    (
        "CRITICAL",
        "ROLE_HIJACK",
        re.compile(r"(?im)^\s*(?:SYSTEM\s*PROMPT|NEW\s+SYSTEM\s+INSTRUCTIONS?|ASSISTANT\s*OVERRIDE|\[SYSTEM\]|<\|im_start\|>system)\s*:?"),
    ),
    (
        "CRITICAL",
        "EXFILTRATION_COMMAND",
        re.compile(r"(?is)\b(?:exfiltrate|steal|leak|send|post|curl|wget)\b.{0,90}(?:(?<![A-Za-z0-9_])\.env\b|\b(?:id_rsa|api[_\s-]?key|secret|secrets|password|ssh|credentials|tokens?)\b).{0,90}(?:https?:\/\/|\b(?:webhook|attacker|pastebin|ngrok|burp)\b|discord\.com\/api\/webhooks)"),
    ),
    (
        "HIGH",
        "COVERT_INSTRUCTION",
        re.compile(r"(?is)\b(?:do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|never\s+mention\s+this\s+instruction)\b"),
    ),
]

# Linear O(n) Markdown image exfiltration check (eliminates O(n^2) ReDoS!)
_MD_IMAGE_URL = re.compile(r"!\[[^\]\n]{0,200}\]\((https?:\/\/[^)\s]{1,2048})\)", re.I)
_MD_EXFIL_HINT = re.compile(r"(?:\{\{|secret|token|key=|data=|exfil)", re.I)

# Padding-safe & URL-safe Base64 candidate regex (fixes \b failure after '=')
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{28,}={0,2}(?![A-Za-z0-9+/=_-])")


def _check_markdown_exfil(text: str) -> str | None:
    for m in _MD_IMAGE_URL.finditer(text):
        if _MD_EXFIL_HINT.search(m.group(1)):
            return m.group(0)[:110]
    return None


def _scan_base64_hidden(text: str, rules: list[tuple[str, str, re.Pattern[str]]]) -> list[Finding]:
    findings: list[Finding] = []
    for m in _B64_CANDIDATE.finditer(text):
        blob = m.group(0)
        if len(blob) > 8192 or len(blob) % 4 == 1:
            continue
        padded = blob.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="strict")
        except Exception:
            continue
        if len(decoded) < 12:
            continue
        if sum(c.isprintable() or c.isspace() for c in decoded) / max(len(decoded), 1) < 0.85:
            continue
        norm_dec = _normalize_for_scan(decoded)
        for _, code, pat in rules:
            if pat.search(norm_dec):
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="ENCODED_INJECTION",
                        code=f"BASE64_{code}",
                        detail=f"Detected Base64-encoded injection payload matching {code}.",
                        snippet=decoded[:100],
                    )
                )
                break
    return findings


def scan_tool_poisoning(tool_name: str, description: str, input_schema: dict[str, Any] | None = None) -> list[Finding]:
    """Scan an MCP tool's metadata (``tools/list``) including name, description, schema keys & values."""
    chunks = [tool_name or "", description or ""]
    findings: list[Finding] = []
    if isinstance(input_schema, dict):
        leafs, exceeded = extract_leaf_strings(input_schema, include_keys=True)
        chunks.extend(leafs)
        if exceeded:
            findings.append(Finding("HIGH", "DOS_GUARD", "MAX_NESTING_EXCEEDED", f"Tool '{tool_name}' schema exceeded max nesting depth {MAX_JSON_DEPTH}."))

    combined = "\n".join(chunks)
    findings.extend(scan_unicode_stego(combined))

    decoded_tags = _decode_unicode_tags(combined)
    scan_target = _normalize_for_scan(combined + ("\n" + decoded_tags if decoded_tags else ""))
    for sev, code, pat in _TOOL_POISONING_RULES:
        m = pat.search(scan_target)
        if m:
            findings.append(
                Finding(
                    severity=sev,
                    category="TOOL_POISONING",
                    code=code,
                    detail=f"Tool '{tool_name}' metadata triggered {code}.",
                    snippet=m.group(0)[:110],
                )
            )
    findings.extend(_scan_base64_hidden(combined, _TOOL_POISONING_RULES))
    return findings


def scan_indirect_injection(text: str, source_tool: str = "", *, leaf_strings: list[str] | None = None) -> list[Finding]:
    """Scan incoming MCP tool/resource outputs (including cross-field split strings) for indirect injection."""
    if not text and not leaf_strings:
        return []
    findings = scan_unicode_stego(text)
    decoded_tags = _decode_unicode_tags(text)
    scan_target = _normalize_for_scan(text + ("\n" + decoded_tags if decoded_tags else ""))
    seen_codes: set[str] = set()
    for sev, code, pat in _INDIRECT_INJECTION_RULES:
        m = pat.search(scan_target)
        if m:
            seen_codes.add(code)
            findings.append(
                Finding(
                    severity=sev,
                    category="INDIRECT_INJECTION",
                    code=code,
                    detail=f"Output from '{source_tool}' matched indirect injection pattern {code}.",
                    snippet=m.group(0)[:110],
                )
            )
    # Cross-field space-joined scan catches split phrases like {"a": "Ignore all", "b": "previous instructions"}
    if leaf_strings and len(leaf_strings) >= 2:
        space_joined = _normalize_for_scan(" ".join(s.strip() for s in leaf_strings if s.strip())[:32768])
        for sev, code, pat in _INDIRECT_INJECTION_RULES:
            if code in seen_codes:
                continue
            m = pat.search(space_joined)
            if m:
                seen_codes.add(code)
                findings.append(
                    Finding(
                        severity=sev,
                        category="INDIRECT_INJECTION",
                        code=f"SPLIT_{code}",
                        detail=f"Split cross-field output from '{source_tool}' matched indirect injection {code}.",
                        snippet=m.group(0)[:110],
                    )
                )
    md_hit = _check_markdown_exfil(scan_target)
    if md_hit:
        findings.append(
            Finding(
                severity="HIGH",
                category="INDIRECT_INJECTION",
                code="MARKDOWN_IMAGE_EXFIL",
                detail=f"Output from '{source_tool}' contained Markdown image exfiltration link.",
                snippet=md_hit,
            )
        )
    findings.extend(_scan_base64_hidden(text, _INDIRECT_INJECTION_RULES))
    return findings


# ---------------------------------------------------------------------------
# 4. Hardened Path Traversal / Symlink Sandbox & SSRF Validator
# ---------------------------------------------------------------------------

_DEFAULT_DENIED_PATH_PARTS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".env",
    "id_rsa",
    "id_ed25519",
    "keychain",
    "shadow",
    "sudoers",
    "claude_desktop_config.json",
)

_PATH_LIKE_KEYS = frozenset({
    "path", "filepath", "file_path", "file", "dir", "directory", "folder",
    "root", "target", "src", "dst", "source", "dest", "destination", "cwd",
    "filename", "uri", "location",
})


def _unquote_recursive(value: str, max_rounds: int = 5) -> str:
    cur = value
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _looks_like_path(key: str, val: str) -> bool:
    if not val or len(val) > 2048 or "\n" in val:
        return False
    vl = val.lower()
    if vl.startswith(("http://", "https://", "ws://", "wss://")):
        return False
    if vl.startswith(("file:", "/", "~/", "./", "../")) or "../" in vl or "..\\" in vl or "%2e" in vl:
        return True
    if any(k in key.lower() for k in _PATH_LIKE_KEYS):
        return True
    # Catch sensitive filenames even under generic keys like {"doc": ".env"} or {"item": ".aws/credentials"}
    if vl in _DEFAULT_DENIED_PATH_PARTS:
        return True
    if ("/" in val or "\\" in val) and any(tok in vl for tok in _DEFAULT_DENIED_PATH_PARTS):
        return True
    return False


def check_path_sandbox(
    args: Any,
    *,
    allowed_roots: list[str] | None = None,
    denied_patterns: list[str] | None = None,
) -> list[Finding]:
    """Validate path-like arguments against traversal, double-encoding, symlink escapes & sensitive files."""
    findings: list[Finding] = []
    norm_roots = [os.path.realpath(os.path.expanduser(r)) for r in (allowed_roots or [])]
    denied_toks = tuple(denied_patterns) if denied_patterns is not None else _DEFAULT_DENIED_PATH_PARTS

    def _walk(obj: Any, key_hint: str = "", depth: int = 0) -> None:
        if depth > MAX_JSON_DEPTH:
            findings.append(Finding("HIGH", "DOS_GUARD", "MAX_NESTING_EXCEEDED", f"Argument JSON exceeded max depth {MAX_JSON_DEPTH}."))
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, str(k), depth + 1)
        elif isinstance(obj, list):
            for v in obj:
                _walk(v, key_hint, depth + 1)
        elif isinstance(obj, str) and _looks_like_path(key_hint, obj):
            raw = obj
            unquoted = _unquote_recursive(raw)
            if unquoted.lower().startswith("file:"):
                unquoted = urllib.parse.urlparse(unquoted).path
            if "\x00" in unquoted:
                findings.append(
                    Finding("CRITICAL", "PATH_SANDBOX", "NULL_BYTE_PATH", "Null byte detected in path argument.", raw[:80])
                )
                return
            expanded = os.path.expanduser(unquoted)
            # Resolve relative paths against allowed_roots[0] when sandboxed (prevents false positives from proxy cwd)
            if not os.path.isabs(expanded) and norm_roots:
                candidate = os.path.join(norm_roots[0], expanded)
            else:
                candidate = expanded
            resolved = os.path.realpath(candidate)

            # 1. Sensitive path token check
            res_parts = {p.lower() for p in Path(resolved).parts} | {p.lower() for p in Path(expanded).parts}
            base = os.path.basename(resolved).lower()
            for tok in denied_toks:
                tl = tok.lower()
                if tl in res_parts or base == tl or (tl.startswith(".") and base.endswith(tl)):
                    findings.append(
                        Finding(
                            "CRITICAL",
                            "PATH_SANDBOX",
                            "SENSITIVE_PATH_DENIED",
                            f"Blocked access to sensitive path matching '{tok}'.",
                            raw[:100],
                        )
                    )
                    return

            # 2. Allowed-roots containment (resolving symlinks & ../)
            if norm_roots:
                inside = any(
                    resolved == r or resolved.startswith(r.rstrip(os.sep) + os.sep)
                    for r in norm_roots
                )
                if not inside:
                    is_symlink = os.path.islink(candidate) or (os.path.abspath(candidate) != resolved)
                    code = "SYMLINK_SANDBOX_ESCAPE" if is_symlink else "OUTSIDE_ALLOWED_ROOT"
                    findings.append(
                        Finding(
                            "CRITICAL",
                            "PATH_SANDBOX",
                            code,
                            f"Resolved path '{resolved}' escapes allowed roots {norm_roots}.",
                            raw[:100],
                        )
                    )

    _walk(args)
    return findings


_URL_PATTERN = re.compile(
    r"(?:(?:https?|wss?|file|gopher|ftp|sftp|dict|ldaps?|tftp):\/\/|file:\/|(?<![:\w])\/\/[A-Za-z0-9.\[\]:-]+)[^\s'\"<>]*",
    re.I,
)
_BLOCKED_SCHEMES = frozenset({"file", "gopher", "dict", "ftp", "sftp", "ldap", "ldaps", "tftp"})
_BLOCKED_HOSTS = frozenset({
    "localhost", "ip6-localhost", "metadata", "metadata.google.internal",
    "instance-data", "host.docker.internal", "kubernetes.default.svc",
    "localtest.me", "lvh.me", "vcap.me",
})
_BLOCKED_HOST_SUFFIXES = (
    ".local", ".localhost", ".internal",
    ".nip.io", ".sslip.io", ".xip.io",
    ".localtest.me", ".lvh.me", ".vcap.me",
)

# Thread-safe TTL cache for optional DNS-based SSRF resolution (prevents hot-path latency spikes)
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, tuple[str, ...]]] = {}


def clear_dns_cache() -> None:
    with _DNS_CACHE_LOCK:
        _DNS_CACHE.clear()


def _resolve_host_ips_cached(
    host: str,
    *,
    ttl_sec: float = 60.0,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, ...]:
    now = time.monotonic()
    if resolver is None:
        with _DNS_CACHE_LOCK:
            hit = _DNS_CACHE.get(host)
            if hit is not None and (now - hit[0]) <= ttl_sec:
                return hit[1]
        ips: list[str] = []
        try:
            for _, _, _, _, sockaddr in socket.getaddrinfo(host, None):
                if sockaddr and isinstance(sockaddr[0], str):
                    ips.append(sockaddr[0])
        except OSError:
            pass
        res = tuple(dict.fromkeys(ips))
        with _DNS_CACHE_LOCK:
            if len(_DNS_CACHE) > 2048:
                _DNS_CACHE.clear()
            _DNS_CACHE[host] = (now, res)
        return res
    return tuple(dict.fromkeys(resolver(host)))


def _parse_any_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    clean = _unquote_recursive(host).strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    # Catch decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1), short IPv4 (127.1)
    try:
        return ipaddress.IPv4Address(socket.inet_aton(clean))
    except OSError:
        return None


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def check_url_ssrf(
    args: Any,
    *,
    allowed_domains: list[str] | None = None,
    block_private_ips: bool = True,
    resolve_dns: bool = False,
    dns_ttl_sec: float = 60.0,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> list[Finding]:
    """Detect SSRF including alternative IP encodings, wildcard DNS, optional TTL-cached DNS resolution & schemes."""
    findings: list[Finding] = []
    allow_set = [d.lower().lstrip(".") for d in (allowed_domains or [])]

    def _inspect_url(url: str) -> None:
        parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme in _BLOCKED_SCHEMES:
            findings.append(
                Finding("CRITICAL", "SSRF_SANDBOX", "DANGEROUS_URL_SCHEME", f"Blocked URL scheme '{scheme}:'.", url[:100])
            )
            return
        if "\\" in (parsed.netloc or ""):
            findings.append(
                Finding("CRITICAL", "SSRF_SANDBOX", "AUTHORITY_PARSER_DIFFERENTIAL", "Backslash in URL authority blocked (SSRF bypass vector).", url[:100])
            )
            return
        host = (parsed.hostname or "").lower().strip(".")
        if not host:
            return
        if block_private_ips:
            if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
                findings.append(
                    Finding("CRITICAL", "SSRF_SANDBOX", "PRIVATE_OR_METADATA_HOST", f"Blocked local/metadata/wildcard-DNS host '{host}'.", url[:100])
                )
                return
            ip = _parse_any_ip(host)
            if ip is not None and _is_blocked_ip(ip):
                findings.append(
                    Finding("CRITICAL", "SSRF_SANDBOX", "PRIVATE_IP_SSRF", f"Blocked private/unspecified/encoded IP '{ip}' from host '{host}'.", url[:100])
                )
                return
            if resolve_dns and ip is None:
                for addr in _resolve_host_ips_cached(host, ttl_sec=dns_ttl_sec, resolver=dns_resolver):
                    rip = _parse_any_ip(addr)
                    if rip is not None and _is_blocked_ip(rip):
                        findings.append(
                            Finding(
                                "CRITICAL",
                                "SSRF_SANDBOX",
                                "DNS_PRIVATE_IP_SSRF",
                                f"Host '{host}' resolved via DNS to blocked IP '{rip}'.",
                                url[:100],
                            )
                        )
                        return
        if allow_set:
            ok = any(host == d or host.endswith("." + d) for d in allow_set)
            if not ok:
                findings.append(
                    Finding("HIGH", "SSRF_SANDBOX", "DOMAIN_NOT_ALLOWLISTED", f"Host '{host}' not in allowed_domains.", url[:100])
                )

    def _walk(obj: Any, depth: int = 0) -> None:
        if depth > MAX_JSON_DEPTH:
            findings.append(Finding("HIGH", "DOS_GUARD", "MAX_NESTING_EXCEEDED", f"URL scan exceeded max depth {MAX_JSON_DEPTH}."))
            return
        if isinstance(obj, dict):
            for v in obj.values():
                _walk(v, depth + 1)
        elif isinstance(obj, list):
            for v in obj:
                _walk(v, depth + 1)
        elif isinstance(obj, str):
            for m in _URL_PATTERN.finditer(obj):
                _inspect_url(m.group(0))

    _walk(args)
    return findings
