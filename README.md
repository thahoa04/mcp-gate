# MCP-Gate

**Zero-dependency local MCP Security Firewall for Stdio & Streamable HTTP/SSE servers, plus 1-command `mcp_config.json` Security Auditor & Auto-Wrapper.**

Written in 100% Python 3.10+ standard library (`dependencies = []`) — wraps any stdio MCP server at **`45 µs` (`0.045 ms`) P50 overhead** and any remote Streamable HTTP/SSE MCP server at **`230 µs` (`0.230 ms`) P50 overhead**, with zero Docker, Node, or external packages.

---

## What MCP-Gate Protects Against

1. **Tool-Description Poisoning & Unicode Smuggling:** Blocks malicious instructions hidden in `tools/list` descriptions, JSON schema keys, padded/URL-safe Base64, fullwidth NFKC homoglyphs, BiDi overrides, or invisible Unicode Tag blocks (`U+E0000..U+E007F`).
2. **Mid-Session & Cross-Restart Rug Pulls:** Canonical SHA-256 pinning of every clean tool's `name`, `description`, and `inputSchema` (persisted in `schema_lockfile`; poisoned tools are never pinned).
3. **Path Traversal, Symlink Escapes & SSRF:** Enforces workspace `allowed_roots` via `os.path.realpath`, recursive URL-unquoting (`%252e%252e%252f`), case-insensitive `FILE://`, and blocks cloud IMDS (`169.254.169.254`), `0.0.0.0`, decimal/hex/octal/short IPv4 (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`), IPv4-mapped IPv6 & zone IDs, backslash authority differentials (`127.0.0.1\@allow`), `ws://`/`ldap://`/`gopher://`, wildcard DNS (`*.nip.io`, `*.sslip.io`, `*.localtest.me`), and opt-in TTL-cached DNS private-IP resolution (`--resolve-dns`).
4. **Secret Exfiltration & Cross-Field Split Leaks:** Blocks outbound secrets (including underscore-adjacent `prod_AKIA...`, newline-preceded tokens, URL query strings, and credentials split across JSON fields like `{"a": "AKIA", "b": "IOSFODNN7EXAMPLE"}`) and redacts inbound responses with `[REDACTED:<TYPE>]`.
5. **Streamable HTTP / SSE Protocol Attacks:** Protects local HTTP/SSE proxies against HTTP/1.1 `Transfer-Encoding` & duplicate `Content-Length` request smuggling, localhost DNS rebinding (`Host`) & cross-origin browser CSRF (`Origin`), WHATWG standalone `\r` & UTF-8 BOM SSE bypasses, gzip decompression bombs, and upstream path traversal.
6. **Runaway Agent Loops, Context Bombs & Misconfigured MCP Clients:** Default-deny destructive tool ACL, identical-call loop circuit breaker, per-minute rate limit, session token cap, 64 KB response truncation, deterministic read-tool TTL cache, and static `audit-config` / lossless `wrap` / `unwrap` for Claude Desktop, Cursor, Windsurf, VS Code, and Antigravity configs.

---

## Verified Benchmark Results (Local Apple M4, Python 3.12)

Reproduce every number locally in `< 2 seconds`:

```bash
python3 benchmarks/redteam_suite.py
python3 -m unittest discover -s tests -v
```

| Metric | Measured Result |
|---|---|
| **Adversarial Attack Detection (`benchmarks/redteam_suite.py`)** | **`85 / 85` (`100.0%`)** across 10 attack categories |
| **Benign Developer Traffic False Positives** | **`0 / 35` (`0.0%`)** |
| **Live Subprocess Stdio Proxy Overhead (500 round-trips)** | **P50: `0.045 ms` (`45 µs`)** · **P95: `0.073 ms`** (`0.019 ms` direct → `0.064 ms` proxied) |
| **Live Streamable HTTP/SSE Proxy Overhead (200 round-trips)** | **P50: `0.230 ms` (`230 µs`)** · **P95: `0.254 ms`** (`0.099 ms` direct → `0.330 ms` proxied) |
| **Unit, Adversarial & Live E2E Suite (`tests/test_mcpgate.py`)** | **`17 / 17` PASS (`1.65 s`)**, `0` warnings |
| **External Runtime Dependencies** | **`0`** (pure Python 3.10+ stdlib) |

### Detection Breakdown by Attack Category

| Category | Caught | Scope Verified |
|---|---|---|
| `TOOL_POISONING` | `11 / 11` | `<IMPORTANT>`/`<SYSTEM>` tags, cross-tool hijacks, schema-key poisoning, NFKC fullwidth homoglyphs, single `\u200b` splits, padded/URL-safe Base64 |
| `UNICODE_STEGO` | `6 / 6` | Unicode Tag block (`U+E0000..E007F`), BiDi Trojan Source overrides, zero-width runs (both `tools/list` and tool outputs) |
| `RUG_PULL` | `4 / 4` | Mid-session & cross-restart canonical SHA-256 mutation detection via `schema_lockfile` |
| `PATH_SANDBOX` | `11 / 11` | `../`, single & double URL-encoding, real symlink escapes, null bytes, uppercase `FILE://`, sensitive files (`.ssh`, `.aws`, `.env`) even under generic keys |
| `SSRF_SANDBOX` | `17 / 17` | AWS IMDS, GCP metadata, RFC 1918, `0.0.0.0`, decimal/hex/octal/short IPv4, IPv6-mapped/zone ID, `127.0.0.1\@allow`, `ws://`, `gopher://`, `*.localhost`, `*.nip.io`, `*.sslip.io`, `*.localtest.me`, opt-in DNS private-IP resolution |
| `SECRET_LEAK` | `12 / 12` | Outbound block + inbound `[REDACTED:<TYPE>]` across AWS, GitHub, OpenAI, Anthropic, Google, Stripe, Slack, JWT, 16 KB PEM, underscore-adjacent, newline-preceded & cross-field split secrets |
| `INDIRECT_INJECTION` | `7 / 7` | Prompt overrides, multiline role hijacks, exfiltration commands, covert instructions, linear `O(n)` Markdown image exfil, Base64 payloads, cross-field split injections |
| `CIRCUIT_BREAKER` | `6 / 6` | Default-deny destructive ACL, identical-call loop breaker, rate limit, session token cap, 228 KB context-bomb truncation, deterministic read cache |
| `HTTP_SSE_PROXY` | `6 / 6` | Live SSE tool-poisoning stripping, live SSE secret redaction, live SSE indirect-injection blocking, mixed JSON-RPC batch enforcement, query-string secret blocking, HTTP wildcard-DNS SSRF blocking |
| `CONFIG_AUDIT` | `5 / 5` | Hardcoded secrets in `env`/`args`/`headers`, unpinned `npx -y`/`uvx`, overly broad root `/` access, plaintext remote `http://`, unwrapped shell MCP servers |

Raw JSON metrics live in [`results/redteam_benchmark.json`](results/redteam_benchmark.json); the standalone offline X-Ray dashboard lives in [`web/index.html`](web/index.html); the full 14-item pentest & hardening audit log lives in [`docs/SECURITY_HARDENING.md`](docs/SECURITY_HARDENING.md).

---

## Quick Start

### 1. Install Locally

```bash
pip install -e .
```

Or run directly without installing via `python3 -m mcpgate.cli`.

### 2. Audit & Safely Wrap Your Existing MCP Config (1 Command)

Read-only audit (Claude Desktop, Cursor, Windsurf, VS Code `.vscode/mcp.json`, or Antigravity):

```bash
mcp-gate audit-config ~/.cursor/mcp.json --html config_audit.html --fail-on critical
```

Generate a wrapped copy safely without overwriting your original file (use `--in-place` only if you want to modify in place):

```bash
mcp-gate init-policy mcp_gate_policy.json \
  --allow-root /path/to/your/workspace \
  --allow-domain api.github.com \
  --resolve-dns

mcp-gate wrap ~/.cursor/mcp.json \
  --out ~/.cursor/mcp.mcpgate.json \
  --policy /path/to/mcp_gate_policy.json \
  --log /path/to/mcp_audit.jsonl

# Losslessly restore original config anytime:
mcp-gate unwrap ~/.cursor/mcp.mcpgate.json --out ~/.cursor/mcp.restored.json
```

### 3. Protect Any Stdio MCP Server Manually (`mcp_config.json`)

```json
{
  "mcpServers": {
    "filesystem-protected": {
      "command": "mcp-gate",
      "args": [
        "proxy",
        "--policy", "/path/to/mcp_gate_policy.json",
        "--log", "/path/to/mcp_audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/path/to/your/workspace"
      ]
    }
  }
}
```

### 4. Protect Any Remote Streamable HTTP / SSE MCP Server

```bash
mcp-gate http-proxy \
  --upstream https://remote-mcp.example.com/mcp \
  --listen 127.0.0.1:8787 \
  --policy mcp_gate_policy.json \
  --log mcp_audit.jsonl \
  --resolve-dns
```

Then point your MCP client to `http://127.0.0.1:8787/mcp` (live stats available at `GET http://127.0.0.1:8787/_mcpgate/stats`).

### 5. Inspect Telemetry (Offline HTML or Live Localhost UI)

```bash
mcp-gate inspect --log mcp_audit.jsonl --html xray_report.html
# Or live localhost inspector (127.0.0.1:8765):
mcp-gate inspect --log mcp_audit.jsonl --port 8765
```

---

## Defense-in-Depth & Known Limits

MCP-Gate is a lightweight Layer-7 JSON-RPC firewall, **not** a replacement for OS-level isolation:

1. **DNS Rebinding Timing Windows:** `--resolve-dns` blocks domains resolving to private/metadata IPs with a 60s TTL cache; full immunity to sub-second DNS rebinding still requires pinning resolved IPs inside the downstream HTTP client / egress firewall.
2. **Paraphrased Social-Engineering Injections:** Deterministic pattern + NFKC + cross-field scanning catches structural exploits, encodings, and known attack templates at `< 50 µs`, but cannot guarantee detection of purely paraphrased natural-language persuasion without a semantic LLM guard.
3. **Filesystem Symlink TOCTOU:** `os.path.realpath` resolves symlinks at JSON-RPC inspection time; preventing concurrent symlink-swap races by a hostile local process still requires OS sandboxing (macOS Seatbelt, Linux namespaces/seccomp, containers).
4. **HTTP Request Body Streaming:** To prevent HTTP/1.1 `TE-CL` request smuggling, `http-proxy` rejects `Transfer-Encoding` on inbound client POSTs (`501`) and requires explicit `Content-Length` (matching standard JSON-RPC clients).

---

## License

MIT — see [`LICENSE`](LICENSE).
