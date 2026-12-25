"""Hardened Zero-Dependency Streamable HTTP & SSE Reverse Proxy Firewall for Remote MCP Servers.

Hardened against:
  - HTTP/1.1 CL-CL / TE request smuggling (rejects Transfer-Encoding & duplicate Content-Length)
  - Localhost DNS Rebinding & browser CSRF (validates Host & Origin per MCP Streamable HTTP spec)
  - WHATWG SSE standalone ``\\r`` line-ending differentials, UTF-8 BOM bypass & fail-open JSON frames
  - Gzip decompression bombs (bounded ``zlib.decompressobj``) & unbounded SSE event buffering OOM
  - Upstream base-path traversal (``posixpath.normpath`` containment check) & alternate JSON MIME types
  - JSON-RPC 2.0 array ``params`` crashes & URL query-string credential leaks
"""

from __future__ import annotations

import http.client
import http.server
import json
import posixpath
import ssl
import threading
import time
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Iterator

from . import __version__
from .policy import GatePolicy, MCPGateEngine
from .scanners import Finding, scan_secrets


_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "accept-encoding",
})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})

MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap (wire + decompressed + SSE event)
MAX_SSE_LINE_BYTES = 256 * 1024        # 256 KiB single SSE line cap


def _jsonrpc_error_obj(req_id: Any, code: int, reason: str, findings: list[Finding]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": f"[MCP-Gate BLOCKED] {reason}",
            "data": {"findings": [f.to_dict() for f in findings]},
        },
    }


def _resolve_upstream_target(upstream_base_path: str, req_path: str) -> str:
    """Safely join upstream base path with normalized request path; block ``..`` traversal escapes."""
    base = posixpath.normpath(upstream_base_path) if upstream_base_path else "/"
    base = "" if base == "/" else base.rstrip("/")
    parsed = urllib.parse.urlsplit(req_path)
    # Iteratively unquote path to catch double-encoded %252e%252e
    raw_p = parsed.path or "/"
    for _ in range(4):
        nxt = urllib.parse.unquote(raw_p)
        if nxt == raw_p:
            break
        raw_p = nxt
    if "\x00" in raw_p or "\\" in raw_p or ".." in raw_p.split("/"):
        raise ValueError("Path traversal or invalid characters blocked in request path")
    norm_p = posixpath.normpath(raw_p)
    if not norm_p.startswith("/"):
        norm_p = "/" + norm_p

    if base and (norm_p == base or norm_p.startswith(base + "/")):
        out_path = norm_p
    elif base and norm_p == "/":
        out_path = base
    else:
        out_path = f"{base}{norm_p}" if base else norm_p

    # Re-normalize after join and verify strict containment inside upstream_base_path
    out_path = posixpath.normpath(out_path)
    if base and not (out_path == base or out_path.startswith(base + "/")):
        raise ValueError("Request path escapes configured upstream base path")
    return f"{out_path}?{parsed.query}" if parsed.query else out_path


def _iter_sse_lines(resp: http.client.HTTPResponse, max_line: int = MAX_SSE_LINE_BYTES) -> Iterator[bytes]:
    """WHATWG-compliant SSE line splitter supporting ``\\r\\n``, standalone ``\\r``, and ``\\n`` with hard size cap."""
    buf = bytearray()
    while True:
        chunk = resp.read(4096)
        if not chunk:
            if buf:
                yield bytes(buf)
            return
        buf.extend(chunk)
        while True:
            idx_n = buf.find(b"\n")
            idx_r = buf.find(b"\r")
            candidates = [i for i in (idx_n, idx_r) if i != -1]
            if not candidates:
                if len(buf) > max_line:
                    raise ValueError("SSE line exceeded safety cap")
                break
            idx = min(candidates)
            if idx > max_line:
                raise ValueError("SSE line exceeded safety cap")
            if buf[idx : idx + 2] == b"\r\n":
                yield bytes(buf[: idx + 2])
                del buf[: idx + 2]
            elif buf[idx : idx + 1] == b"\r" and idx + 1 == len(buf):
                # Wait for potential trailing \n in next chunk
                break
            else:
                yield bytes(buf[: idx + 1])
                del buf[: idx + 1]


def _is_loopback_host_header(host_hdr: str) -> bool:
    if not host_hdr:
        return True
    h = host_hdr.strip().lower()
    if h.startswith("["):
        host = h.split("]", 1)[0] + "]"
    else:
        host = h.split(":", 1)[0]
    return host in _LOOPBACK_HOSTS


def _is_allowed_origin(origin: str, allowed_origins: frozenset[str]) -> bool:
    if not origin:
        return True
    if origin in allowed_origins:
        return True
    parsed = urllib.parse.urlsplit(origin)
    host = (parsed.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


class MCPGateHTTPProxy:
    """Thread-safe Streamable HTTP & SSE MCP reverse proxy backed by ``MCPGateEngine``."""

    def __init__(
        self,
        upstream_url: str,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8787,
        policy: GatePolicy | None = None,
        log_path: str | Path | None = None,
        upstream_timeout_sec: float = 30.0,
        allowed_origins: list[str] | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(upstream_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid upstream MCP URL (must be http:// or https://): {upstream_url!r}")
        self.upstream_url = upstream_url
        self.upstream_scheme = parsed.scheme.lower()
        self.upstream_host = parsed.hostname
        self.upstream_port = parsed.port or (443 if self.upstream_scheme == "https" else 80)
        self.upstream_base_path = parsed.path or ""
        self.upstream_timeout_sec = upstream_timeout_sec

        self.listen_host = listen_host
        self.listen_port = listen_port
        self.allowed_origins = frozenset(allowed_origins or [])
        self.engine = MCPGateEngine(policy=policy)
        self.log_path = Path(log_path) if log_path else None
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None

    def _append_event(self, event: dict[str, Any]) -> None:
        if self.log_path is None:
            return
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def _open_upstream(self) -> http.client.HTTPConnection:
        if self.upstream_scheme == "https":
            ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(
                self.upstream_host,
                self.upstream_port,
                timeout=self.upstream_timeout_sec,
                context=ctx,
            )
        return http.client.HTTPConnection(
            self.upstream_host,
            self.upstream_port,
            timeout=self.upstream_timeout_sec,
        )

    def _inspect_single_response(self, msg: dict[str, Any], *, transport: str) -> tuple[str, dict[str, Any]]:
        with self._lock:
            dec = self.engine.inspect_response(msg)
            ev = dec.to_event(
                direction="server->client",
                method=str(msg.get("method", "response")),
                req_id=msg.get("id"),
                transport=transport,
            )
            self._append_event(ev)

        if dec.action == "BLOCK":
            return "BLOCK", _jsonrpc_error_obj(msg.get("id"), dec.error_code, dec.reason, dec.findings)
        if dec.action == "MODIFY" and dec.modified_message is not None:
            return "MODIFY", dec.modified_message
        return "ALLOW", msg

    def _inspect_sse_event_block(self, raw_lines: list[bytes]) -> bytes:
        """Inspect one WHATWG-normalized SSE event frame; fail closed on malformed JSON-like frames."""
        meta_lines: list[str] = []
        data_lines: list[str] = []
        for raw in raw_lines:
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("data:"):
                payload_part = line[5:]
                if payload_part.startswith(" "):
                    payload_part = payload_part[1:]
                data_lines.append(payload_part)
            else:
                meta_lines.append(line)

        if not data_lines:
            rebuilt_meta = "".join(f"{m}\n" for m in meta_lines) + "\n"
            return rebuilt_meta.encode("utf-8")

        joined = "\n".join(data_lines).lstrip("\ufeff").strip()
        if not joined or joined[0] not in "{[":
            # Safe normalized re-emission (prevents raw \r smuggling on non-JSON events like `endpoint`)
            rebuilt = "".join(f"{m}\n" for m in meta_lines) + "".join(f"data: {d}\n" for d in data_lines) + "\n"
            return rebuilt.encode("utf-8")

        try:
            parsed = json.loads(joined)
        except json.JSONDecodeError:
            err = _jsonrpc_error_obj(None, -32700, "Blocked malformed JSON-like SSE frame (fail-closed).", [])
            rebuilt = "".join(f"{m}\n" for m in meta_lines) + f"data: {json.dumps(err, separators=(',', ':'))}\n\n"
            return rebuilt.encode("utf-8")

        if isinstance(parsed, dict):
            _, out_obj = self._inspect_single_response(parsed, transport="sse")
            out_json = json.dumps(out_obj, ensure_ascii=False, separators=(",", ":"))
        elif isinstance(parsed, list):
            out_list = [
                self._inspect_single_response(item, transport="sse")[1] if isinstance(item, dict) else item
                for item in parsed
            ]
            out_json = json.dumps(out_list, ensure_ascii=False, separators=(",", ":"))
        else:
            err = _jsonrpc_error_obj(None, -32600, "Blocked non-object JSON SSE frame.", [])
            out_json = json.dumps(err, separators=(",", ":"))

        rebuilt = "".join(f"{m}\n" for m in meta_lines) + f"data: {out_json}\n\n"
        return rebuilt.encode("utf-8")

    def build_server(self) -> http.server.ThreadingHTTPServer:
        proxy = self
        bound_loopback = proxy.listen_host.lower() in {"127.0.0.1", "localhost", "::1"}

        class _ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _check_host_and_origin(self) -> bool:
                """Enforce MCP Streamable HTTP DNS-rebinding & browser-CSRF protection on loopback."""
                if bound_loopback:
                    host_hdr = self.headers.get("Host", "")
                    if not _is_loopback_host_header(host_hdr):
                        self.close_connection = True
                        self._send_json(
                            403,
                            _jsonrpc_error_obj(None, -32003, f"Rejected non-loopback Host header '{host_hdr}' (DNS rebinding guard).", []),
                            {"X-MCP-Gate-Action": "BLOCK"},
                        )
                        return False
                    origin = self.headers.get("Origin", "")
                    if origin and not _is_allowed_origin(origin, proxy.allowed_origins):
                        self.close_connection = True
                        self._send_json(
                            403,
                            _jsonrpc_error_obj(None, -32003, f"Rejected cross-origin browser request from '{origin}' (CSRF guard).", []),
                            {"X-MCP-Gate-Action": "BLOCK"},
                        )
                        return False
                return True

            def _check_query_secrets(self) -> bool:
                if proxy.engine.policy.secret_request_action == "off":
                    return True
                q = urllib.parse.unquote(urllib.parse.urlsplit(self.path).query)
                if not q:
                    return True
                findings = scan_secrets(q)
                if findings and proxy.engine.policy.secret_request_action == "block":
                    with proxy._lock:
                        proxy.engine.blocked_count += 1
                        proxy._append_event(
                            {
                                "ts": round(time.time(), 4),
                                "transport": "http",
                                "direction": "client->server",
                                "method": f"HTTP {self.command}",
                                "tool": "",
                                "req_id": None,
                                "action": "BLOCK",
                                "reason": f"Blocked credential leaked in HTTP query string ({findings[0].code}).",
                                "tokens_est": 0,
                                "tokens_saved": 0,
                                "latency_us": 0.0,
                                "findings": [f.to_dict() for f in findings],
                            }
                        )
                    self._send_json(
                        403,
                        _jsonrpc_error_obj(
                            None,
                            -32004,
                            f"Blocked credential leaked in HTTP query string ({findings[0].code}).",
                            findings,
                        ),
                        {"X-MCP-Gate-Action": "BLOCK"},
                    )
                    return False
                return True

            def _forward_headers(self) -> dict[str, str]:
                out: dict[str, str] = {"Accept-Encoding": "identity"}
                for k, v in self.headers.items():
                    if k.lower() in _HOP_BY_HOP_HEADERS:
                        continue
                    out[k] = v
                return out

            def _relay_upstream(
                self,
                method: str,
                body_bytes: bytes | None,
                local_shortcircuit: dict[int, dict[str, Any]] | None = None,
                batch_len: int | None = None,
                forwarded_indices: list[int] | None = None,
            ) -> None:
                try:
                    target = _resolve_upstream_target(proxy.upstream_base_path, self.path)
                except ValueError as exc:
                    self._send_json(
                        403,
                        _jsonrpc_error_obj(None, -32003, f"Blocked invalid upstream path: {exc}", []),
                        {"X-MCP-Gate-Action": "BLOCK"},
                    )
                    return

                fwd_headers = self._forward_headers()
                if body_bytes is not None:
                    fwd_headers["Content-Length"] = str(len(body_bytes))

                conn = proxy._open_upstream()
                try:
                    conn.request(method, target, body=body_bytes, headers=fwd_headers)
                    resp = conn.getresponse()
                    ctype = (resp.getheader("Content-Type") or "").lower()

                    # Case 1: Live Server-Sent Events (SSE) Stream (WHATWG \r\n/\r/\n + bounded buffer!)
                    if "text/event-stream" in ctype:
                        self.send_response(resp.status)
                        for hk, hv in resp.getheaders():
                            if hk.lower() in _HOP_BY_HOP_HEADERS or hk.lower() == "content-encoding":
                                continue
                            self.send_header(hk, hv)
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("Connection", "close")
                        self.send_header("X-MCP-Gate-Transport", "sse")
                        self.end_headers()
                        self.close_connection = True

                        event_buf: list[bytes] = []
                        event_bytes = 0
                        try:
                            for line in _iter_sse_lines(resp):
                                if line in (b"\n", b"\r\n", b"\r"):
                                    if event_buf:
                                        out_blk = proxy._inspect_sse_event_block(event_buf)
                                        self.wfile.write(out_blk)
                                        self.wfile.flush()
                                        event_buf.clear()
                                        event_bytes = 0
                                    else:
                                        self.wfile.write(b"\n")
                                        self.wfile.flush()
                                else:
                                    event_bytes += len(line)
                                    if event_bytes > MAX_HTTP_BODY_BYTES:
                                        return  # abort oversized SSE event bomb
                                    event_buf.append(line)
                            if event_buf:
                                out_blk = proxy._inspect_sse_event_block(event_buf)
                                self.wfile.write(out_blk)
                                self.wfile.flush()
                        except ValueError:
                            return
                        return

                    # Case 2: Buffered HTTP response (bounded gzip decompression + fail-closed JSON inspection!)
                    raw_body = resp.read(MAX_HTTP_BODY_BYTES + 1)
                    if len(raw_body) > MAX_HTTP_BODY_BYTES:
                        self._send_json(502, {"error": "[MCP-Gate] Upstream response exceeded 4 MiB wire cap."})
                        return

                    cenc = (resp.getheader("Content-Encoding") or "").strip().lower()
                    if cenc == "gzip" and raw_body:
                        try:
                            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                            raw_body = decomp.decompress(raw_body, MAX_HTTP_BODY_BYTES + 1)
                            if len(raw_body) > MAX_HTTP_BODY_BYTES or decomp.unconsumed_tail:
                                self._send_json(502, {"error": "[MCP-Gate] Decompressed gzip response exceeded 4 MiB safety cap (zip bomb blocked)."})
                                return
                        except zlib.error:
                            self._send_json(502, {"error": "[MCP-Gate] Corrupt gzip response from upstream."})
                            return
                    elif cenc and cenc != "identity":
                        self._send_json(502, {"error": f"[MCP-Gate] Unsupported upstream Content-Encoding: {cenc}"})
                        return

                    out_body = raw_body
                    gate_action = "ALLOW"
                    decoded_text = raw_body.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
                    looks_json = ("json" in ctype) or (len(decoded_text) > 0 and decoded_text[0] in "{[")
                    if looks_json and decoded_text:
                        try:
                            parsed = json.loads(decoded_text)
                        except json.JSONDecodeError:
                            self._send_json(
                                502,
                                _jsonrpc_error_obj(None, -32700, "Blocked unparseable JSON-like upstream response (fail-closed).", []),
                                {"X-MCP-Gate-Action": "BLOCK"},
                            )
                            return

                        if isinstance(parsed, dict):
                            gate_action, final_obj = proxy._inspect_single_response(parsed, transport="http")
                            out_body = json.dumps(final_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                        elif isinstance(parsed, list):
                            inspected_up: list[Any] = []
                            actions: set[str] = set()
                            for item in parsed:
                                if isinstance(item, dict):
                                    act, obj = proxy._inspect_single_response(item, transport="http")
                                    actions.add(act)
                                    inspected_up.append(obj)
                                else:
                                    inspected_up.append(item)
                            if local_shortcircuit is not None and batch_len is not None and forwarded_indices is not None:
                                merged: list[Any] = [None] * batch_len
                                for idx, val in local_shortcircuit.items():
                                    merged[idx] = val
                                for pos, orig_idx in enumerate(forwarded_indices):
                                    if pos < len(inspected_up):
                                        merged[orig_idx] = inspected_up[pos]
                                final_batch = [m for m in merged if m is not None]
                            else:
                                final_batch = inspected_up
                            gate_action = "BLOCK" if "BLOCK" in actions else ("MODIFY" if "MODIFY" in actions else "ALLOW")
                            out_body = json.dumps(final_batch, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

                    self.send_response(resp.status)
                    for hk, hv in resp.getheaders():
                        if hk.lower() in _HOP_BY_HOP_HEADERS or hk.lower() == "content-encoding":
                            continue
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(out_body)))
                    self.send_header("X-MCP-Gate-Action", gate_action)
                    self.end_headers()
                    self.wfile.write(out_body)
                except Exception as exc:
                    self._send_json(502, {"error": f"[MCP-Gate] Upstream proxy error: {exc}"})
                finally:
                    conn.close()

            def do_GET(self) -> None:
                if not self._check_host_and_origin():
                    return
                if self.path == "/_mcpgate/health":
                    self._send_json(200, {"status": "ok", "version": __version__, "upstream": proxy.upstream_url})
                    return
                if self.path == "/_mcpgate/stats":
                    with proxy._lock:
                        eng = proxy.engine
                        stats = {
                            "total_requests": eng.total_requests,
                            "blocked_count": eng.blocked_count,
                            "redacted_count": eng.redacted_count,
                            "cache_hits": eng.cache_hits,
                            "tokens_saved_total": eng.tokens_saved_total,
                            "session_tokens": eng.session_tokens,
                            "pinned_tools": len(eng._pinned_hashes),
                        }
                    self._send_json(200, stats)
                    return
                if not self._check_query_secrets():
                    return
                self._relay_upstream("GET", None)

            def do_DELETE(self) -> None:
                if not self._check_host_and_origin():
                    return
                if not self._check_query_secrets():
                    return
                self._relay_upstream("DELETE", None)

            def do_POST(self) -> None:
                if not self._check_host_and_origin():
                    return
                if not self._check_query_secrets():
                    return
                # Prevent HTTP/1.1 TE-CL / CL-CL request smuggling
                if self.headers.get("Transfer-Encoding"):
                    self.close_connection = True
                    self._send_json(501, {"error": "[MCP-Gate] Transfer-Encoding is not permitted (smuggling guard)."})
                    return
                cl_vals = self.headers.get_all("Content-Length") or []
                if len(cl_vals) > 1:
                    self.close_connection = True
                    self._send_json(400, {"error": "[MCP-Gate] Multiple Content-Length headers rejected."})
                    return
                try:
                    clen = int(cl_vals[0]) if cl_vals else 0
                except ValueError:
                    self.close_connection = True
                    self._send_json(400, {"error": "Invalid Content-Length header."})
                    return
                if clen < 0 or clen > MAX_HTTP_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(413, {"error": f"[MCP-Gate] Request body exceeds {MAX_HTTP_BODY_BYTES} byte limit."})
                    return

                raw = self.rfile.read(clen) if clen > 0 else b""
                if not raw.strip():
                    self._relay_upstream("POST", raw)
                    return

                try:
                    payload = json.loads(raw.decode("utf-8").lstrip("\ufeff"))
                except Exception:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON payload."}})
                    return

                # Single JSON-RPC request
                if isinstance(payload, dict):
                    method = str(payload.get("method", ""))
                    params = payload.get("params")
                    tool_name = str(params.get("name", "")) if (method == "tools/call" and isinstance(params, dict)) else ""
                    with proxy._lock:
                        dec = proxy.engine.inspect_request(payload)
                        ev = dec.to_event(
                            direction="client->server",
                            method=method,
                            tool=tool_name,
                            req_id=payload.get("id"),
                            transport="http",
                        )
                        proxy._append_event(ev)

                    if dec.action == "BLOCK":
                        self._send_json(
                            200,
                            _jsonrpc_error_obj(payload.get("id"), dec.error_code, dec.reason, dec.findings),
                            {"X-MCP-Gate-Action": "BLOCK"},
                        )
                        return
                    if dec.action == "CACHE_HIT" and dec.modified_message is not None:
                        self._send_json(200, dec.modified_message, {"X-MCP-Gate-Action": "CACHE_HIT"})
                        return
                    out_msg = dec.modified_message if (dec.action == "MODIFY" and dec.modified_message) else payload
                    out_bytes = json.dumps(out_msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self._relay_upstream("POST", out_bytes)
                    return

                # JSON-RPC Batch request (array of messages)
                if isinstance(payload, list):
                    local_shortcircuit: dict[int, dict[str, Any]] = {}
                    to_forward: list[dict[str, Any]] = []
                    forwarded_indices: list[int] = []
                    for idx, item in enumerate(payload):
                        if not isinstance(item, dict):
                            continue
                        method = str(item.get("method", ""))
                        params = item.get("params")
                        tool_name = str(params.get("name", "")) if (method == "tools/call" and isinstance(params, dict)) else ""
                        with proxy._lock:
                            dec = proxy.engine.inspect_request(item)
                            ev = dec.to_event(
                                direction="client->server",
                                method=method,
                                tool=tool_name,
                                req_id=item.get("id"),
                                transport="http",
                            )
                            proxy._append_event(ev)
                        if dec.action == "BLOCK":
                            local_shortcircuit[idx] = _jsonrpc_error_obj(item.get("id"), dec.error_code, dec.reason, dec.findings)
                        elif dec.action == "CACHE_HIT" and dec.modified_message is not None:
                            local_shortcircuit[idx] = dec.modified_message
                        else:
                            to_forward.append(dec.modified_message if (dec.action == "MODIFY" and dec.modified_message) else item)
                            forwarded_indices.append(idx)

                    if not to_forward:
                        ordered = [local_shortcircuit[i] for i in sorted(local_shortcircuit)]
                        self._send_json(200, ordered, {"X-MCP-Gate-Action": "BLOCK"})
                        return

                    out_bytes = json.dumps(to_forward, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self._relay_upstream(
                        "POST",
                        out_bytes,
                        local_shortcircuit=local_shortcircuit,
                        batch_len=len(payload),
                        forwarded_indices=forwarded_indices,
                    )
                    return

                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request."}})

        self._server = http.server.ThreadingHTTPServer((self.listen_host, self.listen_port), _ProxyHandler)
        self.listen_port = int(self._server.server_address[1])
        return self._server

    def serve_forever(self) -> None:
        srv = self.build_server()
        print(
            f"[mcp-gate] Streamable HTTP/SSE Firewall listening on http://{self.listen_host}:{self.listen_port} -> {self.upstream_url}",
            flush=True,
        )
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()


def run_http_proxy_cli(
    upstream_url: str,
    *,
    listen: str = "127.0.0.1:8787",
    policy_path: str | None = None,
    log_path: str | Path | None = None,
    resolve_dns: bool = False,
) -> int:
    pol = GatePolicy.from_json_file(policy_path) if policy_path else GatePolicy()
    if resolve_dns:
        pol.resolve_dns_ssrf = True
    if ":" in listen:
        host, port_s = listen.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = listen, 8787
    proxy = MCPGateHTTPProxy(upstream_url, listen_host=host, listen_port=port, policy=pol, log_path=log_path)
    proxy.serve_forever()
    return 0
