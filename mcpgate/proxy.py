"""Dual-framing Stdio MCP JSON-RPC 2.0 Firewall Proxy (100% stdlib, sub-millisecond latency)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import BinaryIO

from .policy import GatePolicy, MCPGateEngine


def read_mcp_message(stream: BinaryIO) -> tuple[dict | None, str]:
    """Read one JSON-RPC message supporting BOTH newline-delimited JSON and Content-Length framing."""
    while True:
        line = stream.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if not stripped:
            continue
        # Check LSP / Content-Length framing
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume remaining headers until blank line
            while True:
                hdr = stream.readline()
                if not hdr or hdr.strip() == b"":
                    break
            body = stream.read(length)
            if not body:
                return None, "lsp"
            return json.loads(body.decode("utf-8")), "lsp"
        # Standard MCP newline-delimited JSON-RPC
        return json.loads(stripped.decode("utf-8")), "ndjson"


def write_mcp_message(stream: BinaryIO, msg: dict, framing: str = "ndjson") -> None:
    payload = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        stream.write(header + payload)
    else:
        stream.write(payload + b"\n")
    stream.flush()


class StdioMCPProxy:
    """Transparent stdio firewall sitting between any MCP client and any stdio MCP server."""

    def __init__(
        self,
        server_cmd: list[str],
        *,
        policy: GatePolicy | None = None,
        log_path: str | Path | None = None,
    ) -> None:
        self.server_cmd = list(server_cmd)
        self.engine = MCPGateEngine(policy=policy)
        self.log_path = Path(log_path) if log_path else None
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._client_write_lock = threading.Lock()
        self._client_framing = "ndjson"

    def _append_event(self, event: dict) -> None:
        if self.log_path is None:
            return
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def _send_to_client(self, client_out: BinaryIO, msg: dict, framing: str) -> None:
        with self._client_write_lock:
            write_mcp_message(client_out, msg, framing=framing)

    def run(self, client_in: BinaryIO | None = None, client_out: BinaryIO | None = None) -> int:
        cin = client_in if client_in is not None else sys.stdin.buffer
        cout = client_out if client_out is not None else sys.stdout.buffer

        proc = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def _server_to_client() -> None:
            try:
                while True:
                    msg, srv_framing = read_mcp_message(proc.stdout)  # type: ignore[arg-type]
                    if msg is None:
                        break
                    with self._lock:
                        dec = self.engine.inspect_response(msg)
                        ev = dec.to_event(
                            direction="server->client",
                            method=str(msg.get("method", "response")),
                            req_id=msg.get("id"),
                        )
                        self._append_event(ev)

                    out_framing = self._client_framing or srv_framing
                    if dec.action == "BLOCK":
                        err_msg = {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": dec.error_code,
                                "message": f"[MCP-Gate BLOCKED] {dec.reason}",
                                "data": {"findings": [f.to_dict() for f in dec.findings]},
                            },
                        }
                        self._send_to_client(cout, err_msg, out_framing)
                    elif dec.action == "MODIFY" and dec.modified_message is not None:
                        self._send_to_client(cout, dec.modified_message, out_framing)
                    else:
                        self._send_to_client(cout, msg, out_framing)
            except Exception as exc:
                sys.stderr.write(f"[mcp-gate] server->client loop ended: {exc}\n")

        t_srv = threading.Thread(target=_server_to_client, daemon=True)
        t_srv.start()

        try:
            while True:
                msg, cli_framing = read_mcp_message(cin)
                if msg is None:
                    break
                self._client_framing = cli_framing
                method = str(msg.get("method", ""))
                params = msg.get("params") or {}
                tool_name = str(params.get("name", "")) if method == "tools/call" else ""

                with self._lock:
                    dec = self.engine.inspect_request(msg)
                    ev = dec.to_event(
                        direction="client->server",
                        method=method,
                        tool=tool_name,
                        req_id=msg.get("id"),
                    )
                    self._append_event(ev)

                if dec.action == "BLOCK":
                    if "id" in msg:
                        err_msg = {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": {
                                "code": dec.error_code,
                                "message": f"[MCP-Gate BLOCKED] {dec.reason}",
                                "data": {"findings": [f.to_dict() for f in dec.findings]},
                            },
                        }
                        self._send_to_client(cout, err_msg, cli_framing)
                elif dec.action == "CACHE_HIT" and dec.modified_message is not None:
                    self._send_to_client(cout, dec.modified_message, cli_framing)
                else:
                    out_msg = dec.modified_message if (dec.action == "MODIFY" and dec.modified_message) else msg
                    write_mcp_message(proc.stdin, out_msg, framing=cli_framing)
        finally:
            for stream in (proc.stdin, proc.stdout):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass
            t_srv.join(timeout=2.0)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
        return proc.returncode or 0


def run_proxy_cli(
    server_cmd: list[str],
    policy_path: str | None = None,
    log_path: str | None = None,
    resolve_dns: bool = False,
) -> int:
    pol = GatePolicy.from_json_file(policy_path) if policy_path else GatePolicy()
    if resolve_dns:
        pol.resolve_dns_ssrf = True
    proxy = StdioMCPProxy(server_cmd, policy=pol, log_path=log_path)
    return proxy.run()
