#!/usr/bin/env python3
"""Mote tools over newline-delimited MCP stdio. Requires only Python 3.9+."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading

MAX_REQUEST = 128 * 1024
MAX_OUTPUT = 64 * 1024
TIMEOUT = 30
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

HOST = "Pinned Mote hostname or IPv4 address, optionally with :port"
COPY = dict(host=HOST, local_path="File relative to the local exchange directory",
            remote_path="Remote file path, including the filename")


def tool(name, description, **fields):
    return {
        "name": name, "description": description,
        "inputSchema": {
            "type": "object", "additionalProperties": False, "required": list(fields),
            "properties": {k: {"type": "string", "description": v, "minLength": 1}
                           for k, v in fields.items()},
        },
    }


TOOLS = [
    tool("mote_exec", "Run a remote command within the grant's policy.",
         host=HOST, command="Command string interpreted on the remote host"),
    tool("mote_cp_upload", "Upload one file. May replace the remote destination.", **COPY),
    tool("mote_cp_download", "Download one file to a new local path.", **COPY),
    tool("mote_grant_inspect", "Show the active grant's scope and remaining lifetime."),
    tool("mote_attach_snapshot", "Read one JSON snapshot of a named live session.",
         host=HOST, session="Session name (letters, digits, underscore or hyphen)"),
]
FIELDS = {t["name"]: set(t["inputSchema"]["required"]) for t in TOOLS}


def credentials():
    token = os.environ.get("MOTE_GRANT", "")
    if not token.strip():
        if os.environ.get("MOTE_MCP_ALLOW_KEY") != "1":
            raise ValueError("MOTE_GRANT is required (key access is disabled)")
    elif not token.isascii():
        # Rust's std::env::var treats non-UTF-8 as absent. Never let that select a key.
        raise ValueError("Invalid MOTE_GRANT encoding")
    return token.strip()


def local_file(value, upload):
    configured = os.environ.get("MOTE_MCP_DIR", "mote-files")
    if not configured.strip() or Path(configured).is_symlink():
        raise ValueError("Expected a private exchange directory without a symlink")
    root = Path(configured).resolve(strict=True)
    rel = Path(value)
    if (not root.is_dir() or not rel.parts or rel.anchor or ".." in rel.parts
            or ":" in value or value.startswith("-")):
        raise ValueError("Expected a relative file in the exchange directory")
    path = root
    if len(rel.parts) > 64 or len(os.fsencode(root / rel)) > 1024:
        raise ValueError("Exchange path too deep or too long")
    for part in rel.parts:
        path /= part
        if path.is_symlink():
            raise ValueError("Symlink in exchange directory")
    if not path.parent.is_dir():
        raise ValueError("Missing exchange subdirectory")
    if upload:
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Upload requires a regular source file without hard links")
    elif path.exists():
        raise ValueError("Download destination already exists")
    return str(path)


def arguments(name, args):
    if name not in FIELDS or not isinstance(args, dict) or set(args) != FIELDS[name]:
        raise ValueError("Unknown tool or incorrect arguments")
    if any(not isinstance(v, str) or not v.strip() or not v.isprintable()
           or len(v.encode("utf-8")) > 16384 for v in args.values()):
        raise ValueError("Expected nonempty printable strings up to 16 KiB")
    if name == "mote_grant_inspect":
        return ["grant", "inspect"]

    host = args["host"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}(:[0-9]{1,5})?", host):
        raise ValueError("Invalid host")
    if ":" in host and not 1 <= int(host.split(":")[1]) <= 65535:
        raise ValueError("Invalid port")
    if name == "mote_exec":
        # First argument must never dispatch an identically named local subcommand.
        return ["--tcp", host, "--", args["command"]]
    if name == "mote_attach_snapshot":
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}", args["session"]):
            raise ValueError("Invalid session")
        return ["attach", "-s", args["session"], "--read-only", "--json", "--once", host]

    upload = name == "mote_cp_upload"
    if len(host.partition(":")[0]) == 1 or ":" in args["remote_path"]:
        raise ValueError("Ambiguous host:path for mote cp")
    local = local_file(args["local_path"], upload)
    remote = host + ":" + args["remote_path"]
    return ["cp", local, remote] if upload else ["cp", remote, local]


def run_mote(argv, token):
    # Drain both streams while run() waits. Never buffer an unbounded transcript
    # in memory or spool secrets to a temporary file.
    output = bytearray()
    reader, writer = os.pipe()

    def drain():
        with os.fdopen(reader, "rb", buffering=0) as stream:
            while chunk := stream.read(8192):
                output.extend(chunk[:MAX_OUTPUT + 1 - len(output)])

    worker = threading.Thread(target=drain, daemon=True)
    worker.start()
    try:
        with os.fdopen(writer, "wb") as sink:
            env = {**os.environ, "NO_COLOR": "1", "MOTE_GRANT": token}
            if token:
                env.pop("SSH_AUTH_SOCK", None)
                env.pop("MOTE_KEY_PASSPHRASE", None)
            proc = subprocess.run(
                ["mote", *argv], stdin=subprocess.DEVNULL, stdout=sink,
                stderr=subprocess.STDOUT, timeout=TIMEOUT, check=False,
                env=env,
            )
    finally:
        worker.join(timeout=1)
    if worker.is_alive():
        raise ValueError("Mote output stream did not close")
    data = bytes(output[:MAX_OUTPUT]).decode("utf-8", "replace")
    if token:
        data = data.replace(token, "[redacted]")
    data = re.sub(r"mote-grant-v1:[A-Za-z0-9_=-]+", "[redacted]", data)
    if proc.returncode:
        data = f"mote exited with status {proc.returncode}\n" + data
    # UTF-8 replacement characters can expand a binary stream. Include the
    # diagnostic and the truncation marker in the final text budget.
    encoded = data.encode("utf-8")
    if len(output) > MAX_OUTPUT or len(encoded) > MAX_OUTPUT:
        marker = "\n[output truncated]"
        data = encoded[:MAX_OUTPUT - len(marker)].decode("utf-8", "ignore") + marker
    return proc.returncode != 0, data


def call_tool(name, args):
    try:
        token = credentials()
        failed, text = run_mote(arguments(name, args), token)
    except ValueError as error:
        failed, text = True, str(error)
    except subprocess.TimeoutExpired:
        failed, text = True, "Mote timed out. Remote work may still be running."
    except OSError:
        failed, text = True, "Cannot run mote or access the local exchange directory"
    return {"isError": failed, "content": [{"type": "text", "text": text}]}


def error(code, message, request_id=None):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def dispatch(request):
    if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
            or ("id" in request and type(request["id"]) not in (str, int))):
        return error(-32600, "Invalid request")
    if "id" not in request:
        return None  # Notifications have no response and cannot trigger tool execution.
    rid, method, params = request["id"], request["method"], request.get("params", {})
    if not isinstance(params, dict):
        return error(-32602, "Expected named parameters", rid)
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {"protocolVersion": version if version in PROTOCOLS else PROTOCOLS[0],
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "mote-mcp", "version": "0.1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or name not in FIELDS:
            return error(-32602, "Unknown tool", rid)
        result = call_tool(name, params.get("arguments", {}))
    else:
        return error(-32601, "Method not found", rid)
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def main():
    try:
        credentials()
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    stream = sys.stdin.buffer
    while line := stream.readline(MAX_REQUEST + 1):
        if len(line) > MAX_REQUEST:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_REQUEST + 1)
            response = error(-32600, "Request too large")
        else:
            try:
                response = dispatch(json.loads(line.decode("utf-8")))
            except (ValueError, RecursionError):
                response = error(-32700, "Parse error")
        if response is not None:
            print(json.dumps(response, allow_nan=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
