# Mote over MCP stdio

Give an AI client five tools backed by a local `mote` executable. Python 3.9+ and the standard library are enough. The server reads [newline-delimited JSON-RPC over stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). It opens no listening port.

**Early beta, no independent security audit.** Keep OpenSSH available for recovery. Mote has its own wire protocol. It can reuse OpenSSH Ed25519 keys, `known_hosts`, `config` and `ssh-agent`. An isolated MCP account only needs the binary, verified host pins and its short-lived grant.

## Connect a client

1. Install `mote` `v0.6.3-beta.1+` (or build from source with `(cd rust && cargo build --release --locked)`) and ensure `mote` is on the server process's `PATH`. All five tools (including `mote_attach_snapshot` via `attach --once`) work out of the box with `v0.6.3-beta.1+`.
2. Have the operator [configure a trusted CA](../../docs/humans/getting-started.md#delegation) and provide a verified `known_hosts` entry for the TCP destination, normally `[HOST]:4443`. Use `MOTE_KNOWN_HOSTS` for a dedicated pin file.
3. Set the client's stdio command to `python3` with the absolute script path as its only argument. For clients using `mcpServers`, configure the following and inject `MOTE_GRANT` via the launcher's secret mechanism. Keep the value out of configuration and transcripts.

```json
{
  "mcpServers": {
    "mote": {
      "command": "python3",
      "args": ["/absolute/path/to/integrations/mote-mcp/mote_mcp.py"]
    }
  }
}
```

For a local smoke test, run from the repo root in an operator shell. These requests inspect the grant without connecting to the network.

```sh
grant=$(mote grant --ca ~/.mote/ca.key --ttl 300 --caps exec --cmd-prefix 'uname -s') || exit 1
MOTE_GRANT="$grant" python3 integrations/mote-mcp/mote_mcp.py <<'RPC'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mote_grant_inspect","arguments":{}}}
RPC
unset grant
```

## Tool reference

| Tool | Arguments | Effect |
| --- | --- | --- |
| `mote_grant_inspect` | none | Decode the active grant locally. The target daemon decides whether to trust the issuer. |
| `mote_exec` | `host`, `command` | Run one command remotely, for example `uname -s`. |
| `mote_cp_upload` | `host`, `local_path`, `remote_path` | Send one file. May overwrite the remote destination. |
| `mote_cp_download` | Same as upload | Fetch one file to a new local name. |
| `mote_attach_snapshot` | `host`, `session` | Return one JSON screen record from a named session with `ro`. |

Use DNS names or IPv4 addresses with an optional `:port`. Local files must be relative to `MOTE_MCP_DIR` (default `./mote-files`). Create a private exchange directory first and keep it free of secrets, links and concurrent untrusted writers. The wrapper rejects parent traversal and symlinks. File checks assume a trusted local filesystem. Remote paths are subject to the daemon account's permissions. `cp` grants permit both directions without a path allowlist.

## Boundaries

- Missing or blank `MOTE_GRANT` stops startup. Only an operator setting `MOTE_MCP_ALLOW_KEY=1` explicitly enables normal key discovery when no grant is present. That can give the agent full account access. An invalid or expired token is an error. Restart the server with a fresh grant.
- A grant is a bearer secret with an embedded ephemeral seed. Isolate the MCP process from the agent's other tools. Restrict its network access to the intended trusted hosts. A grant can work on **any** daemon trusting the issuer. An exec prefix allows extra arguments. Avoid broad commands and interpreters.
- The server passes an argument vector to `mote` with stdin closed. The remote daemon can interpret unrestricted commands through its shell. Treat remote output as sensitive, untrusted text.
- One request at a time, 128 KiB input per line, 30 seconds per process and 64 KiB of combined stdout/stderr retained per call. Truncation is marked. Use file copy for binary or large data. A timeout stops the local process and may leave remote work running.

Run `python3 -m unittest discover -s integrations/mote-mcp -v` from the repo root. The Unix loopback test needs the release build and uses temporary keys, files and a live PTY.
