import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import mote_mcp as mcp


SCRIPT = Path(mcp.__file__).resolve()
BIN = SCRIPT.parents[2] / "rust/target/release/mote"
TOKEN = "mote-grant-v1:dummy"


def request(method, **params):
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


class Tools(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        env = patch.dict(os.environ, MOTE_GRANT=TOKEN, MOTE_MCP_DIR=directory.name,
                         MOTE_MCP_ALLOW_KEY="0")
        env.start()
        self.addCleanup(env.stop)

    def test_jsonrpc_stdio_and_recovery(self):
        lines = ["{", " " * (mcp.MAX_REQUEST + 1), json.dumps(request("initialize")),
                 '{"jsonrpc":"2.0","method":"notifications/initialized"}',
                 json.dumps(request("tools/list")), json.dumps(request("unknown")),
                 json.dumps(request("ping"))]
        result = subprocess.run([sys.executable, SCRIPT], input="\n".join(lines) + "\n",
                                text=True, capture_output=True, check=True, timeout=5)
        parse, large, init, tools, unknown, ping = map(json.loads, result.stdout.splitlines())
        self.assertEqual(parse["error"]["code"], -32700)
        self.assertEqual(large["error"]["code"], -32600)
        self.assertIn("tools", init["result"]["capabilities"])
        self.assertEqual({t["name"] for t in tools["result"]["tools"]}, {
            "mote_exec", "mote_cp_upload", "mote_cp_download",
            "mote_grant_inspect", "mote_attach_snapshot"})
        self.assertEqual(unknown["error"]["code"], -32601)
        self.assertEqual(ping["result"], {})
        self.assertNotIn(TOKEN, result.stdout + result.stderr)

    def test_missing_grant_denies_startup_and_calls_unless_opted_in(self):
        del os.environ["MOTE_GRANT"]
        result = subprocess.run([sys.executable, SCRIPT], input=b"", capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        with patch.object(mcp, "run_mote", return_value=(False, "ok")) as run:
            for grant in ("", "  ", "é"):
                os.environ["MOTE_GRANT"] = grant
                self.assertTrue(mcp.call_tool("mote_exec", dict(host="box", command="id"))["isError"])
            run.assert_not_called()
            del os.environ["MOTE_GRANT"]
            os.environ["MOTE_MCP_ALLOW_KEY"] = "1"
            self.assertFalse(mcp.call_tool("mote_exec", dict(host="box", command="id"))["isError"])
            run.assert_called_once()

    def test_argv_boundaries_and_no_notification_side_effect(self):
        cmd = "printf '$HOME' && exit 4"
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 4)) as run:
            call = request("tools/call", name="mote_exec", arguments=dict(host="grant", command=cmd))
            self.assertTrue(mcp.dispatch(call)["result"]["isError"])
            argv = run.call_args.args[0]
            self.assertEqual(argv, ["mote", "--tcp", "grant", "--", cmd])
            self.assertNotIn(TOKEN, argv)
            self.assertNotIn("SSH_AUTH_SOCK", run.call_args.kwargs["env"])
            self.assertNotIn("MOTE_KEY_PASSPHRASE", run.call_args.kwargs["env"])
            self.assertFalse(run.call_args.kwargs.get("shell"))
            self.assertGreater(run.call_args.kwargs["timeout"], 0)
            del call["id"]
            self.assertIsNone(mcp.dispatch(call))
            run.assert_called_once()

    def test_reject_cli_options_unknown_fields_and_bad_types(self):
        with patch.object(subprocess, "run") as run:
            for args in [dict(host=h, command="id") for h in ("-i", "--tofu", "x:0", "a b", 1)] + [
                    dict(host="box", command="hi\nthere"), dict(host="box", command=["id"]),
                    dict(host="box", command="id", key="agent"), None]:
                self.assertTrue(mcp.call_tool("mote_exec", args)["isError"])
            for name in ("--key", "x" * 33, "../"):
                args = dict(host="box", session=name)
                self.assertTrue(mcp.call_tool("mote_attach_snapshot", args)["isError"])
            run.assert_not_called()

    def test_copy_stays_in_exchange_directory(self):
        source = self.root / "file.txt"
        source.write_text("payload")
        args = dict(host="box", remote_path="/remote/file", local_path="file.txt")
        self.assertEqual(mcp.arguments("mote_cp_upload", args),
                         ["cp", str(source.resolve()), "box:/remote/file"])
        self.assertTrue(mcp.call_tool("mote_cp_download", args)["isError"])
        paths = ["../private", "/etc/passwd", "-i", "host:secret", "a/" * 65 + "file"]
        if os.name == "posix":
            (self.root / "alias").symlink_to(source)
            paths.append("alias")
        with patch.object(subprocess, "run") as run:
            for path in paths:
                for tool in ("mote_cp_upload", "mote_cp_download"):
                    self.assertTrue(mcp.call_tool(tool, dict(args, local_path=path))["isError"])
            run.assert_not_called()

    def test_exchange_root_cannot_redirect_to_private_files(self):
        (self.root / "client.key").write_text("private")
        if os.name == "posix":
            link = self.root / "mote-files"
            link.symlink_to(self.root, target_is_directory=True)
            with patch.dict(os.environ, MOTE_MCP_DIR=str(link)), self.assertRaises(ValueError):
                mcp.local_file("client.key", True)
        with patch.dict(os.environ, MOTE_MCP_DIR=""), self.assertRaises(ValueError):
            mcp.local_file("report.txt", False)

    def test_large_output_redacted_and_bounded_and_timeout(self):
        real_run = subprocess.run

        def execute(code):
            def child(argv, **kwargs):
                return real_run([sys.executable, "-c", code], **kwargs)
            with patch.object(subprocess, "run", child):
                return mcp.call_tool("mote_grant_inspect", {})

        result = execute("import os; print(os.environ['MOTE_GRANT']); print('x'*1000000)")
        text = result["content"][0]["text"]
        self.assertFalse(result["isError"])
        self.assertNotIn(TOKEN, text)
        self.assertIn("truncated", text)
        self.assertLessEqual(len(text.encode()), mcp.MAX_OUTPUT)
        invalid_utf8 = execute("import sys; sys.stdout.buffer.write(bytes([255])*65536)")
        self.assertLessEqual(len(invalid_utf8["content"][0]["text"].encode()), mcp.MAX_OUTPUT)
        with patch.object(mcp, "TIMEOUT", 0.1):
            result = execute("import time; time.sleep(30)")
            self.assertTrue(result["isError"])
            self.assertIn("timed out", result["content"][0]["text"])


@unittest.skipUnless(os.name == "posix" and BIN.is_file(), "build the Unix release CLI for loopback")
class Loopback(unittest.TestCase):
    def test_real_grant_exec_policy_copy_and_snapshot(self):
        import pty
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        tmp = work.name
        root = Path(tmp)
        env = dict(PATH=str(BIN.parent) + os.pathsep + os.environ["PATH"], HOME=tmp,
                   MOTE_KNOWN_HOSTS=str(root / "pins"), MOTE_MCP_DIR=str(root / "exchange"),
                   NO_COLOR="1", SHELL="/bin/sh", TERM="xterm")
        (root / "exchange").mkdir()

        def cli(*args):
            return subprocess.check_output([BIN, *args], env=env, cwd=tmp, text=True,
                                           stderr=subprocess.PIPE, timeout=5).strip()

        def launch(*args, **kwargs):
            proc = subprocess.Popen([BIN, *args], cwd=tmp, env=env, stderr=subprocess.DEVNULL,
                                    **kwargs)
            self.addCleanup(proc.wait, timeout=3)
            self.addCleanup(proc.kill)
            return proc

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        host = f"127.0.0.1:{port}"
        cli("keygen", "server")
        public = cli("id", "-i", "server").split("Public key:")[-1].strip()
        (root / "pins").write_text(f"[127.0.0.1]:{port} {public}\n")
        (root / "ca.pub").write_text(cli("keygen", "ca").split("=")[1] + "\n")
        grant = cli("grant", "--ca", "ca", "--ttl", "60", "--caps", "exec,cp,ro",
                    "--cmd-prefix", "printf")
        cli("keygen")
        client = cli("id").split("Public key:")[-1].strip()
        cli("auth", "add", client)
        daemon = launch("daemon", "--key", "server", "--ca", "ca.pub", "--no-udp",
                        "--tcp", host, "--auth", ".mote/authorized_keys", stdout=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                self.assertIsNone(daemon.poll())
                if time.monotonic() > deadline:
                    self.fail("daemon did not start")
                time.sleep(0.02)

        def call(name, **args):
            result = mcp.dispatch(request("tools/call", name=name, arguments=args))["result"]
            self.assertFalse(result["isError"], result)
            self.assertNotIn(grant, str(result))
            return result["content"][0]["text"]

        with patch.dict(os.environ, {**env, "MOTE_GRANT": grant}, clear=True):
            self.assertIn("printf", call("mote_grant_inspect"))
            self.assertEqual(call("mote_exec", host=host, command="printf working"), "working")
            self.assertTrue(mcp.call_tool("mote_exec", dict(host=host, command="id"))["isError"])
            (root / "exchange/src").write_bytes(b"x\x00y")
            remote = str(root / "remote")
            call("mote_cp_upload", host=host, remote_path=remote, local_path="src")
            call("mote_cp_download", host=host, remote_path=remote, local_path="copy")
            self.assertEqual((root / "exchange/copy").read_bytes(), b"x\x00y")
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            self.addCleanup(os.close, slave)
            shell = launch("--tcp", "-s", "work", host, stdin=slave, stdout=slave)
            deadline = time.monotonic() + 5
            while True:
                snap = mcp.call_tool("mote_attach_snapshot", dict(host=host, session="work"))
                if not snap["isError"]:
                    break
                self.assertIsNone(shell.poll())
                if time.monotonic() > deadline:
                    self.fail(str(snap))
                time.sleep(0.05)
            self.assertEqual(json.loads(snap["content"][0]["text"])["session"], "work")
            # Exercise the CLI flow from the agent skill with each observer grant.
            for cap in ("agent", "ro"):
                observer = cli("grant", "--ca", "ca", "--ttl", "60", "--caps", cap)
                record = subprocess.check_output(
                    [BIN, "attach", "-s", "work", "--agent", "--json", "--once", host],
                    cwd=tmp, env={**env, "MOTE_GRANT": observer},
                    stderr=subprocess.PIPE, timeout=7, text=True,
                )
                self.assertEqual(json.loads(record)["session"], "work")
