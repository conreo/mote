#!/usr/bin/env python3
"""Independent zero-dependency Python Known-Answer Test (KAT) & wire verifier for Mote.

Validates Mote's on-disk and wire formats independently of the Rust parser:
  1. `mote keygen` + `mote id` OpenSSH Ed25519 key & SHA-256 fingerprint math
  2. `mote cert issue` binary MoteCert wire layout (164-byte exact field check)
  3. `mote grant` MOTE_GRANT bearer format & embedded MoteCert layout
  4. `mote daemon --audit-log` JSONL strict schema + SHA-256 hash-chain continuity
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


def find_mote() -> str:
    root = Path(__file__).resolve().parent.parent
    rel = root / "rust" / "target" / "release" / "mote"
    if rel.is_file():
        return str(rel)
    dbg = root / "rust" / "target" / "debug" / "mote"
    if dbg.is_file():
        return str(dbg)
    found = shutil.which("mote")
    if found:
        return found
    raise SystemExit("mote binary not found; build with cargo build --release in rust/")


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def parse_openssh_ed25519_pub(line: str) -> tuple[bytes, str]:
    parts = line.strip().split()
    assert parts[0] == "ssh-ed25519", f"unexpected key type: {parts[0]}"
    blob = base64.b64decode(parts[1])
    ktype_len = struct.unpack(">I", blob[0:4])[0]
    assert blob[4 : 4 + ktype_len] == b"ssh-ed25519"
    pk_off = 4 + ktype_len
    pk_len = struct.unpack(">I", blob[pk_off : pk_off + 4])[0]
    assert pk_len == 32
    pk = blob[pk_off + 4 : pk_off + 4 + 32]
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return pk, fp


def verify_mote_cert_wire(raw: bytes, expected_subj: bytes, expected_ca: bytes, expected_prefix: str):
    assert len(raw) >= 1 + 32 + 32 + 8 + 8 + 8 + 4 + 2 + 64
    ver = raw[0]
    assert ver == 1, f"unexpected MoteCert version {ver}"
    subj = raw[1:33]
    iss = raw[33:65]
    serial, valid_after, valid_before, caps, plen = struct.unpack("<QQQIH", raw[65:95])
    assert subj == expected_subj, "MoteCert subject pubkey mismatch"
    assert iss == expected_ca, "MoteCert issuer pubkey mismatch"
    prefix = raw[95 : 95 + plen].decode("utf-8")
    assert prefix == expected_prefix, f"MoteCert prefix {prefix!r} != {expected_prefix!r}"
    assert len(raw) == 95 + plen + 64, "MoteCert trailing bytes detected"
    assert valid_before > valid_after, "MoteCert validity window invalid"
    return serial, valid_after, valid_before, caps


def verify_audit_chain_independent(jsonl_path: Path):
    prev_hash = b"\x00" * 32
    lines = [ln for ln in jsonl_path.read_text().splitlines() if ln.strip()]
    assert len(lines) >= 2, f"expected >=2 audit entries, got {len(lines)}"
    expected_keys = {"seq", "ts_us", "cid", "actor", "event", "detail", "prev_hash", "entry_hash", "sig"}
    for idx, ln in enumerate(lines):
        obj = json.loads(ln)
        assert set(obj.keys()) == expected_keys, f"audit schema drift: {set(obj.keys())}"
        assert obj["seq"] == idx + 1, f"seq gap at {idx}: {obj['seq']}"
        assert bytes.fromhex(obj["prev_hash"]) == prev_hash, f"broken prev_hash at seq {obj['seq']}"
        # Independent SHA-256 hash chain recomputation matching mote2_crypto::compute_audit_hash:
        # SHA256("MOTE2-AUDIT" || prev(32) || seq(8 LE) || ts_us(8 LE) || cid(8 LE)
        #        || len(actor)(2 LE) || actor || len(event)(2 LE) || event || len(detail)(2 LE) || detail)
        a_b = obj["actor"].encode("utf-8")
        e_b = obj["event"].encode("utf-8")
        d_b = obj["detail"].encode("utf-8")
        h = hashlib.sha256()
        h.update(b"MOTE2-AUDIT")
        h.update(prev_hash)
        h.update(struct.pack("<QQQ", obj["seq"], obj["ts_us"], obj["cid"]))
        h.update(struct.pack("<H", len(a_b)) + a_b)
        h.update(struct.pack("<H", len(e_b)) + e_b)
        h.update(struct.pack("<H", len(d_b)) + d_b)
        calc_hash = h.digest()
        recorded_hash = bytes.fromhex(obj["entry_hash"])
        assert calc_hash == recorded_hash, f"independent SHA-256 audit hash mismatch at seq {obj['seq']}"
        assert len(bytes.fromhex(obj["sig"])) == 64
        prev_hash = recorded_hash
    return len(lines)


def main():
    mote = find_mote()
    with tempfile.TemporaryDirectory(prefix="mote_py_kat_") as td:
        work = Path(td)
        env = {**os.environ, "HOME": str(work)}
        for k in ("MOTE_GRANT", "MOTE_AUTH_KEYS", "MOTE_KNOWN_HOSTS", "SSH_AUTH_SOCK"):
            env.pop(k, None)

        # 1. Keygen + independent OpenSSH blob & SHA256 fingerprint verification
        for name in ("host.key", "ca.key", "cli.key"):
            subprocess.run([mote, "keygen", str(work / name)], env=env, check=True, stdout=subprocess.DEVNULL)

        def read_id(path: Path) -> tuple[bytes, str]:
            out = subprocess.check_output([mote, "id", "-i", str(path)], env=env, text=True)
            pub_line = fp_line = None
            for ln in out.splitlines():
                if "Public key:" in ln:
                    pub_line = ln.split("Public key:", 1)[1].strip()
                if "Fingerprint:" in ln:
                    fp_line = ln.split("Fingerprint:", 1)[1].strip()
            assert pub_line and fp_line, f"unexpected mote id output: {out}"
            pk, calc_fp = parse_openssh_ed25519_pub(pub_line)
            assert calc_fp == fp_line, f"fingerprint mismatch: {calc_fp} != {fp_line}"
            return pk, pub_line

        host_pk, _ = read_id(work / "host.key")
        ca_pk, ca_pub_line = read_id(work / "ca.key")
        cli_pk, cli_pub_line = read_id(work / "cli.key")
        print("[KAT 1/4] OpenSSH Ed25519 pubkey & SHA-256 fingerprint math: OK")

        # 2. Independent binary MoteCert layout verification
        cert_path = work / "test.cert"
        subprocess.run(
            [
                mote, "cert", "issue",
                "--ca", str(work / "ca.key"),
                "--subject", cli_pk.hex(),
                "--ttl", "300",
                "--caps", "exec",
                "--cmd-prefix", "uname",
                "--out", str(cert_path),
            ],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        cert_raw = cert_path.read_bytes()
        verify_mote_cert_wire(cert_raw, cli_pk, ca_pk, "uname")
        print(f"[KAT 2/4] MoteCert binary wire layout ({len(cert_raw)} B): OK")

        # 3. Independent MOTE_GRANT bearer structure verification
        grant_token = subprocess.check_output(
            [
                mote, "grant",
                "--ca", str(work / "ca.key"),
                "--ttl", "300",
                "--caps", "exec",
                "--cmd-prefix", "uname",
            ],
            env=env,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        assert grant_token.startswith("mote-grant-v1:"), f"unexpected grant prefix: {grant_token[:24]}"
        raw_grant = b64url_decode(grant_token.split(":", 1)[1])
        assert raw_grant[:4] == b"MG1\x00", "grant magic mismatch"
        clen = struct.unpack("<H", raw_grant[36:38])[0]
        assert len(raw_grant) == 38 + clen, "grant length mismatch"
        embedded_cert = raw_grant[38:]
        assert embedded_cert[0] == 1 and embedded_cert[33:65] == ca_pk
        print(f"[KAT 3/4] MOTE_GRANT bearer wire layout ({len(raw_grant)} B): OK")

        # 4. Live daemon audit.jsonl independent SHA-256 hash-chain verification
        (work / "ca.pub").write_text(ca_pub_line + "\n")
        (work / "auth").write_text(cli_pub_line + "\n")
        audit_path = work / "audit.jsonl"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        tcp_port = s.getsockname()[1]
        s.close()

        daemon = subprocess.Popen(
            [
                mote, "daemon",
                "--host-key", str(work / "host.key"),
                "--auth", str(work / "auth"),
                "--trusted-ca", str(work / "ca.pub"),
                "--no-udp",
                "--listen-tcp", f"127.0.0.1:{tcp_port}",
                "--audit-log", str(audit_path),
                "--privsep",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            dl = time.monotonic() + 8.0
            while time.monotonic() < dl:
                try:
                    with socket.create_connection(("127.0.0.1", tcp_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.03)

            res_ok = subprocess.run(
                [mote, "--server-pub", host_pk.hex(), f"127.0.0.1:{tcp_port}", "--", "uname -s"],
                env={**env, "MOTE_GRANT": grant_token},
                capture_output=True,
                text=True,
                check=True,
            )
            assert res_ok.stdout.strip(), "expected uname output"

            res_deny = subprocess.run(
                [mote, "--server-pub", host_pk.hex(), f"127.0.0.1:{tcp_port}", "--", "id"],
                env={**env, "MOTE_GRANT": grant_token},
                capture_output=True,
                text=True,
            )
            assert res_deny.returncode != 0, "disallowed command must fail"
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=3)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()

        n = verify_audit_chain_independent(audit_path)
        subprocess.run(
            [mote, "audit", "verify", str(audit_path), "--server-pub", host_pk.hex()],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        print(f"[KAT 4/4] Independent SHA-256 audit hash-chain ({n} entries) + Ed25519 verify: OK")


if __name__ == "__main__":
    main()
