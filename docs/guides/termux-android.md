# Pair an Android phone with a server

Start on a trusted network. You need a current [Termux installation](https://github.com/termux/termux-app#installation), an ARM64 Android device, and a server with the [Debian or RPM package](../humans/getting-started.md#1-install-or-build). Mote uses its own protocol, so both devices need Mote. Keep OpenSSH available during the unaudited beta.

### 1. Install in Termux

```sh
pkg install curl coreutils
uname -m
curl -fsSL https://raw.githubusercontent.com/conreo/mote/v0.6.3-beta.1/packaging/install.sh -o install-mote.sh
bash install-mote.sh --version v0.6.3-beta.1
mote --version
```

On `aarch64` the installer selects the native Android binary and verifies its checksum against the release manifest. Keep keys in Termux's private home directory.

### 2. Pair once

On the server, supply an IP the phone can reach. Permit TCP 4449 temporarily from the phone. For a private route, see [Tailscale](tailscale.md).

```sh
sudo mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys \
  --bind 0.0.0.0:4449 --host SERVER_IP:4449
```

Scan the QR as **text**. It contains a shell command. Check the address against your server and read the entire command before pasting it into Termux. You can also copy the printed command directly. Append `--name phone` and run it within 60 seconds. Confirm the new device on the server. Never share the invitation or a screenshot while it is active.

### 3. Connect

Start the packaged service with `sudo systemctl enable --now moted`, or run `sudo systemctl reload moted` if it was already running. Close the pairing port. Leave UDP 4242 and TCP 4443 reachable from the phone.

```sh
mote id
mote SERVER_IP -- 'uname -s'
mote -s phone SERVER_IP
```

Use the exact address from the invitation. If Android suspends Termux and the connection drops, reopen it and repeat the last command with the same key. A detached named session can survive for up to one hour, until daemon restart. If the phone is lost, [remove its public key](../humans/getting-started.md#manage-authorized-keys) on the server and reload. Review any still-active sessions separately.
