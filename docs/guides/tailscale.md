# Keep Mote on your tailnet

Use Tailscale for reachability and a Mote session for terminal updates when the connection gets choppy. Mote runs its own protocol on both devices. Leave OpenSSH available for recovery during the unaudited beta.

## Pair over the private address

With both devices on your tailnet, allow the intended client to reach the server on UDP 4242, TCP 4443 and briefly TCP 4449 for pairing. Limit access in the tailnet policy and the host firewall. No public port forwarding is needed.

On the server, as the unprivileged user who will own the shell, get the [Tailscale IPv4 address](https://tailscale.com/docs/reference/tailscale-cli#ip). Generate the host key once.

```sh
ip=$(tailscale ip -4) && test -n "$ip" || exit 1
mkdir -p ~/.mote && chmod 700 ~/.mote
mote keygen ~/.mote/host_ed25519
mote pair --key ~/.mote/host_ed25519 --auth ~/.mote/authorized_keys \
  --bind "$ip:4449" --host "$ip:4449"
```

Run the printed `mote join` command on the client. Confirm the device fingerprint on the server. Close the temporary pairing rule, then start the daemon in the same server shell.

```sh
mote daemon --key ~/.mote/host_ed25519 --auth ~/.mote/authorized_keys \
  --udp "$ip:4242" --tcp "$ip:4443" --sandbox
```

Use either this manual daemon or a service configured to bind those addresses. The stock systemd unit binds all IPv4 interfaces.

## Move between networks

On the client, use the **same tailnet IP** the invite pinned. A different DNS name needs its own verified pin.

```sh
mote -s work SERVER_TAILNET_IP
```

Switch Wi-Fi networks and keep typing. If a connection ends, reconnect with the same key and session name. Detached named shells live in daemon memory for up to an hour. A daemon restart clears them. If the initial UDP handshake cannot complete, try `mote --tcp -s work SERVER_TAILNET_IP` to check the TCP route.

## Delegate one task

Add `--ca /path/to/ca.pub` to the daemon command and keep the signing key outside the agent's account. On the signing machine, issue a short grant and pass it to an isolated client with a verified TCP pin.

```sh
grant=$(mote grant --ca ~/.mote/ca.key --ttl 300 --caps exec --cmd-prefix 'uname -s') || exit 1
MOTE_GRANT="$grant" mote SERVER_TAILNET_IP -- 'uname -s'
unset grant
```

The grant embeds an ephemeral private seed and can work on any daemon trusting that CA. Limit the agent's network access too. See [agent setup](../../integrations/agent-skill/SKILL.md).
