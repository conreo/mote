//! Modern, zero-dependency TTY-aware CLI styling, visual key identicons,
//! OS-CSPRNG keygen feedback animation, and actionable error/help rendering.
//!
//! Design principles:
//! - Automatically disables ANSI styling & animation when `!is_terminal()`,
//!   `NO_COLOR` is set, or `TERM=dumb`, keeping scripts/pipes/tests 100% clean.
//! - Zero third-party crates to keep the static release binary lean.

use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::crypto::random_bytes;
use crate::openssh_compat::{format_openssh_ed25519_pub, format_openssh_fingerprint_sha256};

/// ANSI style helper gated on TTY + `NO_COLOR` + `TERM != "dumb"`.
#[derive(Clone, Copy)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    pub fn stderr() -> Self {
        Self {
            color: colors_enabled(io::stderr().is_terminal()),
        }
    }

    pub fn stdout() -> Self {
        Self {
            color: colors_enabled(io::stdout().is_terminal()),
        }
    }

    pub fn plain() -> Self {
        Self { color: false }
    }

    #[inline]
    pub fn bold(&self) -> &'static str {
        if self.color { "\x1b[1m" } else { "" }
    }

    #[inline]
    pub fn dim(&self) -> &'static str {
        if self.color { "\x1b[2m" } else { "" }
    }

    #[inline]
    pub fn accent(&self) -> &'static str {
        if self.color { "\x1b[1;36m" } else { "" }
    }

    #[inline]
    pub fn cyan(&self) -> &'static str {
        if self.color { "\x1b[36m" } else { "" }
    }

    #[inline]
    pub fn green(&self) -> &'static str {
        if self.color { "\x1b[1;32m" } else { "" }
    }

    #[inline]
    pub fn yellow(&self) -> &'static str {
        if self.color { "\x1b[1;33m" } else { "" }
    }

    #[inline]
    pub fn red(&self) -> &'static str {
        if self.color { "\x1b[1;31m" } else { "" }
    }

    #[inline]
    pub fn reset(&self) -> &'static str {
        if self.color { "\x1b[0m" } else { "" }
    }
}

pub fn colors_enabled(is_tty: bool) -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("CLICOLOR_FORCE")
        .ok()
        .is_some_and(|v| v != "0" && !v.is_empty())
    {
        return true;
    }
    if !is_tty {
        return false;
    }
    !matches!(std::env::var("TERM").as_deref(), Ok("dumb"))
}

/// Format a byte count into compact human units (`512 B`, `12.4 KiB`, `3.2 MiB`, `1.5 GiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        let tenths = (bytes * 10) / 1024;
        format!("{}.{} KiB", tenths / 10, tenths % 10)
    } else if bytes < 1024 * 1024 * 1024 {
        let tenths = (bytes * 10) / (1024 * 1024);
        format!("{}.{} MiB", tenths / 10, tenths % 10)
    } else {
        let tenths = ((bytes as u128 * 10) / (1024 * 1024 * 1024)) as u64;
        format!("{}.{} GiB", tenths / 10, tenths % 10)
    }
}

/// Deterministic compact 5x9 symmetric Unicode visual identicon derived from `SHA256(pub_key)`.
/// Allows humans to recognize a host or device key at a glance alongside `SHA256:...`.
pub fn render_key_identicon(pub_key: &[u8; 32], theme: Theme) -> String {
    let hash: [u8; 32] = Sha256::digest(pub_key).into();
    let palette = [
        "\x1b[36m", // cyan
        "\x1b[32m", // green
        "\x1b[33m", // yellow
        "\x1b[35m", // magenta
        "\x1b[34m", // blue
    ];
    let fg = if theme.color {
        palette[(hash[0] as usize) % palette.len()]
    } else {
        ""
    };
    let dim = theme.dim();
    let rst = theme.reset();

    let mut out = String::with_capacity(256);
    out.push_str(&format!("  {dim}┌─────────┐{rst}\n"));
    for row in 0..5usize {
        out.push_str(&format!("  {dim}│{rst}"));
        for col in 0..9usize {
            let mirror_col = if col <= 4 { col } else { 8 - col };
            let bit_idx = row * 5 + mirror_col;
            let on = ((hash[1 + (bit_idx / 8)] >> (bit_idx % 8)) & 1) != 0;
            let glyph = if row == 2 && col == 4 {
                '◆'
            } else if on {
                '█'
            } else {
                '·'
            };
            if on || (row == 2 && col == 4) {
                out.push_str(fg);
                out.push(glyph);
                out.push_str(rst);
            } else {
                out.push_str(dim);
                out.push(glyph);
                out.push_str(rst);
            }
        }
        out.push_str(&format!("{dim}│{rst}\n"));
    }
    out.push_str(&format!("  {dim}└─────────┘{rst}"));
    out
}

/// Crisp TTY feedback animation while sampling 256-bit OS CSPRNG (`getrandom(2)` /
/// `SecRandomCopyBytes` / `BCryptGenRandom`). Skipped completely when stderr is not a TTY
/// or `NO_COLOR` is set, so automated scripts and tests remain instantaneous.
#[cold]
#[inline(never)]
pub fn animate_os_csprng_keygen() {
    let is_tty = io::stderr().is_terminal();
    if !is_tty || std::env::var_os("NO_COLOR").is_some() {
        return;
    }
    let t = Theme::stderr();
    let spinners = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];
    let mut err = io::stderr().lock();
    for (step, sp) in spinners.iter().enumerate() {
        let preview = random_bytes::<8>().unwrap_or([0u8; 8]);
        let mut hex = [0u8; 16];
        const LUT: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in preview.iter().enumerate() {
            hex[i * 2] = LUT[(b >> 4) as usize];
            hex[i * 2 + 1] = LUT[(b & 0x0f) as usize];
        }
        let hex_s = core::str::from_utf8(&hex).unwrap_or("0000000000000000");
        let bar_filled = step + 1;
        let mut bar = String::with_capacity(24);
        for k in 0..8 {
            bar.push(if k < bar_filled { '━' } else { '─' });
        }
        let _ = write!(
            err,
            "\r{cyan}{sp}{rst} {bold}OS CSPRNG{rst} {dim}[{bar}] 256-bit {hex_s}…{rst}",
            cyan = t.cyan(),
            bold = t.bold(),
            dim = t.dim(),
            rst = t.reset(),
        );
        let _ = err.flush();
        std::thread::sleep(Duration::from_millis(28));
    }
    let _ = write!(err, "\r\x1b[2K");
    let _ = err.flush();
}

/// Render a clean generated-key summary card to stderr (for interactive TTY use).
#[cold]
#[inline(never)]
pub fn print_keygen_card(path: &str, pub_key: &[u8; 32], comment: &str) {
    let t = Theme::stderr();
    let fp = format_openssh_fingerprint_sha256(pub_key);
    let pub_line = format_openssh_ed25519_pub(pub_key, comment);
    eprintln!(
        "{g}✓{r} {b}Generated Ed25519 identity{r} {d}(OS CSPRNG, 256-bit, mode 0600){r}",
        g = t.green(),
        b = t.bold(),
        d = t.dim(),
        r = t.reset()
    );
    eprintln!("{}", render_key_identicon(pub_key, t));
    eprintln!("  {d}Path:{r}        {path}", d = t.dim(), r = t.reset());
    eprintln!(
        "  {d}Fingerprint:{r} {c}{fp}{r}",
        d = t.dim(),
        c = t.cyan(),
        r = t.reset()
    );
    eprintln!("  {d}Public key:{r}  {pub_line}", d = t.dim(), r = t.reset());
}

/// Render a human-friendly error with contextual, actionable hints.
#[cold]
#[inline(never)]
pub fn print_error_with_hints(msg: &str) {
    let t = Theme::stderr();
    eprintln!(
        "{red}✗ error:{rst} {msg}",
        red = t.red(),
        rst = t.reset()
    );

    let hint: Option<&str> = if msg.contains("unexpected EOF during MOTE/2 handshake")
        || msg.contains("authentication failed")
    {
        Some(
            "the server rejected your key or closed the connection.\n  \
             → run `mote id` to check which key Mote is using\n  \
             → pair this device with `mote pair` (server) + `mote join` (here), or pass `-i <key>`",
        )
    } else if msg.contains("no Ed25519 host key in known_hosts") {
        Some(
            "first time connecting to this host.\n  \
             → verify & pin on first connect: `mote --tofu <host>`\n  \
             → or pair via QR code: `mote pair` on the server",
        )
    } else if msg.contains("revoked") {
        Some(
            "this host key is explicitly marked @revoked in ~/.ssh/known_hosts.\n  \
             → verify with the server administrator before trusting a new key",
        )
    } else if msg.contains("host key mismatch") {
        Some(
            "the remote host presented a DIFFERENT key than ~/.ssh/known_hosts (possible MITM or host reinstall).\n  \
             → verify the server fingerprint out-of-band before updating ~/.ssh/known_hosts",
        )
    } else if msg.contains("no client Ed25519 key found") {
        Some(
            "generate a default identity with `mote keygen`, pair with `mote join <uri>`, or set `MOTE_GRANT`",
        )
    } else if msg.contains("daemon requires at least one authorized key") {
        Some(
            "add a client public key to authorized_keys or run `sudo mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys` first",
        )
    } else if msg.contains("PrivateTmp") || msg.contains("remote path or parent directory not found") {
        Some(
            "if targeting a systemd-managed moted, remember PrivateTmp=yes isolates /tmp from host /tmp; try a path under /var/lib/mote or `mote cp -r`",
        )
    } else {
        None
    };

    if let Some(h) = hint {
        eprintln!("  {d}hint:{r} {h}", d = t.dim(), r = t.reset());
    }
}

/// Top-level modern help screen (writes to stdout for clean piping).
#[cold]
#[inline(never)]
pub fn print_main_help() {
    let t = Theme::stdout();
    let a = t.accent();
    let b = t.bold();
    let c = t.cyan();
    let d = t.dim();
    let r = t.reset();
    let ver = env!("CARGO_PKG_VERSION");

    println!(
        "\
{a}mote{r} {d}v{ver}{r} — Low-bandwidth post-quantum roaming remote shell {d}(ML-KEM-768 + X25519 + Ed25519){r}

{b}USAGE{r}
  {c}mote{r} [options] <host[:port]> [-- <cmd>]
  {c}mote{r} <command> [options]

{b}CONNECT{r}
  {c}mote <host>{r}                   Interactive roaming shell {d}(UDP 4242, TCP 4443 fallback){r}
  {c}mote -s <name> <host>{r}         Attach/resume a named detached session {d}(1h in-memory){r}
  {c}mote <host> -- <cmd>{r}          Non-interactive bounded binary exec {d}(TCP 4443, <=16 MiB){r}
  {c}mote --raw <host>{r}             Raw passthrough PTY over TCP {d}(for 256-color/modern TUI){r}
  {c}mote --tofu <host>{r}            Verify fingerprint & pin UDP + TCP host keys to known_hosts

{b}PAIR & IDENTITY{r}
  {c}auth{r} list|add|revoke          Manage the daemon’s authorized public keys
  {c}pair{r}                          Show a single-use PQ QR code to authorize a device
  {c}join{r} <uri>                    Pair this device from a `mote://pair?...` URI
  {c}id{r} [host] {d}(alias: whoami){r}     Show the active identity & fingerprint
  {c}keygen{r} [path]                 Generate a 256-bit OS-CSPRNG Ed25519 key {d}(default ~/.mote/id_ed25519){r}
  {c}grant{r}                         Mint or inspect an ephemeral bearer grant (`MOTE_GRANT`)

{b}FILES & TUNNELS{r}
  {c}cp{r} [-r|--resume] <src> <dst>  Encrypted, SHA-256 verified streaming file / dir copy {d}(unlimited){r}
  {c}forward{r} -L|-R|-D <spec> ... <h>  Local, remote, Unix socket, or SOCKS5 forwarding {d}(repeatable){r}
  {c}mote -N -L|-R|-D <spec> ... <h>{r}  Inline multi-forward tunnel mode {d}(no remote shell){r}

{b}COLLABORATION & BLOBS{r}
  {c}attach{r} -s <name> <host>       Live read-only observation {d}(--read-only, --json){r}
  {c}handoff{r} -s <name> --to <who> <host>  {d}[experimental]{r} Switch session control owner
  {c}blob fetch{r} <sha256> <host>    {d}[experimental]{r} Fetch a stored exec output blob

{b}SERVER & AUDIT{r}
  {c}daemon{r}                        Multi-session PQ server {d}(--privsep multi-process | --sandbox){r}
  {c}cert{r} issue|inspect            Issue or inspect capability-scoped Ed25519 certificates
  {c}audit verify{r} <jsonl> --server-pub <hex>  Verify Ed25519 hash-chained audit logs
  {c}bench{r}                         Run built-in PQ handshake, VT & sync benchmarks

{b}COMMON OPTIONS{r}
  {c}-A, --forward-agent{r}           Constrained SSH agent forwarding {d}(allowlist: list + sign only; blocks add/remove/lock){r}
  {c}-M{r}                            Start a ControlMaster multiplexing session {d}(with -S / ControlPath){r}
  {c}-S <path|none>{r}                ControlMaster Unix socket path {d}(supports %r, %h, %p, %n; 'none' disables){r}
  {c}-O check|exit{r}                 Check if a ControlMaster is running or ask it to exit cleanly
  {c}-i, --key <path|agent>{r}        Client key {d}(MOTE_GRANT → -i → ~/.ssh/config → ~/.mote → ~/.ssh → sk → agent){r}
  {c}-p, --port <n>{r}                Primary connection port {d}(4242 UDP shell, 4443 TCP exec/cp){r}
  {c}--tcp{r} / {c}--tcp-port <n>{r}        Force TCP / set TCP fallback & TOFU port {d}(default 4443){r}
  {c}--cert <file>{r}                 Present a CA-signed capability certificate
  {c}-J, --jump <host>{r}             Connect via a Mote bastion jump host {d}(--jump-pub <hex>){r}
  {c}-N{r}                            Tunnel-only / ControlMaster-only mode {d}(no remote shell){r}
  {c}-n, --stdin-null{r}              Redirect stdin from /dev/null {d}(safe for while-read loops){r}
  {c}-q, --quiet{r}                   Suppress non-error informational stderr notices
  {c}--batch{r}                       Non-interactive mode {d}(never prompt for passphrase or TOFU){r}
  {c}--connect-timeout <secs>{r}      Connect & handshake timeout in seconds {d}(1..=3600){r}
  {c}-o <Key=Value>{r}                SSH-style option {d}(BatchMode, ConnectTimeout, StrictHostKeyChecking, IdentityFile, Port, ForwardAgent, ControlMaster, ControlPath, ControlPersist){r}
  {c}--tofu{r}                        Interactive Trust-On-First-Use over TCP {d}(pins UDP + TCP){r}
  {c}--server-pub <hex>{r}            Pin server Ed25519 public key directly
  {c}-V, --version{r}                 Print version and cryptographic suite
  {c}-h, --help{r}                    Print help {d}(also: mote help <command> or mote <command> --help){r}

{b}EXAMPLES{r}
  {d}# Server: pair your first device, then start the sandboxed daemon{r}
  sudo mote pair --host-key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys
  sudo systemctl enable --now moted

  {d}# Client: join once, then connect with zero flags{r}
  mote join 'mote://pair?...' --name laptop
  mote -s work 192.168.1.25
  mote 192.168.1.25 -- 'uname -a'
  mote cp ./example.txt 192.168.1.25:/var/lib/mote/example.txt"
    );
}

/// Focused help screen for individual subcommands (`mote <cmd> --help` / `mote help <cmd>`).
/// Writes to stdout for clean piping.
#[cold]
#[inline(never)]
pub fn print_subcommand_help(cmd: &str) -> bool {
    let t = Theme::stdout();
    let b = t.bold();
    let c = t.cyan();
    let d = t.dim();
    let r = t.reset();

    let text: Option<String> = match cmd {
        "auth" => Some(format!(
            "\
{b}mote auth{r} — Manage public keys for the daemon

{b}USAGE{r}
  {c}mote auth list{r} [--auth <path>]
  {c}mote auth add{r} <public-key-line|file.pub> [--auth <path>] [--comment <label>]
  {c}mote auth revoke{r} <SHA256:fingerprint-or-prefix|public-key-line> [--auth <path>] [--force]

  Defaults to $MOTE_AUTH_KEYS or ~/.mote/authorized_keys. For the packaged service,
  pass --auth /etc/mote/authorized_keys and reload moted after changing the file.
  Only Ed25519 and FIDO2 SK Ed25519 keys are supported. Quote literal public lines.
  --force allows removing the last key. Without a CA, an empty reload retains old keys."
        )),
        "pair" => Some(format!(
            "\
{b}mote pair{r} — Authorize a new device over ML-KEM-768 + X25519 via QR code

{b}USAGE{r}
  {c}mote pair{r} --host-key <file> --auth <file> [options]

{b}OPTIONS{r}
  {c}-k, --host-key <file>{r}   Server host Ed25519 key {d}(alias: --key){r}
  {c}-a, --auth <file>{r}       authorized_keys file to append the new device to
  {c}--bind <ip:port>{r}        Temporary pairing TCP listener {d}(default 0.0.0.0:0){r}
  {c}--host <ip[:port]>{r}      Advertised pairing address encoded in the QR code
  {c}--ttl <secs>{r}            Single-use invite lifetime {d}(10–300, default 60){r}
  {c}--udp-port <port>{r}       Daemon UDP port advertised to client {d}(default 4242){r}
  {c}--tcp-port <port>{r}       Daemon TCP port advertised to client {d}(default 4443){r}
  {c}--yes{r}                   Skip interactive server-side fingerprint approval prompt
  {c}--no-qr{r}                 Suppress the Unicode QR matrix (still prints command & fingerprint)

{b}NOTES{r}
  • Reload an already-running daemon after pairing (`sudo systemctl reload moted`)."
        )),
        "join" => Some(format!(
            "\
{b}mote join{r} — Pair this device with a Mote server using a single-use URI

{b}USAGE{r}
  {c}mote join{r} <mote://pair?...> [options]

{b}OPTIONS{r}
  {c}-i, --key <file>{r}        Client key path {d}(default: ~/.mote/id_ed25519 if present, else ~/.ssh/id_ed25519, else create ~/.mote/id_ed25519){r}
  {c}--known-hosts <file>{r}    known_hosts file to pin {d}(default: $MOTE_KNOWN_HOSTS or ~/.ssh/known_hosts){r}
  {c}--name <label>{r}          Device label saved in server authorized_keys {d}(alias: --label){r}"
        )),
        "keygen" => Some(format!(
            "\
{b}mote keygen{r} — Generate a 256-bit Ed25519 identity from OS CSPRNG (mode 0600)

{b}USAGE{r}
  {c}mote keygen{r} [key_file]    {d}(defaults to ~/.mote/id_ed25519){r}

{b}NOTES{r}
  • Pulls 256 bits directly from getrandom(2) / SecRandomCopyBytes / BCryptGenRandom.
  • Refuses to overwrite an existing file (O_CREAT | O_EXCL | O_NOFOLLOW, mode 0600).
  • Non-TTY stdout outputs `public=<64-hex>`; run `mote id -i <key_file>` for the `ssh-ed25519` line."
        )),
        "id" | "whoami" => Some(format!(
            "\
{b}mote id{r} — Show the active identity Mote will use to connect

{b}USAGE{r}
  {c}mote id{r} [host] [-i <key|agent>]

{b}RESOLUTION ORDER{r}
  1. `MOTE_GRANT` {d}(when neither `-i` nor `--cert` is set){r}
  2. Explicit `-i <key>`
  3. `~/.ssh/config` `IdentityFile` {d}(when [host] is given){r}
  4. `~/.mote/id_ed25519`
  5. `~/.ssh/id_ed25519` → `~/.ssh/id_ed25519_sk`
  6. `SSH_AUTH_SOCK` {d}(ssh-agent){r}"
        )),
        "cp" => Some(format!(
            "\
{b}mote cp{r} — Encrypted, SHA-256 verified file and recursive directory transfer

{b}USAGE{r}
  {c}mote cp{r} [-r|--resume] [opts] <local> <host[:port]:/remote/path>
  {c}mote cp{r} [-r|--resume] [opts] <host[:port]:/remote/path> <local>

{b}OPTIONS{r}
  {c}-r, --recursive{r}           Stream an entire directory tree {d}(unlimited size, <=1,000,000 entries, depth 64){r}
  {c}--resume{r}                  Resume partial single-file upload/download via `.mote-part` prefix SHA-256
  {c}-i, --key <path>{r}          Override client identity
  {c}-J, --jump <host>{r}         Transfer through a bastion jump host
  {c}--batch{r} / {c}-q, --quiet{r}     Non-interactive batch mode / suppress transfer summary
  {c}--connect-timeout <secs>{r}  Connect & handshake timeout {d}(1..=3600){r}
  {c}-o <Key=Value>{r}            SSH-style option {d}(BatchMode, ConnectTimeout, StrictHostKeyChecking, IdentityFile, Port){r}
  {c}--tofu{r}                    Verify & pin unknown host key on first connect

{b}NOTES{r}
  • Destination filename must be explicit (trailing `/` or `.` is rejected).
  • Both single files (`--resume`) and recursive directories (`-r`) stream in O(1) RAM with no default size cap (unless the daemon sets `--max-cp-bytes`)."
        )),
        "forward" => Some(format!(
            "\
{b}mote forward{r} — Encrypted TCP, Unix socket, and SOCKS5 port forwarding

{b}USAGE{r}
  {c}mote forward{r} -L [bind:]port:dst:dstport [-L|-R|-D ...] [opts] <host[:port]>
  {c}mote forward{r} -L /local.sock:/remote.sock [opts] <host[:port]>
  {c}mote forward{r} -R [bind:]port:dst:dstport [opts] <host[:port]>
  {c}mote forward{r} -D [bind:]port [opts] <host[:port]>

{b}NOTES{r}
  • Multiple `-L`, `-R`, and `-D` specs may be combined in one invocation (inline `mote [-N] -L ... -R ... -D ... <host>` is equivalent).
  • Supports `--batch`, `-q`/`--quiet`, `--connect-timeout <secs>`, and `-o <Key=Value>`.
  • `-R` keeps the remote listener open across multiple sequential and concurrent connections with keepalives."
        )),
        "grant" => Some(format!(
            "\
{b}mote grant{r} — Ephemeral, capability-scoped bearer grants for AI agents & CI

{b}USAGE{r}
  {c}mote grant{r} --ca-key <key> [--ttl 900] [--caps <csv>] [--cmd-prefix <cmd>] [--json]
  {c}mote grant inspect{r} [grant_token]

{b}CAPABILITIES (--caps){r}
  pty, exec, fwd (port-fwd), cp (bulk-cp), ro (read-only), agent, collab, all
  {d}Default: read-only · Allowed TTL: 10–86400s (default 900s){r}

{b}SECURITY & EXAMPLE{r}
  • The daemon must trust the CA public key via `--trusted-ca <ca.pub>` (alias `--ca`).
  • Treat the grant token as a bearer secret (it embeds the ephemeral private seed).
  • Prefer command-scoped assignment rather than `export MOTE_GRANT=...`:
    grant=$(mote grant --ca-key ca.key --caps exec --cmd-prefix 'git status' --ttl 300)
    MOTE_GRANT=\"$grant\" mote prod-box -- 'git status -sb'; unset grant"
        )),
        "daemon" => Some(format!(
            "\
{b}mote daemon{r} — Multi-session post-quantum Mote server

{b}USAGE{r}
  {c}mote daemon{r} --host-key <file> [--auth <file>] [--trusted-ca <file>] [--authorized-keys-command <path>] [options]

{b}OPTIONS{r}
  {c}-k, --host-key <file>{r}       Server Ed25519 host private key {d}(alias: --key){r}
  {c}-a, --auth <file>{r}           Authorized client public keys {d}(supports user=, permitopen=, no-pty, no-port-forwarding, no-bulk-cp, command=){r}
  {c}--trusted-ca <file>{r}         Trusted CA public key(s) for certs & grants {d}(alias: --ca){r}
  {c}--authorized-keys-command <path>{r}  Dynamic key lookup executable {d}(direct exec, 5s timeout, 30s cache, MAK1 under --privsep){r}
  {c}--authorized-keys-command-user <user>{r}  Run `--authorized-keys-command` as this Unix user
  {c}--listen-udp <ip:port>{r}      Interactive roaming UDP listener {d}(alias: --udp, default 0.0.0.0:4242){r}
  {c}--listen-tcp <ip:port>{r}      Exec/cp/forward/fallback TCP listener {d}(alias: --tcp, default 0.0.0.0:4443){r}
  {c}--no-udp{r} / {c}--no-tcp{r}         Disable UDP or TCP listener {d}(cannot disable both){r}
  {c}--audit-log <jsonl>{r}         Ed25519 hash-chained signed event log
  {c}--sandbox{r}                   Single-process seccomp-bpf denylist hardening
  {c}--privsep{r}                   Multi-process isolation (Monitor host-key+exec+PTY+cp+MAK1 broker + locked no-exec/no-fork worker)
  {c}--worker-user <user>{r}        Run `--privsep` network worker as unprivileged OS user {d}(never root){r}
  {c}--drain-timeout <secs>{r}      Graceful shutdown drain timeout on SIGTERM/SIGINT {d}(default 10, range 0..=300){r}
  {c}--allow-root-users{r}          Permit `user=root` entries in authorized_keys (denied by default)
  {c}--max-cp-bytes <bytes>{r}      Optional per-transfer byte quota for `mote cp` / `cp -r` {d}(0 or omitted = unlimited){r}
  {c}--run-as <user>{r}             Drop privileges after binding sockets {d}(not combinable with --privsep){r}
  {c}--shell <path>{r}              Override default login shell for PTYs"
        )),
        "attach" | "handoff" => Some(format!(
            "\
{b}mote {cmd}{r} — Live session observation and experimental control handoff

{b}USAGE{r}
  {c}mote attach{r} -s <session> [--read-only|--agent] [--json [--once]] [opts] <host[:port]>
  {c}mote handoff{r} -s <session> --to human|agent|shared [opts] <host[:port]>

{b}NOTES{r}
  • `mote attach` streams live screen updates (read-only CLI observer).
  • --agent requests agent JSON observation. --once returns the first JSON snapshot.
  • `mote handoff` is experimental: it updates the session control owner metadata, while interactive two-client agent write-attach is not yet exposed in the CLI."
        )),
        "blob" => Some(format!(
            "\
{b}mote blob fetch{r} — Fetch a byte range from a stored exec output blob [experimental]

{b}USAGE{r}
  {c}mote blob fetch{r} <sha256> [--offset N] [--len M] [opts] <host[:port]>

{b}NOTES{r}
  • Daemon automatically stores exec stdout >= 4 KiB (up to 4 MiB/blob, 64 items, 16 MiB store).
  • Default `--len` is 65536 bytes; repeat with `--offset` for larger blobs."
        )),
        "cert" => Some(format!(
            "\
{b}mote cert{r} — Capability-scoped, short-lived Ed25519 certificates

{b}USAGE{r}
  {c}mote cert issue{r} --ca-key <key> --subject <pub|file> --ttl <secs> [--caps <csv>] [--cmd-prefix <cmd>] [--serial <n>] -o <file>
  {c}mote cert inspect{r} <cert_file>

{b}NOTES{r}
  • Defaults: `--ttl 3600`, `--caps exec`, `--serial 1`."
        )),
        "audit" => Some(format!(
            "\
{b}mote audit{r} — Verify tamper-evident Ed25519 hash-chained JSONL event logs

{b}USAGE{r}
  {c}mote audit verify{r} <audit.jsonl> --server-pub <64-hex>

{b}NOTES{r}
  • Verifies up to 16 MiB per log file (rotate logs periodically in production)."
        )),
        "bench" | "bench-v2" => Some(format!(
            "\
{b}mote {cmd}{r} — Run built-in post-quantum handshake, VT engine, and sync benchmarks

{b}USAGE{r}
  {c}mote {cmd}{r}"
        )),
        "version" => Some(format!(
            "\
{b}mote version{r} — Print the Mote version and cryptographic suite

{b}USAGE{r}
  {c}mote version{r} | {c}mote -V{r} | {c}mote --version{r}"
        )),
        _ => None,
    };

    if let Some(body) = text {
        println!("{body}");
        true
    } else {
        false
    }
}
