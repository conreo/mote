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

/// Format a byte count into compact human units (`512 B`, `12.4 KiB`, `3.2 MiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        let tenths = (bytes * 10) / 1024;
        format!("{}.{} KiB", tenths / 10, tenths % 10)
    } else {
        let tenths = (bytes * 10) / (1024 * 1024);
        format!("{}.{} MiB", tenths / 10, tenths % 10)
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

/// Top-level modern help screen.
#[cold]
#[inline(never)]
pub fn print_main_help() {
    let t = Theme::stderr();
    let a = t.accent();
    let b = t.bold();
    let c = t.cyan();
    let d = t.dim();
    let r = t.reset();
    let ver = env!("CARGO_PKG_VERSION");

    eprintln!(
        "\
{a}mote{r} {d}v{ver}{r} — Post-quantum roaming remote shell {d}(ML-KEM-768 + X25519 + Ed25519){r}

{b}USAGE{r}
  {c}mote{r} [options] [user@]<host[:port]> [-- <cmd>]
  {c}mote{r} <command> [options]

{b}CONNECT{r}
  {c}mote <host>{r}                   Interactive roaming shell {d}(UDP 4242, TCP fallback){r}
  {c}mote <host> -- <cmd>{r}          Non-interactive binary-clean exec {d}(TCP 4443){r}
  {c}mote --tofu <host>{r}            Verify fingerprint & pin new host to known_hosts
  {c}mote -s <name> <host>{r}         Attach/resume a named detached session

{b}PAIR & IDENTITY{r}
  {c}pair{r}                          Show a single-use PQ QR code to authorize a device
  {c}join{r} <uri>                    Pair this device from a `mote://pair?...` URI
  {c}id{r} {d}(alias: whoami){r}            Show the active default identity & fingerprint
  {c}keygen{r} [path]                 Generate a 256-bit OS-CSPRNG Ed25519 key {d}(default ~/.mote/id_ed25519){r}
  {c}grant{r}                         Mint or inspect an ephemeral RAM-only AI agent grant

{b}FILES & TUNNELS{r}
  {c}cp{r} [-r] <src> <dst>           Encrypted, SHA-256 verified file / directory copy
  {c}forward{r} -L|-R|-D <spec> <h>   Local, remote, Unix socket, or SOCKS5 forwarding

{b}HUMAN ↔ AI COLLABORATION{r}
  {c}attach{r} -s <name> <host>       Observe a live session {d}(--read-only, --json){r}
  {c}handoff{r} -s <name> --to <who>  Transfer live control {d}(human | agent | shared){r}
  {c}blob fetch{r} <sha256> <host>    Fetch a content-addressed output blob on demand

{b}SERVER & AUDIT{r}
  {c}daemon{r}                        Run multi-session PQ server {d}(--sandbox | --privsep){r}
  {c}cert{r} issue|inspect            Issue or inspect capability-scoped certificates
  {c}audit verify{r} <jsonl>          Verify Ed25519 hash-chained tamper-evident logs
  {c}bench{r}                         Run built-in PQ handshake, VT & sync benchmarks

{b}COMMON OPTIONS{r}
  {c}-i, --key <path|agent>{r}        Client key {d}(auto: ~/.mote/id_ed25519 → ~/.ssh/id_ed25519 → agent){r}
  {c}-p, --port <n>{r}                Override port {d}(4242 UDP shell, 4443 TCP exec/cp){r}
  {c}-J, --jump <host>{r}             Connect via a Mote bastion jump host
  {c}--tofu{r}                        Interactive Trust-On-First-Use over TCP
  {c}--tcp{r} / {c}--raw{r}                 Force TCP transport / raw passthrough PTY
  {c}--server-pub <hex>{r}            Pin server Ed25519 public key directly
  {c}-V, --version{r}                 Print version and cryptographic suite
  {c}-h, --help{r}                    Print help {d}(also: mote <command> --help){r}

{b}EXAMPLES{r}
  {d}# Pair a phone or laptop in 10 seconds{r}
  mote pair --key /etc/mote/host_ed25519 --auth /etc/mote/authorized_keys
  mote join 'mote://pair?...'

  {d}# Connect with zero flags (auto-selects your paired identity){r}
  mote 192.168.1.25
  mote 192.168.1.25 -- \"uname -a\"
  mote cp -r ./dist 192.168.1.25:/var/lib/mote/dist"
    );
}

/// Focused help screen for individual subcommands (`mote <cmd> --help`).
#[cold]
#[inline(never)]
pub fn print_subcommand_help(cmd: &str) -> bool {
    let t = Theme::stderr();
    let b = t.bold();
    let c = t.cyan();
    let d = t.dim();
    let r = t.reset();

    let text: Option<String> = match cmd {
        "pair" => Some(format!(
            "\
{b}mote pair{r} — Authorize a new device over ML-KEM-768 + X25519 via QR code

{b}USAGE{r}
  {c}mote pair{r} --key <host_key> --auth <authorized_keys> [options]

{b}OPTIONS{r}
  {c}--key <file>{r}        Server host Ed25519 key {d}(e.g. /etc/mote/host_ed25519){r}
  {c}--auth <file>{r}       authorized_keys file to append the new device to
  {c}--bind <ip:port>{r}    Listening address {d}(default 0.0.0.0:0){r}
  {c}--host <ip[:port]>{r}  Advertised address encoded in the QR code
  {c}--ttl <secs>{r}        Single-use invite lifetime {d}(10–300, default 60){r}
  {c}--udp-port <port>{r}   Daemon UDP port advertised to client {d}(default 4242){r}
  {c}--tcp-port <port>{r}   Daemon TCP port advertised to client {d}(default 4443){r}
  {c}--yes{r}               Skip interactive SAS approval prompt
  {c}--no-qr{r}             Print the URI only (no Unicode QR matrix)"
        )),
        "join" => Some(format!(
            "\
{b}mote join{r} — Pair this device with a Mote server using a single-use URI

{b}USAGE{r}
  {c}mote join{r} <mote://pair?...> [options]

{b}OPTIONS{r}
  {c}-i, --key <file>{r}        Client key path {d}(default: ~/.mote/id_ed25519 or ~/.ssh/id_ed25519){r}
  {c}--known-hosts <file>{r}    known_hosts file to pin {d}(default: ~/.ssh/known_hosts){r}
  {c}--name <label>{r}          Device label saved in server authorized_keys"
        )),
        "keygen" => Some(format!(
            "\
{b}mote keygen{r} — Generate a 256-bit Ed25519 identity from OS CSPRNG (mode 0600)

{b}USAGE{r}
  {c}mote keygen{r} [key_file]    {d}(defaults to ~/.mote/id_ed25519){r}

{b}NOTES{r}
  • Uses getrandom(2) / SecRandomCopyBytes / BCryptGenRandom directly (no userspace PRNG).
  • Refuses to overwrite an existing file (O_CREAT | O_EXCL | O_NOFOLLOW, mode 0600).
  • Zeroizes private seed bytes immediately after writing."
        )),
        "id" | "whoami" => Some(format!(
            "\
{b}mote id{r} — Show the active default identity Mote will use to connect

{b}USAGE{r}
  {c}mote id{r} [-i <key|agent>]

{b}RESOLUTION ORDER{r}
  1. Explicit `-i <key>` or `MOTE_GRANT`
  2. `~/.mote/id_ed25519` {d}(created by `mote join` or `mote keygen`){r}
  3. `~/.ssh/id_ed25519` / `~/.ssh/id_ed25519_sk`
  4. `SSH_AUTH_SOCK` {d}(ssh-agent){r}"
        )),
        "cp" => Some(format!(
            "\
{b}mote cp{r} — Encrypted, SHA-256 verified file and recursive directory transfer

{b}USAGE{r}
  {c}mote cp{r} [-r] [opts] <local> <host[:port]:/remote/path>
  {c}mote cp{r} [-r] [opts] <host[:port]:/remote/path> <local>

{b}OPTIONS{r}
  {c}-r, --recursive{r}     Transfer an entire directory tree (zip-slip & symlink protected)
  {c}-i, --key <path>{r}    Override client identity
  {c}-J, --jump <host>{r}   Transfer through a bastion jump host
  {c}--tofu{r}              Verify & pin unknown host key on first connect"
        )),
        "forward" => Some(format!(
            "\
{b}mote forward{r} — Encrypted TCP, Unix socket, and SOCKS5 port forwarding

{b}USAGE{r}
  {c}mote forward{r} -L [bind:]port:dst:dstport <host[:port]>
  {c}mote forward{r} -L /local.sock:/remote.sock <host[:port]>
  {c}mote forward{r} -R [bind:]port:dst:dstport <host[:port]>
  {c}mote forward{r} -D [bind:]port <host[:port]>"
        )),
        "grant" => Some(format!(
            "\
{b}mote grant{r} — Ephemeral, RAM-only, capability-scoped grants for AI agents

{b}USAGE{r}
  {c}mote grant{r} --ca <ca_key> [--ttl 900] [--caps read-only|exec,...] [--cmd-prefix <cmd>] [--json]
  {c}mote grant inspect{r} [grant_token]

{b}EXAMPLE{r}
  export MOTE_GRANT=\"$(mote grant --ca ca.key --caps exec --cmd-prefix 'git status' --ttl 300)\"
  mote prod-box -- \"git status\""
        )),
        "daemon" => Some(format!(
            "\
{b}mote daemon{r} — Multi-session post-quantum Mote server

{b}USAGE{r}
  {c}mote daemon{r} --key <host_key> --auth <authorized_keys> [options]

{b}OPTIONS{r}
  {c}--udp <ip:port>{r} / {c}--no-udp{r}    Interactive roaming UDP listener {d}(default 0.0.0.0:4242){r}
  {c}--tcp <ip:port>{r} / {c}--no-tcp{r}    Exec/cp/forward/fallback TCP listener {d}(default 0.0.0.0:4443){r}
  {c}--ca <file>{r}                   Trusted CA public key(s) for certs & `MOTE_GRANT`
  {c}--audit-log <jsonl>{r}           Ed25519 hash-chained tamper-evident audit log
  {c}--sandbox{r}                     Kernel sandbox (seccomp-bpf / Seatbelt) allowing PTYs
  {c}--privsep{r}                     Monitor + locked no-exec/no-fork worker (exec-only)
  {c}--run-as <user>{r}               Drop privileges to OS user after binding sockets
  {c}--shell <path>{r}                Override default login shell"
        )),
        "attach" | "handoff" => Some(format!(
            "\
{b}mote {cmd}{r} — Live Human ↔ AI session observation and control handoff

{b}USAGE{r}
  {c}mote attach{r} -s <session> [--read-only] [--json] [opts] <host[:port]>
  {c}mote handoff{r} -s <session> --to human|agent|shared [opts] <host[:port]>"
        )),
        "cert" => Some(format!(
            "\
{b}mote cert{r} — Capability-scoped, short-lived Ed25519 certificates

{b}USAGE{r}
  {c}mote cert issue{r} --ca <ca_key> --subject <pub> --ttl <secs> [--caps exec,pty,cp,fwd,read-only] [--cmd-prefix <cmd>] -o <cert_file>
  {c}mote cert inspect{r} <cert_file>"
        )),
        "audit" => Some(format!(
            "\
{b}mote audit{r} — Verify tamper-evident Ed25519 hash-chained JSONL logs

{b}USAGE{r}
  {c}mote audit verify{r} <audit.jsonl> --server-pub <64-hex>"
        )),
        _ => None,
    };

    if let Some(body) = text {
        eprintln!("{body}");
        true
    } else {
        false
    }
}
