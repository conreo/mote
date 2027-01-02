use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};

use mote::agent_fwd::run_exec_with_agent_forward;
use mote::cli_ui::{
    animate_os_csprng_keygen, format_bytes_human, print_error_with_hints, print_keygen_card,
    print_main_help, print_subcommand_help, render_key_identicon, Theme,
};
use mote::collab::{
    owner_name, parse_control_owner, run_attach_client, run_blob_fetch_client, run_handoff_client,
};
use mote::crypto::IdentityKey;
use mote::daemon::{
    run_cp_dir_download, run_cp_dir_upload, run_cp_download_resume_with_cert,
    run_cp_download_with_cert, run_cp_upload_resume_with_cert, run_cp_upload_with_cert,
    run_daemon_with_options, run_live_tcp_client_with_cert, run_local_port_forward_with_cert,
    run_remote_port_forward_with_cert, DaemonConfig, DaemonOptions, DaemonShutdownSignalGuard,
    DEFAULT_DRAIN_TIMEOUT_SECS, MAX_DRAIN_TIMEOUT_SECS,
};
use mote::dict::compress_raw_no_dict;
use mote::mote2_crypto::{Mote2CryptoError, MoteCert, CAP_READ_ONLY};
use mote::mote2_features::push_json_escaped;
use mote::pairing::{
    decode_ephemeral_grant, mint_ephemeral_grant, run_pair_join, run_pair_server,
    PairServerOptions, GRANT_DEFAULT_TTL_SECS, PAIR_DEFAULT_TTL_SECS,
};
use mote::mote2_runtime::{
    bench_pq_handshake_pair, client_stdin_null, ignore_sigpipe, load_authorized_keys_any,
    load_authorized_keys_with_users, load_identity_any, read_text_file_bounded,
    run_mote2_benchmark_report, run_mote2_tcp_exec_client_streaming, run_mote2_tcp_exec_server,
    set_client_batch_mode, set_client_connect_timeout, set_client_quiet_mode,
    set_client_stdin_null, sort_u64_small, LogicalKnownHostsGuard,
};
#[cfg(unix)]
use mote::mux::ensure_control_master_running;
use mote::mux::{
    expand_control_path, mux_check, mux_exec_streaming, mux_exit, mux_run_local_port_forward,
    parse_control_command, parse_control_master, parse_control_persist,
    run_control_master_foreground, run_detached_master_from_stdin, ControlCommand,
    ControlMasterConfig, ControlMasterMode, ControlPersist,
};
use mote::openssh_compat::{
    append_known_hosts_ed25519_atomic_checked, format_openssh_ed25519_pub,
    format_openssh_fingerprint_sha256, format_openssh_sk_ed25519_pub,
    format_openssh_sk_fingerprint_sha256, lookup_known_host_ed25519, lookup_ssh_config,
    parse_openssh_sk_ed25519_key_handle_pub, parse_target_spec, read_known_hosts_strict,
    ssh_agent_list_identities, verify_known_hosts_unique, AgentIdentity, OpenSshError,
    SshHostConfig,
};
use mote::privsep::{
    mark_mote_cli_binary, read_privsep_bootstrap_from_stdin, run_privsep_cp_helper,
    spawn_privsep_broker_all, spawn_privsep_worker_as_user, validate_worker_user,
};
use mote::pty_sys::resolve_default_shell;
use mote::runtime::{
    generate_identity_file, parse_hex_32, run_live_client_with_cert, run_live_server,
};
use mote::session::{ClientSession, ProtocolError, ServerSession};
use mote::v03_ops::{
    apply_process_hardening, fmt_sock_addr, format_caps_mask, issue_cert_to_file, load_cert_file,
    load_subject_pubkey, open_proxy_jump_tunnel, parse_caps_csv, probe_server_pub_tcp,
    push_u64_str, run_raw_pty_client, run_socks5_proxy, run_unix_socket_forward,
    tofu_confirm_and_save, verify_audit_jsonl, AuthCmdConfig,
};
use mote::varint::{hex_encode, CodecError};
use mote::vt::VirtualTerminal;

enum CliErr {
    Msg(&'static str),
    Owned(String),
}

impl From<Mote2CryptoError> for CliErr {
    #[cold]
    #[inline(never)]
    fn from(e: Mote2CryptoError) -> Self {
        Self::Owned(e.to_string())
    }
}
impl From<ProtocolError> for CliErr {
    #[cold]
    #[inline(never)]
    fn from(e: ProtocolError) -> Self {
        Self::Owned(e.to_string())
    }
}
impl From<CodecError> for CliErr {
    #[cold]
    #[inline(never)]
    fn from(e: CodecError) -> Self {
        Self::Owned(e.to_string())
    }
}
impl From<OpenSshError> for CliErr {
    #[cold]
    #[inline(never)]
    fn from(e: OpenSshError) -> Self {
        Self::Owned(e.to_string())
    }
}
impl From<&'static str> for CliErr {
    fn from(s: &'static str) -> Self {
        Self::Msg(s)
    }
}
impl From<String> for CliErr {
    fn from(s: String) -> Self {
        Self::Owned(s)
    }
}

#[cold]
#[inline(never)]
fn print_cli_err(e: CliErr) {
    match e {
        CliErr::Msg(s) => print_error_with_hints(s),
        CliErr::Owned(s) => print_error_with_hints(&s),
    }
}

#[cold]
#[inline(never)]
fn select_default_identity(allow_interactive_keygen: bool) -> Result<String, CliErr> {
    // 1. Mote's own default identity (~/.mote/id_ed25519) takes precedence so `mote join`
    //    always works zero-flag even when desktop `ssh-agent` has unrelated SSH keys loaded.
    let mote_ed = expand_tilde("~/.mote/id_ed25519");
    if Path::new(&mote_ed).exists() {
        return Ok(mote_ed);
    }
    // 2. Existing OpenSSH Ed25519 / FIDO2 hardware keys
    let ed = expand_tilde("~/.ssh/id_ed25519");
    if Path::new(&ed).exists() {
        return Ok(ed);
    }
    let sk = expand_tilde("~/.ssh/id_ed25519_sk");
    if Path::new(&sk).exists() {
        return Ok(sk);
    }
    // 3. Running ssh-agent (RFC 9987 SSH_AUTH_SOCK)
    if std::env::var("SSH_AUTH_SOCK")
        .ok()
        .and_then(|s| ssh_agent_list_identities(&s).ok())
        .is_some_and(|k| !k.is_empty())
    {
        return Ok("agent".to_owned());
    }
    // 4. First-run interactive TTY keygen
    if allow_interactive_keygen && io::stdin().is_terminal() {
        use std::io::Write;
        let t = Theme::stderr();
        eprint!(
            "{y}!{r} No client identity found. Generate {c}{mote_ed}{r} (0600)? {b}[Y/n]:{r} ",
            y = t.yellow(),
            c = t.cyan(),
            b = t.bold(),
            r = t.reset(),
        );
        let _ = io::stderr().flush();
        let mut ans = String::new();
        if io::stdin().read_line(&mut ans).is_ok() {
            let trimmed = ans.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("y")
                || trimmed.eq_ignore_ascii_case("yes")
            {
                if let Some(p) = Path::new(&mote_ed).parent() {
                    let _ = mote::v03_ops::create_dir_all_mode(p, 0o700);
                }
                animate_os_csprng_keygen();
                let pk = generate_identity_file(&mote_ed)?;
                print_keygen_card(&mote_ed, &pk, "mote");
                return Ok(mote_ed);
            }
        }
    }
    Err(CliErr::Msg(
        "no client Ed25519 key found (run: mote keygen, mote join <uri>, or set MOTE_GRANT)",
    ))
}

fn home_dir() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|s| !s.is_empty())
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(mut h) = home_dir() {
            if !h.ends_with('/') && !h.ends_with('\\') {
                h.push('/');
            }
            h.push_str(rest);
            return h;
        }
    }
    path.to_owned()
}

#[cold]
#[inline(never)]
fn parse_u16_arg(s: &str) -> Result<u16, CliErr> {
    s.parse::<u16>().map_err(|_| CliErr::Msg("invalid port"))
}

#[cold]
#[inline(never)]
fn parse_sock_addr(s: &str) -> Result<SocketAddr, CliErr> {
    s.parse::<SocketAddr>()
        .map_err(|_| CliErr::Msg("invalid socket address"))
}

#[cold]
#[inline(never)]
fn format_host_port(host: &str, port: u16) -> String {
    let mut s = String::with_capacity(host.len() + 9);
    if host.contains(':') {
        s.push('[');
        s.push_str(host);
        s.push_str("]:");
    } else {
        s.push_str(host);
        s.push(':');
    }
    push_u64_str(&mut s, port as u64);
    s
}

#[cold]
#[inline(never)]
fn run_cli_exec_streaming(
    target: &str,
    key_or_agent: &str,
    server_pub: [u8; 32],
    cmd: &str,
    cert_bytes: &[u8],
) -> Result<u8, CliErr> {
    let stdout = io::stdout().lock();
    let stderr = io::stderr().lock();
    let code = if client_stdin_null() || io::stdin().is_terminal() {
        run_mote2_tcp_exec_client_streaming::<io::Empty, _, _>(
            target,
            key_or_agent,
            server_pub,
            cmd,
            cert_bytes,
            None,
            stdout,
            stderr,
        )?
    } else {
        run_mote2_tcp_exec_client_streaming(
            target,
            key_or_agent,
            server_pub,
            cmd,
            cert_bytes,
            Some(io::stdin()),
            stdout,
            stderr,
        )?
    };
    Ok(code)
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum StrictHostKeyMode {
    #[default]
    Yes,
    Ask,
    AcceptNew,
}

#[derive(Default)]
struct CommonSshOpts {
    key: Option<String>,
    server_pub: Option<String>,
    port: Option<u16>,
    tcp_port: Option<u16>,
    cert: Option<String>,
    jump: Option<String>,
    jump_pub: Option<String>,
    strict_host_key: Option<StrictHostKeyMode>,
    explicit_tofu: bool,
    batch_mode: Option<bool>,
    connect_timeout_secs: Option<u64>,
    stdin_null: bool,
    quiet: bool,
    forward_agent: Option<bool>,
    explicit_forward_agent: bool,
    agent_max_signs: Option<u32>,
    control_master: Option<ControlMasterMode>,
    control_path: Option<String>,
    control_persist: Option<ControlPersist>,
    control_cmd: Option<ControlCommand>,
}

#[cold]
#[inline(never)]
fn parse_connect_timeout(s: &str) -> Result<u64, CliErr> {
    let secs = s.trim().parse::<u64>().map_err(|_| {
        CliErr::Msg("invalid connect timeout (expected integer seconds 1..=3600)")
    })?;
    if !(1..=3600).contains(&secs) {
        return Err(CliErr::Msg(
            "invalid connect timeout (expected integer seconds 1..=3600)",
        ));
    }
    Ok(secs)
}

#[cold]
#[inline(never)]
fn parse_strict_host_key_val(raw_val: &str) -> Result<StrictHostKeyMode, CliErr> {
    match raw_val.trim().to_ascii_lowercase().as_str() {
        "yes" => Ok(StrictHostKeyMode::Yes),
        "accept-new" => Ok(StrictHostKeyMode::AcceptNew),
        "ask" => Ok(StrictHostKeyMode::Ask),
        "no" | "off" | "false" => Err(CliErr::Msg(
            "StrictHostKeyChecking=no is not supported: Mote never disables host-key verification (use yes, accept-new, or ask, or pass --server-pub <64-hex>)",
        )),
        _ => Err(CliErr::Owned(format!(
            "invalid StrictHostKeyChecking value '{raw_val}' (expected yes|accept-new|ask; 'no' is never allowed)"
        ))),
    }
}

#[cold]
#[inline(never)]
fn parse_nonzero_port(s: &str) -> Result<u16, CliErr> {
    let p = parse_u16_arg(s)?;
    if p == 0 {
        return Err(CliErr::Msg("invalid port (expected 1..=65535)"));
    }
    Ok(p)
}

#[cold]
#[inline(never)]
fn redirect_stdin_to_dev_null() {
    #[cfg(unix)]
    unsafe {
        let dn = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if dn > 0 {
            let _ = libc::dup2(dn, 0);
            libc::close(dn);
        }
    }
}

#[cold]
#[inline(never)]
fn next_opt<'a>(args: &'a [String], i: &mut usize) -> Result<&'a str, CliErr> {
    let v = args.get(*i + 1).ok_or("missing option value")?;
    *i += 2;
    Ok(v.as_str())
}

impl CommonSshOpts {
    #[cold]
    #[inline(never)]
    fn apply_ssh_option(&mut self, spec: &str) -> Result<(), CliErr> {
        const SUPPORTED: &str = "BatchMode, ConnectTimeout, StrictHostKeyChecking, IdentityFile, Port, ForwardAgent, ControlMaster, ControlPath, ControlPersist";
        let (raw_key, raw_val) = if let Some((k, v)) = spec.split_once('=') {
            (k.trim(), v.trim())
        } else if let Some(idx) = spec.find(|c: char| c.is_ascii_whitespace()) {
            (spec[..idx].trim(), spec[idx..].trim())
        } else {
            return Err(CliErr::Owned(format!(
                "invalid -o option '{spec}' (expected Key=Value; supported: {SUPPORTED})"
            )));
        };
        if raw_key.is_empty() || raw_val.is_empty() {
            return Err(CliErr::Owned(format!(
                "invalid -o option '{spec}' (expected Key=Value; supported: {SUPPORTED})"
            )));
        }
        match raw_key.to_ascii_lowercase().as_str() {
            "batchmode" => match raw_val.to_ascii_lowercase().as_str() {
                "yes" | "true" => self.batch_mode = Some(true),
                "no" | "false" => self.batch_mode = Some(false),
                _ => {
                    return Err(CliErr::Owned(format!(
                        "invalid BatchMode value '{raw_val}' (expected yes|no|true|false)"
                    )));
                }
            },
            "connecttimeout" => {
                self.connect_timeout_secs = Some(parse_connect_timeout(raw_val)?);
            }
            "stricthostkeychecking" => {
                let mode = parse_strict_host_key_val(raw_val)?;
                if mode != StrictHostKeyMode::Ask {
                    self.explicit_tofu = false;
                }
                self.strict_host_key = Some(mode);
            }
            "identityfile" => {
                self.key = Some(raw_val.to_owned());
            }
            "port" => {
                self.port = Some(parse_nonzero_port(raw_val)?);
            }
            "forwardagent" => match raw_val.to_ascii_lowercase().as_str() {
                "yes" | "true" => {
                    self.forward_agent = Some(true);
                    self.explicit_forward_agent = true;
                }
                "no" | "false" => {
                    self.forward_agent = Some(false);
                    self.explicit_forward_agent = false;
                }
                _ => {
                    return Err(CliErr::Owned(format!(
                        "invalid ForwardAgent value '{raw_val}' (expected yes|no)"
                    )));
                }
            },
            "controlmaster" => {
                self.control_master = Some(parse_control_master(raw_val)?);
            }
            "controlpath" => {
                self.control_path = Some(raw_val.to_owned());
            }
            "controlpersist" => {
                self.control_persist = Some(parse_control_persist(raw_val)?);
            }
            _ => {
                return Err(CliErr::Owned(format!(
                    "unsupported -o option '{raw_key}' (supported: {SUPPORTED})"
                )));
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn validate_and_activate(&self) -> Result<(), CliErr> {
        let batch = self.batch_mode.unwrap_or(false);
        if batch && self.explicit_tofu {
            return Err(CliErr::Msg(
                "--batch / BatchMode=yes cannot be combined with interactive --tofu (pin host keys in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)",
            ));
        }
        set_client_batch_mode(batch);
        set_client_quiet_mode(self.quiet);
        set_client_stdin_null(self.stdin_null);
        set_client_connect_timeout(self.connect_timeout_secs.map(Duration::from_secs));
        if self.stdin_null {
            redirect_stdin_to_dev_null();
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn try_consume(&mut self, args: &[String], i: &mut usize) -> Result<bool, CliErr> {
        let a = args[*i].as_str();
        match a {
            "--tofu" => {
                self.explicit_tofu = true;
                self.strict_host_key = Some(StrictHostKeyMode::Ask);
                *i += 1;
                return Ok(true);
            }
            "--batch" => {
                self.batch_mode = Some(true);
                *i += 1;
                return Ok(true);
            }
            "-n" | "--stdin-null" => {
                self.stdin_null = true;
                *i += 1;
                return Ok(true);
            }
            "-q" | "--quiet" => {
                self.quiet = true;
                *i += 1;
                return Ok(true);
            }
            "-A" | "--forward-agent" => {
                self.forward_agent = Some(true);
                self.explicit_forward_agent = true;
                *i += 1;
                return Ok(true);
            }
            "--agent-max-signs" => {
                let raw = next_opt(args, i)?;
                let n = raw
                    .parse::<u32>()
                    .map_err(|_| CliErr::Msg("invalid --agent-max-signs (expected integer)"))?;
                self.agent_max_signs = Some(n);
                return Ok(true);
            }
            "-M" => {
                self.control_master = Some(ControlMasterMode::Yes);
                *i += 1;
                return Ok(true);
            }
            "-S" => {
                self.control_path = Some(next_opt(args, i)?.to_owned());
                return Ok(true);
            }
            "-O" => {
                self.control_cmd = Some(parse_control_command(next_opt(args, i)?)?);
                return Ok(true);
            }
            "--connect-timeout" => {
                self.connect_timeout_secs = Some(parse_connect_timeout(next_opt(args, i)?)?);
                return Ok(true);
            }
            "-o" => {
                self.apply_ssh_option(next_opt(args, i)?)?;
                return Ok(true);
            }
            "-i" | "--key" => self.key = Some(next_opt(args, i)?.to_owned()),
            "--server-pub" => self.server_pub = Some(next_opt(args, i)?.to_owned()),
            "-p" | "--port" => self.port = Some(parse_nonzero_port(next_opt(args, i)?)?),
            "--tcp-port" => self.tcp_port = Some(parse_nonzero_port(next_opt(args, i)?)?),
            "--cert" => self.cert = Some(next_opt(args, i)?.to_owned()),
            "-J" | "--jump" => self.jump = Some(next_opt(args, i)?.to_owned()),
            "--jump-pub" => self.jump_pub = Some(next_opt(args, i)?.to_owned()),
            _ => {
                if let Some(val) = a.strip_prefix("--connect-timeout=") {
                    self.connect_timeout_secs = Some(parse_connect_timeout(val)?);
                    *i += 1;
                    return Ok(true);
                }
                if let Some(val) = a.strip_prefix("--agent-max-signs=") {
                    let n = val
                        .parse::<u32>()
                        .map_err(|_| CliErr::Msg("invalid --agent-max-signs (expected integer)"))?;
                    self.agent_max_signs = Some(n);
                    *i += 1;
                    return Ok(true);
                }
                if let Some(opt_spec) = a.strip_prefix("-o") {
                    if !opt_spec.is_empty() {
                        self.apply_ssh_option(opt_spec)?;
                        *i += 1;
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct SshConfigPreview {
    cfg: Option<SshHostConfig>,
    host: String,
    port: u16,
    batch_mode: bool,
    connect_timeout_secs: Option<u64>,
    strict_host_key: StrictHostKeyMode,
    forward_agent: bool,
    control_master: ControlMasterMode,
    control_persist: ControlPersist,
    control_path: Option<String>,
    jump: Option<String>,
}

#[cold]
#[inline(never)]
fn preview_ssh_config(
    raw_target: &str,
    default_port: u16,
    opts: &CommonSshOpts,
    enforce_strict_host_key: bool,
) -> Result<SshConfigPreview, CliErr> {
    let parsed = parse_target_spec(raw_target, default_port)?;
    let has_explicit_port = raw_target.contains(':') && !raw_target.ends_with(']');
    let home = home_dir();

    let cfg = home.as_ref().and_then(|h| {
        let p = Path::new(h).join(".ssh").join("config");
        p.exists().then(|| lookup_ssh_config(&p, &parsed.host))
    });

    let host = match &cfg {
        Some(c) if !c.hostname.is_empty() => c.hostname.clone(),
        _ => parsed.host.clone(),
    };
    let user = if !parsed.user.is_empty() {
        parsed.user.clone()
    } else if let Some(c) = cfg.as_ref().filter(|c| !c.user.is_empty()) {
        c.user.clone()
    } else {
        String::new()
    };

    let port = if let Some(p) = opts.port {
        p
    } else if has_explicit_port {
        parsed.port
    } else if default_port == 4443 && opts.tcp_port.is_some() {
        opts.tcp_port.unwrap()
    } else if let Some(c) = cfg
        .as_ref()
        .filter(|c| c.port != 0 && c.port != 22 && c.port != 4242)
    {
        c.port
    } else {
        default_port
    };

    let batch_mode = opts
        .batch_mode
        .or_else(|| cfg.as_ref().and_then(|c| c.batch_mode))
        .unwrap_or(false);
    let connect_timeout_secs = match opts.connect_timeout_secs {
        Some(s) => Some(s),
        None => cfg
            .as_ref()
            .and_then(|c| c.connect_timeout)
            .map(|s| s.clamp(1, 3600)),
    };
    let strict_host_key = if let Some(m) = opts.strict_host_key {
        m
    } else if let Some(s) = cfg
        .as_ref()
        .and_then(|c| c.strict_host_key_checking.as_ref())
    {
        if enforce_strict_host_key {
            parse_strict_host_key_val(s)?
        } else {
            StrictHostKeyMode::Yes
        }
    } else {
        StrictHostKeyMode::Yes
    };
    let forward_agent = opts
        .forward_agent
        .or_else(|| cfg.as_ref().and_then(|c| c.forward_agent))
        .unwrap_or(false);
    let control_master = match opts.control_master {
        Some(m) => m,
        None => match cfg.as_ref().and_then(|c| c.control_master.as_deref()) {
            Some(s) => parse_control_master(s)?,
            None => ControlMasterMode::No,
        },
    };
    let control_persist = match opts.control_persist {
        Some(p) => p,
        None => match cfg.as_ref().and_then(|c| c.control_persist.as_deref()) {
            Some(s) => parse_control_persist(s)?,
            None => ControlPersist::No,
        },
    };
    let control_path_tpl = opts
        .control_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.control_path.clone()));
    let control_path = match control_path_tpl {
        Some(ref tpl) => expand_control_path(tpl, &user, &host, port, &parsed.host)?,
        None => None,
    };
    let jump = opts.jump.clone().or_else(|| {
        cfg.as_ref()
            .filter(|c| !c.proxy_jump.is_empty() && !c.proxy_jump.eq_ignore_ascii_case("none"))
            .map(|c| c.proxy_jump.clone())
    });

    Ok(SshConfigPreview {
        cfg,
        host,
        port,
        batch_mode,
        connect_timeout_secs,
        strict_host_key,
        forward_agent,
        control_master,
        control_persist,
        control_path,
        jump,
    })
}

struct ResolvedCliTarget {
    host: String,
    port: u16,
    key_or_agent: String,
    server_pub: [u8; 32],
    cert_bytes: Vec<u8>,
    jump: Option<String>,
    control_persist: ControlPersist,
    control_path: Option<String>,
    connect_timeout_secs: Option<u64>,
}

#[cold]
#[inline(never)]
fn resolve_ssh_style_target(
    raw_target: &str,
    default_port: u16,
    opts: &CommonSshOpts,
) -> Result<ResolvedCliTarget, CliErr> {
    opts.validate_and_activate()?;
    let home = home_dir();
    let prev = preview_ssh_config(raw_target, default_port, opts, true)?;
    if prev.batch_mode && opts.explicit_tofu {
        return Err(CliErr::Msg(
            "--batch / BatchMode=yes cannot be combined with interactive --tofu (pin host keys in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)",
        ));
    }
    set_client_batch_mode(prev.batch_mode);
    set_client_connect_timeout(prev.connect_timeout_secs.map(Duration::from_secs));

    let host = prev.host;
    let port = prev.port;
    let cfg = prev.cfg;

    let (key_or_agent, cert_bytes) = if opts.key.is_none()
        && opts.cert.is_none()
        && std::env::var("MOTE_GRANT")
            .ok()
            .is_some_and(|g| !g.trim().is_empty())
    {
        let tok = std::env::var("MOTE_GRANT").unwrap_or_default();
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let decoded = decode_ephemeral_grant(&tok, now_s)?;
        ("grant".to_owned(), decoded.cert_bytes)
    } else {
        let ka = if let Some(ref k) = opts.key {
            expand_tilde(k)
        } else if let Some(c) = cfg.as_ref().filter(|c| !c.identity_file.is_empty()) {
            expand_tilde(&c.identity_file)
        } else {
            select_default_identity(!prev.batch_mode && !opts.stdin_null)?
        };
        let cb = match opts.cert {
            Some(ref p) => load_cert_file(&expand_tilde(p))?,
            None => Vec::new(),
        };
        (ka, cb)
    };

    let server_pub = if let Some(ref hex) = opts.server_pub {
        parse_hex_32(hex)?
    } else {
        let kh_path = std::env::var("MOTE_KNOWN_HOSTS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| Path::new(&h).join(".ssh").join("known_hosts")))
            .ok_or("no --server-pub provided and no known_hosts found")?;
        let kh_text = read_known_hosts_strict(&kh_path)?;
        // Companion TCP port for UDP interactive shells (used by fallback AND TOFU probe).
        // For TCP-only commands (default_port != 4242), always probe and pin only the resolved destination `port`.
        let companion_tcp_port = if default_port == 4242 {
            opts.tcp_port.unwrap_or(4443)
        } else {
            port
        };
        match lookup_known_host_ed25519(&kh_text, &host, port)? {
            Some(pk) => {
                // Always verify the companion TCP port against known_hosts before allowing UDP->TCP
                // fallback so an @revoked, mismatched, or conflicting TCP pin can NEVER be bypassed!
                if default_port == 4242 && companion_tcp_port != port {
                    match verify_known_hosts_unique(&kh_text, &host, companion_tcp_port, &pk) {
                        Ok(()) => {}
                        Err(OpenSshError::UnknownHostKey) => {
                            if prev.strict_host_key != StrictHostKeyMode::Yes {
                                // Require the existing UDP pin to STILL be present and match `pk`
                                // under the directory lock before silently repairing TCP trust
                                // (fails closed on concurrent deletion, truncation, revocation, or replacement).
                                append_known_hosts_ed25519_atomic_checked(
                                    &kh_path,
                                    &host,
                                    &[port],
                                    &[companion_tcp_port],
                                    &pk,
                                )?;
                            }
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                pk
            }
            None if prev.strict_host_key != StrictHostKeyMode::Yes => {
                let auto_accept = prev.strict_host_key == StrictHostKeyMode::AcceptNew;
                if !auto_accept {
                    if prev.batch_mode {
                        return Err(CliErr::Msg(
                            "unknown host key cannot prompt for TOFU confirmation in batch mode (pin host key in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)",
                        ));
                    }
                    if opts.stdin_null || !io::stdin().is_terminal() {
                        return Err(CliErr::Msg(
                            "unknown host key cannot prompt for TOFU confirmation without an interactive TTY (pin host key in known_hosts, pass --server-pub, or use -o StrictHostKeyChecking=accept-new)",
                        ));
                    }
                }
                // TOFU probes run strictly over TCP (zero UDP reflection/amplification surface).
                let tcp_target = format_host_port(&host, companion_tcp_port);
                let probed = probe_server_pub_tcp(&tcp_target, companion_tcp_port)?;
                if companion_tcp_port != port {
                    match verify_known_hosts_unique(&kh_text, &host, companion_tcp_port, &probed) {
                        Ok(()) | Err(OpenSshError::UnknownHostKey) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                match verify_known_hosts_unique(&kh_text, &host, port, &probed) {
                    Ok(()) => {
                        if companion_tcp_port != port
                            && matches!(
                                verify_known_hosts_unique(
                                    &kh_text,
                                    &host,
                                    companion_tcp_port,
                                    &probed
                                ),
                                Err(OpenSshError::UnknownHostKey)
                            )
                        {
                            append_known_hosts_ed25519_atomic_checked(
                                &kh_path,
                                &host,
                                &[port],
                                &[companion_tcp_port],
                                &probed,
                            )?;
                        }
                        probed
                    }
                    Err(OpenSshError::UnknownHostKey) => {
                        if companion_tcp_port != port {
                            mote::v03_ops::tofu_confirm_and_save_ports(
                                &kh_path,
                                &host,
                                &[port, companion_tcp_port],
                                &probed,
                                auto_accept,
                            )?;
                        } else {
                            tofu_confirm_and_save(&kh_path, &host, port, &probed, auto_accept)?;
                        }
                        probed
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            None => {
                return Err(CliErr::Msg(
                    "no Ed25519 host key in known_hosts (pass --server-pub <64-hex>, --tofu, or -o StrictHostKeyChecking=accept-new)",
                ));
            }
        }
    };

    Ok(ResolvedCliTarget {
        host,
        port,
        key_or_agent,
        server_pub,
        cert_bytes,
        jump: prev.jump,
        control_persist: prev.control_persist,
        control_path: prev.control_path,
        connect_timeout_secs: prev.connect_timeout_secs,
    })
}

struct JumpGuard(
    Option<(
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
        LogicalKnownHostsGuard,
    )>,
);

impl Drop for JumpGuard {
    #[inline(never)]
    fn drop(&mut self) {
        if let Some((stop, handle, _kh_guard)) = self.0.take() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = handle.join();
        }
    }
}

#[cold]
#[inline(never)]
fn resolve_jump_target(
    opts: &CommonSshOpts,
    r: &ResolvedCliTarget,
) -> Result<(String, JumpGuard), CliErr> {
    let Some(ref jump_spec) = r.jump else {
        return Ok((format_host_port(&r.host, r.port), JumpGuard(None)));
    };
    let jump_opts = CommonSshOpts {
        key: opts.key.clone(),
        server_pub: opts.jump_pub.clone(),
        port: None,
        tcp_port: None,
        cert: opts.cert.clone(),
        jump: None,
        jump_pub: None,
        strict_host_key: opts.strict_host_key,
        explicit_tofu: opts.explicit_tofu,
        batch_mode: opts.batch_mode,
        connect_timeout_secs: opts.connect_timeout_secs,
        stdin_null: opts.stdin_null,
        quiet: opts.quiet,
        forward_agent: None,
        explicit_forward_agent: false,
        agent_max_signs: None,
        control_master: None,
        control_path: None,
        control_persist: None,
        control_cmd: None,
    };
    let jr = resolve_ssh_style_target(jump_spec, 4443, &jump_opts)?;
    let jt = format_host_port(&jr.host, jr.port);
    let (local_addr, stop, handle) = open_proxy_jump_tunnel(
        &jt,
        &jr.key_or_agent,
        jr.server_pub,
        &jr.cert_bytes,
        &r.host,
        r.port,
    )?;
    let kh_guard = LogicalKnownHostsGuard::enter(local_addr, r.host.clone(), r.port);
    Ok((
        fmt_sock_addr(local_addr),
        JumpGuard(Some((stop, handle, kh_guard))),
    ))
}

#[cold]
#[inline(never)]
fn resolve_with_jump(
    raw_target: &str,
    default_port: u16,
    opts: &CommonSshOpts,
) -> Result<(ResolvedCliTarget, String, JumpGuard), CliErr> {
    let r = resolve_ssh_style_target(raw_target, default_port, opts)?;
    let (target, jump) = resolve_jump_target(opts, &r)?;
    Ok((r, target, jump))
}

fn parse_socks_bind(spec: &str) -> Result<SocketAddr, CliErr> {
    if let Ok(port) = spec.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    parse_sock_addr(spec)
}

fn split_unix_fwd_spec(spec: &str) -> Option<(&str, &str)> {
    if spec.starts_with('/') || spec.starts_with("./") {
        let (local, remote) = spec.split_once(':')?;
        if !local.is_empty() && !remote.is_empty() {
            return Some((local, remote));
        }
    }
    None
}

#[cold]
#[inline(never)]
fn parse_fwd_spec(spec: &str) -> Result<(String, u16, String, u16), CliErr> {
    let mut it = spec.split(':');
    let a = it.next().ok_or("invalid forward spec")?;
    let b = it.next().ok_or("invalid forward spec")?;
    let c = it.next().ok_or("invalid forward spec")?;
    let (bind_ip, bind_p_s, dst_h, dst_p_s) = match (it.next(), it.next()) {
        (None, _) => ("127.0.0.1", a, b, c),
        (Some(d), None) => (a, b, c, d),
        _ => return Err(CliErr::Msg("forward spec must be [bind_ip:]port:dst_host:dst_port")),
    };
    let bind_p = parse_u16_arg(bind_p_s)?;
    let dst_p = parse_u16_arg(dst_p_s)?;
    if bind_ip.is_empty() || dst_h.is_empty() || dst_p == 0 {
        return Err(CliErr::Msg("invalid forward spec"));
    }
    Ok((bind_ip.to_owned(), bind_p, dst_h.to_owned(), dst_p))
}

fn split_remote_cp_spec(arg: &str) -> Option<(String, String)> {
    if arg.len() >= 2 && arg.as_bytes()[1] == b':' && arg.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let mut colon_positions = arg.match_indices(':').map(|(i, _)| i);
    let first = colon_positions.next()?;
    if let Some(second) = colon_positions.next() {
        if arg[first + 1..second].parse::<u16>().is_ok() {
            return Some((arg[..second].to_owned(), arg[second + 1..].to_owned()));
        }
    }
    Some((arg[..first].to_owned(), arg[first + 1..].to_owned()))
}

fn push_u64_ascii(buf: &mut Vec<u8>, n: u64) {
    let mut s = String::with_capacity(20);
    push_u64_str(&mut s, n);
    buf.extend_from_slice(s.as_bytes());
}

fn build_log_burst(lines_count: usize) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut raw_all = Vec::with_capacity(lines_count * 84);
    let mut ranges = Vec::with_capacity(lines_count);
    for i in 0..lines_count as u64 {
        let start = raw_all.len();
        raw_all.extend_from_slice(b"2026-12-29T09:45:00Z INFO [build] compiling crate_");
        push_u64_ascii(&mut raw_all, i);
        raw_all.extend_from_slice(b" status=200 latency_ms=");
        push_u64_ascii(&mut raw_all, i % 89);
        raw_all.extend_from_slice(b"\r\n");
        ranges.push((start, raw_all.len()));
    }
    (raw_all, ranges)
}

fn pct_tenths(saved: usize, total: usize) -> (u64, u64) {
    if total == 0 {
        return (0, 0);
    }
    let tenths = ((saved as u64) * 1000 + (total as u64) / 2) / (total as u64);
    (tenths / 10, tenths % 10)
}

#[cold]
#[inline(never)]
fn establish_pq_pair(
    c_id: &IdentityKey,
    s_id: IdentityKey,
    nonce: [u8; 16],
    require_cookie: bool,
) -> Result<(ServerSession, ClientSession, usize, usize), CliErr> {
    let srv_pub = s_id.public;
    let (cli_keys, srv_keys, confirm_mac, cc0, wire, cookie_bytes) =
        bench_pq_handshake_pair(c_id, s_id, Vec::new(), nonce, [0x66; 16], require_cookie, &[])?;
    let srv = ServerSession::from_v2(srv_keys, 1001, c_id.public, confirm_mac, 24, 80, 4000);
    let cli = ClientSession::from_v2(cli_keys, srv_pub, cc0, 24, 80, 4000);
    Ok((srv, cli, wire, cookie_bytes))
}

#[inline(never)]
fn pump_pair_once(
    srv: &mut ServerSession,
    cli: &mut ClientSession,
    t_s: u64,
    t_c: u64,
    t_s2: u64,
) -> Result<(usize, usize), CliErr> {
    let mut s_wire = 0usize;
    for p in srv.poll_tx(t_s)? {
        s_wire += p.len();
        cli.on_packet(&p, t_c)?;
    }
    let mut c_wire = 0usize;
    for p in cli.poll_tx(t_c)? {
        c_wire += p.len();
        srv.on_packet(&p, 1001, t_s2)?;
    }
    Ok((s_wire, c_wire))
}

#[cold]
#[inline(never)]
fn run_benchmark_report() -> Result<(), CliErr> {
    println!(concat!(
        "Mote Unified Post-Quantum Benchmark Report [v",
        env!("CARGO_PKG_VERSION"),
        "]"
    ));
    println!("==========================================================");

    let c_id = IdentityKey::from_seed([0x11; 32]);
    let t_start = Instant::now();
    let (mut srv, mut cli, handshake_bytes, cookie_bytes) =
        establish_pq_pair(&c_id, IdentityKey::from_seed([0x22; 32]), [0x55; 16], true)?;
    let t_hs_us = t_start.elapsed().as_micros() as u64;

    let (raw_all, line_ranges) = build_log_burst(2000);
    let t_feed = Instant::now();
    for &(s, e) in &line_ranges {
        srv.feed_pty_output(&raw_all[s..e]);
    }
    let feed_us = t_feed.elapsed().as_micros() as u64;
    let raw_zstd = compress_raw_no_dict(&raw_all, 3)?;

    let t_sync = Instant::now();
    let (diff_wire, ack_wire) = pump_pair_once(&mut srv, &mut cli, 100_000, 300_000, 500_000)?;
    let sync_us = t_sync.elapsed().as_micros() as u64;

    let _ = cli.request_scrollback(0, 24);
    let (sb_s, sb_c) = pump_pair_once(&mut srv, &mut cli, 505_000, 510_000, 520_000)?;
    let (sb_s2, _) = pump_pair_once(&mut srv, &mut cli, 530_000, 540_000, 550_000)?;
    let sb_wire = sb_s + sb_c + sb_s2;

    let mut all_rows_match = true;
    for r in 0..24u64 {
        if cli.viewport.row_text(r) != srv.sync.term.row_text(r) {
            all_rows_match = false;
            break;
        }
    }
    let total_raw = raw_all.len();
    let steady_bidir = diff_wire + ack_wire;
    let (raw_w, raw_f) = pct_tenths(total_raw.saturating_sub(steady_bidir), total_raw);
    let (zstd_w, zstd_f) = pct_tenths(raw_zstd.len().saturating_sub(steady_bidir), raw_zstd.len());

    println!(
        "Scenario: 2,000-line build log burst on 24x80 terminal\n\
         \x20 Raw SSH byte stream:            {total_raw} bytes\n\
         \x20 Raw stream + DEFLATE (-C equiv): {} bytes\n\
         \x20 Stateless DoS retry cookie:     {cookie_bytes} bytes\n\
         \x20 PQ ML-KEM-768+X25519 handshake: {handshake_bytes} bytes ({t_hs_us} us, <=1200B MTU)\n\
         \x20 Mote steady-state (diff+ACK):   {steady_bidir} bytes (diff={diff_wire}, ack={ack_wire}, {sync_us} us)\n\
         \x20 Mote lazy scrollback (24 ln):   {sb_wire} bytes (on demand only)\n\
         \x20 VT feed 2,000 lines time:       {feed_us} us\n\
         \x20 Savings vs raw SSH (steady):    {raw_w}.{raw_f}%\n\
         \x20 Savings vs DEFLATE stream:      {zstd_w}.{zstd_f}%\n\
         \x20 Coalesced intermediate feeds:   {}\n\
         \x20 Server scrollback retained:     {} lines\n\
         \x20 All 24 viewport rows exact?:    {all_rows_match}",
        raw_zstd.len(),
        srv.stats.coalesced_updates,
        cli.viewport.scrollback_len
    );
    if !all_rows_match {
        return Err(CliErr::Msg("viewport mismatch!"));
    }

    const HS_ITERS: usize = 50;
    let mut hs_ns = [0u64; HS_ITERS];
    for (i, slot) in hs_ns.iter_mut().enumerate() {
        let t0 = Instant::now();
        let _ = establish_pq_pair(
            &c_id,
            IdentityKey::from_seed([0x22; 32]),
            [i as u8; 16],
            false,
        )?;
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut hs_ns);
    let hs_med_ns = hs_ns[HS_ITERS / 2];

    const VT_ITERS: usize = 100;
    let mut vt_ns = [0u64; VT_ITERS];
    let mut vt_bench = VirtualTerminal::new(24, 80);
    for slot in &mut vt_ns {
        let t0 = Instant::now();
        for &(s, e) in &line_ranges {
            vt_bench.feed(&raw_all[s..e]);
        }
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut vt_ns);
    let vt_med_ns = vt_ns[VT_ITERS / 2];
    let vt_mb_s = if vt_med_ns > 0 {
        ((total_raw as u128 * 1_000_000_000u128) / (vt_med_ns as u128 * 1_048_576u128)) as u64
    } else {
        0
    };

    const SYNC_ITERS: usize = 1000;
    let mut sync_ns = vec![0u64; SYNC_ITERS];
    let mut sim_t = 1_000_000u64;
    let mut total_sync_wire = 0usize;
    let mut line_buf = Vec::with_capacity(96);
    for (i, slot) in sync_ns.iter_mut().enumerate() {
        line_buf.clear();
        line_buf.extend_from_slice(b"2026-12-29T09:45:01Z INFO [sync] step=");
        push_u64_ascii(&mut line_buf, i as u64);
        line_buf.extend_from_slice(b" ok\r\n");
        let t0 = Instant::now();
        srv.feed_pty_output(&line_buf);
        sim_t += 50_000;
        let (sw, cw) = pump_pair_once(&mut srv, &mut cli, sim_t, sim_t + 1_000, sim_t + 2_000)?;
        total_sync_wire += sw + cw;
        *slot = t0.elapsed().as_nanos() as u64;
    }
    sort_u64_small(&mut sync_ns);
    let sync_med_ns = sync_ns[SYNC_ITERS / 2];
    let sync_p95_ns = sync_ns[(SYNC_ITERS * 95) / 100];

    println!(
        "\nSteady-State Warmed Microbenchmarks (Rust Production PQ):\n\
         \x20 PQ handshake (50x med):         {}.{} us\n\
         \x20 VT feed 2,000 lines (100x med): {}.{} us (~{vt_mb_s} MB/s)\n\
         \x20 Incremental sync RTT (1000x):   {}.{} us med / {}.{} us p95 ({} B/sync avg)",
        hs_med_ns / 1000,
        (hs_med_ns % 1000) / 100,
        vt_med_ns / 1000,
        (vt_med_ns % 1000) / 100,
        sync_med_ns / 1000,
        (sync_med_ns % 1000) / 100,
        sync_p95_ns / 1000,
        (sync_p95_ns % 1000) / 100,
        total_sync_wire / SYNC_ITERS
    );
    Ok(())
}

#[cold]
#[inline(never)]
fn print_usage() {
    print_main_help();
}

enum ForwardSpec {
    LocalTcp {
        bind_addr: SocketAddr,
        dst_host: String,
        dst_port: u16,
    },
    LocalUnix {
        local_sock: String,
        remote_sock: String,
    },
    RemoteTcp {
        bind_ip: String,
        bind_port: u16,
        dst_host: String,
        dst_port: u16,
    },
    Socks5 {
        bind_addr: SocketAddr,
    },
}

#[cold]
#[inline(never)]
fn parse_forward_specs(raw: &[(char, &str)]) -> Result<Vec<ForwardSpec>, CliErr> {
    if raw.is_empty() {
        return Err(CliErr::Msg("specify at least one -L, -R, or -D forward spec"));
    }
    if raw.len() > 64 {
        return Err(CliErr::Msg("too many port forwards in one invocation (max 64)"));
    }
    let mut specs = Vec::with_capacity(raw.len());
    for &(kind, spec) in raw {
        match kind {
            'D' => {
                let bind_addr = parse_socks_bind(spec)?;
                specs.push(ForwardSpec::Socks5 { bind_addr });
            }
            'L' => {
                if let Some((lsock, rsock)) = split_unix_fwd_spec(spec) {
                    if lsock.len() > 104
                        || rsock.len() > 104
                        || lsock.bytes().any(|b| b == 0)
                        || rsock.bytes().any(|b| b == 0)
                    {
                        return Err(CliErr::Msg("invalid Unix socket forward spec"));
                    }
                    specs.push(ForwardSpec::LocalUnix {
                        local_sock: lsock.to_owned(),
                        remote_sock: rsock.to_owned(),
                    });
                } else {
                    let (bip, bp, dh, dp) = parse_fwd_spec(spec)?;
                    let bind_addr = parse_sock_addr(&format_host_port(&bip, bp))?;
                    specs.push(ForwardSpec::LocalTcp {
                        bind_addr,
                        dst_host: dh,
                        dst_port: dp,
                    });
                }
            }
            'R' => {
                let (bip, bp, dh, dp) = parse_fwd_spec(spec)?;
                specs.push(ForwardSpec::RemoteTcp {
                    bind_ip: bip,
                    bind_port: bp,
                    dst_host: dh,
                    dst_port: dp,
                });
            }
            _ => return Err(CliErr::Msg("invalid forward flag")),
        }
    }
    Ok(specs)
}

static FWD_SIG_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_fwd_stop_sig(_sig: libc::c_int) {
    FWD_SIG_STOP.store(true, std::sync::atomic::Ordering::Release);
}

struct FwdSignalGuard {
    #[cfg(unix)]
    old_int: libc::sigaction,
    #[cfg(unix)]
    old_term: libc::sigaction,
}

impl FwdSignalGuard {
    fn install() -> Self {
        FWD_SIG_STOP.store(false, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = handle_fwd_stop_sig as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            let _ = libc::sigemptyset(&mut sa.sa_mask);
            let mut old_int: libc::sigaction = core::mem::zeroed();
            let mut old_term: libc::sigaction = core::mem::zeroed();
            let _ = libc::sigaction(libc::SIGINT, &sa, &mut old_int);
            let _ = libc::sigaction(libc::SIGTERM, &sa, &mut old_term);
            Self { old_int, old_term }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for FwdSignalGuard {
    fn drop(&mut self) {
        FWD_SIG_STOP.store(false, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &self.old_int, core::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &self.old_term, core::ptr::null_mut());
        }
    }
}

#[cold]
#[inline(never)]
fn run_forward_resolved(
    raw_forwards: &[(char, &str)],
    host_arg: &str,
    opts: &CommonSshOpts,
) -> Result<ExitCode, CliErr> {
    ignore_sigpipe();
    let specs = parse_forward_specs(raw_forwards)?;
    // Fast-path single local TCP forward over an existing live ControlMaster Unix socket.
    if specs.len() == 1 {
        if let ForwardSpec::LocalTcp {
            bind_addr,
            ref dst_host,
            dst_port,
        } = specs[0]
        {
            if let Ok(prev) = preview_ssh_config(host_arg, 4443, opts, true) {
                if let Some(ref cp) = prev.control_path {
                    if mux_check(cp).is_ok() {
                        let _sig_guard = FwdSignalGuard::install();
                        let stop = Arc::new(AtomicBool::new(false));
                        let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
                        let cp_owned = cp.clone();
                        let dh_owned = dst_host.clone();
                        let st = stop.clone();
                        let handle = std::thread::spawn(move || {
                            let res = mux_run_local_port_forward(
                                &cp_owned, bind_addr, &dh_owned, dst_port, st,
                            );
                            let _ = tx.send(res);
                        });
                        let mut fatal_err: Option<String> = None;
                        loop {
                            if FWD_SIG_STOP.load(std::sync::atomic::Ordering::Acquire) {
                                stop.store(true, std::sync::atomic::Ordering::Release);
                                break;
                            }
                            match rx.recv_timeout(Duration::from_millis(20)) {
                                Ok(Ok(())) => break,
                                Ok(Err(e)) => {
                                    fatal_err = Some(e);
                                    break;
                                }
                                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                        stop.store(true, std::sync::atomic::Ordering::Release);
                        let _ = handle.join();
                        if let Some(err) = fatal_err {
                            return Err(CliErr::Owned(err));
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            }
        }
    }
    let (r, target, _jump) = resolve_with_jump(host_arg, 4443, opts)?;
    let _sig_guard = FwdSignalGuard::install();
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let total = specs.len();
    let mut handles = Vec::with_capacity(total);

    for spec in specs {
        let tgt = target.clone();
        let ka = r.key_or_agent.clone();
        let spub = r.server_pub;
        let cert = r.cert_bytes.clone();
        let st = stop.clone();
        let done_tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let res = match spec {
                ForwardSpec::Socks5 { bind_addr } => {
                    run_socks5_proxy(bind_addr, &tgt, &ka, spub, &cert, st)
                }
                ForwardSpec::LocalUnix {
                    local_sock,
                    remote_sock,
                } => run_unix_socket_forward(&local_sock, &remote_sock, &tgt, &ka, spub, &cert, st),
                ForwardSpec::LocalTcp {
                    bind_addr,
                    dst_host,
                    dst_port,
                } => run_local_port_forward_with_cert(
                    bind_addr, &dst_host, dst_port, &tgt, &ka, spub, &cert, st,
                ),
                ForwardSpec::RemoteTcp {
                    bind_ip,
                    bind_port,
                    dst_host,
                    dst_port,
                } => run_remote_port_forward_with_cert(
                    &bind_ip, bind_port, &dst_host, dst_port, &tgt, &ka, spub, &cert, st,
                ),
            };
            let _ = done_tx.send(res);
        }));
    }
    drop(tx);

    let mut completed = 0usize;
    let mut fatal_err: Option<String> = None;
    while completed < total {
        if FWD_SIG_STOP.load(std::sync::atomic::Ordering::Acquire) {
            stop.store(true, std::sync::atomic::Ordering::Release);
            break;
        }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(Ok(())) => {
                completed += 1;
            }
            Ok(Err(e)) => {
                if fatal_err.is_none() {
                    fatal_err = Some(e);
                }
                stop.store(true, std::sync::atomic::Ordering::Release);
                break;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    stop.store(true, std::sync::atomic::Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    if let Some(err) = fatal_err {
        return Err(CliErr::Owned(err));
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_daemon(args: &[String], is_privsep_worker: bool) -> Result<ExitCode, CliErr> {
    ignore_sigpipe();
    let mut udp_bind: Option<SocketAddr> = Some(SocketAddr::from(([0, 0, 0, 0], 4242)));
    let mut tcp_bind: Option<SocketAddr> = Some(SocketAddr::from(([0, 0, 0, 0], 4443)));
    let mut key_path: Option<&str> = None;
    let mut auth_path: Option<&str> = None;
    let mut ca_path: Option<&str> = None;
    let mut auth_cmd_path: Option<PathBuf> = None;
    let mut auth_cmd_user: Option<String> = None;
    let mut audit_log_path: Option<PathBuf> = None;
    let mut run_as_user: Option<String> = None;
    let mut worker_user: Option<String> = None;
    let mut sandbox = false;
    let mut privsep = false;
    let mut allow_root_users = false;
    let mut max_cp_bytes: Option<u64> = None;
    let mut drain_timeout_secs: u64 = DEFAULT_DRAIN_TIMEOUT_SECS;
    let mut shell = resolve_default_shell();

    let usage = "usage: mote daemon --host-key <f> [--auth <f>] [--trusted-ca <f>] [--authorized-keys-command <path>]";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--udp" | "--listen-udp" => udp_bind = Some(parse_sock_addr(next_opt(args, &mut i)?)?),
            "--no-udp" => {
                udp_bind = None;
                i += 1;
            }
            "--tcp" | "--listen-tcp" => tcp_bind = Some(parse_sock_addr(next_opt(args, &mut i)?)?),
            "--no-tcp" => {
                tcp_bind = None;
                i += 1;
            }
            "--key" | "--host-key" | "-k" => key_path = Some(next_opt(args, &mut i)?),
            "--auth" | "-a" => auth_path = Some(next_opt(args, &mut i)?),
            "--ca" | "--trusted-ca" => ca_path = Some(next_opt(args, &mut i)?),
            "--authorized-keys-command" => {
                auth_cmd_path = Some(PathBuf::from(next_opt(args, &mut i)?));
            }
            "--authorized-keys-command-user" => {
                auth_cmd_user = Some(next_opt(args, &mut i)?.to_owned());
            }
            "--audit-log" => audit_log_path = Some(PathBuf::from(next_opt(args, &mut i)?)),
            "--run-as" => run_as_user = Some(next_opt(args, &mut i)?.to_owned()),
            "--worker-user" => worker_user = Some(next_opt(args, &mut i)?.to_owned()),
            "--sandbox" => {
                sandbox = true;
                i += 1;
            }
            "--privsep" => {
                privsep = true;
                i += 1;
            }
            "--allow-root-users" => {
                allow_root_users = true;
                i += 1;
            }
            "--max-cp-bytes" => {
                let raw = next_opt(args, &mut i)?;
                let parsed: u64 = raw.parse().map_err(|_| {
                    CliErr::Msg("--max-cp-bytes requires a non-negative integer byte count (0 = unlimited)")
                })?;
                max_cp_bytes = if parsed == 0 { None } else { Some(parsed) };
            }
            "--drain-timeout" => {
                let raw = next_opt(args, &mut i)?;
                let parsed: u64 = raw.parse().map_err(|_| {
                    CliErr::Msg("--drain-timeout requires an integer number of seconds (0..=300)")
                })?;
                if parsed > MAX_DRAIN_TIMEOUT_SECS {
                    return Err(CliErr::Msg(
                        "--drain-timeout must be between 0 and 300 seconds",
                    ));
                }
                drain_timeout_secs = parsed;
            }
            "--shell" => shell = next_opt(args, &mut i)?.to_owned(),
            _ => return Err(CliErr::Msg(usage)),
        }
    }
    if auth_cmd_user.is_some() && auth_cmd_path.is_none() {
        return Err(CliErr::Msg(
            "--authorized-keys-command-user requires --authorized-keys-command",
        ));
    }
    let auth_cmd = if let Some(cmd_path) = auth_cmd_path {
        if !cmd_path.is_absolute() {
            return Err(CliErr::Msg(
                "--authorized-keys-command must be an absolute path",
            ));
        }
        if let Some(ref u) = auth_cmd_user {
            mote::openssh_compat::validate_target_os_user(u, allow_root_users)?;
        }
        Some(AuthCmdConfig {
            command: cmd_path,
            user: auth_cmd_user,
        })
    } else {
        None
    };
    if auth_path.is_none() && ca_path.is_none() && auth_cmd.is_none() {
        return Err(CliErr::Msg(
            "daemon requires --auth <f>, --trusted-ca <f>, and/or --authorized-keys-command <path>",
        ));
    }
    if udp_bind.is_none() && tcp_bind.is_none() {
        return Err(CliErr::Msg(
            "daemon cannot disable both UDP and TCP listeners (--no-udp --no-tcp)",
        ));
    }
    if sandbox && privsep {
        return Err(CliErr::Msg(
            "--sandbox and --privsep are mutually exclusive (choose either --sandbox or --privsep)",
        ));
    }
    if privsep && run_as_user.is_some() {
        return Err(CliErr::Msg(
            "--privsep cannot be combined with --run-as (start the monitor as the target user via systemd User= or sudo -u, or use --worker-user)",
        ));
    }
    if !is_privsep_worker && worker_user.is_some() && !privsep {
        return Err(CliErr::Msg(
            "--worker-user is only valid with --privsep",
        ));
    }
    if let Some(ref wu) = worker_user {
        validate_worker_user(wu)?;
    }

    // Monitor parent process for `--privsep`: loads the host Ed25519 private key exclusively
    // inside the Monitor, disables core dumps, starts the Monitor host-key+exec+PTY+cp+MAK1
    // broker, and launches an isolated worker receiving ONLY the 32-byte host public key + bearer
    // token over an anonymous stdin pipe (NEVER the private seed, never in env or argv).
    if privsep && !is_privsep_worker {
        let kp = key_path.ok_or(usage)?;
        let srv_id = load_identity_any(kp)?;
        apply_process_hardening(false)?;
        let stop = Arc::new(AtomicBool::new(false));
        let (broker_client, broker_h) = spawn_privsep_broker_all(
            stop.clone(),
            shell.clone(),
            allow_root_users,
            Some(srv_id),
            max_cp_bytes,
            auth_cmd,
        )?;
        let code = spawn_privsep_worker_as_user(args, &broker_client, worker_user.as_deref())?;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = broker_h.join();
        return Ok(ExitCode::from(code));
    }

    let (exec_broker, server_id_seed) = if is_privsep_worker {
        let brk = read_privsep_bootstrap_from_stdin()?;
        if brk.host_public_key().is_none() {
            return Err(CliErr::Msg(
                "privsep worker bootstrap missing Monitor host public key",
            ));
        }
        // Host private key NEVER enters `--privsep` worker memory (never opens `--host-key`).
        (Some(brk), zeroize::Zeroizing::new([0u8; 32]))
    } else {
        let kp = key_path.ok_or(usage)?;
        let srv_id = load_identity_any(kp)?;
        (None, srv_id.seed_bytes())
    };
    let (auth, auth_sk, key_users, key_policies) = match auth_path {
        Some(ap) => {
            let parsed = load_authorized_keys_with_users(ap, allow_root_users)?;
            (
                parsed.ed_keys,
                parsed.sk_keys,
                parsed.key_users,
                parsed.key_policies,
            )
        }
        None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };
    let cas = match ca_path {
        Some(cp) => load_authorized_keys_any(cp)?,
        None => Vec::new(),
    };
    let _shutdown_guard = DaemonShutdownSignalGuard::install();
    run_daemon_with_options(
        DaemonConfig {
            udp_bind,
            tcp_bind,
            server_id_seed,
            authorized_clients: auth,
            trusted_cas: cas,
            shell,
            stop: Arc::new(AtomicBool::new(false)),
        },
        DaemonOptions {
            authorized_sk_clients: auth_sk,
            key_users,
            key_policies,
            allow_root_users,
            auth_path: auth_path.map(PathBuf::from),
            ca_path: ca_path.map(PathBuf::from),
            authorized_keys_command: auth_cmd,
            audit_log_path,
            run_as_user,
            sandbox,
            strict_worker_sandbox: is_privsep_worker,
            exec_broker,
            max_cp_bytes,
            drain_timeout_secs: Some(drain_timeout_secs),
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_collab_ctl(args: &[String], is_handoff: bool) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut session: Option<&str> = None;
    let mut to_owner: Option<&str> = None;
    let mut json_mode = false;
    let mut read_only = false;
    let mut agent = false;
    let mut once = false;
    let mut host_arg: Option<&str> = None;
    let mut i = 0;
    let usage = if is_handoff {
        "usage: mote handoff -s <name> --to human|agent|shared [opts] <host[:port]>"
    } else {
        "usage: mote attach -s <name> [--read-only|--agent] [--json [--once]] [opts] <host[:port]>"
    };
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "-s" | "--session" => session = Some(next_opt(args, &mut i)?),
            "--to" if is_handoff => to_owner = Some(next_opt(args, &mut i)?),
            "--agent" if !is_handoff => {
                agent = true;
                json_mode = true;
                i += 1;
            }
            "--once" if !is_handoff => {
                once = true;
                i += 1;
            }
            "--json" if !is_handoff => {
                json_mode = true;
                i += 1;
            }
            "--read-only" | "--ro" if !is_handoff => {
                read_only = true;
                i += 1;
            }
            other if host_arg.is_none() && !other.starts_with('-') => {
                host_arg = Some(other);
                i += 1;
            }
            _ => return Err(CliErr::Msg(usage)),
        }
    }
    if (agent && read_only) || (once && !json_mode) {
        return Err(usage.into());
    }
    let (Some(sess), Some(host)) = (session, host_arg) else {
        return Err(CliErr::Msg(usage));
    };
    let (r, target, _jump) = resolve_with_jump(host, 4443, &opts)?;
    if is_handoff {
        let owner = parse_control_owner(to_owner.ok_or(usage)?)?;
        let (gen, new_o) = run_handoff_client(
            &target,
            &r.key_or_agent,
            r.server_pub,
            &r.cert_bytes,
            sess,
            owner,
        )?;
        println!("mote handoff: session={sess} owner={} gen={gen}", owner_name(new_o));
    } else {
        let records = run_attach_client(
            &target,
            &r.key_or_agent,
            r.server_pub,
            &r.cert_bytes,
            sess,
            json_mode,
            read_only || !json_mode,
            once.then_some(1),
            once.then_some(std::time::Duration::from_secs(5)),
        )?;
        if once {
            println!("{}", records.first().ok_or("no initial session snapshot")?);
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_blob(args: &[String]) -> Result<ExitCode, CliErr> {
    let usage = "usage: mote blob fetch <sha256> [--offset N] [--len M] [opts] <host[:port]>";
    if args.first().map(String::as_str) != Some("fetch") {
        return Err(CliErr::Msg(usage));
    }
    let mut opts = CommonSshOpts::default();
    let mut offset = 0u64;
    let mut max_len = 65_536u32;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "--offset" => {
                offset = next_opt(args, &mut i)?
                    .parse::<u64>()
                    .map_err(|_| "invalid --offset")?;
            }
            "--len" => {
                max_len = next_opt(args, &mut i)?
                    .parse::<u32>()
                    .map_err(|_| "invalid --len")?;
            }
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }
    if pos.len() != 2 {
        return Err(CliErr::Msg(usage));
    }
    let hash = parse_hex_32(pos[0])?;
    let (r, target, _jump) = resolve_with_jump(pos[1], 4443, &opts)?;
    let bytes = run_blob_fetch_client(
        &target,
        &r.key_or_agent,
        r.server_pub,
        &r.cert_bytes,
        hash,
        offset,
        max_len,
    )?;
    use std::io::Write;
    let mut out = io::stdout().lock();
    out.write_all(&bytes).map_err(|_| "write stdout failed")?;
    let _ = out.flush();
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_cp(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut recursive = false;
    let mut resume = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        if args[i] == "-r" || args[i] == "--recursive" {
            recursive = true;
            i += 1;
            continue;
        }
        if args[i] == "--resume" {
            resume = true;
            i += 1;
            continue;
        }
        pos.push(&args[i]);
        i += 1;
    }
    if recursive && resume {
        return Err(CliErr::Msg(
            "--resume cannot be combined with -r/--recursive directory copy",
        ));
    }
    if pos.len() != 2 {
        return Err(CliErr::Msg(
            "usage: mote cp [-r|--resume] [-i key|agent] [--server-pub hex] <src> <dst>",
        ));
    }
    let (is_upload, host_spec, remote_path, local_path) =
        match (split_remote_cp_spec(pos[0]), split_remote_cp_spec(pos[1])) {
            (None, Some((h, rp))) => (true, h, rp, pos[0]),
            (Some((h, rp)), None) => (false, h, rp, pos[1]),
            _ => return Err(CliErr::Msg("specify exactly one remote side (host:path)")),
        };
    let (r, target, _jump) = resolve_with_jump(&host_spec, 4443, &opts)?;
    let started = Instant::now();
    let (label, resumed_from, bytes, sha) = if is_upload {
        if recursive {
            let (b, s) = run_cp_dir_upload(
                local_path,
                &target,
                &remote_path,
                &r.key_or_agent,
                r.server_pub,
                &r.cert_bytes,
            )?;
            ("uploaded", 0u64, b, s)
        } else if resume {
            let (off, b, s) = run_cp_upload_resume_with_cert(
                local_path,
                &target,
                &remote_path,
                &r.key_or_agent,
                r.server_pub,
                &r.cert_bytes,
            )?;
            ("uploaded", off, b, s)
        } else {
            let (b, s) = run_cp_upload_with_cert(
                local_path,
                &target,
                &remote_path,
                &r.key_or_agent,
                r.server_pub,
                &r.cert_bytes,
            )?;
            ("uploaded", 0u64, b, s)
        }
    } else if recursive {
        let (b, s) = run_cp_dir_download(
            &target,
            &remote_path,
            local_path,
            &r.key_or_agent,
            r.server_pub,
            &r.cert_bytes,
        )?;
        ("downloaded", 0u64, b, s)
    } else if resume {
        let (off, b, s) = run_cp_download_resume_with_cert(
            &target,
            &remote_path,
            local_path,
            &r.key_or_agent,
            r.server_pub,
            &r.cert_bytes,
        )?;
        ("downloaded", off, b, s)
    } else {
        let (b, s) = run_cp_download_with_cert(
            &target,
            &remote_path,
            local_path,
            &r.key_or_agent,
            r.server_pub,
            &r.cert_bytes,
        )?;
        ("downloaded", 0u64, b, s)
    };
    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    if !opts.quiet {
        if io::stderr().is_terminal() {
            let t = Theme::stderr();
            let verb = if is_upload { "Uploaded" } else { "Downloaded" };
            let transferred = bytes.saturating_sub(resumed_from);
            let rate_bps = (transferred as u128 * 1000) / (elapsed_ms as u128);
            let sha_hex = hex_encode(&sha);
            if resumed_from > 0 {
                eprintln!(
                    "{g}✓{r} {b}{verb}{r} {sz} {d}(resumed from {off}) in {elapsed_ms} ms ({rate}/s) · sha256:{short}…{r}",
                    g = t.green(),
                    b = t.bold(),
                    d = t.dim(),
                    r = t.reset(),
                    sz = format_bytes_human(bytes),
                    off = format_bytes_human(resumed_from),
                    rate = format_bytes_human(rate_bps as u64),
                    short = &sha_hex[..16],
                );
            } else {
                eprintln!(
                    "{g}✓{r} {b}{verb}{r} {sz} {d}in {elapsed_ms} ms ({rate}/s) · sha256:{short}…{r}",
                    g = t.green(),
                    b = t.bold(),
                    d = t.dim(),
                    r = t.reset(),
                    sz = format_bytes_human(bytes),
                    rate = format_bytes_human(rate_bps as u64),
                    short = &sha_hex[..16],
                );
            }
        } else if resumed_from > 0 {
            eprintln!(
                "mote cp: {label} {bytes} bytes (resumed from {resumed_from}) sha256={}",
                hex_encode(&sha)
            );
        } else {
            eprintln!("mote cp: {label} {bytes} bytes sha256={}", hex_encode(&sha));
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_forward(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut forwards: Vec<(char, &str)> = Vec::new();
    let mut host_arg: Option<&str> = None;

    let usage = "usage: mote forward -L|-R|-D <spec> [-L|-R|-D <spec> ...] <host[:port]>";
    let mut i = 0;
    while i < args.len() {
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "-N" => {
                i += 1;
            }
            "-L" => {
                forwards.push(('L', next_opt(args, &mut i)?));
            }
            "-R" => {
                forwards.push(('R', next_opt(args, &mut i)?));
            }
            "-D" => {
                forwards.push(('D', next_opt(args, &mut i)?));
            }
            other if host_arg.is_none() => {
                host_arg = Some(other);
                i += 1;
            }
            _ => return Err(CliErr::Msg(usage)),
        }
    }
    let host = host_arg.ok_or(usage)?;
    run_forward_resolved(&forwards, host, &opts)
}

#[cold]
#[inline(never)]
fn cmd_cert(args: &[String]) -> Result<ExitCode, CliErr> {
    match args.first().map(String::as_str) {
        Some("issue") => {
            let usage = "usage: mote cert issue --ca <key> --subject <pub> --ttl <sec> -o <file>";
            let mut ca_key_path: Option<&str> = None;
            let mut subject_arg: Option<&str> = None;
            let mut ttl_secs: u64 = 3600;
            let mut caps_spec = "exec";
            let mut cmd_prefix = "";
            let mut serial: u64 = 1;
            let mut out_path: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--ca" | "--ca-key" => ca_key_path = Some(next_opt(args, &mut i)?),
                    "--subject" => subject_arg = Some(next_opt(args, &mut i)?),
                    "--ttl" => {
                        ttl_secs = next_opt(args, &mut i)?
                            .parse::<u64>()
                            .map_err(|_| "invalid --ttl")?;
                    }
                    "--caps" => caps_spec = next_opt(args, &mut i)?,
                    "--cmd-prefix" => cmd_prefix = next_opt(args, &mut i)?,
                    "--serial" => {
                        serial = next_opt(args, &mut i)?
                            .parse::<u64>()
                            .map_err(|_| "invalid --serial")?;
                    }
                    "-o" | "--out" => out_path = Some(next_opt(args, &mut i)?),
                    _ => return Err(CliErr::Msg(usage)),
                }
            }
            let (Some(cak), Some(sub), Some(outp)) = (ca_key_path, subject_arg, out_path) else {
                return Err(CliErr::Msg(usage));
            };
            let ca_id = load_identity_any(cak)?;
            let sub_pub = load_subject_pubkey(sub)?;
            let caps = parse_caps_csv(caps_spec)?;
            let cert = issue_cert_to_file(
                &ca_id,
                sub_pub,
                serial,
                ttl_secs,
                caps,
                cmd_prefix,
                Path::new(outp),
            )?;
            println!(
                "issued cert serial={} subject={} caps={} valid={}..{} out={outp}",
                cert.serial,
                hex_encode(&cert.subject_pub),
                format_caps_mask(cert.caps_mask),
                cert.valid_after_s,
                cert.valid_before_s
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("inspect") => {
            let p = args
                .get(1)
                .ok_or("usage: mote cert inspect <cert_file>")?;
            let raw = load_cert_file(p)?;
            let c = MoteCert::decode(&raw)?;
            println!(
                "version={} serial={}\nissuer={}\nsubject={}\nvalid={}..{}\ncaps={}\ncmd_prefix={}",
                c.version,
                c.serial,
                hex_encode(&c.issuer_pub),
                hex_encode(&c.subject_pub),
                c.valid_after_s,
                c.valid_before_s,
                format_caps_mask(c.caps_mask),
                if c.allowed_cmd_prefix.is_empty() {
                    "(any)"
                } else {
                    &c.allowed_cmd_prefix
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(CliErr::Msg(
            "usage: mote cert issue|inspect ...",
        )),
    }
}

#[cold]
#[inline(never)]
fn cmd_audit(args: &[String]) -> Result<ExitCode, CliErr> {
    let usage = "usage: mote audit verify <jsonl_file> --server-pub <64-hex>";
    if args.first().map(String::as_str) != Some("verify") || args.len() < 4 {
        return Err(CliErr::Msg(usage));
    }
    let file_path = &args[1];
    let mut srv_pub_hex: Option<&str> = None;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--server-pub" {
            srv_pub_hex = Some(next_opt(args, &mut i)?);
        } else {
            return Err(CliErr::Msg(usage));
        }
    }
    let pub_key = parse_hex_32(srv_pub_hex.ok_or("missing --server-pub")?)?;
    let content = read_text_file_bounded(Path::new(file_path), 16 * 1024 * 1024)
        .ok_or("failed to read audit log file")?;
    let count = verify_audit_jsonl(&content, &pub_key)?;
    println!("mote audit: OK ({count} verified Ed25519 hash-chained entries)");
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_ssh_style_default(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut opts = CommonSshOpts::default();
    let mut force_tcp = false;
    let mut raw_pty = false;
    let mut no_remote_cmd = false;
    let mut session_opt: Option<&str> = None;
    let mut forwards: Vec<(char, &str)> = Vec::new();
    let mut host_arg: Option<&str> = None;
    let mut cmd_parts: Vec<&str> = Vec::new();
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        if after_sep || !cmd_parts.is_empty() {
            cmd_parts.push(&args[i]);
            i += 1;
            continue;
        }
        if opts.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "--" => {
                after_sep = true;
                i += 1;
            }
            "--tcp" => {
                force_tcp = true;
                i += 1;
            }
            "--raw" => {
                raw_pty = true;
                force_tcp = true;
                i += 1;
            }
            "-N" => {
                no_remote_cmd = true;
                i += 1;
            }
            "-s" | "--session" => session_opt = Some(next_opt(args, &mut i)?),
            "-L" => {
                forwards.push(('L', next_opt(args, &mut i)?));
            }
            "-R" => {
                forwards.push(('R', next_opt(args, &mut i)?));
            }
            "-D" => {
                forwards.push(('D', next_opt(args, &mut i)?));
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(ExitCode::SUCCESS);
            }
            other if host_arg.is_none() && !other.starts_with('-') => {
                host_arg = Some(other);
                i += 1;
            }
            other if host_arg.is_some() => {
                cmd_parts.push(other);
                i += 1;
            }
            _ => {
                print_usage();
                return Ok(ExitCode::from(2));
            }
        }
    }

    // Handle `-O check|exit` before requiring host_arg (works with `-S <sock>` alone or with `<host>`).
    if let Some(ctrl_cmd) = opts.control_cmd {
        opts.validate_and_activate()?;
        let cp = if let Some(harg) = host_arg {
            let prev = preview_ssh_config(harg, 4443, &opts, false)?;
            prev.control_path
        } else if let Some(ref tpl) = opts.control_path {
            expand_control_path(tpl, "", "", 4443, "")?
        } else {
            None
        };
        let cp = cp.ok_or("ControlPath not specified (pass -S <path> or configure ControlPath)")?;
        match ctrl_cmd {
            ControlCommand::Check => {
                let (pid, tgt) = mux_check(&cp)?;
                if !opts.quiet {
                    println!("Master running (pid={pid}, target={tgt})");
                }
            }
            ControlCommand::Exit => {
                let pid = mux_exit(&cp)?;
                if !opts.quiet {
                    println!("Exit request sent (pid={pid}).");
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let Some(harg) = host_arg else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    let is_exec = !cmd_parts.is_empty();
    let has_explicit_session = session_opt.is_some();
    let session = session_opt.unwrap_or("main");
    let preview_default_port =
        if is_exec || force_tcp || opts.jump.is_some() || opts.control_master.is_some() || opts.control_path.is_some() {
            4443
        } else {
            4242
        };
    let prev = preview_ssh_config(harg, preview_default_port, &opts, true)?;

    // If `-N` was passed without CLI `-L/-R/-D` and NOT `-M`, allow ~/.ssh/config forwards.
    if no_remote_cmd && forwards.is_empty() && prev.control_master != ControlMasterMode::Yes {
        if let Some(ref c) = prev.cfg {
            for f in &c.local_forwards {
                forwards.push(('L', f.as_str()));
            }
            for f in &c.remote_forwards {
                forwards.push(('R', f.as_str()));
            }
            for f in &c.dynamic_forwards {
                forwards.push(('D', f.as_str()));
            }
        }
    }

    let has_fwd = !forwards.is_empty();
    let is_master_only = !is_exec && !has_fwd && !raw_pty && prev.control_master == ControlMasterMode::Yes;

    if no_remote_cmd && is_exec {
        return Err(CliErr::Msg(
            "-N (tunnel-only mode) cannot be combined with a remote command",
        ));
    }
    if no_remote_cmd && !has_fwd && !is_master_only {
        return Err(CliErr::Msg(
            "-N (tunnel-only mode) requires a port forward flag (-L, -R, or -D) or -M",
        ));
    }
    if has_fwd && is_exec {
        return Err(CliErr::Msg(
            "port forwarding (-L/-R/-D) cannot be combined with a remote command",
        ));
    }
    if has_fwd && raw_pty {
        return Err(CliErr::Msg(
            "--raw PTY mode cannot be combined with port forwarding (-L/-R/-D)",
        ));
    }
    if has_fwd && has_explicit_session {
        return Err(CliErr::Msg(
            "-s/--session cannot be combined with port forwarding (-L/-R/-D)",
        ));
    }
    if raw_pty && is_exec {
        return Err(CliErr::Msg(
            "--raw PTY mode cannot be combined with a non-interactive command",
        ));
    }
    if raw_pty && has_explicit_session {
        return Err(CliErr::Msg(
            "-s/--session cannot be combined with --raw PTY mode",
        ));
    }
    if is_exec && has_explicit_session {
        return Err(CliErr::Msg(
            "-s/--session cannot be combined with a non-interactive command",
        ));
    }
    opts.validate_and_activate()?;
    if has_fwd {
        return run_forward_resolved(&forwards, harg, &opts);
    }

    // Foreground ControlMaster (`mote -M [-N] -S <sock> <host>`).
    if is_master_only {
        let (r, target, _jump) = resolve_with_jump(harg, 4443, &opts)?;
        let cp = r
            .control_path
            .ok_or("ControlMaster (-M) requires -S <path> or ControlPath (not 'none')")?;
        run_control_master_foreground(ControlMasterConfig {
            target_spec: target,
            key_or_agent: r.key_or_agent,
            expected_server_pub: r.server_pub,
            cert_bytes: r.cert_bytes,
            control_path: cp,
            persist: r.control_persist,
            connect_timeout: r.connect_timeout_secs.map(Duration::from_secs),
        })?;
        return Ok(ExitCode::SUCCESS);
    }

    // Resolve optional `-A` / `ForwardAgent` local SSH_AUTH_SOCK.
    let resolve_agent_sock = |want_agent: bool, explicit: bool| -> Result<Option<String>, CliErr> {
        if !want_agent {
            return Ok(None);
        }
        #[cfg(not(unix))]
        {
            let _ = explicit;
            return Err(CliErr::Msg("SSH agent forwarding (-A) requires Unix"));
        }
        #[cfg(unix)]
        {
            match std::env::var("SSH_AUTH_SOCK") {
                Ok(s) if !s.trim().is_empty() => Ok(Some(s)),
                _ if explicit => Err(CliErr::Msg(
                    "agent forwarding (-A) requires SSH_AUTH_SOCK to be set",
                )),
                _ => Ok(None),
            }
        }
    };

    if is_exec {
        let mut cmd = String::new();
        for (idx, part) in cmd_parts.iter().enumerate() {
            if idx > 0 {
                cmd.push(' ');
            }
            cmd.push_str(part);
        }
        let agent_sock = resolve_agent_sock(prev.forward_agent, opts.explicit_forward_agent)?;

        let run_mux_exec_now = |cp: &str| -> Result<u8, String> {
            let stdout = io::stdout().lock();
            let stderr = io::stderr().lock();
            if client_stdin_null() || io::stdin().is_terminal() {
                mux_exec_streaming::<io::Empty, _, _>(
                    cp,
                    &cmd,
                    agent_sock.as_deref(),
                    opts.agent_max_signs,
                    None,
                    stdout,
                    stderr,
                )
            } else {
                mux_exec_streaming(
                    cp,
                    &cmd,
                    agent_sock.as_deref(),
                    opts.agent_max_signs,
                    Some(io::stdin()),
                    stdout,
                    stderr,
                )
            }
        };

        // 1. Fast-path reuse of an existing live ControlMaster Unix socket (<2 ms, zero PQ handshake).
        #[cfg(unix)]
        if let Some(ref cp) = prev.control_path {
            if prev.control_master != ControlMasterMode::Yes
                && Path::new(cp).symlink_metadata().is_ok()
            {
                // Fail closed immediately on symlink/world-writable/wrong-owner/non-0600 sockets!
                mote::mux::validate_control_socket_path(cp)?;
                match run_mux_exec_now(cp) {
                    Ok(code) => return Ok(ExitCode::from(code)),
                    Err(e) if e.starts_with("failed to connect to ControlPath") => {
                        // Stale socket; fall through to auto-start or direct connection.
                    }
                    Err(e) => return Err(CliErr::Owned(e)),
                }
            }
        }

        // 2. Auto-spawn detached background master under ControlMaster=auto|autoask|yes + ControlPersist.
        let want_auto_master = prev.control_path.is_some()
            && matches!(
                prev.control_master,
                ControlMasterMode::Auto | ControlMasterMode::AutoAsk | ControlMasterMode::Yes
            )
            && prev.control_persist != ControlPersist::No;

        let (r, target, _jump) = resolve_with_jump(harg, 4443, &opts)?;

        #[cfg(unix)]
        if want_auto_master && r.jump.is_none() {
            if prev.control_master == ControlMasterMode::AutoAsk
                && (prev.batch_mode || opts.stdin_null || !io::stdin().is_terminal())
            {
                return Err(CliErr::Msg(
                    "ControlMaster=autoask cannot prompt without an interactive TTY",
                ));
            }
            if let Some(ref cp) = r.control_path {
                ensure_control_master_running(
                    &ControlMasterConfig {
                        target_spec: target.clone(),
                        key_or_agent: r.key_or_agent.clone(),
                        expected_server_pub: r.server_pub,
                        cert_bytes: r.cert_bytes.clone(),
                        control_path: cp.clone(),
                        persist: r.control_persist,
                        connect_timeout: r.connect_timeout_secs.map(Duration::from_secs),
                    },
                    Duration::from_secs(2),
                )?;
                let code = run_mux_exec_now(cp)?;
                return Ok(ExitCode::from(code));
            }
        }
        #[cfg(not(unix))]
        let _ = (want_auto_master, &run_mux_exec_now);

        // 3. Direct single-session execution (with or without `-A` constrained agent forwarding).
        let code = if let Some(ref sock) = agent_sock {
            let stdout = io::stdout().lock();
            let stderr = io::stderr().lock();
            if client_stdin_null() || io::stdin().is_terminal() {
                run_exec_with_agent_forward::<io::Empty, _, _>(
                    &target,
                    &r.key_or_agent,
                    r.server_pub,
                    &cmd,
                    &r.cert_bytes,
                    sock,
                    opts.agent_max_signs,
                    None,
                    stdout,
                    stderr,
                )?
            } else {
                run_exec_with_agent_forward(
                    &target,
                    &r.key_or_agent,
                    r.server_pub,
                    &cmd,
                    &r.cert_bytes,
                    sock,
                    opts.agent_max_signs,
                    Some(io::stdin()),
                    stdout,
                    stderr,
                )?
            }
        } else {
            run_cli_exec_streaming(
                &target,
                &r.key_or_agent,
                r.server_pub,
                &cmd,
                &r.cert_bytes,
            )?
        };
        return Ok(ExitCode::from(code));
    }

    let use_tcp = force_tcp || prev.jump.is_some();
    let default_port = if use_tcp { 4443 } else { 4242 };
    let (r, target, _jump) = resolve_with_jump(harg, default_port, &opts)?;

    let code = if raw_pty {
        run_raw_pty_client(&target, &r.key_or_agent, r.server_pub, &r.cert_bytes)?
    } else if use_tcp {
        run_live_tcp_client_with_cert(
            &target,
            &r.key_or_agent,
            r.server_pub,
            session,
            &r.cert_bytes,
        )?
    } else {
        let fallback_target = format_host_port(&r.host, opts.tcp_port.unwrap_or(4443));
        run_live_client_with_cert(
            &target,
            &r.key_or_agent,
            r.server_pub,
            session,
            Some(&fallback_target),
            &r.cert_bytes,
        )?
    };
    Ok(ExitCode::from(code))
}

#[cold]
fn cmd_auth(args: &[String]) -> Result<ExitCode, CliErr> {
    use mote::openssh_compat::{add_authorized_key, list_authorized_keys, revoke_authorized_key};
    let usage = "usage: mote auth list|add|revoke [options] (see mote help auth)";
    let action = args.first().ok_or(usage)?.as_str();
    let mut path = None;
    let mut value = None;
    let mut comment = None;
    let mut force = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--auth" if path.is_none() => {
                let p = next_opt(args, &mut i)?;
                if p.starts_with('-') || p.chars().any(char::is_control) {
                    return Err("expected a file path after --auth".into());
                }
                path = Some(p);
            }
            "--comment" if action == "add" && comment.is_none() => {
                comment = Some(next_opt(args, &mut i)?);
            }
            "--force" if action == "revoke" && !force => {
                force = true;
                i += 1;
            }
            v if value.is_none() && !v.starts_with('-') => {
                value = Some(v);
                i += 1;
            }
            _ => return Err(usage.into()),
        }
    }
    let path = match path {
        Some(p) => PathBuf::from(expand_tilde(p)),
        None => match std::env::var_os("MOTE_AUTH_KEYS") {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from(home_dir().ok_or("no home directory; pass --auth")?)
                .join(".mote/authorized_keys"),
        },
    };
    if path.as_os_str().is_empty() {
        return Err("empty authorized_keys path".into());
    }
    match (action, value) {
        ("list", None) => {
            let list = list_authorized_keys(&path)?;
            if list.is_empty() && io::stdout().is_terminal() {
                println!("No authorized keys. Add a device with `mote auth add <file.pub>`.");
            } else {
                print!("{list}");
            }
        }
        ("add", Some(key)) => {
            if add_authorized_key(&path, &expand_tilde(key), comment)? {
                println!("Key added. Reload the daemon if running.");
            } else {
                println!("Key already authorized. Existing options and comment unchanged.");
            }
        }
        ("revoke", Some(selector)) => {
            if revoke_authorized_key(&path, selector, force)? {
                println!("Last key removed from file.");
                eprintln!(
                    "Without a trusted CA, a reload keeps the previous keys active. \
                     Stop the daemon or add a replacement before reloading."
                );
            } else {
                println!("Key removed from file. Reload the daemon to apply to new connections.");
            }
        }
        _ => return Err(usage.into()),
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_pair(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut key_path: Option<&str> = None;
    let mut auth_path: Option<&str> = None;
    let mut bind_str = "0.0.0.0:0";
    let mut advertise_host: Option<String> = None;
    let mut ttl_secs = PAIR_DEFAULT_TTL_SECS;
    let mut daemon_udp_port: u16 = 4242;
    let mut daemon_tcp_port: u16 = 4443;
    let mut auto_approve = false;
    let mut print_qr = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-k" | "--key" | "--host-key" => {
                key_path = Some(args.get(i + 1).ok_or("--host-key requires a path")?);
                i += 2;
            }
            "-a" | "--auth" => {
                auth_path = Some(args.get(i + 1).ok_or("--auth requires a path")?);
                i += 2;
            }
            "--bind" => {
                bind_str = args.get(i + 1).ok_or("--bind requires ip:port")?;
                i += 2;
            }
            "--host" => {
                advertise_host = Some(args.get(i + 1).ok_or("--host requires host[:port]")?.clone());
                i += 2;
            }
            "--ttl" => {
                ttl_secs = args
                    .get(i + 1)
                    .ok_or("--ttl requires seconds")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --ttl")?;
                i += 2;
            }
            "--udp-port" => {
                daemon_udp_port = args
                    .get(i + 1)
                    .ok_or("--udp-port requires port")?
                    .parse::<u16>()
                    .map_err(|_| "invalid --udp-port")?;
                i += 2;
            }
            "--tcp-port" => {
                daemon_tcp_port = args
                    .get(i + 1)
                    .ok_or("--tcp-port requires port")?
                    .parse::<u16>()
                    .map_err(|_| "invalid --tcp-port")?;
                i += 2;
            }
            "--yes" => {
                auto_approve = true;
                i += 1;
            }
            "--no-qr" => {
                print_qr = false;
                i += 1;
            }
            _ => {
                return Err(CliErr::Msg(
                    "usage: mote pair --key <host_key> --auth <authorized_keys> [--bind ip:p] [--host ip:p] [--ttl 60] [--yes]",
                ));
            }
        }
    }
    let kp = key_path.ok_or("mote pair requires --key <host_key>")?;
    let ap = auth_path.ok_or("mote pair requires --auth <authorized_keys>")?;
    let bind_addr = parse_sock_addr(bind_str)?;
    let server_id = load_identity_any(&expand_tilde(kp))?;
    run_pair_server(PairServerOptions {
        bind_addr,
        advertise_host,
        server_id,
        auth_path: PathBuf::from(expand_tilde(ap)),
        ttl_secs,
        daemon_udp_port,
        daemon_tcp_port,
        auto_approve,
        print_qr,
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_join(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut uri: Option<&str> = None;
    let mut key_path: Option<String> = None;
    let mut kh_path: Option<String> = None;
    let mut label = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "device".to_owned());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--key" => {
                key_path = Some(expand_tilde(
                    args.get(i + 1).ok_or("--key requires a path")?,
                ));
                i += 2;
            }
            "--known-hosts" => {
                kh_path = Some(expand_tilde(
                    args.get(i + 1).ok_or("--known-hosts requires a path")?,
                ));
                i += 2;
            }
            "--name" | "--label" => {
                label = args.get(i + 1).ok_or("--name requires a label")?.clone();
                i += 2;
            }
            s if !s.starts_with('-') && uri.is_none() => {
                uri = Some(s);
                i += 1;
            }
            _ => {
                return Err(CliErr::Msg(
                    "usage: mote join <mote://pair?...> [--key <file>] [--known-hosts <file>] [--name <label>]",
                ));
            }
        }
    }
    let uri = uri.ok_or("usage: mote join <mote://pair?...> [--key <file>] [--name <label>]")?;
    let custom_key = key_path.is_some();
    let custom_kh = kh_path.is_some();
    // Honor matching ~/.ssh/config IdentityFile for the invite host so `join`, `id HOST`,
    // and `mote HOST` always enroll and use the same identity.
    let cfg_key = mote::pairing::PairInvite::parse_uri(uri)
        .ok()
        .and_then(|inv| parse_target_spec(&inv.host_port, 4449).ok())
        .and_then(|pt| {
            let home = home_dir()?;
            let cfg_p = Path::new(&home).join(".ssh").join("config");
            if !cfg_p.exists() {
                return None;
            }
            let c = lookup_ssh_config(&cfg_p, &pt.host);
            if c.identity_file.is_empty() {
                None
            } else {
                Some(expand_tilde(&c.identity_file))
            }
        });
    let kp = key_path.or(cfg_key).unwrap_or_else(|| {
        let mote_ed = expand_tilde("~/.mote/id_ed25519");
        let ssh_ed = expand_tilde("~/.ssh/id_ed25519");
        if Path::new(&mote_ed).exists() {
            mote_ed
        } else if Path::new(&ssh_ed).exists() {
            ssh_ed
        } else {
            mote_ed
        }
    });
    let kh = kh_path
        .or_else(|| {
            std::env::var("MOTE_KNOWN_HOSTS")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| expand_tilde("~/.ssh/known_hosts"));
    let res = run_pair_join(uri, Path::new(&kp), Some(Path::new(&kh)), &label)?;
    let t = Theme::stdout();
    let shell_quote = |s: &str| -> String {
        if s.bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'\'' | b'"' | b'$' | b'\\' | b'`'))
        {
            format!("'{}'", s.replace('\'', "'\\''"))
        } else {
            s.to_owned()
        }
    };
    let host_connect = if res.daemon_udp_port == 4242 {
        res.host.clone()
    } else {
        format_host_port(&res.host, res.daemon_udp_port)
    };
    let mut connect_cmd = String::new();
    if custom_kh {
        connect_cmd.push_str("MOTE_KNOWN_HOSTS=");
        connect_cmd.push_str(&shell_quote(&kh));
        connect_cmd.push(' ');
    }
    connect_cmd.push_str("mote");
    if custom_key {
        connect_cmd.push_str(" -i ");
        connect_cmd.push_str(&shell_quote(&kp));
    }
    if res.daemon_tcp_port != 0 && res.daemon_tcp_port != 4443 {
        connect_cmd.push_str(" --tcp-port ");
        push_u64_str(&mut connect_cmd, res.daemon_tcp_port as u64);
    }
    connect_cmd.push(' ');
    connect_cmd.push_str(&host_connect);
    println!(
        "{g}✓{r} {b}Paired with {host}!{r}",
        g = t.green(),
        b = t.bold(),
        r = t.reset(),
        host = res.host,
    );
    if io::stdout().is_terminal() {
        println!("{}", render_key_identicon(&res.server_pub, t));
    }
    println!(
        "  {d}Server:{r}      {}",
        format_openssh_fingerprint_sha256(&res.server_pub),
        d = t.dim(),
        r = t.reset(),
    );
    println!("  {d}client_key:{r}  {kp}", d = t.dim(), r = t.reset());
    println!("  {d}known_hosts:{r} {kh}", d = t.dim(), r = t.reset());
    println!(
        "  {d}connect:{r}     {c}{connect_cmd}{r}",
        d = t.dim(),
        c = t.cyan(),
        r = t.reset(),
    );
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_keygen(args: &[String]) -> Result<ExitCode, CliErr> {
    let default_path = expand_tilde("~/.mote/id_ed25519");
    let path = match args.first().map(String::as_str) {
        Some(p) if !p.starts_with('-') => expand_tilde(p),
        None => default_path,
        _ => {
            print_subcommand_help("keygen");
            return Ok(ExitCode::from(2));
        }
    };
    if let Some(parent) = Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            mote::v03_ops::create_dir_all_mode(parent, 0o700)
                .map_err(|e| format!("create key dir: {e}"))?;
        }
    }
    if io::stdout().is_terminal() {
        animate_os_csprng_keygen();
        let pk = generate_identity_file(&path)?;
        print_keygen_card(&path, &pk, "mote");
    } else {
        let pk = generate_identity_file(&path)?;
        println!("public={}", hex_encode(&pk));
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_id(args: &[String]) -> Result<ExitCode, CliErr> {
    let mut explicit: Option<String> = None;
    let mut host_arg: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--key" => explicit = Some(expand_tilde(next_opt(args, &mut i)?)),
            other if host_arg.is_none() && !other.starts_with('-') => {
                host_arg = Some(other);
                i += 1;
            }
            _ => {
                print_subcommand_help("id");
                return Ok(ExitCode::from(2));
            }
        }
    }
    let t = Theme::stdout();
    if explicit.is_none()
        && std::env::var("MOTE_GRANT")
            .ok()
            .is_some_and(|g| !g.trim().is_empty())
    {
        let tok = std::env::var("MOTE_GRANT").unwrap_or_default();
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let d = decode_ephemeral_grant(&tok, now_s)?;
        let fp = format_openssh_fingerprint_sha256(&d.cert.subject_pub);
        println!(
            "{a}Active identity{r} {d}(MOTE_GRANT ephemeral bearer cert){r}",
            a = t.accent(),
            d = t.dim(),
            r = t.reset(),
        );
        println!("{}", render_key_identicon(&d.cert.subject_pub, t));
        println!("  {d}Fingerprint:{r} {c}{fp}{r}", d = t.dim(), c = t.cyan(), r = t.reset());
        println!(
            "  {d}Caps:{r}        {} (expires in {}s)",
            format_caps_mask(d.cert.caps_mask),
            d.cert.valid_before_s.saturating_sub(now_s),
            d = t.dim(),
            r = t.reset(),
        );
        return Ok(ExitCode::SUCCESS);
    }

    let cfg_key = host_arg.and_then(|h| {
        let parsed = parse_target_spec(h, 4242).ok()?;
        let home = home_dir()?;
        let cfg_p = Path::new(&home).join(".ssh").join("config");
        if !cfg_p.exists() {
            return None;
        }
        let c = lookup_ssh_config(&cfg_p, &parsed.host);
        if c.identity_file.is_empty() {
            None
        } else {
            Some(expand_tilde(&c.identity_file))
        }
    });

    let source = match explicit.or(cfg_key) {
        Some(k) => k,
        None => select_default_identity(false)?,
    };
    if source == "agent" {
        let sock = std::env::var("SSH_AUTH_SOCK").map_err(|_| "SSH_AUTH_SOCK not set")?;
        let ids = ssh_agent_list_identities(&sock)?;
        let first = ids
            .into_iter()
            .next()
            .ok_or("no Ed25519 or SK key in ssh-agent")?;
        match first {
            AgentIdentity::Ed25519(pk) => {
                let fp = format_openssh_fingerprint_sha256(&pk);
                println!(
                    "{a}Active identity{r} {d}(ssh-agent · Ed25519){r}",
                    a = t.accent(),
                    d = t.dim(),
                    r = t.reset()
                );
                println!("{}", render_key_identicon(&pk, t));
                println!("  {d}Source:{r}      {sock}", d = t.dim(), r = t.reset());
                println!("  {d}Fingerprint:{r} {c}{fp}{r}", d = t.dim(), c = t.cyan(), r = t.reset());
                println!(
                    "  {d}Public key:{r}  {}",
                    format_openssh_ed25519_pub(&pk, "mote"),
                    d = t.dim(),
                    r = t.reset(),
                );
            }
            AgentIdentity::SkEd25519(sk) => {
                let fp = format_openssh_sk_fingerprint_sha256(&sk.pub_key, &sk.application)?;
                let pub_line = format_openssh_sk_ed25519_pub(&sk.pub_key, &sk.application, "mote")?;
                println!(
                    "{a}Active identity{r} {d}(ssh-agent · FIDO2 SK-Ed25519){r}",
                    a = t.accent(),
                    d = t.dim(),
                    r = t.reset()
                );
                println!("{}", render_key_identicon(&sk.pub_key, t));
                println!("  {d}Source:{r}      {sock}", d = t.dim(), r = t.reset());
                println!("  {d}Application:{r} {}", sk.application, d = t.dim(), r = t.reset());
                println!("  {d}Fingerprint:{r} {c}{fp}{r}", d = t.dim(), c = t.cyan(), r = t.reset());
                println!("  {d}Public key:{r}  {pub_line}", d = t.dim(), r = t.reset());
            }
        }
    } else {
        // Check FIDO2 sk-ssh-ed25519 key-handle file before software identity loader
        let sk_opt = read_text_file_bounded(Path::new(&source), 65_536)
            .and_then(|txt| parse_openssh_sk_ed25519_key_handle_pub(&txt).ok());
        if let Some(sk) = sk_opt {
            let fp = format_openssh_sk_fingerprint_sha256(&sk.pub_key, &sk.application)?;
            let pub_line = format_openssh_sk_ed25519_pub(&sk.pub_key, &sk.application, "mote")?;
            println!(
                "{a}Active identity{r} {d}(FIDO2 SK-Ed25519 key handle · signs via ssh-agent){r}",
                a = t.accent(),
                d = t.dim(),
                r = t.reset()
            );
            println!("{}", render_key_identicon(&sk.pub_key, t));
            println!("  {d}Path:{r}        {source}", d = t.dim(), r = t.reset());
            println!("  {d}Application:{r} {}", sk.application, d = t.dim(), r = t.reset());
            println!("  {d}Fingerprint:{r} {c}{fp}{r}", d = t.dim(), c = t.cyan(), r = t.reset());
            println!("  {d}Public key:{r}  {pub_line}", d = t.dim(), r = t.reset());
        } else {
            let id = load_identity_any(&source)?;
            let fp = format_openssh_fingerprint_sha256(&id.public);
            println!("{a}Active identity{r}", a = t.accent(), r = t.reset());
            println!("{}", render_key_identicon(&id.public, t));
            println!("  {d}Path:{r}        {source}", d = t.dim(), r = t.reset());
            println!("  {d}Fingerprint:{r} {c}{fp}{r}", d = t.dim(), c = t.cyan(), r = t.reset());
            println!(
                "  {d}Public key:{r}  {}",
                format_openssh_ed25519_pub(&id.public, "mote"),
                d = t.dim(),
                r = t.reset(),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cold]
#[inline(never)]
fn cmd_grant(args: &[String]) -> Result<ExitCode, CliErr> {
    if args.first().map(String::as_str) == Some("inspect") {
        let tok = match args.get(1) {
            Some(s) => s.clone(),
            None => std::env::var("MOTE_GRANT")
                .map_err(|_| "pass grant string or set MOTE_GRANT")?,
        };
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let d = decode_ephemeral_grant(&tok, now_s)?;
        println!("Mote Ephemeral LLM Grant (v1)");
        println!("  serial:      {}", d.cert.serial);
        println!("  issuer_pub:  {}", hex_encode(&d.cert.issuer_pub));
        println!("  subject_pub: {}", hex_encode(&d.cert.subject_pub));
        println!(
            "  expires_in:  {}s (unix {})",
            d.cert.valid_before_s.saturating_sub(now_s),
            d.cert.valid_before_s
        );
        println!("  caps:        {}", format_caps_mask(d.cert.caps_mask));
        println!(
            "  cmd_prefix:  {}",
            if d.cert.allowed_cmd_prefix.is_empty() {
                "(unrestricted)"
            } else {
                &d.cert.allowed_cmd_prefix
            }
        );
        return Ok(ExitCode::SUCCESS);
    }
    let mut ca_path: Option<&str> = None;
    let mut ttl_secs = GRANT_DEFAULT_TTL_SECS;
    let mut caps_mask = CAP_READ_ONLY;
    let mut cmd_prefix = "";
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ca" | "--ca-key" => {
                ca_path = Some(args.get(i + 1).ok_or("--ca-key requires a key path")?);
                i += 2;
            }
            "--ttl" => {
                ttl_secs = args
                    .get(i + 1)
                    .ok_or("--ttl requires seconds")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --ttl")?;
                i += 2;
            }
            "--caps" => {
                let s = args.get(i + 1).ok_or("--caps requires comma list")?;
                caps_mask = parse_caps_csv(s)?;
                i += 2;
            }
            "--cmd-prefix" => {
                cmd_prefix = args.get(i + 1).ok_or("--cmd-prefix requires value")?;
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            _ => {
                return Err(CliErr::Msg(
                    "usage: mote grant --ca <ca_key> [--ttl 900] [--caps read-only|exec,...] [--cmd-prefix <cmd>] [--json]",
                ));
            }
        }
    }
    let ca_key = load_identity_any(&expand_tilde(
        ca_path.ok_or("mote grant requires --ca <ca_key>")?,
    ))?;
    let (grant_str, cert) = mint_ephemeral_grant(&ca_key, ttl_secs, caps_mask, cmd_prefix)?;
    if json_out {
        let mut s = String::with_capacity(160 + grant_str.len() + cert.allowed_cmd_prefix.len());
        s.push_str("{\"grant\":");
        push_json_escaped(&mut s, &grant_str);
        s.push_str(",\"serial\":");
        push_u64_str(&mut s, cert.serial);
        s.push_str(",\"valid_before\":");
        push_u64_str(&mut s, cert.valid_before_s);
        s.push_str(",\"caps\":");
        push_json_escaped(&mut s, &format_caps_mask(cert.caps_mask));
        s.push_str(",\"cmd_prefix\":");
        push_json_escaped(&mut s, &cert.allowed_cmd_prefix);
        s.push('}');
        println!("{s}");
    } else {
        println!("{}", *grant_str);
        eprintln!(
            "Issued ephemeral grant (serial={}, ttl={}s, caps={}). Treat as a bearer secret; run command-scoped: MOTE_GRANT='...' mote <host>",
            cert.serial,
            ttl_secs,
            format_caps_mask(cert.caps_mask)
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn args_request_help(args: &[String]) -> bool {
    for a in args {
        if a == "--" {
            break;
        }
        if a == "-h" || a == "--help" {
            return true;
        }
    }
    false
}

#[cold]
#[inline(never)]
fn run_cli(args: &[String]) -> Result<ExitCode, CliErr> {
    if args.is_empty() {
        print_main_help();
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            print_main_help();
            return Ok(ExitCode::SUCCESS);
        }
        "help" => {
            if args.len() > 2 {
                print_error_with_hints(
                    "usage: mote help [command] (pass a single command name)",
                );
                return Ok(ExitCode::from(2));
            }
            if let Some(sub) = args.get(1) {
                if sub == "-h" || sub == "--help" || sub == "help" {
                    print_main_help();
                    return Ok(ExitCode::SUCCESS);
                }
                if !print_subcommand_help(sub) {
                    print_error_with_hints(&format!(
                        "unknown help topic '{sub}' (run `mote --help` to list commands)"
                    ));
                    return Ok(ExitCode::from(2));
                }
            } else {
                print_main_help();
            }
            return Ok(ExitCode::SUCCESS);
        }
        "-V" | "--version" => {
            println!(
                "mote {} (ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305)",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(ExitCode::SUCCESS);
        }
        "version" if !args_request_help(&args[1..]) => {
            println!(
                "mote {} (ML-KEM-768 + X25519 + Ed25519 + ChaCha20-Poly1305)",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(ExitCode::SUCCESS);
        }
        sub if args_request_help(&args[1..]) && print_subcommand_help(sub) => {
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }
    if args[0] == "bench" {
        run_benchmark_report()?;
        return Ok(ExitCode::SUCCESS);
    }
    match args[0].as_str() {
        "daemon" => cmd_daemon(&args[1..], false),
        "_privsep-worker" => cmd_daemon(&args[1..], true),
        "_privsep-cp-helper" => {
            run_privsep_cp_helper()?;
            Ok(ExitCode::SUCCESS)
        }
        "_mux-master" => {
            run_detached_master_from_stdin()?;
            Ok(ExitCode::SUCCESS)
        }
        "attach" => cmd_collab_ctl(&args[1..], false),
        "handoff" => cmd_collab_ctl(&args[1..], true),
        "blob" => cmd_blob(&args[1..]),
        "auth" => cmd_auth(&args[1..]),
        "pair" => cmd_pair(&args[1..]),
        "join" => cmd_join(&args[1..]),
        "grant" => cmd_grant(&args[1..]),
        "cp" => cmd_cp(&args[1..]),
        "forward" => cmd_forward(&args[1..]),
        "cert" => cmd_cert(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "id" | "whoami" => cmd_id(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "bench-v2" => {
            run_mote2_benchmark_report()?;
            Ok(ExitCode::SUCCESS)
        }
        "exec-serve" => {
            ignore_sigpipe();
            if args.len() < 4 {
                return Err(CliErr::Msg("usage: mote exec-serve <ip:port> <key> <auth_keys>"));
            }
            let addr = parse_sock_addr(&args[1])?;
            let srv_id = load_identity_any(&args[2])?;
            let auth = load_authorized_keys_any(&args[3])?;
            run_mote2_tcp_exec_server(addr, srv_id, auth, Vec::new())?;
            Ok(ExitCode::SUCCESS)
        }
        "serve" => {
            ignore_sigpipe();
            if args.len() < 4 {
                return Err(CliErr::Msg(
                    "usage: mote serve <ip:port> <key> <auth_keys> [shell]",
                ));
            }
            let addr = parse_sock_addr(&args[1])?;
            let srv_id = load_identity_any(&args[2])?;
            let auth = load_authorized_keys_any(&args[3])?;
            let default_sh = resolve_default_shell();
            let shell = args.get(4).map(String::as_str).unwrap_or(&default_sh);
            run_live_server(addr, shell, srv_id, &auth)?;
            Ok(ExitCode::SUCCESS)
        }
        "exec" => {
            if args.len() != 5 {
                return Err(CliErr::Msg(
                    "usage: mote exec <host:port> <key|agent> <pub_hex> <cmd> (quote multi-word commands, or use: mote <host> -- <cmd...>)",
                ));
            }
            let expected_srv = parse_hex_32(&args[3])?;
            let code = run_cli_exec_streaming(
                &args[1],
                &args[2],
                expected_srv,
                &args[4],
                &[],
            )?;
            Ok(ExitCode::from(code))
        }
        "connect" => {
            if args.len() < 4 {
                return Err(CliErr::Msg(
                    "usage: mote connect <host:port> <key|agent> <pub_hex> [--tcp] [-s <name>]",
                ));
            }
            let expected_srv = parse_hex_32(&args[3])?;
            let mut use_tcp = false;
            let mut use_raw = false;
            let mut session = "main";
            let mut i = 4;
            while i < args.len() {
                match args[i].as_str() {
                    "--tcp" => {
                        use_tcp = true;
                        i += 1;
                    }
                    "--raw" => {
                        use_raw = true;
                        i += 1;
                    }
                    "-s" | "--session" => session = next_opt(args, &mut i)?,
                    _ => i += 1,
                }
            }
            let code = if use_raw {
                run_raw_pty_client(&args[1], &args[2], expected_srv, &[])?
            } else if use_tcp {
                run_live_tcp_client_with_cert(&args[1], &args[2], expected_srv, session, &[])?
            } else {
                run_live_client_with_cert(&args[1], &args[2], expected_srv, session, None, &[])?
            };
            Ok(ExitCode::from(code))
        }
        _ => cmd_ssh_style_default(args),
    }
}

fn main() -> ExitCode {
    mark_mote_cli_binary();
    #[cfg(unix)]
    unsafe {
        // Restore default SIGPIPE so piping `mote --help | head` or `mote bench | head -1`
        // terminates cleanly instead of panicking with exit 134 on broken pipe.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(code) => code,
        Err(e) => {
            print_cli_err(e);
            ExitCode::FAILURE
        }
    }
}
