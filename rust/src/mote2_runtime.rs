//! Live MOTE/2 Cross-Platform Runtime (Linux, macOS, Windows):
//! - Binary-clean non-interactive `exec-serve` / `exec` over TCP/443 PQ hybrid handshake
//!   (R1 direct argv for restricted grants, R2 UTC `SystemTime`, R7 binary stdout+stderr,
//!    R8 concurrent bounded 16 MiB pipe drain, R9 single-shot immediate exit & `req_id` correlation)
//! - OpenSSH `ssh-ed25519` key & `authorized_keys` loader + `SSH_AUTH_SOCK` agent support
//! - Optional `MOTE_KNOWN_HOSTS` host-key & `@revoked` verification
//! - MOTE/2 benchmark report (`bench-v2`) with warmed PQ handshake & AEAD round-trip medians

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{random_bytes, CryptoError, IdentityKey, MAX_UDP_PACKET};
use crate::dict::DictCodec;
use crate::mote2_crypto::{
    decode_cookie_retry, split_safe_argv, ClientHandshakeV2, HandshakeReassembler,
    Mote2CryptoError, MoteCert, SealV2Flags, SessionKeysV2, CAP_ALL_INTERACTIVE, CAP_EXEC,
    HS2_MSG_CLIENT_CONFIRM, HS2_MSG_CLIENT_HELLO, HS2_MSG_SERVER_HELLO, PKT_V2_DATA,
    PKT_V2_HANDSHAKE_FRAG,
};
use crate::mote2_features::{
    decode_mote2_frame, encode_mote2_frame, encode_tcp_frame, format_agent_record_json,
    Mote2DaemonHub, Mote2Frame, TcpFrameBuffer, MAX_V2_EXT_DATA, OWNER_HUMAN, STREAM_STDERR,
    STREAM_STDIN, STREAM_STDOUT,
};
use crate::openssh_compat::{
    format_openssh_ed25519_private_key, format_openssh_ed25519_pub, parse_authorized_keys_mixed,
    parse_openssh_ed25519_private_key, parse_target_spec, resolve_host_addr, resolve_ssh_config,
    ssh_agent_list_ed25519, ssh_agent_sign_ed25519, verify_known_hosts, OpenSshError,
};
use crate::varint::{hex_decode_32, CodecError};

pub const MAX_EXEC_CAPTURE_BYTES: usize = 16_777_216;
const MAX_KEY_FILE_BYTES: usize = 65_536;
const MAX_AUTH_FILE_BYTES: usize = 1_048_576;
const EXEC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const EXEC_IO_TIMEOUT: Duration = Duration::from_secs(30);

enum RtErr {
    Io(&'static str, io::Error),
    V2(Mote2CryptoError),
    V1(CryptoError),
    Ssh(OpenSshError),
    Codec(CodecError),
    Msg(&'static str),
    Owned(String),
}

impl From<Mote2CryptoError> for RtErr {
    fn from(e: Mote2CryptoError) -> Self {
        Self::V2(e)
    }
}
impl From<CryptoError> for RtErr {
    fn from(e: CryptoError) -> Self {
        Self::V1(e)
    }
}
impl From<OpenSshError> for RtErr {
    fn from(e: OpenSshError) -> Self {
        Self::Ssh(e)
    }
}
impl From<CodecError> for RtErr {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}
impl From<&'static str> for RtErr {
    fn from(s: &'static str) -> Self {
        Self::Msg(s)
    }
}
impl From<String> for RtErr {
    fn from(s: String) -> Self {
        Self::Owned(s)
    }
}

#[cold]
#[inline(never)]
fn fmt_rt_err(e: RtErr) -> String {
    match e {
        RtErr::Io(ctx, ioe) => format!("{ctx}: {ioe}"),
        RtErr::V2(err) => err.to_string(),
        RtErr::V1(err) => err.to_string(),
        RtErr::Ssh(err) => err.to_string(),
        RtErr::Codec(err) => err.to_string(),
        RtErr::Msg(s) => s.to_owned(),
        RtErr::Owned(s) => s,
    }
}

fn wall_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline(never)]
fn read_text_bounded(path: &str, max_bytes: usize, ctx: &'static str) -> Result<String, RtErr> {
    let mut f = File::open(path).map_err(|e| RtErr::Io(ctx, e))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    buf.zeroize();
                    return Err(RtErr::Msg("file exceeds size limit"));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.zeroize();
                return Err(RtErr::Io(ctx, e));
            }
        }
    }
    String::from_utf8(buf).map_err(|e| {
        e.into_bytes().zeroize();
        RtErr::Msg("invalid UTF-8")
    })
}

pub fn load_identity_any(path: &str) -> Result<IdentityKey, String> {
    let mut text = read_text_bounded(path, MAX_KEY_FILE_BYTES, "read key").map_err(fmt_rt_err)?;
    let res = if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        parse_openssh_ed25519_private_key(&text).map_err(|e| fmt_rt_err(e.into()))
    } else {
        hex_decode_32(&text)
            .map(IdentityKey::from_seed)
            .map_err(|e| fmt_rt_err(e.into()))
    };
    text.zeroize();
    res
}

pub fn load_authorized_keys_any(path: &str) -> Result<Vec<[u8; 32]>, String> {
    let text =
        read_text_bounded(path, MAX_AUTH_FILE_BYTES, "read auth keys").map_err(fmt_rt_err)?;
    parse_authorized_keys_mixed(&text).map_err(|e| fmt_rt_err(e.into()))
}

#[cfg(unix)]
mod exec_sys {
    use super::*;
    use std::ffi::CString;

    fn set_cloexec(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }

    fn set_nonblock(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
    }

    fn make_pipe_cloexec() -> Result<[libc::c_int; 2], RtErr> {
        let mut fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(RtErr::Io("pipe exec", io::Error::last_os_error()));
        }
        set_cloexec(fds[0]);
        set_cloexec(fds[1]);
        Ok(fds)
    }

    fn reap_child(pid: libc::pid_t) -> Result<libc::c_int, RtErr> {
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r == pid {
                return Ok(status);
            }
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(RtErr::Io("wait exec", err));
            }
        }
    }

    fn read_fd_nonblock(
        fd: libc::c_int,
        dst: &mut Vec<u8>,
        open: &mut bool,
        chunk: &mut [u8; 8192],
        limit: usize,
    ) -> Result<(), &'static str> {
        loop {
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                let n = n as usize;
                if dst.len().saturating_add(n) > limit {
                    return Err("exec output exceeded capture limit");
                }
                dst.extend_from_slice(&chunk[..n]);
            } else if n == 0 {
                *open = false;
                return Ok(());
            } else {
                match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock => return Ok(()),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err("exec pipe read failed"),
                }
            }
        }
    }

    /// Ensures `fd` is >= 3 before dup2 onto stdio slots 0/1/2 so closed standard fds cannot collide.
    unsafe fn ensure_above_stdio(fd: libc::c_int) -> libc::c_int {
        if fd < 3 {
            let nfd = libc::fcntl(fd, libc::F_DUPFD, 3);
            if nfd >= 0 {
                libc::close(fd);
                return nfd;
            }
        }
        fd
    }

    #[inline(never)]
    pub(super) fn run_exec_inner(
        command: &str,
        restricted: bool,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        let mut cargs: Vec<CString> = Vec::new();
        if restricted {
            for tok in split_safe_argv(command)? {
                cargs.push(CString::new(tok).map_err(|_| RtErr::Msg("invalid NUL in command"))?);
            }
        } else {
            cargs.push(CString::new("/bin/sh").unwrap());
            cargs.push(CString::new("-c").unwrap());
            cargs.push(CString::new(command).map_err(|_| RtErr::Msg("invalid NUL in command"))?);
        }
        let mut ptrs: Vec<*const libc::c_char> = Vec::with_capacity(cargs.len() + 1);
        for a in &cargs {
            ptrs.push(a.as_ptr());
        }
        ptrs.push(core::ptr::null());

        let out_p = make_pipe_cloexec()?;
        let err_p = match make_pipe_cloexec() {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    libc::close(out_p[0]);
                    libc::close(out_p[1]);
                }
                return Err(e);
            }
        };
        let exec_p = match make_pipe_cloexec() {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    libc::close(out_p[0]);
                    libc::close(out_p[1]);
                    libc::close(err_p[0]);
                    libc::close(err_p[1]);
                }
                return Err(e);
            }
        };

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                for fd in [out_p[0], out_p[1], err_p[0], err_p[1], exec_p[0], exec_p[1]] {
                    libc::close(fd);
                }
            }
            return Err(RtErr::Io("spawn exec", err));
        }

        if pid == 0 {
            unsafe {
                libc::close(out_p[0]);
                libc::close(err_p[0]);
                libc::close(exec_p[0]);

                let ow = ensure_above_stdio(out_p[1]);
                let ew = ensure_above_stdio(err_p[1]);
                let xw = ensure_above_stdio(exec_p[1]);
                set_cloexec(xw);

                let dn = libc::open(b"/dev/null\0".as_ptr().cast(), libc::O_RDONLY);
                if dn >= 0 {
                    if dn != 0 {
                        let _ = libc::dup2(dn, 0);
                        libc::close(dn);
                    }
                }
                let _ = libc::dup2(ow, 1);
                let _ = libc::dup2(ew, 2);
                libc::close(ow);
                libc::close(ew);

                libc::execvp(ptrs[0], ptrs.as_ptr());
                let code = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT)
                    .to_ne_bytes();
                let _ = libc::write(xw, code.as_ptr().cast(), code.len());
                libc::close(xw);
                libc::_exit(127);
            }
        }

        unsafe {
            libc::close(out_p[1]);
            libc::close(err_p[1]);
            libc::close(exec_p[1]);
        }

        // Check if child reported an execvp errno before closing exec_p[0].
        let mut errno_bytes = [0u8; 4];
        let mut got_errno = 0usize;
        while got_errno < 4 {
            let n = unsafe {
                libc::read(
                    exec_p[0],
                    errno_bytes[got_errno..].as_mut_ptr().cast(),
                    4 - got_errno,
                )
            };
            if n > 0 {
                got_errno += n as usize;
            } else if n == 0 {
                break;
            } else if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        unsafe { libc::close(exec_p[0]) };

        if got_errno == 4 {
            unsafe {
                libc::close(out_p[0]);
                libc::close(err_p[0]);
            }
            let _ = reap_child(pid);
            let child_err = io::Error::from_raw_os_error(i32::from_ne_bytes(errno_bytes));
            return Err(RtErr::Io("spawn exec", child_err));
        }

        let out_fd = out_p[0];
        let err_fd = err_p[0];
        set_nonblock(out_fd);
        set_nonblock(err_fd);

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out_open = true;
        let mut err_open = true;
        let mut chunk = [0u8; 8192];
        let mut drain_err: Option<&'static str> = None;

        while (out_open || err_open) && drain_err.is_none() {
            let mut pfds = [
                libc::pollfd {
                    fd: -1,
                    events: libc::POLLIN,
                    revents: 0,
                };
                2
            ];
            let mut nfds = 0usize;
            let out_slot = if out_open {
                pfds[nfds].fd = out_fd;
                let s = nfds;
                nfds += 1;
                Some(s)
            } else {
                None
            };
            let err_slot = if err_open {
                pfds[nfds].fd = err_fd;
                let s = nfds;
                nfds += 1;
                Some(s)
            } else {
                None
            };
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, -1) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                drain_err = Some("exec poll failed");
                break;
            }
            if let Some(s) = out_slot {
                if pfds[s].revents != 0 {
                    if (pfds[s].revents & libc::POLLNVAL) != 0 {
                        drain_err = Some("exec pipe read failed");
                    } else if let Err(msg) = read_fd_nonblock(
                        out_fd,
                        &mut out_buf,
                        &mut out_open,
                        &mut chunk,
                        MAX_EXEC_CAPTURE_BYTES,
                    ) {
                        drain_err = Some(msg);
                    }
                }
            }
            if drain_err.is_none() {
                if let Some(s) = err_slot {
                    if pfds[s].revents != 0 {
                        if (pfds[s].revents & libc::POLLNVAL) != 0 {
                            drain_err = Some("exec pipe read failed");
                        } else if let Err(msg) = read_fd_nonblock(
                            err_fd,
                            &mut err_buf,
                            &mut err_open,
                            &mut chunk,
                            MAX_EXEC_CAPTURE_BYTES,
                        ) {
                            drain_err = Some(msg);
                        }
                    }
                }
            }
        }

        unsafe {
            libc::close(out_fd);
            libc::close(err_fd);
        }

        if let Some(msg) = drain_err {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = reap_child(pid);
            return Err(RtErr::Msg(msg));
        }

        let status = reap_child(pid)?;
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status) as u32
        } else if libc::WIFSIGNALED(status) {
            128u32.saturating_add(libc::WTERMSIG(status) as u32)
        } else {
            1
        };
        Ok((code, out_buf, err_buf))
    }
}

#[cfg(not(unix))]
mod exec_sys {
    use super::*;
    use std::process::{ChildStderr, ChildStdout, Command, Stdio};
    use std::sync::Mutex;

    fn read_pipe_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => return Ok(out),
                Ok(n) => {
                    if out.len().saturating_add(n) > limit {
                        return Err("exec output exceeded capture limit");
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("exec pipe read failed"),
            }
        }
    }

    fn drain_child_pipes_bounded(
        child: &mut std::process::Child,
        stdout_pipe: ChildStdout,
        stderr_pipe: ChildStderr,
        limit: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), RtErr> {
        let child_mu = Mutex::new(child);
        let (stdout_res, stderr_res) = std::thread::scope(|s| {
            let err_handle = s.spawn(|| {
                let r = read_pipe_bounded(stderr_pipe, limit);
                if r.is_err() {
                    if let Ok(mut c) = child_mu.lock() {
                        let _ = c.kill();
                    }
                }
                r
            });
            let out_r = read_pipe_bounded(stdout_pipe, limit);
            if out_r.is_err() {
                if let Ok(mut c) = child_mu.lock() {
                    let _ = c.kill();
                }
            }
            let err_r = err_handle
                .join()
                .unwrap_or(Err("exec stderr reader panicked"));
            (out_r, err_r)
        });
        let child = child_mu
            .into_inner()
            .map_err(|_| RtErr::Msg("exec process lock poisoned"))?;
        match (stdout_res, stderr_res) {
            (Ok(o), Ok(e)) => Ok((o, e)),
            (Err(msg), _) | (_, Err(msg)) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(RtErr::Msg(msg))
            }
        }
    }

    pub(super) fn run_exec_inner(
        command: &str,
        restricted: bool,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        let mut cmd = if restricted {
            let argv = split_safe_argv(command)?;
            let mut c = Command::new(argv[0]);
            for a in &argv[1..] {
                c.arg(a);
            }
            c
        } else {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(command);
            c
        };
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RtErr::Io("spawn exec", e))?;
        let stdout_pipe = child.stdout.take().ok_or("missing exec stdout pipe")?;
        let stderr_pipe = child.stderr.take().ok_or("missing exec stderr pipe")?;
        let (stdout_b, stderr_b) =
            drain_child_pipes_bounded(&mut child, stdout_pipe, stderr_pipe, MAX_EXEC_CAPTURE_BYTES)?;
        let status = child.wait().map_err(|e| RtErr::Io("wait exec", e))?;
        Ok((status.code().unwrap_or(1) as u32, stdout_b, stderr_b))
    }
}

/// R1 + R8: Runs a non-interactive command draining stdout & stderr concurrently via OS pipes
/// with a strict 16 MiB per-stream capture ceiling (failing closed on overflow, direct argv
/// without shell when `restricted == true`).
pub fn run_noninteractive_exec(
    command: &str,
    restricted: bool,
) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    exec_sys::run_exec_inner(command, restricted).map_err(fmt_rt_err)
}

#[inline(never)]
fn write_tcp_frame(conn: &mut TcpStream, pkt: &[u8]) -> Result<(), RtErr> {
    if pkt.is_empty() || pkt.len() > MAX_UDP_PACKET {
        return Err(RtErr::V2(Mote2CryptoError::PacketTooLarge));
    }
    let mut frame = [0u8; 2 + MAX_UDP_PACKET];
    frame[..2].copy_from_slice(&(pkt.len() as u16).to_be_bytes());
    frame[2..2 + pkt.len()].copy_from_slice(pkt);
    conn.write_all(&frame[..2 + pkt.len()])
        .map_err(|e| RtErr::Io("tcp send", e))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn stream_exec_bytes(
    hub: &mut Mote2DaemonHub,
    ecid: u64,
    req_id: u64,
    stream: u8,
    bytes: &[u8],
    conn: &mut TcpStream,
    epoch: Instant,
    pkt_buf: &mut Vec<u8>,
) -> Result<(), RtErr> {
    let mut off = 0usize;
    while off < bytes.len() {
        let take = (bytes.len() - off).min(MAX_V2_EXT_DATA);
        let eof = off + take >= bytes.len();
        let now_us = epoch.elapsed().as_micros() as u64;
        hub.seal_to_client_into(
            ecid,
            &Mote2Frame::ExecData {
                req_id,
                stream,
                eof,
                data: bytes[off..off + take].to_vec(),
            },
            now_us,
            pkt_buf,
        )?;
        write_tcp_frame(conn, pkt_buf)?;
        off += take;
    }
    Ok(())
}

pub fn run_mote2_tcp_exec_server(
    bind_addr: SocketAddr,
    server_id: IdentityKey,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Result<(), String> {
    run_mote2_tcp_exec_server_inner(bind_addr, server_id, authorized_clients, trusted_cas)
        .map_err(fmt_rt_err)
}

#[inline(never)]
fn run_mote2_tcp_exec_server_inner(
    bind_addr: SocketAddr,
    server_id: IdentityKey,
    authorized_clients: Vec<[u8; 32]>,
    trusted_cas: Vec<[u8; 32]>,
) -> Result<(), RtErr> {
    if authorized_clients.is_empty() && trusted_cas.is_empty() {
        return Err(RtErr::V2(Mote2CryptoError::UnauthorizedPeer));
    }
    let cookie_sec = Zeroizing::new(random_bytes::<32>()?);
    let mut hub = Mote2DaemonHub::new(server_id, *cookie_sec, false, authorized_clients, trusted_cas);
    let listener = TcpListener::bind(bind_addr).map_err(|e| RtErr::Io("tcp bind", e))?;
    let (mut conn, _) = listener.accept().map_err(|e| RtErr::Io("tcp accept", e))?;
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT));
    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));

    let epoch = Instant::now();
    let mut tb = TcpFrameBuffer::new();
    let mut rx = [0u8; 4096];
    let mut pkt_buf = Vec::with_capacity(MAX_UDP_PACKET);
    let mut established_cid: Option<u64> = None;

    loop {
        let elapsed = epoch.elapsed();
        if elapsed >= EXEC_HANDSHAKE_TIMEOUT {
            return Err(RtErr::Msg("exec handshake timeout"));
        }
        let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT - elapsed));
        let n = conn.read(&mut rx).map_err(|e| RtErr::Io("tcp recv", e))?;
        if n == 0 {
            return Ok(());
        }
        let pkts = tb.push_and_drain(&rx[..n])?;
        let now_us = epoch.elapsed().as_micros() as u64;
        let now_s = wall_unix_seconds();

        for p in pkts {
            if p.is_empty() {
                return Err(RtErr::Msg("empty tcp frame"));
            }
            if p[0] == PKT_V2_HANDSHAKE_FRAG {
                if established_cid.is_some() {
                    return Err(RtErr::Msg("unexpected handshake after confirm"));
                }
                if let Some((mtype, hsid, full)) = hub.reassembler.push(1, &p, now_us)? {
                    if mtype == HS2_MSG_CLIENT_HELLO {
                        let sx = Zeroizing::new(random_bytes::<32>()?);
                        let km = Zeroizing::new(random_bytes::<32>()?);
                        let sn = random_bytes::<16>()?;
                        let shf =
                            hub.on_client_hello2(&full, hsid, 1, *sx, *km, sn, now_us, now_s)?;
                        for sf in &shf {
                            write_tcp_frame(&mut conn, sf)?;
                        }
                    } else if mtype == HS2_MSG_CLIENT_CONFIRM {
                        established_cid = Some(hub.on_client_confirm2(&full, 1, now_us, now_s)?);
                    } else {
                        return Err(RtErr::Msg("unexpected handshake message"));
                    }
                }
            } else if p[0] == PKT_V2_DATA {
                let ecid = established_cid.ok_or("data before handshake confirm")?;
                let (rcid, frame) = hub.on_data_packet(&p, 1, now_us)?;
                if rcid != ecid {
                    return Err(RtErr::V2(Mote2CryptoError::CidMismatch));
                }
                if let Mote2Frame::ExecReq { req_id, command } = frame {
                    let restricted = hub
                        .clients
                        .iter()
                        .find(|c| c.cid == ecid)
                        .map(|c| !c.allowed_cmd_prefix.is_empty())
                        .unwrap_or(true);
                    let (code, stdout_b, stderr_b) =
                        exec_sys::run_exec_inner(&command, restricted)?;
                    stream_exec_bytes(
                        &mut hub,
                        ecid,
                        req_id,
                        STREAM_STDOUT,
                        &stdout_b,
                        &mut conn,
                        epoch,
                        &mut pkt_buf,
                    )?;
                    stream_exec_bytes(
                        &mut hub,
                        ecid,
                        req_id,
                        STREAM_STDERR,
                        &stderr_b,
                        &mut conn,
                        epoch,
                        &mut pkt_buf,
                    )?;
                    let exit_now_us = epoch.elapsed().as_micros() as u64;
                    hub.seal_to_client_into(
                        ecid,
                        &Mote2Frame::ExecExit {
                            req_id,
                            exit_code: code,
                        },
                        exit_now_us,
                        &mut pkt_buf,
                    )?;
                    write_tcp_frame(&mut conn, &pkt_buf)?;
                    let _ = conn.flush();
                    return Ok(());
                }
                return Err(RtErr::Msg("unexpected MOTE/2 exec-serve frame"));
            } else {
                return Err(RtErr::Msg("unexpected MOTE/2 packet type"));
            }
        }
    }
}

pub fn run_mote2_tcp_exec_client(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
) -> Result<u8, String> {
    run_mote2_tcp_exec_client_inner(target_spec, key_path, expected_server_pub, command)
        .map_err(fmt_rt_err)
}

#[inline(never)]
fn run_mote2_tcp_exec_client_inner(
    target_spec: &str,
    key_path: &str,
    expected_server_pub: [u8; 32],
    command: &str,
) -> Result<u8, RtErr> {
    let pt = parse_target_spec(target_spec, 4242)?;
    if let Ok(kh_path) = std::env::var("MOTE_KNOWN_HOSTS") {
        if !kh_path.is_empty() {
            let kh_text = read_text_bounded(&kh_path, MAX_AUTH_FILE_BYTES, "read known_hosts")?;
            verify_known_hosts(&kh_text, &pt.host, pt.port, &expected_server_pub)?;
        }
    }
    let addr = resolve_host_addr(&pt.host, pt.port)?;

    let (hs, ch_frags) = if key_path == "agent" {
        let sock = std::env::var("SSH_AUTH_SOCK").map_err(|_| "SSH_AUTH_SOCK not set")?;
        let keys = ssh_agent_list_ed25519(&sock)?;
        let pub_k = *keys.first().ok_or("no ssh-ed25519 key in ssh-agent")?;
        let x_seed = Zeroizing::new(random_bytes::<32>()?);
        let kd = Zeroizing::new(random_bytes::<32>()?);
        let kz = Zeroizing::new(random_bytes::<32>()?);
        let cnonce = random_bytes::<16>()?;
        let (mut h, sign_in) = ClientHandshakeV2::prepare_external(
            pub_k,
            expected_server_pub,
            *x_seed,
            *kd,
            *kz,
            cnonce,
            [0u8; 16],
            CAP_EXEC,
            "exec",
            &[],
        )?;
        let sig = ssh_agent_sign_ed25519(&sock, &pub_k, &sign_in)?;
        let frags = h.attach_external_sig(&sig)?;
        (h, frags)
    } else {
        let cli_id = load_identity_any(key_path)?;
        let x_seed = Zeroizing::new(random_bytes::<32>()?);
        let kd = Zeroizing::new(random_bytes::<32>()?);
        let kz = Zeroizing::new(random_bytes::<32>()?);
        let cnonce = random_bytes::<16>()?;
        ClientHandshakeV2::start(
            &cli_id,
            expected_server_pub,
            *x_seed,
            *kd,
            *kz,
            cnonce,
            [0u8; 16],
            CAP_EXEC,
            "exec",
            &[],
        )?
    };

    let mut conn = TcpStream::connect_timeout(&addr, EXEC_HANDSHAKE_TIMEOUT)
        .map_err(|e| RtErr::Io("tcp connect", e))?;
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT));
    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));

    for f in &ch_frags {
        write_tcp_frame(&mut conn, f)?;
    }

    let epoch = Instant::now();
    let mut tb = TcpFrameBuffer::new();
    let mut reasm = HandshakeReassembler::new();
    let mut rx = [0u8; 4096];
    let sh_bytes = loop {
        let elapsed = epoch.elapsed();
        if elapsed >= EXEC_HANDSHAKE_TIMEOUT {
            return Err(RtErr::Msg("MOTE/2 handshake timeout"));
        }
        let _ = conn.set_read_timeout(Some(EXEC_HANDSHAKE_TIMEOUT - elapsed));
        let n = conn.read(&mut rx).map_err(|e| RtErr::Io("tcp recv", e))?;
        if n == 0 {
            return Err(RtErr::Msg("unexpected EOF during MOTE/2 handshake"));
        }
        let pkts = tb.push_and_drain(&rx[..n])?;
        let now_us = epoch.elapsed().as_micros() as u64;
        let mut found = None;
        for p in pkts {
            if p.is_empty() || p[0] != PKT_V2_HANDSHAKE_FRAG {
                return Err(RtErr::Msg("unexpected packet during MOTE/2 handshake"));
            }
            if let Some((mtype, hsid, body)) = reasm.push(1, &p, now_us)? {
                if mtype != HS2_MSG_SERVER_HELLO || hsid != hs.hs_id {
                    return Err(RtErr::Msg("unexpected ServerHello2 message or handshake ID"));
                }
                found = Some(body);
                break;
            }
        }
        if let Some(b) = found {
            break b;
        }
    };

    let now_est = epoch.elapsed().as_micros() as u64;
    let (mut keys, _, cc_frags) = hs.finish(&sh_bytes, now_est)?;
    for cf in &cc_frags {
        write_tcp_frame(&mut conn, cf)?;
    }

    let mut req_raw = Vec::with_capacity(64 + command.len());
    encode_mote2_frame(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: command.to_owned(),
        },
        &mut req_raw,
    );
    let mut codec = DictCodec::new();
    let mut comp_buf = Vec::new();
    let compressed = codec.compress_into(&req_raw, &mut comp_buf);
    let wire: &[u8] = if compressed { &comp_buf } else { &req_raw };
    let mut dpkt = Vec::with_capacity(MAX_UDP_PACKET);
    keys.seal_packet_policy_into(
        SealV2Flags {
            is_server: false,
            compressed,
        },
        wire,
        now_est,
        &mut dpkt,
    )?;
    write_tcp_frame(&mut conn, &dpkt)?;

    let _ = conn.set_read_timeout(None);

    let mut out_io = io::stdout().lock();
    let mut err_io = io::stderr().lock();
    let mut open_buf = Vec::with_capacity(MAX_UDP_PACKET);
    let mut decomp_buf = Vec::with_capacity(MAX_UDP_PACKET);
    loop {
        let n = conn.read(&mut rx).map_err(|e| RtErr::Io("tcp recv", e))?;
        if n == 0 {
            return Err(RtErr::Msg("unexpected EOF before ExecExit"));
        }
        let pkts = tb.push_and_drain(&rx[..n])?;
        let now_us = epoch.elapsed().as_micros() as u64;
        for p in pkts {
            let (_, _, is_comp) = keys.open_packet_into(false, &p, now_us, &mut open_buf)?;
            let plain: &[u8] = if is_comp {
                codec.decompress_zstd_into(&open_buf, &mut decomp_buf)?;
                &decomp_buf
            } else {
                &open_buf
            };
            match decode_mote2_frame(plain)? {
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDOUT,
                    data,
                    ..
                } => out_io
                    .write_all(&data)
                    .map_err(|e| RtErr::Io("stdout", e))?,
                Mote2Frame::ExecData {
                    req_id: 1,
                    stream: STREAM_STDERR,
                    data,
                    ..
                } => err_io
                    .write_all(&data)
                    .map_err(|e| RtErr::Io("stderr", e))?,
                Mote2Frame::ExecExit {
                    req_id: 1,
                    exit_code,
                } => {
                    let _ = out_io.flush();
                    let _ = err_io.flush();
                    return Ok(exit_code.min(255) as u8);
                }
                _ => return Err(RtErr::Msg("unexpected MOTE/2 exec frame")),
            }
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn bench_pq_handshake_round(
    hub: &mut Mote2DaemonHub,
    cli_id: &IdentityKey,
    srv_pub: [u8; 32],
    cnonce: [u8; 16],
    snonce: [u8; 16],
    cookie: [u8; 16],
    cert_bytes: &[u8],
) -> Result<(SessionKeysV2, u64, usize), RtErr> {
    let (hs, frags) = ClientHandshakeV2::start(
        cli_id,
        srv_pub,
        [0xA4; 32],
        [0xA5; 32],
        [0xA6; 32],
        cnonce,
        cookie,
        CAP_ALL_INTERACTIVE,
        "main",
        cert_bytes,
    )?;
    let mut hs_bytes = 0usize;
    let mut ch = None;
    for f in &frags {
        hs_bytes += f.len();
        if let Some(m) = hub.reassembler.push(1, f, 2000)? {
            ch = Some(m);
        }
    }
    let (_, hsid, ch_b) = ch.ok_or("missing ch")?;
    let shf = hub.on_client_hello2(&ch_b, hsid, 1, [0xC4; 32], [0xC5; 32], snonce, 2000, 500)?;
    let mut cr = HandshakeReassembler::new();
    let mut sh = None;
    for f in &shf {
        hs_bytes += f.len();
        if let Some(m) = cr.push(1, f, 2500)? {
            sh = Some(m);
        }
    }
    let (_, _, sh_b) = sh.ok_or("missing sh")?;
    let (cli_keys, _, ccf) = hs.finish(&sh_b, 3000)?;
    hs_bytes += ccf[0].len();
    let (_, _, ccb) = hub
        .reassembler
        .push(1, &ccf[0], 3100)?
        .ok_or("missing cc")?;
    let cid = hub.on_client_confirm2(&ccb, 1, 3100, 500)?;
    Ok((cli_keys, cid, hs_bytes))
}

pub fn run_mote2_benchmark_report() -> Result<(), String> {
    run_mote2_benchmark_report_inner().map_err(fmt_rt_err)
}

#[inline(never)]
fn run_mote2_benchmark_report_inner() -> Result<(), RtErr> {
    let srv_id = IdentityKey::from_seed([0x21; 32]);
    let ca_id = IdentityKey::from_seed([0x31; 32]);
    let cli_id = IdentityKey::from_seed([0x41; 32]);
    let srv_pub = srv_id.public;
    let ca_pub = ca_id.public;

    let pub_line = format_openssh_ed25519_pub(&cli_id.public, "mote2@host");
    let pem = format_openssh_ed25519_private_key(&[0x41; 32], &cli_id.public, "mote2@host");
    let cli_from_pem = parse_openssh_ed25519_private_key(&pem)?;
    let auth = parse_authorized_keys_mixed(&format!("{pub_line}\n"))?;
    let cfg = resolve_ssh_config("Host prod\n HostName 127.0.0.1\n Port 4242\n", "prod");
    let kh = format!(
        "[127.0.0.1]:4242 {}\n",
        format_openssh_ed25519_pub(&srv_pub, "")
    );
    verify_known_hosts(&kh, &cfg.hostname, cfg.port, &srv_pub)?;

    let mut hub = Mote2DaemonHub::new(srv_id, [0x99; 32], true, auth.clone(), vec![ca_pub]);
    let cert = MoteCert::issue(&ca_id, cli_id.public, 1, 0, 9999, CAP_ALL_INTERACTIVE, "")?;
    let cert_bytes = cert.encode()?;

    let t0 = Instant::now();
    let (_, frags0) = ClientHandshakeV2::start(
        &cli_from_pem,
        srv_pub,
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        [0xB1; 16],
        [0u8; 16],
        CAP_ALL_INTERACTIVE,
        "main",
        &cert_bytes,
    )?;
    let mut ch0 = None;
    for f in &frags0 {
        if let Some(m) = hub.reassembler.push(1, f, 1000)? {
            ch0 = Some(m);
        }
    }
    let (_, hsid0, ch0_b) = ch0.ok_or("missing ch0")?;
    let retry = hub.on_client_hello2(
        &ch0_b,
        hsid0,
        1,
        [0xC1; 32],
        [0xC2; 32],
        [0xC3; 16],
        1000,
        500,
    )?;
    let (_, cookie) = decode_cookie_retry(&retry[0])?;

    let t_hs = Instant::now();
    let (mut cli_keys, cid, hs_bytes) = bench_pq_handshake_round(
        &mut hub,
        &cli_from_pem,
        srv_pub,
        [0xB1; 16],
        [0xC6; 16],
        cookie,
        &cert_bytes,
    )?;
    let hs_us = t_hs.elapsed().as_micros();

    cli_keys.rekey_advance(false, 4000)?;
    let mut raw_f = Vec::with_capacity(64);
    encode_mote2_frame(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: "uname -a".into(),
        },
        &mut raw_f,
    );
    let (_, _, dpkt) = cli_keys.seal_packet_policy(
        SealV2Flags {
            is_server: false,
            compressed: false,
        },
        &raw_f,
        4000,
    )?;
    let tcp_wire = encode_tcp_frame(&dpkt)?;
    let mut tb = TcpFrameBuffer::new();
    let drained = tb.push_and_drain(&tcp_wire)?;
    let _ = hub.on_data_packet(&drained[0], 1, 4100)?;
    let s_pkt = hub.seal_to_client(
        cid,
        &Mote2Frame::ExecExit {
            req_id: 1,
            exit_code: 0,
        },
        4150,
    )?;
    let _ = cli_keys.open_packet(false, &s_pkt, 4200)?;
    let agent_js = format_agent_record_json("main", 1, OWNER_HUMAN, "/", "ready");
    let audit_ok = hub.audit.verify(&srv_pub);
    let total_us = t0.elapsed().as_micros();

    // Warmed 50x PQ hybrid handshake median
    const PQ_ITERS: usize = 50;
    let mut pq_ns = Vec::with_capacity(PQ_ITERS);
    for i in 0..PQ_ITERS {
        let mut h = Mote2DaemonHub::new(
            IdentityKey::from_seed([0x21; 32]),
            [0x99; 32],
            false,
            auth.clone(),
            vec![ca_pub],
        );
        let cn = [(i as u8).wrapping_add(1); 16];
        let sn = [(i as u8).wrapping_add(0x81); 16];
        let t_it = Instant::now();
        let _ = bench_pq_handshake_round(&mut h, &cli_from_pem, srv_pub, cn, sn, [0u8; 16], &cert_bytes)?;
        pq_ns.push(t_it.elapsed().as_nanos() as u64);
    }
    pq_ns.sort_unstable();
    let pq_med_ns = pq_ns[PQ_ITERS / 2];

    // Warmed 1,000x MOTE/2 AEAD data-frame round-trip median/p95
    raw_f.clear();
    encode_mote2_frame(
        &Mote2Frame::ExecReq {
            req_id: 1,
            command: "cat".into(),
        },
        &mut raw_f,
    );
    let mut c_pkt = Vec::with_capacity(MAX_UDP_PACKET);
    let mut s_pkt_buf = Vec::with_capacity(MAX_UDP_PACKET);
    let mut c_open = Vec::with_capacity(MAX_UDP_PACKET);
    let mut c_decomp = Vec::with_capacity(MAX_UDP_PACKET);
    let mut cli_codec = DictCodec::new();
    cli_keys.seal_packet_policy_into(
        SealV2Flags {
            is_server: false,
            compressed: false,
        },
        &raw_f,
        5000,
        &mut c_pkt,
    )?;
    let _ = hub.on_data_packet(&c_pkt, 1, 5050)?;

    let req_frame = Mote2Frame::ExecData {
        req_id: 1,
        stream: STREAM_STDIN,
        eof: false,
        data: vec![0x4Du8; 128],
    };
    let resp_frame = Mote2Frame::ExecData {
        req_id: 1,
        stream: STREAM_STDOUT,
        eof: false,
        data: vec![0x54u8; 128],
    };
    const AEAD_ITERS: usize = 1000;
    let mut aead_ns = Vec::with_capacity(AEAD_ITERS);
    let mut now_t = 10_000u64;
    for _ in 0..AEAD_ITERS {
        now_t += 100;
        let t_it = Instant::now();
        raw_f.clear();
        encode_mote2_frame(&req_frame, &mut raw_f);
        cli_keys.seal_packet_policy_into(
            SealV2Flags {
                is_server: false,
                compressed: false,
            },
            &raw_f,
            now_t,
            &mut c_pkt,
        )?;
        let _ = hub.on_data_packet(&c_pkt, 1, now_t + 10)?;
        hub.seal_to_client_into(cid, &resp_frame, now_t + 20, &mut s_pkt_buf)?;
        let (_, _, comp) = cli_keys.open_packet_into(false, &s_pkt_buf, now_t + 30, &mut c_open)?;
        let plain: &[u8] = if comp {
            cli_codec.decompress_zstd_into(&c_open, &mut c_decomp)?;
            &c_decomp
        } else {
            &c_open
        };
        let _ = decode_mote2_frame(plain)?;
        aead_ns.push(t_it.elapsed().as_nanos() as u64);
    }
    aead_ns.sort_unstable();
    let aead_med_ns = aead_ns[AEAD_ITERS / 2];
    let aead_p95_ns = aead_ns[(AEAD_ITERS * 95) / 100];

    println!(
        "MOTE/2 Post-Quantum + OpenSSH-Compatible Report [Rust Production]\n\
         =================================================================\n\
         \x20 ML-KEM-768 + X25519 PQ handshake: {hs_bytes} bytes ({hs_us} us, <=1200B MTU frags)\n\
         \x20 Stateless cookie retry size:      {} bytes\n\
         \x20 Rekey epoch verified:             epoch={}\n\
         \x20 Agent stream JSON bytes:          {} bytes\n\
         \x20 Signed AuditLog verified?:        {audit_ok} (total {total_us} us)\n\
         Steady-State MOTE/2 Microbenchmarks (warmed):\n\
         \x20 PQ handshake 3-msg (50x med):     {}.{} us ({hs_bytes} bytes)\n\
         \x20 AEAD frame RTT (1000x med/p95):   {}.{} / {}.{} us",
        retry[0].len(),
        cli_keys.epoch,
        agent_js.len(),
        pq_med_ns / 1000,
        (pq_med_ns % 1000) / 100,
        aead_med_ns / 1000,
        (aead_med_ns % 1000) / 100,
        aead_p95_ns / 1000,
        (aead_p95_ns % 1000) / 100,
    );
    Ok(())
}
