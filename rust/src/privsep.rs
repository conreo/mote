//! OS Syscall Sandboxing & Multi-Process Privilege Separation (`--privsep`):
//! - Linux (`x86_64` / `aarch64`): Kernel `seccomp-bpf` filters with strict `AUDIT_ARCH` check
//!   (both daemon-safe denylist for `--sandbox` AND strict `no-exec`/`no-fork` filter for the
//!   isolated network/crypto worker process — blocking `execve`/`execveat`/`fork`/`vfork`/
//!   non-thread `clone`/`clone3` while allowing `std::thread::spawn` via `CLONE_THREAD`).
//! - macOS: Apple Seatbelt (`sandbox_init`) denying `process-exec*` and `process-fork` in the
//!   isolated network/crypto worker process.
//! - Windows: Job Object with `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` + `KILL_ON_JOB_CLOSE` so
//!   the isolated network/crypto worker cannot spawn child processes.
//! - Authenticated Monitor <-> Worker IPC broker (`ExecBrokerServer` / `ExecBrokerClient`):
//!   under `mote daemon --privsep`, the 32-byte bearer token & loopback address are passed over
//!   an anonymous stdin pipe (never in `/proc/<pid>/environ` or argv), concurrency is strictly
//!   bounded via `ActiveSlotGuard`, and loopback peer identity is enforced on both sides.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::daemon::ActiveSlotGuard;
use crate::mote2_crypto::ct_eq_32;
use crate::mote2_features::MAX_TCP_EXT_DATA;
#[cfg(unix)]
use crate::mote2_runtime::run_noninteractive_exec_cancellable_as_user;
#[cfg(not(unix))]
use crate::mote2_runtime::run_noninteractive_exec_with_stdin_as_user;
use crate::mote2_runtime::{
    fmt_rt_err, graceful_drain_after_exit, ignore_sigpipe, is_would_block, RtErr,
    StreamingExecProcess, MAX_EXEC_CAPTURE_BYTES,
};
use crate::openssh_compat::is_valid_os_username;
use crate::pty_sys::{resolve_default_shell, LineMode, PtyExit, PtyProcess};

// ============================================================================
// 1. Cross-Platform Kernel Syscall Sandboxing (Linux seccomp-bpf / macOS / Windows)
// ============================================================================

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_seccomp {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

    // `struct seccomp_data` field offsets (ABI-fixed on little-endian x86_64 & aarch64)
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0_LO: u32 = 16;

    const CLONE_THREAD: u32 = 0x0001_0000;
    // CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET
    const CLONE_NEW_ALL: u32 = 0x7E02_0000;

    const SYS_CLONE3: u32 = 435; // identical on x86_64 and aarch64

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "x86_64")]
    const SYS_CLONE: u32 = 56;

    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
    #[cfg(target_arch = "aarch64")]
    const SYS_CLONE: u32 = 220;

    /// Dangerous syscalls NEVER needed by a remote shell daemon (even when spawning shells).
    #[cfg(target_arch = "x86_64")]
    const DAEMON_DENY_SYSCALLS: &[u32] = &[
        101, // ptrace
        165, // mount
        166, // umount2
        272, // unshare
        308, // setns
        321, // bpf
        246, // kexec_load
        320, // kexec_file_load
        175, // init_module
        313, // finit_module
        176, // delete_module
        169, // reboot
        161, // chroot
        155, // pivot_root
        310, // process_vm_readv
        311, // process_vm_writev
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        323, // userfaultfd
        250, // keyctl
    ];

    /// Additional syscalls denied inside the `--privsep` network/parser worker:
    /// blocks executing binaries (`execve`/`execveat`), `fork`/`vfork`, and `memfd_create`/`memfd_secret`.
    #[cfg(target_arch = "x86_64")]
    const WORKER_EXTRA_DENY_SYSCALLS: &[u32] = &[
        59,  // execve
        322, // execveat
        57,  // fork
        58,  // vfork
        319, // memfd_create
        447, // memfd_secret
    ];

    #[cfg(target_arch = "aarch64")]
    const DAEMON_DENY_SYSCALLS: &[u32] = &[
        117, // ptrace
        40,  // mount
        39,  // umount2
        97,  // unshare
        268, // setns
        280, // bpf
        104, // kexec_load
        294, // kexec_file_load
        105, // init_module
        273, // finit_module
        106, // delete_module
        142, // reboot
        51,  // chroot
        41,  // pivot_root
        270, // process_vm_readv
        271, // process_vm_writev
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        282, // userfaultfd
        219, // keyctl
    ];

    #[cfg(target_arch = "aarch64")]
    const WORKER_EXTRA_DENY_SYSCALLS: &[u32] = &[
        221, // execve
        281, // execveat
        279, // memfd_create
        447, // memfd_secret
    ];

    #[cold]
    #[inline(never)]
    fn install_denylist(denied: &[u32], strict_worker: bool) -> Result<(), RtErr> {
        let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xFFFF);
        let enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & 0xFFFF);
        let mut insns = Vec::with_capacity(denied.len() + 16);
        // 1. Validate architecture strictly (blocks x32 / ia32 compat syscall table bypasses).
        insns.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        });
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: EXPECTED_ARCH,
        });
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });

        // 2. Load syscall number.
        insns.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        });

        // 2b. In strict worker mode, force glibc `pthread_create` (`clone3`) to fall back to
        //     `clone` via `ENOSYS`, and allow `clone` ONLY for threads (`CLONE_THREAD`) without
        //     namespace flags — blocking `libc::fork()` / `posix_spawn()` / `clone(SIGCHLD)` on
        //     BOTH x86_64 and aarch64 while keeping `std::thread::spawn` functional!
        if strict_worker {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: SYS_CLONE3,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: enosys,
            });
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 5,
                k: SYS_CLONE,
            });
            insns.push(SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            });
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 2,
                k: CLONE_THREAD,
            });
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 1,
                jf: 0,
                k: CLONE_NEW_ALL,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: eperm,
            });
        }

        // 3. Jump to EPERM return for every denied syscall.
        let total_denied = denied.len();
        for (idx, &nr) in denied.iter().enumerate() {
            let remaining = (total_denied - 1 - idx) as u8;
            // If equal -> skip remaining checks + ALLOW instruction (remaining + 1) to hit EPERM.
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: remaining + 1,
                jf: 0,
                k: nr,
            });
        }

        // 4. Default allow; tail instruction returns EPERM.
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm,
        });

        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(RtErr::Io("PR_SET_NO_NEW_PRIVS", io::Error::last_os_error()));
        }
        let prog = SockFprog {
            len: insns.len() as u16,
            filter: insns.as_ptr(),
        };
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
            )
        } != 0
        {
            return Err(RtErr::Io("seccomp-bpf", io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn install_daemon_filter() -> Result<(), RtErr> {
        install_denylist(DAEMON_DENY_SYSCALLS, false)
    }

    pub fn install_worker_filter() -> Result<(), RtErr> {
        let mut all =
            Vec::with_capacity(DAEMON_DENY_SYSCALLS.len() + WORKER_EXTRA_DENY_SYSCALLS.len());
        all.extend_from_slice(DAEMON_DENY_SYSCALLS);
        all.extend_from_slice(WORKER_EXTRA_DENY_SYSCALLS);
        install_denylist(&all, true)
    }
}

/// Apply daemon-safe kernel syscall hardening (`seccomp-bpf` denylist on Linux blocking
/// `ptrace`/`mount`/`bpf`/`unshare`/`io_uring`/module-load while permitting PTY/shell exec).
#[cold]
#[inline(never)]
pub fn apply_daemon_seccomp() -> Result<(), String> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_seccomp::install_daemon_filter().map_err(fmt_rt_err)
    }
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        Ok(())
    }
}

/// Apply strict `--privsep` network-worker OS sandbox preventing ALL binary execution / child
/// spawning:
/// - Linux: `seccomp-bpf` denying `execve`/`execveat`/`fork`/`vfork`/non-thread `clone`/`clone3`/
///   `memfd_create`/`memfd_secret` + kernel-attack syscalls while preserving `CLONE_THREAD`.
/// - macOS: Apple Seatbelt (`sandbox_init`) denying `process-exec*` and `process-fork`.
/// - Windows: Job Object enforcing `ActiveProcessLimit = 1` + `KILL_ON_JOB_CLOSE`.
#[cold]
#[inline(never)]
pub fn apply_strict_worker_sandbox() -> Result<(), String> {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_seccomp::install_worker_filter().map_err(fmt_rt_err)
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn sandbox_init(
                profile: *const libc::c_char,
                flags: u64,
                errorbuf: *mut *mut libc::c_char,
            ) -> libc::c_int;
            fn sandbox_free_error(errorbuf: *mut libc::c_char);
        }
        let profile = b"(version 1)(allow default)(deny process-exec*)(deny process-fork)\0";
        let mut errbuf: *mut libc::c_char = core::ptr::null_mut();
        let rc = unsafe { sandbox_init(profile.as_ptr() as *const libc::c_char, 0, &mut errbuf) };
        if rc != 0 {
            let msg = if !errbuf.is_null() {
                let s = unsafe { std::ffi::CStr::from_ptr(errbuf) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sandbox_free_error(errbuf) };
                s
            } else {
                "Seatbelt sandbox_init failed".to_owned()
            };
            return Err(msg);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        unsafe {
            let job = CreateJobObjectW(core::ptr::null(), core::ptr::null());
            if job.is_null() {
                return Err(fmt_rt_err(RtErr::Io(
                    "CreateJobObjectW",
                    io::Error::last_os_error(),
                )));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
            info.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = 1;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                let err = io::Error::last_os_error();
                CloseHandle(job);
                return Err(fmt_rt_err(RtErr::Io("SetInformationJobObject", err)));
            }
            if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                let err = io::Error::last_os_error();
                CloseHandle(job);
                return Err(fmt_rt_err(RtErr::Io("AssignProcessToJobObject", err)));
            }
        }
        Ok(())
    }
    #[cfg(not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        target_os = "macos",
        windows
    )))]
    {
        Ok(())
    }
}

// ============================================================================
// 2. Authenticated Privsep Monitor <-> Sandboxed Worker Exec Broker & Pipe Bootstrap
// ============================================================================

const IPC_MAGIC: &[u8; 4] = b"MPS1";
const IPC_EXEC_STREAM_MAGIC: &[u8; 4] = b"MPS2";
const IPC_PTY_MAGIC: &[u8; 4] = b"MPP1";
/// Monitor <-> Worker IPC magic for dynamic `--authorized-keys-command` lookup under `--privsep`.
pub const IPC_AUTH_CMD_MAGIC: &[u8; 4] = b"MAK1";
const BOOTSTRAP_MAGIC: &[u8; 4] = b"MPB1";
const MAX_IPC_CMD_LEN: usize = 4096;
const MAX_IPC_USER_LEN: usize = 32;
const MAX_BROKER_CONNS: usize = 32;
const MAX_BROKER_PTYS: usize = 32;
const BROKER_REQ_DEADLINE: Duration = Duration::from_secs(15);

const PTY_MSG_IN: u8 = 0x01;
const PTY_MSG_RESIZE: u8 = 0x02;
const PTY_MSG_SIGNAL: u8 = 0x03;
const PTY_MSG_CLOSE: u8 = 0x04;
const PTY_MSG_OUT: u8 = 0x81;
const PTY_MSG_MODE: u8 = 0x82;
const PTY_MSG_EXIT: u8 = 0x83;
const PTY_MSG_EOF: u8 = 0x84;
const MAX_PTY_IPC_PAYLOAD: usize = 16_384;
const MAX_PTY_IPC_TX_BUF: usize = 262_144;
const MAX_PTY_IPC_IN_BUF: usize = 65_536;

// MPS2 full-duplex streaming exec IPC frame tags (Worker <-> Monitor)
const EXEC_MSG_STDIN: u8 = 0x01;
const EXEC_MSG_STDIN_EOF: u8 = 0x02;
const EXEC_MSG_SIGNAL: u8 = 0x03;
const EXEC_MSG_CLOSE: u8 = 0x04;
const EXEC_MSG_STDOUT: u8 = 0x81;
const EXEC_MSG_STDERR: u8 = 0x82;
const EXEC_MSG_STDOUT_EOF: u8 = 0x83;
const EXEC_MSG_STDERR_EOF: u8 = 0x84;
const EXEC_MSG_EXIT: u8 = 0x85;
const MAX_EXEC_IPC_PAYLOAD: usize = 16_384;
const MAX_EXEC_IPC_TX_BUF: usize = 131_072;
const MAX_EXEC_IPC_IN_BUF: usize = 65_536;

fn encode_line_mode(m: LineMode) -> u8 {
    match m {
        LineMode::Unknown => 0,
        LineMode::CanonicalEcho => 1,
        LineMode::CanonicalNoEcho => 2,
        LineMode::Raw => 3,
    }
}

fn decode_line_mode(b: u8) -> LineMode {
    match b {
        1 => LineMode::CanonicalEcho,
        2 => LineMode::CanonicalNoEcho,
        3 => LineMode::Raw,
        _ => LineMode::Unknown,
    }
}

fn push_pty_ipc_frame(dst: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    debug_assert!(payload.len() <= MAX_PTY_IPC_PAYLOAD);
    dst.push(tag);
    dst.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    dst.extend_from_slice(payload);
}

fn flush_tx_buf(conn: &mut TcpStream, tx_buf: &mut Vec<u8>, tx_off: &mut usize) -> io::Result<bool> {
    let mut progressed = false;
    while *tx_off < tx_buf.len() {
        match conn.write(&tx_buf[*tx_off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "privsep pty ipc write zero",
                ))
            }
            Ok(n) => {
                *tx_off += n;
                progressed = true;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_would_block(&e) => break,
            Err(e) => return Err(e),
        }
    }
    if *tx_off == tx_buf.len() {
        tx_buf.clear();
        *tx_off = 0;
    } else if *tx_off >= 4096 {
        tx_buf.drain(..*tx_off);
        *tx_off = 0;
    }
    Ok(progressed)
}

/// Interactive PTY handle inside the sandboxed `--privsep` worker, backed by a real `PtyProcess`
/// owned by the Monitor parent process over an authenticated loopback `MPP1` channel.
pub struct BrokerPty {
    conn: TcpStream,
    rx_buf: Vec<u8>,
    rx_off: usize,
    out_queue: VecDeque<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    line_mode: LineMode,
    remote_eof: bool,
    exit: Option<PtyExit>,
}

impl BrokerPty {
    fn pump_io(&mut self) {
        if flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err() {
            self.remote_eof = true;
        }
        if self.remote_eof || self.out_queue.len() >= MAX_PTY_IPC_TX_BUF {
            return;
        }
        let mut tmp = [0u8; 8192];
        for _ in 0..8 {
            if self.out_queue.len() >= MAX_PTY_IPC_TX_BUF {
                break;
            }
            match self.conn.read(&mut tmp) {
                Ok(0) => {
                    self.remote_eof = true;
                    break;
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    if !self.parse_frames() {
                        self.remote_eof = true;
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.remote_eof = true;
                    break;
                }
            }
        }
        if self.rx_off == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_off = 0;
        } else if self.rx_off >= 4096 {
            self.rx_buf.drain(..self.rx_off);
            self.rx_off = 0;
        }
    }

    fn parse_frames(&mut self) -> bool {
        loop {
            let avail = self.rx_buf.len().saturating_sub(self.rx_off);
            if avail < 3 {
                return true;
            }
            let tag = self.rx_buf[self.rx_off];
            let len = u16::from_le_bytes([
                self.rx_buf[self.rx_off + 1],
                self.rx_buf[self.rx_off + 2],
            ]) as usize;
            if len > MAX_PTY_IPC_PAYLOAD {
                return false;
            }
            if avail < 3 + len {
                return true;
            }
            let start = self.rx_off + 3;
            let end = start + len;
            match tag {
                PTY_MSG_OUT => {
                    self.out_queue.extend(&self.rx_buf[start..end]);
                }
                PTY_MSG_MODE if len == 1 => {
                    self.line_mode = decode_line_mode(self.rx_buf[start]);
                }
                PTY_MSG_EXIT if len == 5 => {
                    let kind = self.rx_buf[start];
                    let val = u32::from_le_bytes([
                        self.rx_buf[start + 1],
                        self.rx_buf[start + 2],
                        self.rx_buf[start + 3],
                        self.rx_buf[start + 4],
                    ]);
                    self.exit = Some(if kind == 1 {
                        PtyExit::Signal(val)
                    } else {
                        PtyExit::Code(val)
                    });
                }
                PTY_MSG_EOF if len == 0 => {
                    self.remote_eof = true;
                }
                _ => return false,
            }
            self.rx_off = end;
        }
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> RawFd {
        self.conn.as_raw_fd()
    }

    pub fn is_eof(&self) -> bool {
        self.remote_eof && self.out_queue.is_empty()
    }

    pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.pump_io();
        if !self.out_queue.is_empty() {
            let n = buf.len().min(self.out_queue.len());
            for b in &mut buf[..n] {
                if let Some(v) = self.out_queue.pop_front() {
                    *b = v;
                }
            }
            return Ok(n);
        }
        if self.remote_eof {
            return Ok(0);
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    pub fn write_nonblocking(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.pump_io();
        if self.remote_eof {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep pty closed",
            ));
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let queued = self.tx_buf.len().saturating_sub(self.tx_off);
        if queued >= MAX_PTY_IPC_IN_BUF {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let take = bytes
            .len()
            .min(MAX_PTY_IPC_PAYLOAD)
            .min(MAX_PTY_IPC_IN_BUF - queued);
        push_pty_ipc_frame(&mut self.tx_buf, PTY_MSG_IN, &bytes[..take]);
        if flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err() {
            self.remote_eof = true;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep pty write failed",
            ));
        }
        Ok(take)
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> io::Result<()> {
        if self.remote_eof {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep pty closed",
            ));
        }
        let mut pl = [0u8; 4];
        pl[0..2].copy_from_slice(&rows.clamp(1, 1000).to_le_bytes());
        pl[2..4].copy_from_slice(&cols.clamp(1, 1000).to_le_bytes());
        push_pty_ipc_frame(&mut self.tx_buf, PTY_MSG_RESIZE, &pl);
        let _ = flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off);
        Ok(())
    }

    pub fn signal(&mut self, sig_code: u8) -> io::Result<()> {
        if self.remote_eof {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep pty closed",
            ));
        }
        push_pty_ipc_frame(&mut self.tx_buf, PTY_MSG_SIGNAL, &[sig_code]);
        let _ = flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off);
        Ok(())
    }

    pub fn line_mode(&self) -> LineMode {
        self.line_mode
    }

    pub fn try_wait(&mut self) -> Option<PtyExit> {
        self.pump_io();
        self.exit
    }
}

impl Drop for BrokerPty {
    fn drop(&mut self) {
        if !self.remote_eof {
            push_pty_ipc_frame(&mut self.tx_buf, PTY_MSG_CLOSE, &[]);
            let _ = flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off);
        }
        let _ = self.conn.shutdown(Shutdown::Both);
    }
}

/// Unified PTY backend: local `PtyProcess` in `--sandbox`/standard mode, or Monitor-owned
/// `BrokerPty` in `--privsep` worker mode (where the network worker cannot call `execve`/`fork`).
pub enum ManagedPty {
    Local(PtyProcess),
    Broker(BrokerPty),
}

impl ManagedPty {
    pub fn spawn(
        shell: &str,
        rows: u16,
        cols: u16,
        strict_worker: bool,
        broker: Option<&ExecBrokerClient>,
    ) -> io::Result<Self> {
        Self::spawn_as_user(shell, rows, cols, strict_worker, broker, None, false)
    }

    pub fn spawn_as_user(
        shell: &str,
        rows: u16,
        cols: u16,
        strict_worker: bool,
        broker: Option<&ExecBrokerClient>,
        target_user: Option<&str>,
        allow_root: bool,
    ) -> io::Result<Self> {
        if strict_worker {
            let b = broker.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "interactive PTY requires Monitor broker in --privsep worker",
                )
            })?;
            return b.spawn_pty_as_user(rows, cols, target_user).map(Self::Broker);
        }
        PtyProcess::spawn_as_user(shell, &[], rows, cols, target_user, allow_root).map(Self::Local)
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> RawFd {
        match self {
            Self::Local(p) => p.raw_fd(),
            Self::Broker(b) => b.raw_fd(),
        }
    }

    pub fn is_eof(&self) -> bool {
        match self {
            Self::Local(p) => p.is_eof(),
            Self::Broker(b) => b.is_eof(),
        }
    }

    pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(p) => p.read_nonblocking(buf),
            Self::Broker(b) => b.read_nonblocking(buf),
        }
    }

    pub fn write_nonblocking(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Local(p) => p.write_nonblocking(bytes),
            Self::Broker(b) => b.write_nonblocking(bytes),
        }
    }

    pub fn resize(&mut self, rows: u16, cols: u16) -> io::Result<()> {
        match self {
            Self::Local(p) => p.resize(rows, cols),
            Self::Broker(b) => b.resize(rows, cols),
        }
    }

    pub fn signal(&mut self, sig_code: u8) -> io::Result<()> {
        match self {
            Self::Local(p) => p.signal(sig_code),
            Self::Broker(b) => b.signal(sig_code),
        }
    }

    pub fn line_mode(&self) -> LineMode {
        match self {
            Self::Local(p) => p.line_mode(),
            Self::Broker(b) => b.line_mode(),
        }
    }

    pub fn try_wait(&mut self) -> Option<PtyExit> {
        match self {
            Self::Local(p) => p.try_wait(),
            Self::Broker(b) => b.try_wait(),
        }
    }
}

/// Full-duplex non-blocking streaming `exec` handle inside the sandboxed `--privsep` worker,
/// backed by a real child process owned by the Monitor over an authenticated loopback `MPS2`
/// channel. Supports unlimited stream size and bidirectional open-stdin I/O in bounded memory.
pub struct BrokerExecStream {
    conn: TcpStream,
    rx_buf: Vec<u8>,
    rx_off: usize,
    out_buf: Vec<u8>,
    out_off: usize,
    err_buf: Vec<u8>,
    err_off: usize,
    tx_buf: Vec<u8>,
    tx_off: usize,
    tx_closed: bool,
    stdin_eof_sent: bool,
    stdout_eof: bool,
    stderr_eof: bool,
    remote_eof: bool,
    exit_code: Option<u32>,
}

impl BrokerExecStream {
    fn buffered_rx_bytes(&self) -> usize {
        self.out_buf
            .len()
            .saturating_sub(self.out_off)
            .saturating_add(self.err_buf.len().saturating_sub(self.err_off))
    }

    pub fn has_buffered_output(&self) -> bool {
        self.out_off < self.out_buf.len() || self.err_off < self.err_buf.len()
    }

    pub fn has_pending_tx(&self) -> bool {
        !self.tx_closed && self.tx_off < self.tx_buf.len()
    }

    pub fn wants_rx(&self) -> bool {
        !self.remote_eof && self.buffered_rx_bytes() < MAX_EXEC_IPC_TX_BUF
    }

    pub fn is_aborted(&self) -> bool {
        self.remote_eof && self.exit_code.is_none()
    }

    #[cfg(unix)]
    pub fn raw_fd(&self) -> RawFd {
        self.conn.as_raw_fd()
    }

    pub fn pump_io(&mut self) {
        if !self.tx_closed
            && self.tx_off < self.tx_buf.len()
            && flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err()
        {
            // Monitor may have closed write/read after early child exit: stop TX, keep draining RX!
            self.tx_closed = true;
            self.tx_buf.clear();
            self.tx_off = 0;
        }
        if self.remote_eof || self.buffered_rx_bytes() >= MAX_EXEC_IPC_TX_BUF {
            return;
        }
        let mut tmp = [0u8; 16_384];
        for _ in 0..8 {
            if self.buffered_rx_bytes() >= MAX_EXEC_IPC_TX_BUF {
                break;
            }
            match self.conn.read(&mut tmp) {
                Ok(0) => {
                    self.remote_eof = true;
                    break;
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    if !self.parse_frames() {
                        self.remote_eof = true;
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if is_would_block(&e) => break,
                Err(_) => {
                    self.remote_eof = true;
                    break;
                }
            }
        }
        if self.rx_off == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_off = 0;
        } else if self.rx_off >= 16_384 {
            self.rx_buf.drain(..self.rx_off);
            self.rx_off = 0;
        }
    }

    fn parse_frames(&mut self) -> bool {
        loop {
            let avail = self.rx_buf.len().saturating_sub(self.rx_off);
            if avail < 3 {
                return true;
            }
            let tag = self.rx_buf[self.rx_off];
            let len = u16::from_le_bytes([
                self.rx_buf[self.rx_off + 1],
                self.rx_buf[self.rx_off + 2],
            ]) as usize;
            if len > MAX_EXEC_IPC_PAYLOAD {
                return false;
            }
            if avail < 3 + len {
                return true;
            }
            let start = self.rx_off + 3;
            let end = start + len;
            match tag {
                EXEC_MSG_STDOUT => {
                    self.out_buf.extend_from_slice(&self.rx_buf[start..end]);
                }
                EXEC_MSG_STDERR => {
                    self.err_buf.extend_from_slice(&self.rx_buf[start..end]);
                }
                EXEC_MSG_STDOUT_EOF if len == 0 => {
                    self.stdout_eof = true;
                }
                EXEC_MSG_STDERR_EOF if len == 0 => {
                    self.stderr_eof = true;
                }
                EXEC_MSG_EXIT if len == 4 => {
                    let code = u32::from_le_bytes([
                        self.rx_buf[start],
                        self.rx_buf[start + 1],
                        self.rx_buf[start + 2],
                        self.rx_buf[start + 3],
                    ]);
                    self.exit_code = Some(code);
                    self.stdout_eof = true;
                    self.stderr_eof = true;
                }
                _ => return false,
            }
            self.rx_off = end;
        }
    }

    pub fn write_stdin_nonblocking(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.pump_io();
        if self.tx_closed || self.remote_eof || self.stdin_eof_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep exec stream stdin closed",
            ));
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let queued = self.tx_buf.len().saturating_sub(self.tx_off);
        if queued >= MAX_EXEC_IPC_IN_BUF {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let take = bytes
            .len()
            .min(MAX_EXEC_IPC_PAYLOAD)
            .min(MAX_EXEC_IPC_IN_BUF - queued);
        push_pty_ipc_frame(&mut self.tx_buf, EXEC_MSG_STDIN, &bytes[..take]);
        if flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err() {
            self.tx_closed = true;
            self.tx_buf.clear();
            self.tx_off = 0;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "privsep exec stream write failed",
            ));
        }
        Ok(take)
    }

    pub fn send_stdin_eof(&mut self) {
        if self.stdin_eof_sent || self.tx_closed || self.remote_eof {
            return;
        }
        self.stdin_eof_sent = true;
        push_pty_ipc_frame(&mut self.tx_buf, EXEC_MSG_STDIN_EOF, &[]);
        if flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err() {
            self.tx_closed = true;
            self.tx_buf.clear();
            self.tx_off = 0;
        }
    }

    pub fn send_signal(&mut self, sig: u8) -> io::Result<()> {
        if !crate::mote2_features::is_valid_exec_signal(sig) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid exec signal code",
            ));
        }
        if self.tx_closed || self.remote_eof || self.exit_code.is_some() {
            return Ok(());
        }
        push_pty_ipc_frame(&mut self.tx_buf, EXEC_MSG_SIGNAL, &[sig]);
        if flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off).is_err() {
            self.tx_closed = true;
            self.tx_buf.clear();
            self.tx_off = 0;
        }
        Ok(())
    }

    fn drain_buf(
        buf_vec: &mut Vec<u8>,
        off: &mut usize,
        stream_eof: bool,
        remote_eof: bool,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let avail = buf_vec.len().saturating_sub(*off);
        if avail > 0 {
            let n = dst.len().min(avail);
            dst[..n].copy_from_slice(&buf_vec[*off..*off + n]);
            *off += n;
            if *off == buf_vec.len() {
                buf_vec.clear();
                *off = 0;
            } else if *off >= 16_384 {
                buf_vec.drain(..*off);
                *off = 0;
            }
            return Ok(n);
        }
        if stream_eof || remote_eof {
            return Ok(0);
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    pub fn read_stdout_nonblocking(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.pump_io();
        Self::drain_buf(
            &mut self.out_buf,
            &mut self.out_off,
            self.stdout_eof,
            self.remote_eof,
            dst,
        )
    }

    pub fn read_stderr_nonblocking(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.pump_io();
        Self::drain_buf(
            &mut self.err_buf,
            &mut self.err_off,
            self.stderr_eof,
            self.remote_eof,
            dst,
        )
    }

    pub fn try_wait(&mut self) -> Option<u32> {
        self.pump_io();
        self.exit_code
    }
}

impl Drop for BrokerExecStream {
    fn drop(&mut self) {
        if self.exit_code.is_none() && !self.remote_eof && !self.tx_closed {
            push_pty_ipc_frame(&mut self.tx_buf, EXEC_MSG_CLOSE, &[]);
            let _ = flush_tx_buf(&mut self.conn, &mut self.tx_buf, &mut self.tx_off);
        }
        let _ = self.conn.shutdown(Shutdown::Both);
    }
}

/// Client endpoint held inside the sandboxed network worker to delegate post-auth `exec`
/// execution to the Monitor process (since the worker itself is kernel-blocked from `execve`).
#[derive(Clone)]
pub struct ExecBrokerClient {
    pub addr: SocketAddr,
    pub token: Zeroizing<[u8; 32]>,
}

/// Encode loopback broker address + 32-byte bearer token into a compact zeroizing pipe frame
/// (`MPB1` + family + IP bytes + port_be + 32-byte raw token). Never placed in env or argv.
#[cold]
#[inline(never)]
pub fn encode_privsep_bootstrap(client: &ExecBrokerClient) -> Result<Zeroizing<Vec<u8>>, String> {
    if !client.addr.ip().is_loopback() || client.addr.port() == 0 {
        return Err("privsep broker must be a loopback endpoint".to_owned());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(55));
    out.extend_from_slice(BOOTSTRAP_MAGIC);
    match client.addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&client.addr.port().to_be_bytes());
    out.extend_from_slice(&*client.token);
    Ok(out)
}

/// Decode and validate a zeroizing pipe bootstrap frame read from Monitor -> Worker stdin pipe.
#[cold]
#[inline(never)]
pub fn decode_privsep_bootstrap(bytes: &[u8]) -> Result<ExecBrokerClient, String> {
    if bytes.len() < 5 || &bytes[..4] != BOOTSTRAP_MAGIC {
        return Err("invalid privsep bootstrap header".to_owned());
    }
    let (ip, rest) = match bytes[4] {
        4 if bytes.len() == 4 + 1 + 4 + 2 + 32 => (
            IpAddr::V4(Ipv4Addr::new(bytes[5], bytes[6], bytes[7], bytes[8])),
            &bytes[9..],
        ),
        6 if bytes.len() == 4 + 1 + 16 + 2 + 32 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&bytes[5..21]);
            (IpAddr::V6(Ipv6Addr::from(oct)), &bytes[21..])
        }
        _ => return Err("invalid privsep bootstrap length".to_owned()),
    };
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    let addr = SocketAddr::new(ip, port);
    if !addr.ip().is_loopback() || port == 0 {
        return Err("privsep bootstrap rejected non-loopback address".to_owned());
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&rest[2..34]);
    Ok(ExecBrokerClient { addr, token: tok })
}

/// Read the Monitor's `MPB1` bootstrap credentials from stdin (never from env vars) and detach
/// stdin to `/dev/null` on Unix immediately afterward.
#[cold]
#[inline(never)]
pub fn read_privsep_bootstrap_from_stdin() -> Result<ExecBrokerClient, String> {
    read_privsep_bootstrap_inner().map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn read_privsep_bootstrap_inner() -> Result<ExecBrokerClient, RtErr> {
    let mut hdr = Zeroizing::new([0u8; 5]);
    let mut stdin = io::stdin().lock();
    stdin
        .read_exact(&mut *hdr)
        .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
    let body_len = match hdr[4] {
        4 => 4 + 2 + 32,
        6 => 16 + 2 + 32,
        _ => return Err(RtErr::Msg("invalid privsep bootstrap family")),
    };
    let mut full = Zeroizing::new(vec![0u8; 5 + body_len]);
    full[..5].copy_from_slice(&*hdr);
    stdin
        .read_exact(&mut full[5..])
        .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
    drop(stdin);
    #[cfg(unix)]
    unsafe {
        let dn = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
        if dn > 0 {
            let _ = libc::dup2(dn, 0);
            libc::close(dn);
        }
    }
    decode_privsep_bootstrap(&full).map_err(RtErr::Owned)
}

/// Spawn `_privsep-worker` from the Monitor process, passing the broker credentials strictly over
/// an anonymous stdin pipe (zero `/proc/<pid>/environ` or argv exposure; zero `Command`/`BTreeMap`
/// bloat on Unix).
#[cold]
#[inline(never)]
pub fn spawn_privsep_worker(
    daemon_args: &[String],
    client: &ExecBrokerClient,
) -> Result<u8, String> {
    spawn_privsep_worker_inner(daemon_args, client).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn spawn_privsep_worker_inner(
    daemon_args: &[String],
    client: &ExecBrokerClient,
) -> Result<u8, RtErr> {
    let payload = encode_privsep_bootstrap(client).map_err(RtErr::Owned)?;
    let exe = std::env::current_exe().map_err(|e| RtErr::Io("current_exe", e))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let exe_c = CString::new(exe.as_os_str().as_bytes()).map_err(|_| "invalid exe path")?;
        let mut cargs: Vec<CString> = Vec::with_capacity(daemon_args.len() + 2);
        cargs.push(exe_c.clone());
        cargs.push(CString::new("_privsep-worker").map_err(|_| "invalid worker arg")?);
        for a in daemon_args {
            if a != "--privsep" {
                cargs.push(CString::new(a.as_str()).map_err(|_| "invalid worker arg")?);
            }
        }
        let mut ptrs: Vec<*const libc::c_char> = Vec::with_capacity(cargs.len() + 1);
        for a in &cargs {
            ptrs.push(a.as_ptr());
        }
        ptrs.push(core::ptr::null());

        let mut fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(RtErr::Io("privsep pipe", io::Error::last_os_error()));
        }
        unsafe {
            for fd in fds {
                let fl = libc::fcntl(fd, libc::F_GETFD);
                if fl >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                }
            }
        }

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(RtErr::Io("privsep fork", err));
        }
        if pid == 0 {
            unsafe {
                libc::close(fds[1]);
                if fds[0] != 0 {
                    let _ = libc::dup2(fds[0], 0);
                    libc::close(fds[0]);
                } else {
                    let fl = libc::fcntl(0, libc::F_GETFD);
                    if fl >= 0 {
                        let _ = libc::fcntl(0, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                    }
                }
                libc::execv(exe_c.as_ptr(), ptrs.as_ptr());
                libc::_exit(127);
            }
        }

        unsafe { libc::close(fds[0]) };
        let mut off = 0usize;
        while off < payload.len() {
            let w = unsafe {
                libc::write(fds[1], payload[off..].as_ptr().cast(), payload.len() - off)
            };
            if w > 0 {
                off += w as usize;
            } else if w < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            } else {
                break;
            }
        }
        unsafe { libc::close(fds[1]) };
        drop(payload);

        // Forward SIGHUP, SIGTERM, and SIGINT from the --privsep monitor parent to the worker
        // child so reload (`kill -HUP`) and graceful drain (`kill -TERM` / `SIGINT`) work cleanly.
        static PRIVSEP_CHILD_PID: std::sync::atomic::AtomicI32 =
            std::sync::atomic::AtomicI32::new(0);
        extern "C" fn forward_signal_to_worker(sig: libc::c_int) {
            let child = PRIVSEP_CHILD_PID.load(Ordering::Relaxed);
            if child > 0 {
                unsafe {
                    let _ = libc::kill(child, sig);
                }
            }
        }
        PRIVSEP_CHILD_PID.store(pid, Ordering::Release);
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward_signal_to_worker as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            let _ = libc::sigemptyset(&mut sa.sa_mask);
            let _ = libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        }

        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r == pid {
                break;
            }
            if r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                PRIVSEP_CHILD_PID.store(0, Ordering::Release);
                return Err(RtErr::Io("privsep wait", io::Error::last_os_error()));
            }
        }
        PRIVSEP_CHILD_PID.store(0, Ordering::Release);
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            1
        };
        Ok(code.clamp(0, 255) as u8)
    }

    #[cfg(not(unix))]
    {
        use std::process::{Command, Stdio};
        let mut child_args: Vec<&str> = Vec::with_capacity(daemon_args.len() + 1);
        child_args.push("_privsep-worker");
        for a in daemon_args {
            if a != "--privsep" {
                child_args.push(a.as_str());
            }
        }
        let mut child = Command::new(exe)
            .args(&child_args)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| RtErr::Io("spawn privsep worker", e))?;
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(&payload);
            let _ = sin.flush();
        }
        drop(payload);
        let status = child
            .wait()
            .map_err(|e| RtErr::Io("wait privsep worker", e))?;
        Ok(status.code().unwrap_or(1).clamp(0, 255) as u8)
    }
}

impl ExecBrokerClient {
    #[inline(never)]
    pub fn run_exec(
        &self,
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
    ) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
        self.run_exec_as_user(command, restricted, stdin_data, None)
    }

    #[inline(never)]
    pub fn run_exec_as_user(
        &self,
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
        target_user: Option<&str>,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
        self.run_exec_inner(command, restricted, stdin_data, None, target_user)
            .map_err(fmt_rt_err)
    }

    #[cold]
    #[inline(never)]
    fn run_exec_inner(
        &self,
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
        mut cancel: Option<&mut dyn FnMut() -> bool>,
        target_user: Option<&str>,
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if cancel.as_deref_mut().is_some_and(|c| c()) {
            return Err(RtErr::Msg("session revoked"));
        }
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(RtErr::Msg("privsep broker must be loopback"));
        }
        let user_b: &[u8] = match target_user {
            Some(u) => {
                if !is_valid_os_username(u) {
                    return Err(RtErr::Owned(format!("invalid target user '{u}'")));
                }
                u.as_bytes()
            }
            None => &[],
        };
        let cmd_b = command.as_bytes();
        if cmd_b.is_empty() || cmd_b.len() > MAX_IPC_CMD_LEN {
            return Err(RtErr::Msg("invalid privsep exec command length"));
        }
        if stdin_data.len() > MAX_EXEC_CAPTURE_BYTES {
            return Err(RtErr::Msg("privsep exec stdin exceeds capture limit"));
        }
        let mut conn = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        let _ = conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(30)));

        conn.write_all(IPC_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&[u8::from(restricted), user_b.len() as u8]))
            .and_then(|_| conn.write_all(user_b))
            .and_then(|_| conn.write_all(&(cmd_b.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(cmd_b))
            .and_then(|_| conn.write_all(&(stdin_data.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(stdin_data))
            .and_then(|_| conn.flush())
            .map_err(|e| RtErr::Io("privsep broker", e))?;

        let mut status_b = [0u8; 1];
        if let Some(ref mut check_cancel) = cancel {
            let wait_start = Instant::now();
            let _ = conn.set_read_timeout(Some(Duration::from_millis(50)));
            loop {
                if check_cancel() {
                    let _ = conn.shutdown(Shutdown::Both);
                    return Err(RtErr::Msg("session revoked"));
                }
                match conn.read(&mut status_b) {
                    Ok(1) => break,
                    Ok(0) => {
                        return Err(RtErr::Io(
                            "privsep broker",
                            io::Error::from(io::ErrorKind::UnexpectedEof),
                        ))
                    }
                    Ok(_) => break,
                    Err(e) if is_would_block(&e) => {
                        if wait_start.elapsed() >= Duration::from_secs(60) {
                            return Err(RtErr::Io("privsep broker", e));
                        }
                    }
                    Err(e) => return Err(RtErr::Io("privsep broker", e)),
                }
            }
            let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
        } else {
            conn.read_exact(&mut status_b)
                .map_err(|e| RtErr::Io("privsep broker", e))?;
        }
        if status_b[0] != 0 {
            let mut elen = [0u8; 4];
            conn.read_exact(&mut elen)
                .map_err(|e| RtErr::Io("privsep broker", e))?;
            let n = (u32::from_le_bytes(elen) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)
                .map_err(|e| RtErr::Io("privsep broker", e))?;
            return Err(RtErr::Owned(String::from_utf8_lossy(&eb).into_owned()));
        }

        let mut hdr = [0u8; 12];
        conn.read_exact(&mut hdr)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        let code = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let out_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let err_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        if out_len > MAX_EXEC_CAPTURE_BYTES || err_len > MAX_EXEC_CAPTURE_BYTES {
            return Err(RtErr::Msg("privsep broker response exceeded capture limit"));
        }
        let mut stdout_b = vec![0u8; out_len];
        let mut stderr_b = vec![0u8; err_len];
        conn.read_exact(&mut stdout_b)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        conn.read_exact(&mut stderr_b)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        Ok((code, stdout_b, stderr_b))
    }

    /// Open a Monitor-owned interactive PTY over the authenticated loopback `MPP1` channel.
    /// The shell path is strictly pinned by the Monitor process (never chosen by the worker).
    #[cold]
    #[inline(never)]
    pub fn spawn_pty(&self, rows: u16, cols: u16) -> io::Result<BrokerPty> {
        self.spawn_pty_as_user(rows, cols, None)
    }

    #[cold]
    #[inline(never)]
    pub fn spawn_pty_as_user(
        &self,
        rows: u16,
        cols: u16,
        target_user: Option<&str>,
    ) -> io::Result<BrokerPty> {
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "privsep broker must be loopback",
            ));
        }
        let user_b: &[u8] = match target_user {
            Some(u) => {
                if !is_valid_os_username(u) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("invalid target user '{u}'"),
                    ));
                }
                u.as_bytes()
            }
            None => &[],
        };
        let mut conn = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))?;
        let _ = conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));

        let r = rows.clamp(1, 1000);
        let c = cols.clamp(1, 1000);
        conn.write_all(IPC_PTY_MAGIC)?;
        conn.write_all(&*self.token)?;
        conn.write_all(&r.to_le_bytes())?;
        conn.write_all(&c.to_le_bytes())?;
        conn.write_all(&[user_b.len() as u8])?;
        conn.write_all(user_b)?;
        conn.flush()?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)?;
        if status[0] != 0 {
            let mut elen = [0u8; 4];
            conn.read_exact(&mut elen)?;
            let n = (u32::from_le_bytes(elen) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)?;
            return Err(io::Error::other(String::from_utf8_lossy(&eb).into_owned()));
        }
        conn.set_read_timeout(None)?;
        conn.set_write_timeout(None)?;
        conn.set_nonblocking(true)?;
        Ok(BrokerPty {
            conn,
            rx_buf: Vec::with_capacity(8192),
            rx_off: 0,
            out_queue: VecDeque::with_capacity(8192),
            tx_buf: Vec::with_capacity(4096),
            tx_off: 0,
            line_mode: LineMode::Unknown,
            remote_eof: false,
            exit: None,
        })
    }

    /// Open a full-duplex Monitor-owned streaming `exec` session over the authenticated loopback
    /// `MPS2` channel (unlimited stream size, bidirectional open-stdin I/O, bounded memory).
    #[cold]
    #[inline(never)]
    pub fn spawn_exec_stream(
        &self,
        command: &str,
        restricted: bool,
    ) -> Result<BrokerExecStream, String> {
        self.spawn_exec_stream_inner(command, restricted, None)
            .map_err(fmt_rt_err)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn spawn_exec_stream_inner(
        &self,
        command: &str,
        restricted: bool,
        target_user: Option<&str>,
    ) -> Result<BrokerExecStream, RtErr> {
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(RtErr::Msg("privsep broker must be loopback"));
        }
        let user_b: &[u8] = match target_user {
            Some(u) => {
                if !is_valid_os_username(u) {
                    return Err(RtErr::Owned(format!("invalid target user '{u}'")));
                }
                u.as_bytes()
            }
            None => &[],
        };
        let cmd_b = command.as_bytes();
        if cmd_b.is_empty() || cmd_b.len() > MAX_IPC_CMD_LEN {
            return Err(RtErr::Msg("invalid privsep exec command length"));
        }
        let mut conn = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        let _ = conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));

        conn.write_all(IPC_EXEC_STREAM_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&[u8::from(restricted)]))
            .and_then(|_| conn.write_all(&(cmd_b.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(cmd_b))
            .and_then(|_| conn.write_all(&[user_b.len() as u8]))
            .and_then(|_| conn.write_all(user_b))
            .and_then(|_| conn.flush())
            .map_err(|e| RtErr::Io("privsep broker", e))?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        if status[0] != 0 {
            let mut elen = [0u8; 4];
            conn.read_exact(&mut elen)
                .map_err(|e| RtErr::Io("privsep broker", e))?;
            let n = (u32::from_le_bytes(elen) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)
                .map_err(|e| RtErr::Io("privsep broker", e))?;
            return Err(RtErr::Owned(String::from_utf8_lossy(&eb).into_owned()));
        }

        let _ = conn.set_read_timeout(None);
        let _ = conn.set_write_timeout(None);
        conn.set_nonblocking(true)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        Ok(BrokerExecStream {
            conn,
            rx_buf: Vec::with_capacity(16_384),
            rx_off: 0,
            out_buf: Vec::with_capacity(16_384),
            out_off: 0,
            err_buf: Vec::with_capacity(4_096),
            err_off: 0,
            tx_buf: Vec::with_capacity(16_384),
            tx_off: 0,
            tx_closed: false,
            stdin_eof_sent: false,
            stdout_eof: false,
            stderr_eof: false,
            remote_eof: false,
            exit_code: None,
        })
    }

    /// Invoke the Monitor-pinned `--authorized-keys-command` over authenticated loopback `MAK1`
    /// IPC (used inside the seccomp/Seatbelt-locked `--privsep` worker).
    #[cold]
    #[inline(never)]
    pub fn run_authorized_keys_command(&self, client_pub: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.run_authorized_keys_command_inner(client_pub)
            .map_err(fmt_rt_err)
    }

    #[cold]
    #[inline(never)]
    fn run_authorized_keys_command_inner(&self, client_pub: &[u8; 32]) -> Result<Vec<u8>, RtErr> {
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(RtErr::Msg("privsep broker must be loopback"));
        }
        let mut conn = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
        let _ = conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));

        conn.write_all(IPC_AUTH_CMD_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(client_pub))
            .and_then(|_| conn.flush())
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
        if status[0] != 0 {
            let mut elen = [0u8; 4];
            conn.read_exact(&mut elen)
                .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
            let n = (u32::from_le_bytes(elen) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)
                .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
            return Err(RtErr::Owned(String::from_utf8_lossy(&eb).into_owned()));
        }

        let mut olen = [0u8; 4];
        conn.read_exact(&mut olen)
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
        let out_len = u32::from_le_bytes(olen) as usize;
        if out_len > crate::v03_ops::MAX_AUTH_CMD_STDOUT {
            return Err(RtErr::Msg("authorized-keys-command stdout exceeded 256 KiB limit"));
        }
        let mut out = vec![0u8; out_len];
        conn.read_exact(&mut out)
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
        Ok(out)
    }
}

fn read_exact_deadline(conn: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if rem.is_zero() {
            return false;
        }
        let _ = conn.set_read_timeout(Some(rem));
        match conn.read(&mut buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

fn write_broker_err(conn: &mut TcpStream, msg: &str) {
    let mb = msg.as_bytes();
    let take = mb.len().min(1024);
    let _ = conn.write_all(&[1u8]);
    let _ = conn.write_all(&(take as u32).to_le_bytes());
    let _ = conn.write_all(&mb[..take]);
    let _ = conn.flush();
}

#[cold]
#[inline(never)]
fn handle_exec_broker_req(
    mut conn: TcpStream,
    expected_token: &[u8; 32],
    allow_root_users: bool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 32 + 2];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&hdr[0..32]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    let restricted = hdr[32] != 0;
    let user_len = hdr[33] as usize;
    if user_len > MAX_IPC_USER_LEN {
        write_broker_err(&mut conn, "invalid target user length");
        return;
    }
    let target_user = if user_len > 0 {
        let mut ub = vec![0u8; user_len];
        if !read_exact_deadline(&mut conn, &mut ub, deadline) {
            return;
        }
        let Ok(u) = String::from_utf8(ub) else {
            write_broker_err(&mut conn, "invalid target user encoding");
            return;
        };
        Some(u)
    } else {
        None
    };
    let mut clen_b = [0u8; 4];
    if !read_exact_deadline(&mut conn, &mut clen_b, deadline) {
        return;
    }
    let cmd_len = u32::from_le_bytes(clen_b) as usize;
    if cmd_len == 0 || cmd_len > MAX_IPC_CMD_LEN {
        return;
    }
    let mut cmd_b = vec![0u8; cmd_len];
    if !read_exact_deadline(&mut conn, &mut cmd_b, deadline) {
        return;
    }
    let Ok(cmd) = String::from_utf8(cmd_b) else {
        return;
    };
    let mut slen_b = [0u8; 4];
    if !read_exact_deadline(&mut conn, &mut slen_b, deadline) {
        return;
    }
    let stdin_len = u32::from_le_bytes(slen_b) as usize;
    if stdin_len > MAX_EXEC_CAPTURE_BYTES {
        return;
    }
    let mut stdin_b = vec![0u8; stdin_len];
    if !read_exact_deadline(&mut conn, &mut stdin_b, deadline) {
        return;
    }

    #[cfg(unix)]
    let exec_res = {
        let fd = conn.as_raw_fd();
        let mut peer_closed = || -> bool {
            let mut b = 0u8;
            let rc = unsafe {
                libc::recv(
                    fd,
                    (&mut b as *mut u8).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if rc == 0 {
                return true;
            }
            if rc < 0 {
                let kind = io::Error::last_os_error().kind();
                return !matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted);
            }
            false
        };
        run_noninteractive_exec_cancellable_as_user(
            &cmd,
            restricted,
            &stdin_b,
            &mut peer_closed,
            target_user.as_deref(),
            allow_root_users,
        )
    };
    #[cfg(not(unix))]
    let exec_res = run_noninteractive_exec_with_stdin_as_user(
        &cmd,
        restricted,
        &stdin_b,
        target_user.as_deref(),
        allow_root_users,
    );

    match exec_res {
        Ok((code, out, err)) => {
            let _ = conn.write_all(&[0u8]);
            let _ = conn.write_all(&code.to_le_bytes());
            let _ = conn.write_all(&(out.len() as u32).to_le_bytes());
            let _ = conn.write_all(&(err.len() as u32).to_le_bytes());
            let _ = conn.write_all(&out);
            let _ = conn.write_all(&err);
            let _ = conn.flush();
        }
        Err(msg) => write_broker_err(&mut conn, &msg),
    }
}

fn flush_monitor_exec_in(
    proc: &mut StreamingExecProcess,
    pending_in: &mut Vec<u8>,
    in_off: &mut usize,
    child_stdin_closed: &mut bool,
) -> bool {
    let mut progressed = false;
    while !*child_stdin_closed && *in_off < pending_in.len() {
        match proc.write_stdin_nonblocking(&pending_in[*in_off..]) {
            Ok(0) => break,
            Ok(n) => {
                *in_off += n;
                progressed = true;
            }
            Err(e) if is_would_block(&e) => break,
            Err(_) => {
                proc.close_stdin();
                *child_stdin_closed = true;
                pending_in.clear();
                *in_off = 0;
                progressed = true;
                break;
            }
        }
    }
    if *in_off == pending_in.len() {
        pending_in.clear();
        *in_off = 0;
    } else if *in_off >= 16_384 {
        pending_in.drain(..*in_off);
        *in_off = 0;
    }
    progressed
}

#[cold]
#[inline(never)]
fn handle_exec_stream_broker_req(
    mut conn: TcpStream,
    expected_token: &[u8; 32],
    allow_root_users: bool,
    stop: &AtomicBool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 32 + 1 + 4];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&hdr[0..32]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    let restricted = hdr[32] != 0;
    let cmd_len = u32::from_le_bytes([hdr[33], hdr[34], hdr[35], hdr[36]]) as usize;
    if cmd_len == 0 || cmd_len > MAX_IPC_CMD_LEN {
        return;
    }
    let mut cmd_b = vec![0u8; cmd_len];
    if !read_exact_deadline(&mut conn, &mut cmd_b, deadline) {
        return;
    }
    let Ok(cmd) = String::from_utf8(cmd_b) else {
        return;
    };
    let mut ulen_b = [0u8; 1];
    if !read_exact_deadline(&mut conn, &mut ulen_b, deadline) {
        return;
    }
    let ulen = ulen_b[0] as usize;
    let target_user = if ulen > 0 {
        if ulen > 32 {
            write_broker_err(&mut conn, "invalid target user length");
            return;
        }
        let mut ub = vec![0u8; ulen];
        if !read_exact_deadline(&mut conn, &mut ub, deadline) {
            return;
        }
        let Ok(u) = String::from_utf8(ub) else {
            write_broker_err(&mut conn, "invalid target user utf8");
            return;
        };
        if !is_valid_os_username(&u) {
            write_broker_err(&mut conn, "invalid target user name");
            return;
        }
        if u == "root" && !allow_root_users {
            write_broker_err(
                &mut conn,
                "target user 'root' rejected (pass --allow-root-users to permit)",
            );
            return;
        }
        Some(u)
    } else {
        None
    };

    let mut proc =
        match StreamingExecProcess::spawn(&cmd, restricted, target_user.as_deref(), allow_root_users)
        {
            Ok(p) => p,
            Err(e) => {
                write_broker_err(&mut conn, &fmt_rt_err(e));
                return;
            }
        };
    if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_err() {
        return;
    }
    let _ = conn.set_read_timeout(None);
    let _ = conn.set_write_timeout(None);
    if conn.set_nonblocking(true).is_err() {
        return;
    }

    let mut rx_buf: Vec<u8> = Vec::with_capacity(16_384);
    let mut rx_off = 0usize;
    let mut tx_buf: Vec<u8> = Vec::with_capacity(32_768);
    let mut tx_off = 0usize;
    let mut pending_in: Vec<u8> = Vec::with_capacity(32_768);
    let mut in_off = 0usize;
    let mut tmp = [0u8; 16_384];
    let mut io_buf = [0u8; MAX_TCP_EXT_DATA];

    let mut stdin_eof_received = false;
    let mut child_stdin_closed = false;
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut exit_code: Option<u32> = None;
    let mut exit_sent = false;

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = flush_monitor_exec_in(
            &mut proc,
            &mut pending_in,
            &mut in_off,
            &mut child_stdin_closed,
        );
        if stdin_eof_received && pending_in.is_empty() && !child_stdin_closed {
            proc.close_stdin();
            child_stdin_closed = true;
            did_work = true;
        }
        match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }

        // Read Worker -> Monitor frames when stdin queue has headroom (or child stdin already closed).
        if child_stdin_closed || pending_in.len().saturating_sub(in_off) < MAX_EXEC_IPC_IN_BUF {
            let mut closed = false;
            for _ in 0..8 {
                if !child_stdin_closed
                    && pending_in.len().saturating_sub(in_off) >= MAX_EXEC_IPC_IN_BUF
                {
                    break;
                }
                match conn.read(&mut tmp) {
                    Ok(0) => {
                        closed = true;
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        rx_buf.extend_from_slice(&tmp[..n]);
                        loop {
                            let avail = rx_buf.len().saturating_sub(rx_off);
                            if avail < 3 {
                                break;
                            }
                            let tag = rx_buf[rx_off];
                            let len = u16::from_le_bytes([
                                rx_buf[rx_off + 1],
                                rx_buf[rx_off + 2],
                            ]) as usize;
                            if len > MAX_EXEC_IPC_PAYLOAD {
                                closed = true;
                                break;
                            }
                            if avail < 3 + len {
                                break;
                            }
                            let start = rx_off + 3;
                            let end = start + len;
                            match tag {
                                EXEC_MSG_STDIN => {
                                    if !child_stdin_closed && !stdin_eof_received && len > 0 {
                                        pending_in.extend_from_slice(&rx_buf[start..end]);
                                        did_work |= flush_monitor_exec_in(
                                            &mut proc,
                                            &mut pending_in,
                                            &mut in_off,
                                            &mut child_stdin_closed,
                                        );
                                    }
                                }
                                EXEC_MSG_STDIN_EOF if len == 0 => {
                                    stdin_eof_received = true;
                                    if pending_in.is_empty() && !child_stdin_closed {
                                        proc.close_stdin();
                                        child_stdin_closed = true;
                                    }
                                }
                                EXEC_MSG_SIGNAL if len == 1 => {
                                    let sig = rx_buf[start];
                                    if !crate::mote2_features::is_valid_exec_signal(sig) {
                                        closed = true;
                                        break;
                                    }
                                    let _ = proc.send_signal(sig);
                                }
                                EXEC_MSG_CLOSE if len == 0 => {
                                    closed = true;
                                    break;
                                }
                                _ => {
                                    closed = true;
                                    break;
                                }
                            }
                            rx_off = end;
                        }
                        if closed {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
            }
            if rx_off == rx_buf.len() {
                rx_buf.clear();
                rx_off = 0;
            } else if rx_off >= 16_384 {
                rx_buf.drain(..rx_off);
                rx_off = 0;
            }
            if closed {
                break;
            }
        }

        // Read child stdout -> Worker frames when TX buffer has headroom.
        if !stdout_eof && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_IPC_TX_BUF {
            for _ in 0..8 {
                if tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_IPC_TX_BUF {
                    break;
                }
                match proc.read_stdout_nonblocking(&mut io_buf) {
                    Ok(0) => {
                        stdout_eof = true;
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDOUT_EOF, &[]);
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDOUT, &io_buf[..n]);
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        stdout_eof = true;
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDOUT_EOF, &[]);
                        break;
                    }
                }
            }
        }

        // Read child stderr -> Worker frames when TX buffer has headroom.
        if !stderr_eof && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_IPC_TX_BUF {
            for _ in 0..8 {
                if tx_buf.len().saturating_sub(tx_off) >= MAX_EXEC_IPC_TX_BUF {
                    break;
                }
                match proc.read_stderr_nonblocking(&mut io_buf) {
                    Ok(0) => {
                        stderr_eof = true;
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDERR_EOF, &[]);
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDERR, &io_buf[..n]);
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        stderr_eof = true;
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDERR_EOF, &[]);
                        break;
                    }
                }
            }
        }

        match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }

        if exit_code.is_none() {
            if let Some(code) = proc.try_wait() {
                exit_code = Some(code);
                did_work = true;
            }
        }

        if stdout_eof && stderr_eof {
            if let Some(code) = exit_code {
                push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_EXIT, &code.to_le_bytes());
                exit_sent = true;
                break;
            }
        }

        if !did_work {
            #[cfg(unix)]
            {
                let mut pfds = [
                    libc::pollfd {
                        fd: -1,
                        events: 0,
                        revents: 0,
                    };
                    4
                ];
                let mut nfds = 0usize;

                let mut conn_ev = 0i16;
                if child_stdin_closed
                    || pending_in.len().saturating_sub(in_off) < MAX_EXEC_IPC_IN_BUF
                {
                    conn_ev |= libc::POLLIN;
                }
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                if conn_ev != 0 {
                    pfds[nfds] = libc::pollfd {
                        fd: conn.as_raw_fd(),
                        events: conn_ev,
                        revents: 0,
                    };
                    nfds += 1;
                }

                if !child_stdin_closed && in_off < pending_in.len() {
                    if let Some(fd) = proc.stdin_fd() {
                        pfds[nfds] = libc::pollfd {
                            fd,
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        nfds += 1;
                    }
                }
                let tx_room = tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_IPC_TX_BUF;
                if !stdout_eof && tx_room {
                    if let Some(fd) = proc.stdout_fd() {
                        pfds[nfds] = libc::pollfd {
                            fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        nfds += 1;
                    }
                }
                if !stderr_eof && tx_room {
                    if let Some(fd) = proc.stderr_fd() {
                        pfds[nfds] = libc::pollfd {
                            fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        nfds += 1;
                    }
                }

                let timeout_ms = if stdout_eof && stderr_eof && exit_code.is_none() {
                    5
                } else {
                    50
                };
                if nfds > 0 {
                    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
                } else {
                    std::thread::sleep(Duration::from_millis(timeout_ms as u64));
                }
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    if exit_sent {
        let mut last_progress = Instant::now();
        while tx_off < tx_buf.len() && last_progress.elapsed() < Duration::from_secs(15) {
            match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
                Ok(true) => last_progress = Instant::now(),
                Ok(false) => {
                    #[cfg(unix)]
                    {
                        let mut pfd = libc::pollfd {
                            fd: conn.as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                    }
                    #[cfg(not(unix))]
                    {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
                Err(_) => break,
            }
        }
        graceful_drain_after_exit(&mut conn);
    } else {
        // Explicit drop guarantees child kill+reap before releasing the connection.
        drop(proc);
        let _ = conn.shutdown(Shutdown::Both);
    }
}

fn flush_monitor_pty_in(proc: &mut PtyProcess, pending_in: &mut Vec<u8>, in_off: &mut usize) -> bool {
    let mut progressed = false;
    while *in_off < pending_in.len() {
        match proc.write_nonblocking(&pending_in[*in_off..]) {
            Ok(0) => break,
            Ok(n) => {
                *in_off += n;
                progressed = true;
            }
            Err(_) => break,
        }
    }
    if *in_off == pending_in.len() {
        pending_in.clear();
        *in_off = 0;
    } else if *in_off >= 4096 {
        pending_in.drain(..*in_off);
        *in_off = 0;
    }
    progressed
}

#[cold]
#[inline(never)]
fn handle_pty_broker_req(
    mut conn: TcpStream,
    expected_token: &[u8; 32],
    monitor_shell: &str,
    allow_root_users: bool,
    stop: &AtomicBool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 32 + 5];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&hdr[0..32]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    let rows = u16::from_le_bytes([hdr[32], hdr[33]]).clamp(1, 1000);
    let cols = u16::from_le_bytes([hdr[34], hdr[35]]).clamp(1, 1000);
    let user_len = hdr[36] as usize;
    if user_len > MAX_IPC_USER_LEN {
        write_broker_err(&mut conn, "invalid target user length");
        return;
    }
    let target_user = if user_len > 0 {
        let mut ub = vec![0u8; user_len];
        if !read_exact_deadline(&mut conn, &mut ub, deadline) {
            return;
        }
        let Ok(u) = String::from_utf8(ub) else {
            write_broker_err(&mut conn, "invalid target user encoding");
            return;
        };
        Some(u)
    } else {
        None
    };

    let mut proc = match PtyProcess::spawn_as_user(
        monitor_shell,
        &[],
        rows,
        cols,
        target_user.as_deref(),
        allow_root_users,
    ) {
        Ok(p) => p,
        Err(e) => {
            write_broker_err(&mut conn, &format!("spawn pty: {e}"));
            return;
        }
    };
    if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_err() {
        return;
    }
    let _ = conn.set_read_timeout(None);
    let _ = conn.set_write_timeout(None);
    if conn.set_nonblocking(true).is_err() {
        return;
    }

    let mut rx_buf: Vec<u8> = Vec::with_capacity(8192);
    let mut rx_off = 0usize;
    let mut tx_buf: Vec<u8> = Vec::with_capacity(8192);
    let mut tx_off = 0usize;
    let mut pending_in: Vec<u8> = Vec::with_capacity(4096);
    let mut in_off = 0usize;
    let mut tmp = [0u8; 8192];
    let mut pty_buf = [0u8; MAX_PTY_IPC_PAYLOAD];
    let mut last_mode = proc.line_mode();
    push_pty_ipc_frame(&mut tx_buf, PTY_MSG_MODE, &[encode_line_mode(last_mode)]);
    let mut eof_sent = false;
    let mut exit_sent = false;
    let mut eof_seen_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = flush_monitor_pty_in(&mut proc, &mut pending_in, &mut in_off);
        match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }

        // Read worker -> monitor frames when pending PTY input has headroom
        let queued_in = pending_in.len().saturating_sub(in_off);
        if queued_in < MAX_PTY_IPC_IN_BUF {
            let mut closed = false;
            for _ in 0..8 {
                if pending_in.len().saturating_sub(in_off) >= MAX_PTY_IPC_IN_BUF {
                    break;
                }
                match conn.read(&mut tmp) {
                    Ok(0) => {
                        closed = true;
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        rx_buf.extend_from_slice(&tmp[..n]);
                        loop {
                            let avail = rx_buf.len().saturating_sub(rx_off);
                            if avail < 3 {
                                break;
                            }
                            let tag = rx_buf[rx_off];
                            let len =
                                u16::from_le_bytes([rx_buf[rx_off + 1], rx_buf[rx_off + 2]])
                                    as usize;
                            if len > MAX_PTY_IPC_PAYLOAD {
                                closed = true;
                                break;
                            }
                            if avail < 3 + len {
                                break;
                            }
                            let start = rx_off + 3;
                            let end = start + len;
                            match tag {
                                PTY_MSG_IN => {
                                    pending_in.extend_from_slice(&rx_buf[start..end]);
                                    did_work |=
                                        flush_monitor_pty_in(&mut proc, &mut pending_in, &mut in_off);
                                }
                                PTY_MSG_RESIZE if len == 4 => {
                                    let r = u16::from_le_bytes([rx_buf[start], rx_buf[start + 1]])
                                        .clamp(1, 1000);
                                    let c =
                                        u16::from_le_bytes([rx_buf[start + 2], rx_buf[start + 3]])
                                            .clamp(1, 1000);
                                    let _ = proc.resize(r, c);
                                }
                                PTY_MSG_SIGNAL if len == 1 => {
                                    let _ = proc.signal(rx_buf[start]);
                                }
                                PTY_MSG_CLOSE if len == 0 => {
                                    closed = true;
                                    break;
                                }
                                _ => {
                                    closed = true;
                                    break;
                                }
                            }
                            rx_off = end;
                        }
                        if closed {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
            }
            if rx_off == rx_buf.len() {
                rx_buf.clear();
                rx_off = 0;
            } else if rx_off >= 4096 {
                rx_buf.drain(..rx_off);
                rx_off = 0;
            }
            if closed {
                break;
            }
        }

        // Read PTY master -> worker frames when TCP tx buffer has headroom
        if !eof_sent && tx_buf.len().saturating_sub(tx_off) < MAX_PTY_IPC_TX_BUF {
            for _ in 0..8 {
                if tx_buf.len().saturating_sub(tx_off) >= MAX_PTY_IPC_TX_BUF {
                    break;
                }
                match proc.read_nonblocking(&mut pty_buf) {
                    Ok(0) => {
                        if proc.is_eof() && eof_seen_at.is_none() {
                            eof_seen_at = Some(Instant::now());
                        }
                        break;
                    }
                    Ok(n) => {
                        did_work = true;
                        push_pty_ipc_frame(&mut tx_buf, PTY_MSG_OUT, &pty_buf[..n]);
                    }
                    Err(e) if is_would_block(&e) => break,
                    Err(_) => {
                        if eof_seen_at.is_none() {
                            eof_seen_at = Some(Instant::now());
                        }
                        break;
                    }
                }
            }
        }

        let cur_mode = proc.line_mode();
        if cur_mode != last_mode {
            last_mode = cur_mode;
            push_pty_ipc_frame(&mut tx_buf, PTY_MSG_MODE, &[encode_line_mode(cur_mode)]);
            did_work = true;
        }

        if let Some(ex) = proc.try_wait() {
            // Drain final buffered PTY output before sending PTY_EXIT + PTY_EOF
            let drain_start = Instant::now();
            let mut last_rx = drain_start;
            let quiet_limit = if cfg!(windows) {
                Duration::from_millis(80)
            } else {
                Duration::from_millis(15)
            };
            while drain_start.elapsed() < Duration::from_millis(300) {
                let mut got_any = false;
                for _ in 0..32 {
                    match proc.read_nonblocking(&mut pty_buf) {
                        Ok(n) if n > 0 => {
                            got_any = true;
                            last_rx = Instant::now();
                            push_pty_ipc_frame(&mut tx_buf, PTY_MSG_OUT, &pty_buf[..n]);
                        }
                        _ => break,
                    }
                }
                if flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off).is_err() {
                    return;
                }
                if proc.is_eof() {
                    break;
                }
                if !got_any {
                    if last_rx.elapsed() >= quiet_limit {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(4));
                }
            }
            let (kind, val) = match ex {
                PtyExit::Code(c) => (0u8, c),
                PtyExit::Signal(s) => (1u8, s),
            };
            let mut pl = [0u8; 5];
            pl[0] = kind;
            pl[1..5].copy_from_slice(&val.to_le_bytes());
            push_pty_ipc_frame(&mut tx_buf, PTY_MSG_EXIT, &pl);
            push_pty_ipc_frame(&mut tx_buf, PTY_MSG_EOF, &[]);
            exit_sent = true;
            eof_sent = true;
            break;
        }

        if proc.is_eof() {
            let started = *eof_seen_at.get_or_insert_with(Instant::now);
            if started.elapsed() >= Duration::from_millis(300) {
                push_pty_ipc_frame(&mut tx_buf, PTY_MSG_EOF, &[]);
                eof_sent = true;
                break;
            }
        }

        if flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off).is_err() {
            break;
        }

        if !did_work {
            #[cfg(unix)]
            {
                let pty_fd = if !eof_sent && tx_buf.len().saturating_sub(tx_off) < MAX_PTY_IPC_TX_BUF
                {
                    Some(proc.raw_fd())
                } else {
                    None
                };
                let _ = crate::pty_sys::poll_two(
                    conn.as_raw_fd(),
                    pty_fd,
                    Duration::from_millis(20),
                );
            }
            #[cfg(not(unix))]
            {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    if exit_sent || eof_sent {
        let flush_deadline = Instant::now() + Duration::from_secs(2);
        while tx_off < tx_buf.len() && Instant::now() < flush_deadline {
            match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
                Ok(true) => {}
                Ok(false) => std::thread::sleep(Duration::from_millis(2)),
                Err(_) => break,
            }
        }
    }
    let _ = conn.shutdown(Shutdown::Both);
}

#[cold]
#[inline(never)]
fn handle_auth_cmd_broker_req(
    mut conn: TcpStream,
    expected_token: &[u8; 32],
    auth_cmd: Option<&crate::v03_ops::AuthCmdConfig>,
    allow_root_users: bool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 32 + 32];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&hdr[0..32]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    let Some(cfg) = auth_cmd else {
        write_broker_err(&mut conn, "authorized-keys-command not configured on monitor");
        return;
    };
    let client_pub: [u8; 32] = hdr[32..64].try_into().unwrap();
    match crate::v03_ops::execute_authorized_keys_command(cfg, &client_pub, allow_root_users) {
        Ok(out) => {
            let _ = conn.write_all(&[0u8]);
            let _ = conn.write_all(&(out.len() as u32).to_le_bytes());
            let _ = conn.write_all(&out);
            let _ = conn.flush();
        }
        Err(msg) => write_broker_err(&mut conn, &msg),
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_broker_conn(
    mut conn: TcpStream,
    expected_token: &[u8; 32],
    monitor_shell: &str,
    auth_cmd: Option<&crate::v03_ops::AuthCmdConfig>,
    allow_root_users: bool,
    exec_active: &Arc<AtomicUsize>,
    pty_active: &Arc<AtomicUsize>,
    stop: &AtomicBool,
) {
    let Ok(peer) = conn.peer_addr() else {
        return;
    };
    if !peer.ip().is_loopback() {
        return;
    }
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_nodelay(true);
    let _ = conn.set_write_timeout(Some(Duration::from_secs(30)));
    let deadline = Instant::now() + BROKER_REQ_DEADLINE;

    let mut magic = [0u8; 4];
    if !read_exact_deadline(&mut conn, &mut magic, deadline) {
        return;
    }
    if &magic == IPC_MAGIC {
        let Some(_exec_slot) = ActiveSlotGuard::try_acquire(exec_active, MAX_BROKER_CONNS) else {
            write_broker_err(&mut conn, "privsep exec broker concurrency limit reached");
            return;
        };
        handle_exec_broker_req(conn, expected_token, allow_root_users, deadline);
    } else if &magic == IPC_EXEC_STREAM_MAGIC {
        let Some(_exec_slot) = ActiveSlotGuard::try_acquire(exec_active, MAX_BROKER_CONNS) else {
            write_broker_err(&mut conn, "privsep exec broker concurrency limit reached");
            return;
        };
        handle_exec_stream_broker_req(conn, expected_token, allow_root_users, stop, deadline);
    } else if &magic == IPC_PTY_MAGIC {
        let Some(_pty_slot) = ActiveSlotGuard::try_acquire(pty_active, MAX_BROKER_PTYS) else {
            write_broker_err(&mut conn, "privsep pty broker concurrency limit reached");
            return;
        };
        handle_pty_broker_req(
            conn,
            expected_token,
            monitor_shell,
            allow_root_users,
            stop,
            deadline,
        );
    } else if &magic == IPC_AUTH_CMD_MAGIC {
        let Some(_exec_slot) = ActiveSlotGuard::try_acquire(exec_active, MAX_BROKER_CONNS) else {
            write_broker_err(&mut conn, "privsep auth-cmd broker concurrency limit reached");
            return;
        };
        handle_auth_cmd_broker_req(conn, expected_token, auth_cmd, allow_root_users, deadline);
    }
}

/// Start the Monitor-side authenticated `exec` + `pty` broker on `127.0.0.1:0`, returning the
/// `ExecBrokerClient` credentials + background thread handle (concurrency bounded to
/// `MAX_BROKER_CONNS` exec + `MAX_BROKER_PTYS` PTYs via `ActiveSlotGuard`).
#[inline(never)]
pub fn spawn_exec_broker(
    stop: Arc<AtomicBool>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_with_options(stop, resolve_default_shell(), false)
}

/// Start the Monitor-side authenticated `exec` + `pty` broker with a Monitor-pinned shell path.
#[inline(never)]
pub fn spawn_privsep_broker(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_with_options(stop, monitor_shell, false)
}

/// Start the Monitor-side authenticated `exec` + `pty` broker with explicit `allow_root_users` policy.
#[inline(never)]
pub fn spawn_privsep_broker_with_options(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_full(stop, monitor_shell, allow_root_users, None)
}

/// Start the Monitor-side authenticated `exec` + `pty` + `MAK1` (`--authorized-keys-command`) broker.
#[inline(never)]
pub fn spawn_privsep_broker_full(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_inner(stop, monitor_shell, allow_root_users, auth_cmd).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn spawn_privsep_broker_inner(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), RtErr> {
    ignore_sigpipe();
    let token = Zeroizing::new(random_bytes::<32>()?);
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| RtErr::Io("privsep broker bind", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("privsep broker nonblocking", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| RtErr::Io("privsep broker local_addr", e))?;

    let client = ExecBrokerClient {
        addr,
        token: Zeroizing::new(*token),
    };
    let tok_srv = token;
    let total_active = Arc::new(AtomicUsize::new(0));
    let exec_active = Arc::new(AtomicUsize::new(0));
    let pty_active = Arc::new(AtomicUsize::new(0));
    let shell_arc = Arc::new(monitor_shell);
    let auth_cmd_arc = Arc::new(auth_cmd);
    let h = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((conn, peer)) => {
                    if !peer.ip().is_loopback() {
                        drop(conn);
                        continue;
                    }
                    let Some(slot) = ActiveSlotGuard::try_acquire(
                        &total_active,
                        MAX_BROKER_CONNS + MAX_BROKER_PTYS,
                    ) else {
                        drop(conn);
                        continue;
                    };
                    let t = Zeroizing::new(*tok_srv);
                    let ea = exec_active.clone();
                    let pa = pty_active.clone();
                    let sh = shell_arc.clone();
                    let ac = auth_cmd_arc.clone();
                    let st = stop.clone();
                    std::thread::spawn(move || {
                        let _slot = slot;
                        handle_broker_conn(
                            conn,
                            &t,
                            &sh,
                            ac.as_ref().as_ref(),
                            allow_root_users,
                            &ea,
                            &pa,
                            &st,
                        );
                    });
                }
                Err(e) if is_would_block(&e) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok((client, h))
}
