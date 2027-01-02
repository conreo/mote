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
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(not(unix))]
use std::net::TcpListener;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{random_bytes, IdentityKey};
use crate::daemon::{
    cp_err_to_code, cp_part_path, hash_prefix_exact, open_exclusive_temp_sibling,
    open_or_create_part_file_0600, validate_cp_path, ActiveSlotGuard, CP_ERR_IO,
    CP_ERR_PERMISSION, CP_ERR_RESUME_MISMATCH, CP_ERR_TOO_LARGE, CP_MODE_DOWNLOAD,
    CP_MODE_DOWNLOAD_DIR, CP_MODE_DOWNLOAD_RESUME, CP_MODE_UPLOAD, CP_MODE_UPLOAD_DIR,
    CP_MODE_UPLOAD_RESUME, MAX_CP_FILE_BYTES,
};
use crate::mote2_crypto::{
    ct_eq_32, truncate_utf8, CIPHER_SUITE_MLKEM768_X25519_ED25519, PROTO_V2, SH2_SIGN_IN_LEN,
};
use crate::mote2_features::MAX_TCP_EXT_DATA;
#[cfg(unix)]
use crate::mote2_runtime::run_noninteractive_exec_cancellable_as_user;
#[cfg(not(unix))]
use crate::mote2_runtime::run_noninteractive_exec_with_stdin_as_user;
use crate::mote2_runtime::{
    fmt_rt_err, graceful_drain_after_exit, ignore_sigpipe, is_would_block, RtErr,
    StreamingExecProcess, EXEC_IO_TIMEOUT, MAX_EXEC_CAPTURE_BYTES,
};
use crate::openssh_compat::is_valid_os_username;
pub use crate::pty_sys::validate_root_exec_target;
use crate::pty_sys::{resolve_default_shell, LineMode, PtyExit, PtyProcess};
use crate::v03_ops::{
    check_unpack_dst_dir, pack_dir_stream_inner, unpack_dir_stream_inner, PersistentAuditLog,
};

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
const IPC_HOST_SIGN_MAGIC: &[u8; 4] = b"MHS1";
const IPC_CP_MAGIC: &[u8; 4] = b"MPC1";
/// Monitor <-> Worker IPC magic for dynamic `--authorized-keys-command` lookup under `--privsep`.
pub const IPC_AUTH_CMD_MAGIC: &[u8; 4] = b"MAK1";
/// Monitor <-> Worker IPC magic for Monitor-owned structured audit log append under `--privsep`.
pub const IPC_AUDIT_APPEND_MAGIC: &[u8; 4] = b"MAU1";
const BOOTSTRAP_MAGIC: &[u8; 4] = b"MPB1";
const BOOTSTRAP_V2_MAGIC: &[u8; 4] = b"MPB2";
const BOOTSTRAP_V3_MAGIC: &[u8; 4] = b"MPB3";
#[cfg(unix)]
const CP_HELPER_CFG_MAGIC: &[u8; 4] = b"MHC1";

/// Monitor `MHS1` signing domain for MOTE/2 `ServerHello2` handshake signatures.
pub const DOMAIN_SERVER_HELLO2: u8 = 1;
/// Monitor `MHS1` signing domain for 32-byte SHA-256 tamper-evident audit entries (disabled on
/// `MHS1`; structured `MAU1` audit append is enforced instead).
pub const DOMAIN_AUDIT_ENTRY: u8 = 2;
/// Hard upper bound on `MHS1` host-signing RPC payload size.
pub const MAX_HOST_SIGN_MSG_LEN: usize = 2048;

const MAX_IPC_CMD_LEN: usize = 4096;
const MAX_IPC_USER_LEN: usize = 32;
const MAX_IPC_CP_PATH_LEN: usize = 1024;
const MAX_UNIX_BROKER_PATH_LEN: usize = 256;
const MAX_AUDIT_ACTOR_LEN: usize = 256;
const MAX_AUDIT_EVENT_LEN: usize = 128;
const MAX_AUDIT_DETAIL_LEN: usize = 4096;
const AUDIT_IPC_DISABLED_STATUS: u8 = 2;
const MAX_BROKER_CONNS: usize = 32;
const MAX_BROKER_PTYS: usize = 32;
const MAX_BROKER_SIGN_CONNS: usize = 32;
const MAX_BROKER_CP_CONNS: usize = 32;
const MAX_BROKER_AUTH_CMD_CONNS: usize = 16;
const MAX_BROKER_AUDIT_CONNS: usize = 16;
const MAX_BROKER_PREAUTH_CONNS: usize = 128;
const BROKER_AUTH_DEADLINE: Duration = Duration::from_millis(500);
const BROKER_REQ_DEADLINE: Duration = Duration::from_secs(15);

/// Unified Monitor <-> Worker stream: private `0600` Unix domain socket inside a `0700` temp dir
/// on Unix (with `SO_PEERCRED` / `getpeereid` UID verification), and loopback TCP on Windows
/// (or legacy `MPB1`/`MPB2` client fallback).
enum BrokerStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl BrokerStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            #[cfg(unix)]
            Self::Unix(s) => s.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            #[cfg(unix)]
            Self::Unix(s) => s.set_write_timeout(dur),
        }
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_nonblocking(nonblocking),
            #[cfg(unix)]
            Self::Unix(s) => s.set_nonblocking(nonblocking),
        }
    }

    fn set_nodelay(&self, nodelay: bool) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_nodelay(nodelay);
            }
            #[cfg(unix)]
            Self::Unix(_) => {}
        }
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            #[cfg(unix)]
            Self::Unix(s) => s.shutdown(how),
        }
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Unix(s) => s.as_raw_fd(),
        }
    }

    fn graceful_drain_after_exit(&mut self) {
        match self {
            Self::Tcp(s) => graceful_drain_after_exit(s),
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Write);
                let deadline = Instant::now() + Duration::from_millis(500);
                let mut sink = [0u8; 4096];
                let mut drained = 0usize;
                while Instant::now() < deadline && drained < 4 * 1024 * 1024 {
                    match s.read(&mut sink) {
                        Ok(0) => break,
                        Ok(n) => drained = drained.saturating_add(n),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if is_would_block(&e) => {
                            let rem = deadline
                                .saturating_duration_since(Instant::now())
                                .as_millis()
                                .min(50) as libc::c_int;
                            if rem <= 0 {
                                break;
                            }
                            let mut pfd = libc::pollfd {
                                fd: s.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let _ = unsafe { libc::poll(&mut pfd, 1, rem) };
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

impl Read for BrokerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for BrokerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
        }
    }
}

// MPC1 brokered per-user `mote cp` IPC frame tags (Worker <-> Monitor/Helper)
pub(crate) const CP_IPC_DATA: u8 = 0x01;
pub(crate) const CP_IPC_EOF: u8 = 0x02;
pub(crate) const CP_IPC_RESUME_INFO: u8 = 0x03;
pub(crate) const CP_IPC_ABORT: u8 = 0x04;
pub(crate) const CP_IPC_OK: u8 = 0x80;
pub(crate) const CP_IPC_ERR: u8 = 0x81;
pub(crate) const MAX_CP_IPC_PAYLOAD: usize = 16_384;

#[cfg(unix)]
static IS_MOTE_CLI_BINARY: AtomicBool = AtomicBool::new(false);

/// Mark the running executable as the `mote` CLI binary so `--privsep` Monitor helpers can
/// `execv` `_privsep-cp-helper` to completely wipe the Monitor's address space before running
/// per-user `mote cp` filesystem I/O.
pub fn mark_mote_cli_binary() {
    #[cfg(unix)]
    IS_MOTE_CLI_BINARY.store(true, Ordering::Release);
}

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
const EXEC_MSG_STDIN_CREDIT: u8 = 0x86;
const MAX_EXEC_IPC_PAYLOAD: usize = 16_384;
const MAX_EXEC_IPC_TX_BUF: usize = 131_072;
const MAX_EXEC_IPC_IN_BUF: usize = 65_536;

#[cfg(any(target_os = "linux", target_os = "android"))]
const POLL_PEER_HUP: i16 = libc::POLLRDHUP;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const POLL_PEER_HUP: i16 = 0;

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

fn flush_tx_buf(
    conn: &mut BrokerStream,
    tx_buf: &mut Vec<u8>,
    tx_off: &mut usize,
) -> io::Result<bool> {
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
/// owned by the Monitor parent process over an authenticated `MPP1` channel.
pub struct BrokerPty {
    conn: BrokerStream,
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
/// backed by a real child process owned by the Monitor over an authenticated `MPS2`
/// channel. Supports unlimited stream size and bidirectional open-stdin I/O in bounded memory.
pub struct BrokerExecStream {
    conn: BrokerStream,
    rx_buf: Vec<u8>,
    rx_off: usize,
    out_buf: Vec<u8>,
    out_off: usize,
    err_buf: Vec<u8>,
    err_off: usize,
    tx_buf: Vec<u8>,
    tx_off: usize,
    stdin_window: usize,
    stdin_credit_ready: usize,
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

    pub fn can_accept_stdin(&self) -> bool {
        !self.tx_closed
            && !self.remote_eof
            && !self.stdin_eof_sent
            && self.stdin_window > 0
            && self.tx_buf.len().saturating_sub(self.tx_off) < MAX_EXEC_IPC_IN_BUF
    }

    pub fn take_stdin_credit(&mut self) -> usize {
        let c = self.stdin_credit_ready;
        self.stdin_credit_ready = 0;
        c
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
                EXEC_MSG_STDIN_CREDIT if len == 4 => {
                    let credit = u32::from_le_bytes([
                        self.rx_buf[start],
                        self.rx_buf[start + 1],
                        self.rx_buf[start + 2],
                        self.rx_buf[start + 3],
                    ]) as usize;
                    self.stdin_window = self
                        .stdin_window
                        .saturating_add(credit)
                        .min(MAX_EXEC_IPC_IN_BUF);
                    self.stdin_credit_ready = self.stdin_credit_ready.saturating_add(credit);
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
        if queued >= MAX_EXEC_IPC_IN_BUF || self.stdin_window == 0 {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let take = bytes
            .len()
            .min(MAX_EXEC_IPC_PAYLOAD)
            .min(MAX_EXEC_IPC_IN_BUF - queued)
            .min(self.stdin_window);
        push_pty_ipc_frame(&mut self.tx_buf, EXEC_MSG_STDIN, &bytes[..take]);
        self.stdin_window -= take;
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

/// Client endpoint held inside the sandboxed network worker to delegate post-auth `exec`,
/// PTY, host-key signing (`MHS1`), and per-user `cp` (`MPC1`) operations to the Monitor process
/// (since the worker itself is kernel-blocked from `execve`/`fork` and holds zero host private key).
#[derive(Clone)]
pub struct ExecBrokerClient {
    pub addr: SocketAddr,
    pub token: Zeroizing<[u8; 32]>,
}

/// Host Ed25519 signing backend:
/// - `Local(IdentityKey)`: standard / `--sandbox` mode (zero overhead, in-process key).
/// - `Broker { public, broker }`: `--privsep` worker mode (holds ONLY the 32-byte host public
///   key + authenticated loopback Monitor handle; ZERO private key bytes in worker memory!).
pub enum HostSigner {
    Local(IdentityKey),
    Broker {
        public: [u8; 32],
        broker: ExecBrokerClient,
    },
}

impl HostSigner {
    pub fn from_local(id: IdentityKey) -> Self {
        Self::Local(id)
    }

    pub fn from_broker(public: [u8; 32], broker: ExecBrokerClient) -> Self {
        Self::Broker { public, broker }
    }

    #[inline]
    pub fn public(&self) -> [u8; 32] {
        match self {
            Self::Local(id) => id.public,
            Self::Broker { public, .. } => *public,
        }
    }

    #[inline(never)]
    pub fn clone_signer(&self) -> Self {
        match self {
            Self::Local(id) => Self::Local(IdentityKey::from_seed(*id.seed_bytes())),
            Self::Broker { public, broker } => Self::Broker {
                public: *public,
                broker: broker.clone(),
            },
        }
    }

    #[inline(never)]
    pub fn sign_server_hello2(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        match self {
            Self::Local(id) => Ok(id.sign(msg)),
            Self::Broker { broker, .. } => broker.sign_host_message(DOMAIN_SERVER_HELLO2, msg),
        }
    }

    #[inline(never)]
    pub fn sign_audit_entry(&self, entry_hash: &[u8; 32]) -> Result<[u8; 64], String> {
        match self {
            Self::Local(id) => Ok(id.sign(entry_hash)),
            Self::Broker { broker, .. } => broker.sign_host_message(DOMAIN_AUDIT_ENTRY, entry_hash),
        }
    }
}

type BrokerHostPubEntry = (SocketAddr, [u8; 32], [u8; 32]);
static BROKER_HOST_PUBS: OnceLock<Mutex<Vec<BrokerHostPubEntry>>> = OnceLock::new();
const MAX_TRACKED_BROKER_PUBS: usize = 256;

#[cfg(unix)]
static BROKER_UNIX_PATHS: OnceLock<Mutex<Vec<(SocketAddr, PathBuf)>>> = OnceLock::new();
#[cfg(unix)]
static NEXT_UNIX_BROKER_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

#[cfg(unix)]
fn register_broker_unix_path(path: PathBuf) -> SocketAddr {
    let reg = BROKER_UNIX_PATHS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut list) = reg.lock() {
        if let Some((existing_addr, _)) = list.iter().find(|(_, p)| *p == path) {
            return *existing_addr;
        }
        let id = NEXT_UNIX_BROKER_ID.fetch_add(1, Ordering::Relaxed);
        let port = ((id % 65_535) + 1) as u16;
        let hi = id / 65_535;
        let b2 = ((hi >> 8) & 0xFF) as u8;
        let b3 = (hi & 0xFF) as u8;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 254, b2, b3)), port);
        if list.len() >= MAX_TRACKED_BROKER_PUBS {
            list.remove(0);
        }
        list.push((addr, path));
        return addr;
    }
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 254, 0, 1)), 1)
}

#[cfg(unix)]
fn lookup_broker_unix_path(addr: SocketAddr) -> Option<PathBuf> {
    let reg = BROKER_UNIX_PATHS.get()?;
    let list = reg.lock().ok()?;
    list.iter()
        .find(|(a, _)| *a == addr)
        .map(|(_, p)| p.clone())
}

#[cfg(unix)]
struct UnixBrokerDirGuard {
    dir_path: PathBuf,
    sock_path: PathBuf,
    dir_fd: std::os::fd::RawFd,
    dir_dev: u64,
    dir_ino: u64,
}

#[cfg(unix)]
impl Drop for UnixBrokerDirGuard {
    fn drop(&mut self) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        unsafe {
            // Unlink b.sock strictly relative to the pinned directory FD (never follows
            // symlink replacements of dir_path).
            let _ = libc::unlinkat(self.dir_fd, c"b.sock".as_ptr(), 0);
            if let Ok(c_dir) = CString::new(self.dir_path.as_os_str().as_bytes()) {
                let mut st: libc::stat = core::mem::zeroed();
                if libc::lstat(c_dir.as_ptr(), &mut st) == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                    && (st.st_dev as u64) == self.dir_dev
                    && (st.st_ino as u64) == self.dir_ino
                {
                    let _ = libc::rmdir(c_dir.as_ptr());
                }
            }
            libc::close(self.dir_fd);
        }
    }
}

#[cfg(unix)]
fn unix_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
        let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != core::mem::size_of::<libc::ucred>() {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(euid)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix peer credential verification unsupported on this OS",
        ))
    }
}

#[cfg(unix)]
#[cold]
#[inline(never)]
fn create_private_unix_broker_listener(
    worker_uid_gid: Option<(libc::uid_t, libc::gid_t)>,
) -> Result<(UnixListener, UnixBrokerDirGuard), RtErr> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let euid = unsafe { libc::geteuid() };
    let base = {
        #[cfg(not(target_os = "android"))]
        if euid == 0 && worker_uid_gid.is_some_and(|(wuid, _)| wuid != 0) {
            // Avoid a root-only 0700 $TMPDIR (e.g. pam_tmpdir) blocking --worker-user traversal.
            PathBuf::from("/tmp")
        } else {
            let d = std::env::temp_dir();
            if d.as_os_str().as_bytes().len() > 60 {
                PathBuf::from("/tmp")
            } else {
                d
            }
        }
        #[cfg(target_os = "android")]
        {
            std::env::temp_dir()
        }
    };

    let mut created_dir: Option<(PathBuf, CString)> = None;
    for _ in 0..8 {
        let rand = random_bytes::<8>()?;
        let mut name = String::with_capacity(28);
        name.push_str("mp-");
        crate::v03_ops::push_u64_str(&mut name, std::process::id() as u64);
        name.push('-');
        crate::varint::hex_encode_into(&rand, &mut name);
        let dir_path = base.join(&name);
        let sock_len = dir_path.join("b.sock").as_os_str().as_bytes().len();
        if sock_len > 103 || sock_len > MAX_UNIX_BROKER_PATH_LEN {
            return Err(RtErr::Msg("privsep unix broker socket path exceeds OS limit"));
        }
        let dir_c = CString::new(dir_path.as_os_str().as_bytes())
            .map_err(|_| RtErr::Msg("invalid NUL in privsep broker dir"))?;
        let rc = unsafe { libc::mkdir(dir_c.as_ptr(), 0o700) };
        if rc == 0 {
            created_dir = Some((dir_path, dir_c));
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(RtErr::Io("privsep broker mkdir", err));
    }
    let Some((dir_path, dir_c)) = created_dir else {
        return Err(RtErr::Msg("failed to allocate unique privsep broker temp dir"));
    };
    let dir_fd = unsafe {
        libc::open(
            dir_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        let _ = fs::remove_dir(&dir_path);
        return Err(RtErr::Io(
            "privsep broker open dir",
            io::Error::last_os_error(),
        ));
    }
    let mut dst: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut dst) } != 0 {
        unsafe { libc::close(dir_fd) };
        let _ = fs::remove_dir(&dir_path);
        return Err(RtErr::Io(
            "privsep broker fstat dir",
            io::Error::last_os_error(),
        ));
    }
    let sock_path = dir_path.join("b.sock");
    let guard = UnixBrokerDirGuard {
        dir_path: dir_path.clone(),
        sock_path: sock_path.clone(),
        dir_fd,
        dir_dev: dst.st_dev as u64,
        dir_ino: dst.st_ino as u64,
    };

    if unsafe { libc::fchmod(guard.dir_fd, 0o700 as libc::mode_t) } != 0 {
        return Err(RtErr::Io(
            "privsep broker dir fchmod",
            io::Error::last_os_error(),
        ));
    }
    if unsafe { libc::fstat(guard.dir_fd, &mut dst) } != 0
        || (dst.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || dst.st_uid != euid
        || (dst.st_mode & 0o777) != 0o700
    {
        return Err(RtErr::Msg("privsep broker dir failed 0700 ownership check"));
    }

    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| RtErr::Io("privsep unix broker bind", e))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| RtErr::Io("privsep unix broker chmod", e))?;
    let smeta = fs::symlink_metadata(&sock_path)
        .map_err(|e| RtErr::Io("privsep unix broker stat", e))?;
    if (smeta.mode() & 0o777) != 0o600 {
        return Err(RtErr::Msg("privsep unix broker socket failed 0600 mode check"));
    }

    if euid == 0 {
        if let Some((wuid, wgid)) = worker_uid_gid {
            if wuid != 0 {
                // 1. Chown b.sock without following symlinks while dir_fd is still root:root 0700.
                if unsafe {
                    libc::fchownat(
                        guard.dir_fd,
                        c"b.sock".as_ptr(),
                        wuid,
                        wgid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                {
                    return Err(RtErr::Io(
                        "privsep unix broker sock fchownat",
                        io::Error::last_os_error(),
                    ));
                }
                // 2. Keep dir_fd owned by root:wgid mode 0710 so the worker can traverse to
                //    connect to b.sock, but CANNOT rename dir_path or replace b.sock.
                if unsafe { libc::fchown(guard.dir_fd, 0, wgid) } != 0
                    || unsafe { libc::fchmod(guard.dir_fd, 0o710 as libc::mode_t) } != 0
                {
                    return Err(RtErr::Io(
                        "privsep unix broker dir fchown/fchmod",
                        io::Error::last_os_error(),
                    ));
                }
            }
        }
    }

    listener
        .set_nonblocking(true)
        .map_err(|e| RtErr::Io("privsep unix broker nonblocking", e))?;
    Ok((listener, guard))
}

fn broker_token_fingerprint(token: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"MOTE-PRIVSEP-TOK-FP");
    h.update(token);
    h.finalize().into()
}

fn register_broker_host_pub(addr: SocketAddr, token: &[u8; 32], host_pub: [u8; 32]) {
    let fp = broker_token_fingerprint(token);
    let reg = BROKER_HOST_PUBS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut list) = reg.lock() {
        if let Some(entry) = list
            .iter_mut()
            .find(|(a, f, _)| *a == addr && ct_eq_32(f, &fp))
        {
            entry.2 = host_pub;
            return;
        }
        if list.len() >= MAX_TRACKED_BROKER_PUBS {
            list.remove(0);
        }
        list.push((addr, fp, host_pub));
    }
}

fn lookup_broker_host_pub(addr: SocketAddr, token: &[u8; 32]) -> Option<[u8; 32]> {
    let fp = broker_token_fingerprint(token);
    let reg = BROKER_HOST_PUBS.get()?;
    let list = reg.lock().ok()?;
    list.iter()
        .find(|(a, f, _)| *a == addr && ct_eq_32(f, &fp))
        .map(|(_, _, pk)| *pk)
}

/// Encode broker endpoint + 32-byte bearer token (+ optional 32-byte host public key)
/// into a compact zeroizing pipe frame:
/// - `MPB3` for private Unix domain socket brokers on Unix (`b"MPB3" + token(32) + has_host_pub(1) + [host_pub(32)] + path_len(u16 LE) + unix_sock_path`)
/// - `MPB1` (without host pubkey, 43-byte IPv4 KAT) / `MPB2` (with host pubkey) for loopback TCP.
///
/// Never contains the host private seed and never placed in env or argv.
#[cold]
#[inline(never)]
pub fn encode_privsep_bootstrap(client: &ExecBrokerClient) -> Result<Zeroizing<Vec<u8>>, String> {
    #[cfg(unix)]
    if let Some(sock_path) = client.unix_socket_path() {
        use std::os::unix::ffi::OsStrExt;
        let path_b = sock_path.as_os_str().as_bytes();
        if path_b.is_empty()
            || path_b.len() > MAX_UNIX_BROKER_PATH_LEN
            || path_b[0] != b'/'
            || path_b.contains(&0)
        {
            return Err("invalid privsep unix socket path".to_owned());
        }
        let host_pub = client.host_public_key();
        let cap = 4 + 32 + 1 + if host_pub.is_some() { 32 } else { 0 } + 2 + path_b.len();
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        out.extend_from_slice(BOOTSTRAP_V3_MAGIC);
        out.extend_from_slice(&*client.token);
        if let Some(pk) = host_pub {
            out.push(1);
            out.extend_from_slice(&pk);
        } else {
            out.push(0);
        }
        out.extend_from_slice(&(path_b.len() as u16).to_le_bytes());
        out.extend_from_slice(path_b);
        return Ok(out);
    }

    if !client.addr.ip().is_loopback() || client.addr.port() == 0 {
        return Err("privsep broker must be a loopback endpoint".to_owned());
    }
    let host_pub = client.host_public_key();
    let mut out = Zeroizing::new(Vec::with_capacity(if host_pub.is_some() { 87 } else { 55 }));
    out.extend_from_slice(if host_pub.is_some() {
        BOOTSTRAP_V2_MAGIC
    } else {
        BOOTSTRAP_MAGIC
    });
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
    if let Some(pk) = host_pub {
        out.extend_from_slice(&pk);
    }
    Ok(out)
}

/// Decode and validate a zeroizing pipe bootstrap frame (`MPB1`, `MPB2`, or `MPB3`) read from
/// Monitor -> Worker stdin pipe.
#[cold]
#[inline(never)]
pub fn decode_privsep_bootstrap(bytes: &[u8]) -> Result<ExecBrokerClient, String> {
    if bytes.len() < 4 {
        return Err("invalid privsep bootstrap header".to_owned());
    }
    if &bytes[..4] == BOOTSTRAP_V3_MAGIC {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            if bytes.len() < 4 + 32 + 1 + 2 {
                return Err("invalid privsep MPB3 bootstrap length".to_owned());
            }
            let mut tok = Zeroizing::new([0u8; 32]);
            tok.copy_from_slice(&bytes[4..36]);
            let has_host_pub = bytes[36];
            let (host_pub, len_off) = match has_host_pub {
                0 => (None, 37usize),
                1 => {
                    if bytes.len() < 4 + 32 + 1 + 32 + 2 {
                        return Err("invalid privsep MPB3 host pub length".to_owned());
                    }
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&bytes[37..69]);
                    (Some(pk), 69usize)
                }
                _ => return Err("invalid privsep MPB3 host_pub flag".to_owned()),
            };
            let path_len = u16::from_le_bytes([bytes[len_off], bytes[len_off + 1]]) as usize;
            if path_len == 0
                || path_len > MAX_UNIX_BROKER_PATH_LEN
                || bytes.len() != len_off + 2 + path_len
            {
                return Err("invalid privsep MPB3 unix socket path length".to_owned());
            }
            let path_b = &bytes[len_off + 2..len_off + 2 + path_len];
            if path_b[0] != b'/' || path_b.contains(&0) {
                return Err("invalid privsep MPB3 unix socket path".to_owned());
            }
            let sock_path = PathBuf::from(std::ffi::OsStr::from_bytes(path_b));
            let addr = register_broker_unix_path(sock_path);
            if let Some(pk) = host_pub {
                register_broker_host_pub(addr, &tok, pk);
            }
            return Ok(ExecBrokerClient { addr, token: tok });
        }
        #[cfg(not(unix))]
        {
            return Err("MPB3 unix socket bootstrap is only supported on Unix".to_owned());
        }
    }
    if bytes.len() < 5 {
        return Err("invalid privsep bootstrap header".to_owned());
    }
    let has_host_pub = if &bytes[..4] == BOOTSTRAP_MAGIC {
        false
    } else if &bytes[..4] == BOOTSTRAP_V2_MAGIC {
        true
    } else {
        return Err("invalid privsep bootstrap header".to_owned());
    };
    let pub_extra = if has_host_pub { 32 } else { 0 };
    let (ip, rest) = match bytes[4] {
        4 if bytes.len() == 4 + 1 + 4 + 2 + 32 + pub_extra => (
            IpAddr::V4(Ipv4Addr::new(bytes[5], bytes[6], bytes[7], bytes[8])),
            &bytes[9..],
        ),
        6 if bytes.len() == 4 + 1 + 16 + 2 + 32 + pub_extra => {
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
    if has_host_pub {
        let mut host_pub = [0u8; 32];
        host_pub.copy_from_slice(&rest[34..66]);
        register_broker_host_pub(addr, &tok, host_pub);
    }
    Ok(ExecBrokerClient { addr, token: tok })
}

/// Read the Monitor's `MPB1`/`MPB2`/`MPB3` bootstrap credentials from stdin (never from env vars)
/// and detach stdin to `/dev/null` on Unix immediately afterward.
#[cold]
#[inline(never)]
pub fn read_privsep_bootstrap_from_stdin() -> Result<ExecBrokerClient, String> {
    read_privsep_bootstrap_inner().map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn read_privsep_bootstrap_inner() -> Result<ExecBrokerClient, RtErr> {
    let mut magic = [0u8; 4];
    let mut stdin = io::stdin().lock();
    stdin
        .read_exact(&mut magic)
        .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
    let full = if &magic == BOOTSTRAP_V3_MAGIC {
        let mut tok_flag = Zeroizing::new([0u8; 33]);
        stdin
            .read_exact(&mut *tok_flag)
            .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
        let pub_extra = match tok_flag[32] {
            0 => 0usize,
            1 => 32usize,
            _ => return Err(RtErr::Msg("invalid privsep MPB3 host_pub flag")),
        };
        let mut pub_and_len = Zeroizing::new(vec![0u8; pub_extra + 2]);
        stdin
            .read_exact(&mut pub_and_len)
            .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
        let path_len =
            u16::from_le_bytes([pub_and_len[pub_extra], pub_and_len[pub_extra + 1]]) as usize;
        if path_len == 0 || path_len > MAX_UNIX_BROKER_PATH_LEN {
            return Err(RtErr::Msg("invalid privsep MPB3 unix socket path length"));
        }
        let mut buf = Zeroizing::new(vec![0u8; 4 + 33 + pub_extra + 2 + path_len]);
        buf[0..4].copy_from_slice(&magic);
        buf[4..37].copy_from_slice(&*tok_flag);
        buf[37..37 + pub_extra + 2].copy_from_slice(&pub_and_len);
        stdin
            .read_exact(&mut buf[37 + pub_extra + 2..])
            .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
        buf
    } else if &magic == BOOTSTRAP_MAGIC || &magic == BOOTSTRAP_V2_MAGIC {
        let pub_extra = if &magic == BOOTSTRAP_V2_MAGIC { 32 } else { 0 };
        let mut fam = [0u8; 1];
        stdin
            .read_exact(&mut fam)
            .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
        let body_len = match fam[0] {
            4 => 4 + 2 + 32 + pub_extra,
            6 => 16 + 2 + 32 + pub_extra,
            _ => return Err(RtErr::Msg("invalid privsep bootstrap family")),
        };
        let mut buf = Zeroizing::new(vec![0u8; 5 + body_len]);
        buf[0..4].copy_from_slice(&magic);
        buf[4] = fam[0];
        stdin
            .read_exact(&mut buf[5..])
            .map_err(|e| RtErr::Io("privsep bootstrap", e))?;
        buf
    } else {
        return Err(RtErr::Msg("invalid privsep bootstrap header"));
    };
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

/// Validate `--worker-user <user>` fail-closed: rejects invalid usernames, ALWAYS rejects `root`
/// and UID 0 (even when `--allow-root-users` is set), and on non-root hosts permits only the
/// matching current OS username.
#[cold]
#[inline(never)]
pub fn validate_worker_user(worker_user: &str) -> Result<(), String> {
    validate_worker_user_inner(worker_user).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn validate_worker_user_inner(worker_user: &str) -> Result<(), RtErr> {
    if !is_valid_os_username(worker_user) {
        return Err(RtErr::Owned(format!(
            "invalid --worker-user '{worker_user}'"
        )));
    }
    if worker_user == "root" {
        return Err(RtErr::Msg(
            "--worker-user cannot be 'root' (UID 0); specify an unprivileged OS user",
        ));
    }
    #[cfg(unix)]
    {
        let creds = crate::pty_sys::resolve_target_user_creds(worker_user, false)
            .map_err(|e| RtErr::Owned(format!("--worker-user '{worker_user}': {e}")))?;
        if creds.uid == 0 {
            return Err(RtErr::Msg(
                "--worker-user resolves to UID 0; specify an unprivileged OS user",
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        crate::pty_sys::validate_target_user_access(worker_user, false)
            .map_err(|e| RtErr::Owned(format!("--worker-user '{worker_user}': {e}")))
    }
}

fn filter_worker_daemon_args(daemon_args: &[String]) -> Vec<&str> {
    let mut out = Vec::with_capacity(daemon_args.len());
    let mut i = 0;
    while i < daemon_args.len() {
        let a = daemon_args[i].as_str();
        if a == "--privsep" {
            i += 1;
            continue;
        }
        // Strip `--worker-user <u'>`, `--host-key`/`--key`/`-k <path>`, and `--audit-log <path>`
        // so the worker never sees host key or audit log paths in argv and never opens either file.
        if a == "--worker-user"
            || a == "--key"
            || a == "--host-key"
            || a == "-k"
            || a == "--audit-log"
        {
            i += 2;
            continue;
        }
        // Preserve value-taking options as pairs so a path value can never be misparsed as a flag.
        if matches!(
            a,
            "--udp"
                | "--listen-udp"
                | "--tcp"
                | "--listen-tcp"
                | "--auth"
                | "-a"
                | "--ca"
                | "--trusted-ca"
                | "--run-as"
                | "--max-cp-bytes"
                | "--shell"
        ) {
            out.push(a);
            if let Some(val) = daemon_args.get(i + 1) {
                out.push(val.as_str());
            }
            i += 2;
            continue;
        }
        out.push(a);
        i += 1;
    }
    out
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
    spawn_privsep_worker_as_user(daemon_args, client, None)
}

/// Spawn `_privsep-worker` from the Monitor process, optionally dropping the worker child to an
/// unprivileged OS user (`--worker-user <user>`, never root/UID 0) before `exec`.
#[cold]
#[inline(never)]
pub fn spawn_privsep_worker_as_user(
    daemon_args: &[String],
    client: &ExecBrokerClient,
    worker_user: Option<&str>,
) -> Result<u8, String> {
    spawn_privsep_worker_inner(daemon_args, client, worker_user).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn spawn_privsep_worker_inner(
    daemon_args: &[String],
    client: &ExecBrokerClient,
    worker_user: Option<&str>,
) -> Result<u8, RtErr> {
    if let Some(u) = worker_user {
        validate_worker_user_inner(u)?;
    }
    let payload = encode_privsep_bootstrap(client).map_err(RtErr::Owned)?;
    let exe = std::env::current_exe().map_err(|e| RtErr::Io("current_exe", e))?;
    let filtered_args = filter_worker_daemon_args(daemon_args);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let worker_creds = match worker_user {
            Some(u) => {
                let creds = crate::pty_sys::resolve_target_user_creds(u, false)
                    .map_err(|e| RtErr::Owned(format!("--worker-user '{u}': {e}")))?;
                if creds.uid == 0 {
                    return Err(RtErr::Msg(
                        "--worker-user resolves to UID 0; specify an unprivileged OS user",
                    ));
                }
                Some(creds)
            }
            None => None,
        };
        let exe_c = CString::new(exe.as_os_str().as_bytes()).map_err(|_| "invalid exe path")?;
        let mut cargs: Vec<CString> = Vec::with_capacity(filtered_args.len() + 2);
        cargs.push(exe_c.clone());
        cargs.push(CString::new("_privsep-worker").map_err(|_| "invalid worker arg")?);
        for a in filtered_args {
            cargs.push(CString::new(a).map_err(|_| "invalid worker arg")?);
        }
        let mut ptrs: Vec<*const libc::c_char> = Vec::with_capacity(cargs.len() + 1);
        for a in &cargs {
            ptrs.push(a.as_ptr());
        }
        ptrs.push(core::ptr::null());

        let (rd_fd, wr_fd) = crate::pty_sys::make_cloexec_pipe()
            .map_err(|e| RtErr::Io("privsep pipe", e))?;
        let fds = [rd_fd, wr_fd];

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
                crate::pty_sys::close_fds_except(&[]);
                if let Some(ref creds) = worker_creds {
                    if crate::pty_sys::apply_target_user_in_child(creds).is_err() {
                        libc::_exit(126);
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
        let mut child_args: Vec<&str> = Vec::with_capacity(filtered_args.len() + 1);
        child_args.push("_privsep-worker");
        child_args.extend(filtered_args);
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
    /// Return the private Unix domain socket path for this Monitor broker on Unix (if backed by
    /// a Unix domain socket rather than a legacy loopback TCP endpoint).
    pub fn unix_socket_path(&self) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            lookup_broker_unix_path(self.addr)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    fn connect_broker(&self, timeout: Duration) -> io::Result<BrokerStream> {
        #[cfg(unix)]
        if let Some(sock_path) = self.unix_socket_path() {
            let s = UnixStream::connect(&sock_path)?;
            return Ok(BrokerStream::Unix(s));
        }
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "privsep broker must be loopback",
            ));
        }
        let s = TcpStream::connect_timeout(&self.addr, timeout)?;
        let _ = s.set_nodelay(true);
        Ok(BrokerStream::Tcp(s))
    }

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
        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        conn.set_nodelay(true);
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
        let mut conn = self.connect_broker(Duration::from_secs(5))?;
        conn.set_nodelay(true);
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
        self.spawn_exec_stream_with_env_inner(command, restricted, target_user, None)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn spawn_exec_stream_with_env_inner(
        &self,
        command: &str,
        restricted: bool,
        target_user: Option<&str>,
        agent_sock: Option<&str>,
    ) -> Result<BrokerExecStream, RtErr> {
        let user_b: &[u8] = match target_user {
            Some(u) => {
                if !is_valid_os_username(u) {
                    return Err(RtErr::Owned(format!("invalid target user '{u}'")));
                }
                u.as_bytes()
            }
            None => &[],
        };
        let agent_b: &[u8] = match agent_sock {
            Some(s) => {
                if s.is_empty() || s.len() > 104 || s.bytes().any(|b| b == 0) {
                    return Err(RtErr::Msg("invalid agent socket path for privsep broker"));
                }
                s.as_bytes()
            }
            None => &[],
        };
        let cmd_b = command.as_bytes();
        if cmd_b.is_empty() || cmd_b.len() > MAX_IPC_CMD_LEN {
            return Err(RtErr::Msg("invalid privsep exec command length"));
        }
        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep broker", e))?;
        conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));

        let flags = u8::from(restricted) | if agent_sock.is_some() { 0x02 } else { 0x00 };
        conn.write_all(IPC_EXEC_STREAM_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&[flags]))
            .and_then(|_| conn.write_all(&(cmd_b.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(cmd_b))
            .and_then(|_| conn.write_all(&[user_b.len() as u8]))
            .and_then(|_| conn.write_all(user_b))
            .and_then(|_| {
                if agent_sock.is_some() {
                    conn.write_all(&(agent_b.len() as u16).to_le_bytes())
                        .and_then(|_| conn.write_all(agent_b))
                } else {
                    Ok(())
                }
            })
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
            stdin_window: MAX_EXEC_IPC_IN_BUF,
            stdin_credit_ready: 0,
            tx_closed: false,
            stdin_eof_sent: false,
            stdout_eof: false,
            stderr_eof: false,
            remote_eof: false,
            exit_code: None,
        })
    }

    /// Return the 32-byte host Ed25519 public key sent by the Monitor over the anonymous stdin
    /// bootstrap pipe (NEVER the 32-byte private seed), if host-key signing is enabled.
    pub fn host_public_key(&self) -> Option<[u8; 32]> {
        lookup_broker_host_pub(self.addr, &self.token)
    }

    /// Request the Monitor process to sign a domain-separated message using the host Ed25519
    /// private key over the authenticated loopback `MHS1` channel.
    ///
    /// Strictly bounded to `msg.len() <= 2048` and Monitor-validated domains
    /// (`DOMAIN_SERVER_HELLO2 = 1`, `DOMAIN_AUDIT_ENTRY = 2`).
    #[inline(never)]
    pub fn sign_host_message(&self, domain: u8, msg: &[u8]) -> Result<[u8; 64], String> {
        self.sign_host_message_inner(domain, msg).map_err(fmt_rt_err)
    }

    #[inline(never)]
    pub(crate) fn sign_host_message_inner(
        &self,
        domain: u8,
        msg: &[u8],
    ) -> Result<[u8; 64], RtErr> {
        if msg.len() > MAX_HOST_SIGN_MSG_LEN {
            return Err(RtErr::Msg("host sign message exceeds 2048-byte limit"));
        }
        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;
        conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));

        conn.write_all(IPC_HOST_SIGN_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&[domain]))
            .and_then(|_| conn.write_all(&(msg.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(msg))
            .and_then(|_| conn.flush())
            .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)
            .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;
        if status[0] != 0 {
            let mut elen = [0u8; 4];
            conn.read_exact(&mut elen)
                .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;
            let n = (u32::from_le_bytes(elen) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)
                .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;
            return Err(RtErr::Owned(String::from_utf8_lossy(&eb).into_owned()));
        }
        let mut sig = [0u8; 64];
        conn.read_exact(&mut sig)
            .map_err(|e| RtErr::Io("privsep host-sign broker", e))?;
        Ok(sig)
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
        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|e| RtErr::Io("privsep auth-cmd broker", e))?;
        conn.set_nodelay(true);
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

    /// Append a structured audit event to the Monitor-owned `audit.jsonl` over `MAU1`.
    /// Monitor sanitizes fields, maintains authoritative `(seq, prev_hash)`, and signs with
    /// the host Ed25519 key (eliminating raw `MHS1` `DOMAIN_AUDIT_ENTRY` digest signing).
    #[inline(never)]
    pub fn append_audit_event(
        &self,
        ts_s: u64,
        cid: u64,
        actor: &str,
        event: &str,
        detail: &str,
    ) -> Result<(), String> {
        match self.append_audit_event_checked(ts_s, cid, actor, event, detail)? {
            true => Ok(()),
            false => Err("audit logging not enabled on Monitor broker".to_owned()),
        }
    }

    /// Returns `Ok(true)` if the Monitor appended the entry, `Ok(false)` if `--audit-log` is
    /// not configured on the Monitor, or `Err` on transport/validation failure.
    #[inline(never)]
    pub(crate) fn append_audit_event_checked(
        &self,
        ts_s: u64,
        cid: u64,
        actor: &str,
        event: &str,
        detail: &str,
    ) -> Result<bool, String> {
        self.append_audit_event_inner(ts_s, cid, actor, event, detail)
            .map_err(fmt_rt_err)
    }

    #[inline(never)]
    fn append_audit_event_inner(
        &self,
        ts_s: u64,
        cid: u64,
        actor: &str,
        event: &str,
        detail: &str,
    ) -> Result<bool, RtErr> {
        let a = truncate_utf8(actor, MAX_AUDIT_ACTOR_LEN).as_bytes();
        let e = truncate_utf8(event, MAX_AUDIT_EVENT_LEN).as_bytes();
        let d = truncate_utf8(detail, MAX_AUDIT_DETAIL_LEN).as_bytes();
        if e.is_empty() {
            return Err(RtErr::Msg("audit event name cannot be empty"));
        }
        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|err| RtErr::Io("privsep audit broker", err))?;
        conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));

        conn.write_all(IPC_AUDIT_APPEND_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&ts_s.to_le_bytes()))
            .and_then(|_| conn.write_all(&cid.to_le_bytes()))
            .and_then(|_| conn.write_all(&(a.len() as u16).to_le_bytes()))
            .and_then(|_| conn.write_all(a))
            .and_then(|_| conn.write_all(&(e.len() as u16).to_le_bytes()))
            .and_then(|_| conn.write_all(e))
            .and_then(|_| conn.write_all(&(d.len() as u16).to_le_bytes()))
            .and_then(|_| conn.write_all(d))
            .and_then(|_| conn.flush())
            .map_err(|err| RtErr::Io("privsep audit broker", err))?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)
            .map_err(|err| RtErr::Io("privsep audit broker", err))?;
        if status[0] == 0 {
            return Ok(true);
        }
        let mut elen = [0u8; 4];
        conn.read_exact(&mut elen)
            .map_err(|err| RtErr::Io("privsep audit broker", err))?;
        let n = (u32::from_le_bytes(elen) as usize).min(1024);
        let mut eb = vec![0u8; n];
        conn.read_exact(&mut eb)
            .map_err(|err| RtErr::Io("privsep audit broker", err))?;
        if status[0] == AUDIT_IPC_DISABLED_STATUS {
            return Ok(false);
        }
        Err(RtErr::Owned(String::from_utf8_lossy(&eb).into_owned()))
    }

    /// Open an authenticated `MPC1` per-user `mote cp` streaming session with the Monitor.
    #[cold]
    #[inline(never)]
    pub(crate) fn open_cp_session(
        &self,
        target_user: &str,
        mode: u16,
        path: &str,
        max_cp_bytes: u64,
    ) -> Result<BrokerCpStream, (u32, String)> {
        if !is_valid_os_username(target_user) {
            return Err((
                CP_ERR_PERMISSION,
                format!("invalid target user '{target_user}'"),
            ));
        }
        let path_b = path.as_bytes();
        if path_b.is_empty() || path_b.len() > MAX_IPC_CP_PATH_LEN {
            return Err((CP_ERR_IO, "invalid file path".to_owned()));
        }
        let user_b = target_user.as_bytes();

        let mut conn = self
            .connect_broker(Duration::from_secs(5))
            .map_err(|e| (CP_ERR_IO, format!("privsep cp broker: {e}")))?;
        conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));

        conn.write_all(IPC_CP_MAGIC)
            .and_then(|_| conn.write_all(&*self.token))
            .and_then(|_| conn.write_all(&[user_b.len() as u8]))
            .and_then(|_| conn.write_all(user_b))
            .and_then(|_| conn.write_all(&mode.to_le_bytes()))
            .and_then(|_| conn.write_all(&max_cp_bytes.to_le_bytes()))
            .and_then(|_| conn.write_all(&(path_b.len() as u16).to_le_bytes()))
            .and_then(|_| conn.write_all(path_b))
            .and_then(|_| conn.flush())
            .map_err(|e| (CP_ERR_IO, format!("privsep cp broker write: {e}")))?;

        let mut status = [0u8; 1];
        conn.read_exact(&mut status)
            .map_err(|e| (CP_ERR_IO, format!("privsep cp broker status: {e}")))?;
        if status[0] != 0 {
            let mut hdr = [0u8; 8];
            conn.read_exact(&mut hdr)
                .map_err(|e| (CP_ERR_IO, format!("privsep cp broker err hdr: {e}")))?;
            let code = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let n = (u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize).min(1024);
            let mut eb = vec![0u8; n];
            conn.read_exact(&mut eb)
                .map_err(|e| (CP_ERR_IO, format!("privsep cp broker err msg: {e}")))?;
            return Err((code, String::from_utf8_lossy(&eb).into_owned()));
        }

        let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
        let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
        Ok(BrokerCpStream { conn })
    }
}

/// Framed `MPC1` per-user `mote cp` client stream owned by the `--privsep` worker.
pub(crate) struct BrokerCpStream {
    conn: BrokerStream,
}

fn cp_ipc_write_frame(conn: &mut BrokerStream, tag: u8, payload: &[u8]) -> io::Result<()> {
    debug_assert!(payload.len() <= MAX_CP_IPC_PAYLOAD);
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    conn.write_all(&hdr)?;
    if !payload.is_empty() {
        conn.write_all(payload)?;
    }
    Ok(())
}

fn cp_ipc_read_frame(conn: &mut BrokerStream) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    conn.read_exact(&mut hdr)?;
    let tag = hdr[0];
    let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if len > MAX_CP_IPC_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MPC1 frame exceeds 16 KiB limit",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        conn.read_exact(&mut payload)?;
    }
    Ok((tag, payload))
}

fn decode_cp_ipc_err_payload(payload: &[u8]) -> (u32, String) {
    if payload.len() >= 4 {
        let code = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        let msg = String::from_utf8_lossy(&payload[4..]).into_owned();
        (code, msg)
    } else {
        (CP_ERR_IO, "remote cp I/O error".to_owned())
    }
}

impl BrokerCpStream {
    fn try_read_pending_err(&mut self) -> Option<(u32, String)> {
        let _ = self.conn.set_read_timeout(Some(Duration::from_millis(50)));
        if let Ok((CP_IPC_ERR, payload)) = cp_ipc_read_frame(&mut self.conn) {
            return Some(decode_cp_ipc_err_payload(&payload));
        }
        None
    }

    pub(crate) fn write_frame(&mut self, tag: u8, payload: &[u8]) -> Result<(), (u32, String)> {
        if let Err(e) = cp_ipc_write_frame(&mut self.conn, tag, payload) {
            if let Some(ipc_err) = self.try_read_pending_err() {
                return Err(ipc_err);
            }
            return Err((CP_ERR_IO, format!("privsep cp ipc write: {e}")));
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> Result<(), (u32, String)> {
        if let Err(e) = self.conn.flush() {
            if let Some(ipc_err) = self.try_read_pending_err() {
                return Err(ipc_err);
            }
            return Err((CP_ERR_IO, format!("privsep cp ipc flush: {e}")));
        }
        Ok(())
    }

    pub(crate) fn read_frame(&mut self) -> Result<(u8, Vec<u8>), (u32, String)> {
        let (tag, payload) = cp_ipc_read_frame(&mut self.conn)
            .map_err(|e| (CP_ERR_IO, format!("privsep cp ipc read: {e}")))?;
        if tag == CP_IPC_ERR {
            return Err(decode_cp_ipc_err_payload(&payload));
        }
        Ok((tag, payload))
    }

    pub(crate) fn send_abort(&mut self) {
        let _ = cp_ipc_write_frame(&mut self.conn, CP_IPC_ABORT, &[]);
        let _ = self.conn.flush();
        let _ = self.conn.shutdown(Shutdown::Both);
    }
}

fn read_exact_deadline(conn: &mut BrokerStream, buf: &mut [u8], deadline: Instant) -> bool {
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

fn write_broker_status_err(conn: &mut BrokerStream, status: u8, msg: &str) {
    let mb = msg.as_bytes();
    let take = mb.len().min(1024);
    let _ = conn.write_all(&[status]);
    let _ = conn.write_all(&(take as u32).to_le_bytes());
    let _ = conn.write_all(&mb[..take]);
    let _ = conn.flush();
}

fn write_broker_err(conn: &mut BrokerStream, msg: &str) {
    write_broker_status_err(conn, 1u8, msg);
}

#[cold]
#[inline(never)]
fn handle_exec_broker_req(
    mut conn: BrokerStream,
    allow_root_users: bool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 2];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let restricted = hdr[0] != 0;
    let user_len = hdr[1] as usize;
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
    #[cfg(unix)]
    if let Err(msg) = validate_root_exec_target(
        unsafe { libc::geteuid() },
        target_user.as_deref(),
        allow_root_users,
    ) {
        write_broker_err(&mut conn, msg);
        return;
    }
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
) -> (bool, usize) {
    let mut progressed = false;
    let mut drained = 0usize;
    while !*child_stdin_closed && *in_off < pending_in.len() {
        match proc.write_stdin_nonblocking(&pending_in[*in_off..]) {
            Ok(0) => break,
            Ok(n) => {
                *in_off += n;
                drained = drained.saturating_add(n);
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
    (progressed, drained)
}

#[cold]
#[inline(never)]
fn handle_exec_stream_broker_req(
    mut conn: BrokerStream,
    allow_root_users: bool,
    stop: &AtomicBool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 1 + 4];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let flags = hdr[0];
    let restricted = (flags & 0x01) != 0;
    let has_agent_sock = (flags & 0x02) != 0;
    let cmd_len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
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
    #[cfg(unix)]
    if let Err(msg) = validate_root_exec_target(
        unsafe { libc::geteuid() },
        target_user.as_deref(),
        allow_root_users,
    ) {
        write_broker_err(&mut conn, msg);
        return;
    }

    let agent_sock = if has_agent_sock {
        let mut alen_b = [0u8; 2];
        if !read_exact_deadline(&mut conn, &mut alen_b, deadline) {
            return;
        }
        let alen = u16::from_le_bytes(alen_b) as usize;
        if alen == 0 || alen > 104 {
            write_broker_err(&mut conn, "invalid agent socket path length");
            return;
        }
        let mut ab = vec![0u8; alen];
        if !read_exact_deadline(&mut conn, &mut ab, deadline) {
            return;
        }
        let Ok(s) = String::from_utf8(ab) else {
            write_broker_err(&mut conn, "invalid agent socket path utf8");
            return;
        };
        if s.bytes().any(|b| b == 0) {
            write_broker_err(&mut conn, "invalid agent socket path");
            return;
        }
        Some(s)
    } else {
        None
    };

    let mut proc = match StreamingExecProcess::spawn_with_env(
        &cmd,
        restricted,
        target_user.as_deref(),
        allow_root_users,
        agent_sock.as_deref(),
    ) {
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
    let mut stdin_credit_unacked = 0usize;

    while !stop.load(Ordering::Relaxed) {
        let (mut did_work, drained) = flush_monitor_exec_in(
            &mut proc,
            &mut pending_in,
            &mut in_off,
            &mut child_stdin_closed,
        );
        stdin_credit_unacked = stdin_credit_unacked.saturating_add(drained);
        if stdin_eof_received && pending_in.is_empty() && !child_stdin_closed {
            proc.close_stdin();
            child_stdin_closed = true;
            did_work = true;
        }
        match flush_tx_buf(&mut conn, &mut tx_buf, &mut tx_off) {
            Ok(p) => did_work |= p,
            Err(_) => break,
        }

        // Always read Worker -> Monitor frames so EXEC_MSG_SIGNAL / EXEC_MSG_CLOSE and peer EOF
        // are delivered promptly even when child stdin is stalled. Worker enforces the 64 KiB
        // EXEC_MSG_STDIN_CREDIT window; fail closed if a peer exceeds the 4x hard DoS cap.
        {
            let mut closed = false;
            for _ in 0..8 {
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
                                        if pending_in
                                            .len()
                                            .saturating_sub(in_off)
                                            .saturating_add(len)
                                            > MAX_EXEC_IPC_IN_BUF * 4
                                        {
                                            closed = true;
                                            break;
                                        }
                                        pending_in.extend_from_slice(&rx_buf[start..end]);
                                        let (p, d) = flush_monitor_exec_in(
                                            &mut proc,
                                            &mut pending_in,
                                            &mut in_off,
                                            &mut child_stdin_closed,
                                        );
                                        did_work |= p;
                                        stdin_credit_unacked =
                                            stdin_credit_unacked.saturating_add(d);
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

        // Propagate real child-pipe stdin drain credits back to the Worker.
        if !child_stdin_closed
            && (stdin_credit_unacked >= 16_384
                || (stdin_credit_unacked > 0 && pending_in.is_empty()))
            && tx_buf.len().saturating_sub(tx_off) < MAX_EXEC_IPC_TX_BUF
        {
            let credit = (stdin_credit_unacked as u32).to_le_bytes();
            stdin_credit_unacked = 0;
            push_pty_ipc_frame(&mut tx_buf, EXEC_MSG_STDIN_CREDIT, &credit);
            did_work = true;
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

                let mut conn_ev = libc::POLLIN | POLL_PEER_HUP;
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                pfds[nfds] = libc::pollfd {
                    fd: conn.as_raw_fd(),
                    events: conn_ev,
                    revents: 0,
                };
                nfds += 1;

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
                let prc =
                    unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
                if prc > 0
                    && (pfds[0].revents
                        & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | POLL_PEER_HUP))
                        != 0
                {
                    break;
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
        conn.graceful_drain_after_exit();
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
    mut conn: BrokerStream,
    monitor_shell: &str,
    allow_root_users: bool,
    stop: &AtomicBool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 5];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let rows = u16::from_le_bytes([hdr[0], hdr[1]]).clamp(1, 1000);
    let cols = u16::from_le_bytes([hdr[2], hdr[3]]).clamp(1, 1000);
    let user_len = hdr[4] as usize;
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
    #[cfg(unix)]
    if let Err(msg) = validate_root_exec_target(
        unsafe { libc::geteuid() },
        target_user.as_deref(),
        allow_root_users,
    ) {
        write_broker_err(&mut conn, msg);
        return;
    }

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
                let mut pfds = [
                    libc::pollfd {
                        fd: -1,
                        events: 0,
                        revents: 0,
                    };
                    2
                ];
                let mut conn_ev = POLL_PEER_HUP;
                if pending_in.len().saturating_sub(in_off) < MAX_PTY_IPC_IN_BUF {
                    conn_ev |= libc::POLLIN;
                }
                if tx_off < tx_buf.len() {
                    conn_ev |= libc::POLLOUT;
                }
                pfds[0] = libc::pollfd {
                    fd: conn.as_raw_fd(),
                    events: conn_ev,
                    revents: 0,
                };
                let mut nfds = 1usize;
                let mut pty_ev = 0i16;
                if !eof_sent && tx_buf.len().saturating_sub(tx_off) < MAX_PTY_IPC_TX_BUF {
                    pty_ev |= libc::POLLIN;
                }
                if in_off < pending_in.len() {
                    pty_ev |= libc::POLLOUT;
                }
                if pty_ev != 0 {
                    pfds[1] = libc::pollfd {
                        fd: proc.raw_fd(),
                        events: pty_ev,
                        revents: 0,
                    };
                    nfds = 2;
                }
                let prc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, 20) };
                if prc > 0
                    && (pfds[0].revents
                        & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | POLL_PEER_HUP))
                        != 0
                {
                    break;
                }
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
fn handle_host_sign_broker_req(
    mut conn: BrokerStream,
    host_key: Option<&IdentityKey>,
    deadline: Instant,
) {
    let mut hdr = [0u8; 1 + 4];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let domain = hdr[0];
    let msg_len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if msg_len > MAX_HOST_SIGN_MSG_LEN {
        write_broker_err(&mut conn, "host sign message exceeds 2048-byte limit");
        return;
    }
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 && !read_exact_deadline(&mut conn, &mut msg, deadline) {
        return;
    }
    let Some(hk) = host_key else {
        write_broker_err(&mut conn, "host key signing not enabled on Monitor broker");
        return;
    };

    // Strict domain separation & wire-prefix validation so a compromised worker cannot
    // abuse the Monitor as a general-purpose Ed25519 signing oracle (e.g. forging MoteCerts
    // or signing arbitrary 32-byte digests).
    match domain {
        DOMAIN_SERVER_HELLO2 => {
            if msg.len() != SH2_SIGN_IN_LEN
                || &msg[..8] != b"MOTE2-SH"
                || msg[40] != PROTO_V2
                || msg[41] != CIPHER_SUITE_MLKEM768_X25519_ED25519
            {
                write_broker_err(&mut conn, "invalid ServerHello2 signing payload");
                return;
            }
            let embedded_pub: [u8; 32] = msg[50..82].try_into().unwrap();
            if !ct_eq_32(&embedded_pub, &hk.public) {
                write_broker_err(&mut conn, "ServerHello2 host public key mismatch");
                return;
            }
        }
        DOMAIN_AUDIT_ENTRY => {
            write_broker_err(
                &mut conn,
                "raw audit digest signing disabled; use MAU1 structured audit append",
            );
            return;
        }
        _ => {
            write_broker_err(&mut conn, "invalid host signing domain");
            return;
        }
    }

    let sig = hk.sign(&msg);
    let _ = conn.write_all(&[0u8]);
    let _ = conn.write_all(&sig);
    let _ = conn.flush();
}

fn sanitize_audit_field(raw: &str, strip_newlines: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\0' {
            continue;
        }
        if strip_newlines && (ch == '\r' || ch == '\n') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[cold]
#[inline(never)]
fn handle_audit_append_broker_req(
    mut conn: BrokerStream,
    host_key: Option<&IdentityKey>,
    audit_log: Option<&PersistentAuditLog>,
    deadline: Instant,
) {
    let mut hdr = [0u8; 8 + 8 + 2];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let ts_s = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    let cid = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let actor_len = u16::from_le_bytes(hdr[16..18].try_into().unwrap()) as usize;
    if actor_len > MAX_AUDIT_ACTOR_LEN {
        write_broker_err(&mut conn, "audit actor exceeds length limit");
        return;
    }
    let mut actor_b = vec![0u8; actor_len];
    if actor_len > 0 && !read_exact_deadline(&mut conn, &mut actor_b, deadline) {
        return;
    }
    let Ok(actor_raw) = String::from_utf8(actor_b) else {
        write_broker_err(&mut conn, "invalid audit actor UTF-8");
        return;
    };

    let mut elen_b = [0u8; 2];
    if !read_exact_deadline(&mut conn, &mut elen_b, deadline) {
        return;
    }
    let event_len = u16::from_le_bytes(elen_b) as usize;
    if event_len == 0 || event_len > MAX_AUDIT_EVENT_LEN {
        write_broker_err(&mut conn, "invalid audit event length");
        return;
    }
    let mut event_b = vec![0u8; event_len];
    if !read_exact_deadline(&mut conn, &mut event_b, deadline) {
        return;
    }
    let Ok(event_raw) = String::from_utf8(event_b) else {
        write_broker_err(&mut conn, "invalid audit event UTF-8");
        return;
    };

    let mut dlen_b = [0u8; 2];
    if !read_exact_deadline(&mut conn, &mut dlen_b, deadline) {
        return;
    }
    let detail_len = u16::from_le_bytes(dlen_b) as usize;
    if detail_len > MAX_AUDIT_DETAIL_LEN {
        write_broker_err(&mut conn, "audit detail exceeds length limit");
        return;
    }
    let mut detail_b = vec![0u8; detail_len];
    if detail_len > 0 && !read_exact_deadline(&mut conn, &mut detail_b, deadline) {
        return;
    }
    let Ok(detail_raw) = String::from_utf8(detail_b) else {
        write_broker_err(&mut conn, "invalid audit detail UTF-8");
        return;
    };

    let actor = sanitize_audit_field(&actor_raw, true);
    let event = sanitize_audit_field(&event_raw, true);
    let detail = sanitize_audit_field(&detail_raw, false);
    if event.trim().is_empty() {
        write_broker_err(&mut conn, "audit event cannot be empty");
        return;
    }

    let Some(alog) = audit_log else {
        write_broker_status_err(
            &mut conn,
            AUDIT_IPC_DISABLED_STATUS,
            "audit logging not enabled on Monitor broker",
        );
        return;
    };
    let Some(hk) = host_key else {
        write_broker_err(&mut conn, "host key signing not enabled on Monitor broker");
        return;
    };

    match alog.record_checked(hk, ts_s, cid, &actor, &event, &detail) {
        Ok(()) => {
            let _ = conn.write_all(&[0u8]);
            let _ = conn.flush();
        }
        Err(msg) => write_broker_err(&mut conn, &msg),
    }
}

fn write_cp_broker_init_err(conn: &mut BrokerStream, code: u32, msg: &str) {
    let mb = msg.as_bytes();
    let take = mb.len().min(1024);
    let _ = conn.write_all(&[1u8]);
    let _ = conn.write_all(&code.to_le_bytes());
    let _ = conn.write_all(&(take as u32).to_le_bytes());
    let _ = conn.write_all(&mb[..take]);
    let _ = conn.flush();
}

fn write_cp_ipc_err(conn: &mut BrokerStream, code: u32, msg: &str) {
    let mb = msg.as_bytes();
    let take = mb.len().min(1024);
    let mut pl = Vec::with_capacity(4 + take);
    pl.extend_from_slice(&code.to_le_bytes());
    pl.extend_from_slice(&mb[..take]);
    let _ = cp_ipc_write_frame(conn, CP_IPC_ERR, &pl);
    let _ = conn.flush();
    let _ = conn.shutdown(Shutdown::Write);
}

fn write_cp_ipc_ok(conn: &mut BrokerStream, total: u64, sha: &[u8; 32]) -> Result<(), RtErr> {
    let mut pl = [0u8; 40];
    pl[0..8].copy_from_slice(&total.to_le_bytes());
    pl[8..40].copy_from_slice(sha);
    cp_ipc_write_frame(conn, CP_IPC_OK, &pl).map_err(|e| RtErr::Io("cp ipc ok", e))?;
    conn.flush().map_err(|e| RtErr::Io("cp ipc flush", e))
}

struct IpcCpReader<'a> {
    conn: &'a mut BrokerStream,
    pending: Vec<u8>,
    pos: usize,
    hasher: Option<Sha256>,
    total: u64,
    max_bytes: u64,
    eof: bool,
    verified_sha: Option<[u8; 32]>,
    stop: &'a AtomicBool,
    err: Option<RtErr>,
}

impl<'a> IpcCpReader<'a> {
    fn new(conn: &'a mut BrokerStream, max_bytes: u64, stop: &'a AtomicBool) -> Self {
        Self {
            conn,
            pending: Vec::new(),
            pos: 0,
            hasher: Some(Sha256::new()),
            total: 0,
            max_bytes,
            eof: false,
            verified_sha: None,
            stop,
            err: None,
        }
    }

    fn take_err(&mut self) -> Option<RtErr> {
        self.err.take()
    }

    fn pull_next_frame(&mut self) -> Result<(), RtErr> {
        loop {
            if self.eof {
                return Ok(());
            }
            if self.stop.load(Ordering::Relaxed) {
                return Err(RtErr::Msg("daemon stopping"));
            }
            let (tag, data) =
                cp_ipc_read_frame(self.conn).map_err(|e| RtErr::Io("cp ipc read", e))?;
            match tag {
                CP_IPC_DATA => {
                    let next_total = self
                        .total
                        .checked_add(data.len() as u64)
                        .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                    if next_total > self.max_bytes {
                        return Err(RtErr::Msg("cp exceeds size limit"));
                    }
                    if !data.is_empty() {
                        if let Some(h) = self.hasher.as_mut() {
                            h.update(&data);
                        }
                        self.total = next_total;
                        self.pending = data;
                        self.pos = 0;
                        return Ok(());
                    }
                }
                CP_IPC_EOF => {
                    let local_sha: [u8; 32] = self
                        .hasher
                        .take()
                        .ok_or(RtErr::Msg("duplicate cp EOF"))?
                        .finalize()
                        .into();
                    if !data.is_empty() {
                        if data.len() != 32 {
                            return Err(RtErr::Msg("invalid SHA-256 trailer"));
                        }
                        let expected: [u8; 32] = data.try_into().unwrap();
                        if !ct_eq_32(&local_sha, &expected) {
                            return Err(RtErr::Msg("SHA-256 mismatch on cp transfer"));
                        }
                    }
                    self.verified_sha = Some(local_sha);
                    self.eof = true;
                    return Ok(());
                }
                CP_IPC_ABORT => return Err(RtErr::Msg("cp transfer aborted by worker")),
                _ => return Err(RtErr::Msg("unexpected MPC1 frame during cp upload")),
            }
        }
    }

    fn finish(mut self) -> Result<(u64, [u8; 32]), RtErr> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        while !self.eof {
            self.pull_next_frame()?;
            if self.pos < self.pending.len() {
                return Err(RtErr::Msg("trailing bytes after MOTEDIR1 terminator"));
            }
        }
        let sha = self
            .verified_sha
            .ok_or(RtErr::Msg("missing cp EOF digest"))?;
        Ok((self.total, sha))
    }
}

impl Read for IpcCpReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.err.is_some() {
            return Err(io::Error::other("cp ipc reader failed"));
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.pending.len() {
            if self.eof {
                return Ok(0);
            }
            if let Err(e) = self.pull_next_frame() {
                self.err = Some(e);
                return Err(io::Error::other("cp ipc reader failed"));
            }
            if self.pos >= self.pending.len() {
                return Ok(0);
            }
        }
        let avail = self.pending.len() - self.pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.pending[self.pos..self.pos + take]);
        self.pos += take;
        if self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
        }
        Ok(take)
    }
}

struct IpcCpWriter<'a> {
    conn: &'a mut BrokerStream,
    buf: Vec<u8>,
    hasher: Sha256,
    total: u64,
    max_bytes: u64,
    stop: &'a AtomicBool,
    err: Option<RtErr>,
}

impl<'a> IpcCpWriter<'a> {
    fn new(conn: &'a mut BrokerStream, max_bytes: u64, stop: &'a AtomicBool) -> Self {
        Self {
            conn,
            buf: Vec::with_capacity(MAX_TCP_EXT_DATA),
            hasher: Sha256::new(),
            total: 0,
            max_bytes,
            stop,
            err: None,
        }
    }

    fn take_err(&mut self) -> Option<RtErr> {
        self.err.take()
    }

    fn flush_chunk(&mut self) -> Result<(), RtErr> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.stop.load(Ordering::Relaxed) {
            return Err(RtErr::Msg("daemon stopping"));
        }
        let next_total = self
            .total
            .checked_add(self.buf.len() as u64)
            .ok_or(RtErr::Msg("cp exceeds size limit"))?;
        if next_total > self.max_bytes {
            return Err(RtErr::Msg("cp exceeds size limit"));
        }
        self.hasher.update(&self.buf);
        cp_ipc_write_frame(self.conn, CP_IPC_DATA, &self.buf)
            .map_err(|e| RtErr::Io("cp ipc write", e))?;
        self.total = next_total;
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<(u64, [u8; 32]), RtErr> {
        if let Some(e) = self.err.take() {
            return Err(e);
        }
        self.flush_chunk()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok((self.total, digest))
    }
}

impl Write for IpcCpWriter<'_> {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        if self.err.is_some() {
            return Err(io::Error::other("cp ipc writer failed"));
        }
        let orig = src.len();
        while !src.is_empty() {
            let room = MAX_TCP_EXT_DATA - self.buf.len();
            let take = src.len().min(room);
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() == MAX_TCP_EXT_DATA {
                if let Err(e) = self.flush_chunk() {
                    self.err = Some(e);
                    return Err(io::Error::other("cp ipc writer failed"));
                }
            }
        }
        Ok(orig)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.err.is_some() {
            return Err(io::Error::other("cp ipc flush failed"));
        }
        if let Err(e) = self.flush_chunk() {
            self.err = Some(e);
            return Err(io::Error::other("cp ipc flush failed"));
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn run_monitor_cp_fs_session(
    conn: &mut BrokerStream,
    mode: u16,
    path: &Path,
    max_cp_bytes: u64,
    stop: &AtomicBool,
) {
    let res: Result<(), RtErr> = match mode {
        CP_MODE_UPLOAD => (|| {
            let (mut guard, mut file) = open_exclusive_temp_sibling(path)?;
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Err(RtErr::Msg("daemon stopping"));
                }
                let (tag, data) =
                    cp_ipc_read_frame(conn).map_err(|e| RtErr::Io("cp ipc read", e))?;
                match tag {
                    CP_IPC_DATA => {
                        let next_total = total
                            .checked_add(data.len() as u64)
                            .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                        if next_total > max_cp_bytes {
                            return Err(RtErr::Msg("cp exceeds size limit"));
                        }
                        if !data.is_empty() {
                            hasher.update(&data);
                            file.write_all(&data).map_err(|e| RtErr::Io("cp write", e))?;
                            total = next_total;
                        }
                    }
                    CP_IPC_EOF => {
                        let local_sha: [u8; 32] = hasher.finalize().into();
                        if !data.is_empty() {
                            if data.len() != 32 {
                                return Err(RtErr::Msg("invalid SHA-256 trailer"));
                            }
                            let expected: [u8; 32] = data.try_into().unwrap();
                            if !ct_eq_32(&local_sha, &expected) {
                                return Err(RtErr::Msg("SHA-256 mismatch on cp transfer"));
                            }
                        }
                        file.sync_all().map_err(|e| RtErr::Io("cp sync", e))?;
                        drop(file);
                        fs::rename(guard.path(), path).map_err(|e| RtErr::Io("cp rename", e))?;
                        guard.disarm();
                        return write_cp_ipc_ok(conn, total, &local_sha);
                    }
                    CP_IPC_ABORT => return Err(RtErr::Msg("cp transfer aborted by worker")),
                    _ => return Err(RtErr::Msg("unexpected MPC1 frame during cp upload")),
                }
            }
        })(),
        CP_MODE_DOWNLOAD => (|| {
            let meta = fs::metadata(path).map_err(|e| RtErr::Io("cp stat", e))?;
            if !meta.is_file() {
                return Err(RtErr::Msg("cp source is not a regular file"));
            }
            if meta.len() > max_cp_bytes {
                return Err(RtErr::Msg("cp exceeds size limit"));
            }
            let mut file = File::open(path).map_err(|e| RtErr::Io("cp open", e))?;
            let mut hasher = Sha256::new();
            let mut total = 0u64;
            let mut chunk = vec![0u8; MAX_TCP_EXT_DATA];
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Err(RtErr::Msg("daemon stopping"));
                }
                let n = file.read(&mut chunk).map_err(|e| RtErr::Io("cp read", e))?;
                if n == 0 {
                    break;
                }
                let next_total = total
                    .checked_add(n as u64)
                    .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                if next_total > max_cp_bytes {
                    return Err(RtErr::Msg("cp exceeds size limit"));
                }
                hasher.update(&chunk[..n]);
                cp_ipc_write_frame(conn, CP_IPC_DATA, &chunk[..n])
                    .map_err(|e| RtErr::Io("cp ipc write", e))?;
                total = next_total;
            }
            let digest: [u8; 32] = hasher.finalize().into();
            write_cp_ipc_ok(conn, total, &digest)
        })(),
        CP_MODE_UPLOAD_DIR => (|| {
            check_unpack_dst_dir(path)?;
            let mut reader = IpcCpReader::new(conn, max_cp_bytes, stop);
            let unpack_res = unpack_dir_stream_inner(&mut reader, path, max_cp_bytes);
            if let Some(ipc_err) = reader.take_err() {
                return Err(ipc_err);
            }
            unpack_res?;
            let (total, digest) = reader.finish()?;
            write_cp_ipc_ok(conn, total, &digest)
        })(),
        CP_MODE_DOWNLOAD_DIR => (|| {
            let mut writer = IpcCpWriter::new(conn, max_cp_bytes, stop);
            let pack_res = pack_dir_stream_inner(path, &mut writer, max_cp_bytes);
            if let Some(ipc_err) = writer.take_err() {
                return Err(ipc_err);
            }
            pack_res?;
            let (total, digest) = writer.finish()?;
            write_cp_ipc_ok(conn, total, &digest)
        })(),
        CP_MODE_UPLOAD_RESUME => (|| {
            if fs::symlink_metadata(path)
                .map(|m| m.is_dir())
                .unwrap_or(false)
            {
                return Err(RtErr::Msg("cp destination is a directory"));
            }
            let part_path = cp_part_path(path);
            let mut file = open_or_create_part_file_0600(&part_path)?;
            let existing_len = file
                .metadata()
                .map_err(|e| RtErr::Io("stat part file", e))?
                .len();
            if existing_len > max_cp_bytes {
                return Err(RtErr::Msg("cp exceeds size limit"));
            }
            file.seek(SeekFrom::Start(0))
                .map_err(|e| RtErr::Io("seek part file", e))?;
            let (mut hasher, prefix_sha) = if existing_len > 0 {
                hash_prefix_exact(&mut file, existing_len)?
            } else {
                (Sha256::new(), [0u8; 32])
            };
            let mut info_pl = Vec::with_capacity(if existing_len > 0 { 40 } else { 8 });
            info_pl.extend_from_slice(&existing_len.to_le_bytes());
            if existing_len > 0 {
                info_pl.extend_from_slice(&prefix_sha);
            }
            cp_ipc_write_frame(conn, CP_IPC_RESUME_INFO, &info_pl)
                .map_err(|e| RtErr::Io("cp ipc resume info", e))?;
            conn.flush().map_err(|e| RtErr::Io("cp ipc flush", e))?;

            file.seek(SeekFrom::Start(existing_len))
                .map_err(|e| RtErr::Io("seek part file", e))?;
            let mut total = existing_len;
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Err(RtErr::Msg("daemon stopping"));
                }
                let (tag, data) =
                    cp_ipc_read_frame(conn).map_err(|e| RtErr::Io("cp ipc read", e))?;
                match tag {
                    CP_IPC_DATA => {
                        let next_total = total
                            .checked_add(data.len() as u64)
                            .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                        if next_total > max_cp_bytes {
                            return Err(RtErr::Msg("cp exceeds size limit"));
                        }
                        if !data.is_empty() {
                            hasher.update(&data);
                            file.write_all(&data).map_err(|e| RtErr::Io("cp write", e))?;
                            total = next_total;
                        }
                    }
                    CP_IPC_EOF => {
                        if data.len() != 32 {
                            return Err(RtErr::Msg("invalid SHA-256 trailer"));
                        }
                        let expected: [u8; 32] = data.try_into().unwrap();
                        let local_sha: [u8; 32] = hasher.finalize().into();
                        if !ct_eq_32(&local_sha, &expected) {
                            return Err(RtErr::Msg("SHA-256 mismatch on cp transfer"));
                        }
                        file.sync_all().map_err(|e| RtErr::Io("cp sync", e))?;
                        drop(file);
                        fs::rename(&part_path, path).map_err(|e| RtErr::Io("cp rename", e))?;
                        return write_cp_ipc_ok(conn, total, &local_sha);
                    }
                    CP_IPC_ABORT => return Err(RtErr::Msg("cp resume aborted by worker")),
                    _ => return Err(RtErr::Msg("unexpected MPC1 frame during cp resume upload")),
                }
            }
        })(),
        CP_MODE_DOWNLOAD_RESUME => (|| {
            let (tag, info_pl) =
                cp_ipc_read_frame(conn).map_err(|e| RtErr::Io("cp ipc resume probe", e))?;
            if tag != CP_IPC_RESUME_INFO || info_pl.len() < 8 {
                return Err(RtErr::Msg("invalid cp download resume probe"));
            }
            let req_offset = u64::from_le_bytes(info_pl[0..8].try_into().unwrap());
            let req_prefix = &info_pl[8..];
            let meta = fs::metadata(path).map_err(|e| RtErr::Io("cp stat", e))?;
            if !meta.is_file() {
                return Err(RtErr::Msg("cp source is not a regular file"));
            }
            if meta.len() > max_cp_bytes {
                return Err(RtErr::Msg("cp exceeds size limit"));
            }
            if req_offset > meta.len() {
                return Err(RtErr::Msg("resume offset exceeds remote file size"));
            }
            let mut file = File::open(path).map_err(|e| RtErr::Io("cp open", e))?;
            let mut hasher = if req_offset > 0 {
                if req_prefix.len() != 32 {
                    return Err(RtErr::Msg("invalid resume prefix SHA-256 length"));
                }
                let expected: [u8; 32] = req_prefix.try_into().unwrap();
                let (h, remote_prefix) = hash_prefix_exact(&mut file, req_offset)?;
                if !ct_eq_32(&remote_prefix, &expected) {
                    return Err(RtErr::Msg("resume prefix SHA-256 mismatch"));
                }
                h
            } else {
                Sha256::new()
            };
            let mut total = req_offset;
            let mut chunk = vec![0u8; MAX_TCP_EXT_DATA];
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Err(RtErr::Msg("daemon stopping"));
                }
                let n = file.read(&mut chunk).map_err(|e| RtErr::Io("cp read", e))?;
                if n == 0 {
                    break;
                }
                let next_total = total
                    .checked_add(n as u64)
                    .ok_or(RtErr::Msg("cp exceeds size limit"))?;
                if next_total > max_cp_bytes {
                    return Err(RtErr::Msg("cp exceeds size limit"));
                }
                hasher.update(&chunk[..n]);
                cp_ipc_write_frame(conn, CP_IPC_DATA, &chunk[..n])
                    .map_err(|e| RtErr::Io("cp ipc write", e))?;
                total = next_total;
            }
            let digest: [u8; 32] = hasher.finalize().into();
            write_cp_ipc_ok(conn, total, &digest)
        })(),
        _ => Err(RtErr::Msg("invalid cp mode")),
    };

    if let Err(e) = res {
        let code = match &e {
            RtErr::Msg(m) if m.contains("SHA-256 mismatch") => CP_ERR_RESUME_MISMATCH,
            RtErr::Msg(m) if m.contains("size limit") => CP_ERR_TOO_LARGE,
            _ => cp_err_to_code(&e).unwrap_or(CP_ERR_IO),
        };
        write_cp_ipc_err(conn, code, &fmt_rt_err(e));
    } else {
        let _ = conn.flush();
        let _ = conn.shutdown(Shutdown::Write);
    }
}

/// Internal `_privsep-cp-helper` entry point launched by a root Monitor after dropping privileges
/// to `target_user` and calling `execv` (completely wiping Monitor memory before touching user files).
#[cold]
#[inline(never)]
pub fn run_privsep_cp_helper() -> Result<(), String> {
    #[cfg(unix)]
    {
        ignore_sigpipe();
        let _ = crate::v03_ops::apply_process_hardening(false);
        let mut hdr = [0u8; 4 + 2 + 8 + 2];
        let mut stdin = io::stdin().lock();
        stdin
            .read_exact(&mut hdr)
            .map_err(|e| format!("cp helper cfg: {e}"))?;
        if &hdr[0..4] != CP_HELPER_CFG_MAGIC {
            return Err("invalid cp helper config header".to_owned());
        }
        let mode = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
        let max_cp_bytes = u64::from_le_bytes(hdr[6..14].try_into().unwrap());
        let path_len = u16::from_le_bytes(hdr[14..16].try_into().unwrap()) as usize;
        if path_len == 0 || path_len > MAX_IPC_CP_PATH_LEN {
            return Err("invalid cp helper path length".to_owned());
        }
        let mut path_b = vec![0u8; path_len];
        stdin
            .read_exact(&mut path_b)
            .map_err(|e| format!("cp helper path: {e}"))?;
        drop(stdin);
        let path_s = String::from_utf8(path_b).map_err(|_| "invalid cp helper path utf8")?;
        let path = validate_cp_path(&path_s).map_err(fmt_rt_err)?;

        // fd 3 is the authenticated MPC1 Unix socket passed across execv by Monitor.
        let mut conn = BrokerStream::Unix(unsafe { UnixStream::from_raw_fd(3) });
        let _ = conn.set_nonblocking(false);
        conn.set_nodelay(true);
        let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
        let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
        if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_err() {
            return Ok(());
        }
        let stop = AtomicBool::new(false);
        run_monitor_cp_fs_session(&mut conn, mode, path, max_cp_bytes, &stop);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err("privsep cp helper is only supported on Unix".to_owned())
    }
}

#[cfg(unix)]
struct CpChildReapGuard {
    pid: libc::pid_t,
    reaped: bool,
}

#[cfg(unix)]
impl CpChildReapGuard {
    fn wait_with_stop(&mut self, stop: &AtomicBool) {
        let mut status: libc::c_int = 0;
        loop {
            let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if r == self.pid {
                self.reaped = true;
                return;
            }
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ECHILD) {
                    self.reaped = true;
                    return;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
            if stop.load(Ordering::Relaxed) {
                unsafe {
                    let _ = libc::kill(self.pid, libc::SIGTERM);
                }
                for _ in 0..20 {
                    let r2 = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
                    if r2 == self.pid
                        || (r2 < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
                    {
                        self.reaped = true;
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                unsafe {
                    let _ = libc::kill(self.pid, libc::SIGKILL);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(unix)]
impl Drop for CpChildReapGuard {
    fn drop(&mut self) {
        if !self.reaped && self.pid > 0 {
            let mut status: libc::c_int = 0;
            unsafe {
                let _ = libc::kill(self.pid, libc::SIGKILL);
                loop {
                    let r = libc::waitpid(self.pid, &mut status, 0);
                    if r >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        break;
                    }
                }
            }
            self.reaped = true;
        }
    }
}

#[cold]
#[inline(never)]
fn handle_cp_broker_req(
    mut conn: BrokerStream,
    allow_root_users: bool,
    monitor_max_cp_bytes: u64,
    stop: &AtomicBool,
    deadline: Instant,
) {
    let mut hdr = [0u8; 1];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    let user_len = hdr[0] as usize;
    if user_len == 0 || user_len > MAX_IPC_USER_LEN {
        write_cp_broker_init_err(&mut conn, CP_ERR_PERMISSION, "invalid target user length");
        return;
    }
    let mut ub = vec![0u8; user_len];
    if !read_exact_deadline(&mut conn, &mut ub, deadline) {
        return;
    }
    let Ok(target_user) = String::from_utf8(ub) else {
        write_cp_broker_init_err(&mut conn, CP_ERR_PERMISSION, "invalid target user encoding");
        return;
    };
    if !is_valid_os_username(&target_user) {
        write_cp_broker_init_err(
            &mut conn,
            CP_ERR_PERMISSION,
            &format!("invalid target user '{target_user}'"),
        );
        return;
    }

    let mut meta_b = [0u8; 2 + 8 + 2];
    if !read_exact_deadline(&mut conn, &mut meta_b, deadline) {
        return;
    }
    let mode = u16::from_le_bytes(meta_b[0..2].try_into().unwrap());
    let req_max_cp_bytes = u64::from_le_bytes(meta_b[2..10].try_into().unwrap());
    let path_len = u16::from_le_bytes(meta_b[10..12].try_into().unwrap()) as usize;
    if !matches!(
        mode,
        CP_MODE_UPLOAD
            | CP_MODE_DOWNLOAD
            | CP_MODE_UPLOAD_DIR
            | CP_MODE_DOWNLOAD_DIR
            | CP_MODE_UPLOAD_RESUME
            | CP_MODE_DOWNLOAD_RESUME
    ) {
        write_cp_broker_init_err(&mut conn, CP_ERR_IO, "invalid cp mode");
        return;
    }
    if path_len == 0 || path_len > MAX_IPC_CP_PATH_LEN {
        write_cp_broker_init_err(&mut conn, CP_ERR_IO, "invalid file path");
        return;
    }
    let mut path_b = vec![0u8; path_len];
    if !read_exact_deadline(&mut conn, &mut path_b, deadline) {
        return;
    }
    let Ok(path_s) = String::from_utf8(path_b) else {
        write_cp_broker_init_err(&mut conn, CP_ERR_IO, "invalid file path");
        return;
    };
    if validate_cp_path(&path_s).is_err() {
        write_cp_broker_init_err(&mut conn, CP_ERR_IO, "invalid file path");
        return;
    }

    let effective_max_cp_bytes = req_max_cp_bytes.min(monitor_max_cp_bytes);

    #[cfg(unix)]
    {
        let creds = match crate::pty_sys::resolve_target_user_creds(&target_user, allow_root_users)
        {
            Ok(c) => c,
            Err(e) => {
                write_cp_broker_init_err(&mut conn, CP_ERR_PERMISSION, &e.to_string());
                return;
            }
        };
        if !creds.needs_switch {
            if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_err() {
                return;
            }
            let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
            let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
            run_monitor_cp_fs_session(
                &mut conn,
                mode,
                Path::new(&path_s),
                effective_max_cp_bytes,
                stop,
            );
            return;
        }

        // Root Monitor switching to `target_user`: isolate all filesystem I/O inside a dedicated
        // privilege-dropped child process. Prefer `fork + execv("_privsep-cp-helper")` when running
        // the `mote` CLI binary so Monitor's host-key memory is completely wiped on exec.
        if IS_MOTE_CLI_BINARY.load(Ordering::Acquire) {
            let Ok(exe) = std::env::current_exe() else {
                write_cp_broker_init_err(&mut conn, CP_ERR_IO, "resolve mote binary failed");
                return;
            };
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let Ok(exe_c) = CString::new(exe.as_os_str().as_bytes()) else {
                write_cp_broker_init_err(&mut conn, CP_ERR_IO, "invalid exe path");
                return;
            };
            let helper_c = c"_privsep-cp-helper";
            let ptrs: [*const libc::c_char; 3] =
                [exe_c.as_ptr(), helper_c.as_ptr(), core::ptr::null()];

            let Ok((rd_fd, wr_fd)) = crate::pty_sys::make_cloexec_pipe() else {
                write_cp_broker_init_err(&mut conn, CP_ERR_IO, "cp helper pipe failed");
                return;
            };
            let pipe_fds = [rd_fd, wr_fd];

            let mut cfg = Vec::with_capacity(16 + path_s.len());
            cfg.extend_from_slice(CP_HELPER_CFG_MAGIC);
            cfg.extend_from_slice(&mode.to_le_bytes());
            cfg.extend_from_slice(&effective_max_cp_bytes.to_le_bytes());
            cfg.extend_from_slice(&(path_s.len() as u16).to_le_bytes());
            cfg.extend_from_slice(path_s.as_bytes());

            let conn_fd = conn.as_raw_fd();
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                unsafe {
                    libc::close(pipe_fds[0]);
                    libc::close(pipe_fds[1]);
                }
                write_cp_broker_init_err(&mut conn, CP_ERR_IO, "cp helper fork failed");
                return;
            }
            if pid == 0 {
                unsafe {
                    let _ = libc::close(pipe_fds[1]);
                    let mut p_rd = pipe_fds[0];
                    let mut c_fd = conn_fd;
                    if p_rd == 3 {
                        p_rd = libc::fcntl(p_rd, libc::F_DUPFD_CLOEXEC, 4);
                        if p_rd < 0 {
                            libc::_exit(126);
                        }
                    }
                    if c_fd == 0 {
                        c_fd = libc::fcntl(c_fd, libc::F_DUPFD_CLOEXEC, 4);
                        if c_fd < 0 {
                            libc::_exit(126);
                        }
                    }
                    if p_rd != 0 {
                        if libc::dup2(p_rd, 0) < 0 {
                            libc::_exit(126);
                        }
                    } else {
                        let fl = libc::fcntl(0, libc::F_GETFD);
                        if fl >= 0 {
                            let _ = libc::fcntl(0, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                        }
                    }
                    if c_fd != 3 {
                        if libc::dup2(c_fd, 3) < 0 {
                            libc::_exit(126);
                        }
                    } else {
                        let fl = libc::fcntl(3, libc::F_GETFD);
                        if fl >= 0 {
                            let _ = libc::fcntl(3, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                        }
                    }
                    let dn = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                    if dn >= 0 {
                        let _ = libc::dup2(dn, 1);
                        if dn > 3 {
                            let _ = libc::close(dn);
                        }
                    }
                    crate::pty_sys::close_fds_except(&[3]);
                    if crate::pty_sys::apply_target_user_in_child(&creds).is_err() {
                        libc::_exit(126);
                    }
                    libc::execv(exe_c.as_ptr(), ptrs.as_ptr());
                    libc::_exit(127);
                }
            }

            // Parent: drop our duplicate of `conn` so EOF/FIN is owned exclusively by child.
            drop(conn);
            unsafe { libc::close(pipe_fds[0]) };
            let mut off = 0usize;
            while off < cfg.len() {
                let w = unsafe {
                    libc::write(pipe_fds[1], cfg[off..].as_ptr().cast(), cfg.len() - off)
                };
                if w > 0 {
                    off += w as usize;
                } else if w < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                } else {
                    break;
                }
            }
            unsafe { libc::close(pipe_fds[1]) };
            let mut guard = CpChildReapGuard { pid, reaped: false };
            guard.wait_with_stop(stop);
        } else {
            // Non-CLI harness fallback (e.g. `cargo test` executed as root): fork + drop privs.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                write_cp_broker_init_err(&mut conn, CP_ERR_IO, "cp helper fork failed");
                return;
            }
            if pid == 0 {
                unsafe {
                    crate::pty_sys::close_fds_except(&[conn.as_raw_fd()]);
                }
                #[cfg(target_os = "linux")]
                unsafe {
                    let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                }
                if unsafe { crate::pty_sys::apply_target_user_in_child(&creds) }.is_err() {
                    unsafe { libc::_exit(126) };
                }
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
                    let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
                    if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_ok() {
                        let child_stop = AtomicBool::new(false);
                        run_monitor_cp_fs_session(
                            &mut conn,
                            mode,
                            Path::new(&path_s),
                            effective_max_cp_bytes,
                            &child_stop,
                        );
                    }
                }));
                drop(conn);
                unsafe { libc::_exit(0) };
            }
            drop(conn);
            let mut guard = CpChildReapGuard { pid, reaped: false };
            guard.wait_with_stop(stop);
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(e) = crate::pty_sys::validate_target_user_access(&target_user, allow_root_users)
        {
            write_cp_broker_init_err(&mut conn, CP_ERR_PERMISSION, &e.to_string());
            return;
        }
        if conn.write_all(&[0u8]).and_then(|_| conn.flush()).is_err() {
            return;
        }
        let _ = conn.set_read_timeout(Some(EXEC_IO_TIMEOUT));
        let _ = conn.set_write_timeout(Some(EXEC_IO_TIMEOUT));
        run_monitor_cp_fs_session(
            &mut conn,
            mode,
            Path::new(&path_s),
            effective_max_cp_bytes,
            stop,
        );
    }
}

#[cold]
#[inline(never)]
fn handle_auth_cmd_broker_req(
    mut conn: BrokerStream,
    auth_cmd: Option<&crate::v03_ops::AuthCmdConfig>,
    allow_root_users: bool,
    deadline: Instant,
) {
    let mut client_pub = [0u8; 32];
    if !read_exact_deadline(&mut conn, &mut client_pub, deadline) {
        return;
    }
    let Some(cfg) = auth_cmd else {
        write_broker_err(&mut conn, "authorized-keys-command not configured on monitor");
        return;
    };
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
    mut conn: BrokerStream,
    preauth_slot: ActiveSlotGuard,
    expected_token: &[u8; 32],
    monitor_shell: &str,
    auth_cmd: Option<&crate::v03_ops::AuthCmdConfig>,
    allow_root_users: bool,
    host_key: Option<&IdentityKey>,
    audit_log: Option<&PersistentAuditLog>,
    monitor_max_cp_bytes: u64,
    exec_active: &Arc<AtomicUsize>,
    pty_active: &Arc<AtomicUsize>,
    sign_active: &Arc<AtomicUsize>,
    cp_active: &Arc<AtomicUsize>,
    auth_cmd_active: &Arc<AtomicUsize>,
    audit_active: &Arc<AtomicUsize>,
    stop: &AtomicBool,
) {
    match conn {
        BrokerStream::Tcp(ref tcp) => {
            let Ok(peer) = tcp.peer_addr() else {
                return;
            };
            if !peer.ip().is_loopback() {
                return;
            }
        }
        #[cfg(unix)]
        BrokerStream::Unix(_) => {}
    }
    let _ = conn.set_nonblocking(false);
    conn.set_nodelay(true);
    let _ = conn.set_write_timeout(Some(Duration::from_secs(30)));

    // SEC-8: Authenticate `[magic: 4][token: 32]` under a tight 500 ms deadline BEFORE acquiring
    // any per-subsystem concurrency slot so unauthenticated connections cannot starve valid calls.
    let auth_deadline = Instant::now() + BROKER_AUTH_DEADLINE;
    let mut auth_hdr = Zeroizing::new([0u8; 4 + 32]);
    if !read_exact_deadline(&mut conn, &mut *auth_hdr, auth_deadline) {
        return;
    }
    let magic: [u8; 4] = auth_hdr[0..4].try_into().unwrap();
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&auth_hdr[4..36]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    // Release the pre-auth slot once token authentication succeeds.
    drop(preauth_slot);

    let deadline = Instant::now() + BROKER_REQ_DEADLINE;
    if &magic == IPC_MAGIC {
        let Some(_exec_slot) = ActiveSlotGuard::try_acquire(exec_active, MAX_BROKER_CONNS) else {
            write_broker_err(&mut conn, "privsep exec broker concurrency limit reached");
            return;
        };
        handle_exec_broker_req(conn, allow_root_users, deadline);
    } else if &magic == IPC_EXEC_STREAM_MAGIC {
        let Some(_exec_slot) = ActiveSlotGuard::try_acquire(exec_active, MAX_BROKER_CONNS) else {
            write_broker_err(&mut conn, "privsep exec broker concurrency limit reached");
            return;
        };
        handle_exec_stream_broker_req(conn, allow_root_users, stop, deadline);
    } else if &magic == IPC_PTY_MAGIC {
        let Some(_pty_slot) = ActiveSlotGuard::try_acquire(pty_active, MAX_BROKER_PTYS) else {
            write_broker_err(&mut conn, "privsep pty broker concurrency limit reached");
            return;
        };
        handle_pty_broker_req(conn, monitor_shell, allow_root_users, stop, deadline);
    } else if &magic == IPC_HOST_SIGN_MAGIC {
        let Some(_sign_slot) = ActiveSlotGuard::try_acquire(sign_active, MAX_BROKER_SIGN_CONNS)
        else {
            write_broker_err(&mut conn, "privsep host-sign broker concurrency limit reached");
            return;
        };
        handle_host_sign_broker_req(conn, host_key, deadline);
    } else if &magic == IPC_CP_MAGIC {
        let Some(_cp_slot) = ActiveSlotGuard::try_acquire(cp_active, MAX_BROKER_CP_CONNS) else {
            write_cp_broker_init_err(
                &mut conn,
                CP_ERR_IO,
                "privsep cp broker concurrency limit reached",
            );
            return;
        };
        handle_cp_broker_req(
            conn,
            allow_root_users,
            monitor_max_cp_bytes,
            stop,
            deadline,
        );
    } else if &magic == IPC_AUTH_CMD_MAGIC {
        let Some(_auth_cmd_slot) =
            ActiveSlotGuard::try_acquire(auth_cmd_active, MAX_BROKER_AUTH_CMD_CONNS)
        else {
            write_broker_err(&mut conn, "privsep auth-cmd broker concurrency limit reached");
            return;
        };
        handle_auth_cmd_broker_req(conn, auth_cmd, allow_root_users, deadline);
    } else if &magic == IPC_AUDIT_APPEND_MAGIC {
        let Some(_audit_slot) = ActiveSlotGuard::try_acquire(audit_active, MAX_BROKER_AUDIT_CONNS)
        else {
            write_broker_err(&mut conn, "privsep audit broker concurrency limit reached");
            return;
        };
        handle_audit_append_broker_req(conn, host_key, audit_log, deadline);
    }
}

/// Start the Monitor-side authenticated `exec` + `pty` broker (private `0600` Unix domain socket
/// in a `0700` dir on Unix; `127.0.0.1:0` on Windows), returning the `ExecBrokerClient`
/// credentials + background thread handle (concurrency bounded via `ActiveSlotGuard`).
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

/// Start the Monitor-side authenticated `exec` + `pty` + `cp` broker with explicit
/// `allow_root_users` policy.
#[inline(never)]
pub fn spawn_privsep_broker_with_options(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_all(stop, monitor_shell, allow_root_users, None, None, None)
}

/// Start the Monitor-side authenticated `exec` + `pty` + `MAK1` (`--authorized-keys-command`) broker.
#[inline(never)]
pub fn spawn_privsep_broker_full(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_all(stop, monitor_shell, allow_root_users, None, None, auth_cmd)
}

/// Start the full Monitor-side privsep broker (`MPS1`/`MPS2`/`MPP1`/`MHS1`/`MPC1`) holding the
/// host Ed25519 private key exclusively inside the Monitor process and enforcing `allow_root_users`
/// + `max_cp_bytes` independently of the worker.
#[inline(never)]
pub fn spawn_privsep_broker_with_host_key(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    host_key: Option<IdentityKey>,
    max_cp_bytes: Option<u64>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_all(
        stop,
        monitor_shell,
        allow_root_users,
        host_key,
        max_cp_bytes,
        None,
    )
}

/// Start the full Monitor-side privsep broker (`MPS1`/`MPS2`/`MPP1`/`MHS1`/`MPC1`/`MAK1`).
#[inline(never)]
pub fn spawn_privsep_broker_all(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    host_key: Option<IdentityKey>,
    max_cp_bytes: Option<u64>,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_with_audit(
        stop,
        monitor_shell,
        allow_root_users,
        host_key,
        max_cp_bytes,
        auth_cmd,
        None,
        None,
    )
}

/// Start the full Monitor-side privsep broker (`MPS1`/`MPS2`/`MPP1`/`MHS1`/`MPC1`/`MAK1`/`MAU1`)
/// with optional Monitor-owned `PersistentAuditLog` and `--worker-user` peer UID allowlisting.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn spawn_privsep_broker_with_audit(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    host_key: Option<IdentityKey>,
    max_cp_bytes: Option<u64>,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
    audit_log: Option<Arc<PersistentAuditLog>>,
    worker_user: Option<&str>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_privsep_broker_inner(
        stop,
        monitor_shell,
        allow_root_users,
        host_key,
        max_cp_bytes,
        auth_cmd,
        audit_log,
        worker_user,
    )
    .map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn spawn_privsep_broker_inner(
    stop: Arc<AtomicBool>,
    monitor_shell: String,
    allow_root_users: bool,
    host_key: Option<IdentityKey>,
    max_cp_bytes: Option<u64>,
    auth_cmd: Option<crate::v03_ops::AuthCmdConfig>,
    audit_log: Option<Arc<PersistentAuditLog>>,
    worker_user: Option<&str>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), RtErr> {
    ignore_sigpipe();
    let token = Zeroizing::new(random_bytes::<32>()?);

    #[cfg(unix)]
    let (listener, dir_guard, addr, allowed_monitor_uid, allowed_worker_uid) = {
        let worker_uid_gid = match worker_user {
            Some(u) => {
                validate_worker_user_inner(u)?;
                let creds = crate::pty_sys::resolve_target_user_creds(u, false)
                    .map_err(|e| RtErr::Owned(format!("--worker-user '{u}': {e}")))?;
                if creds.uid == 0 {
                    return Err(RtErr::Msg(
                        "--worker-user resolves to UID 0; specify an unprivileged OS user",
                    ));
                }
                Some((creds.uid, creds.gid))
            }
            None => None,
        };
        let (listener, dir_guard) = create_private_unix_broker_listener(worker_uid_gid)?;
        let addr = register_broker_unix_path(dir_guard.sock_path.clone());
        let mon_uid = unsafe { libc::geteuid() };
        (
            listener,
            dir_guard,
            addr,
            mon_uid,
            worker_uid_gid.map(|(u, _)| u),
        )
    };

    #[cfg(not(unix))]
    let (listener, addr) = {
        if let Some(u) = worker_user {
            validate_worker_user_inner(u)?;
        }
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| RtErr::Io("privsep broker bind", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| RtErr::Io("privsep broker nonblocking", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| RtErr::Io("privsep broker local_addr", e))?;
        (listener, addr)
    };

    if let Some(ref hk) = host_key {
        register_broker_host_pub(addr, &token, hk.public);
    }

    let client = ExecBrokerClient {
        addr,
        token: Zeroizing::new(*token),
    };
    let tok_srv = token;
    let preauth_active = Arc::new(AtomicUsize::new(0));
    let exec_active = Arc::new(AtomicUsize::new(0));
    let pty_active = Arc::new(AtomicUsize::new(0));
    let sign_active = Arc::new(AtomicUsize::new(0));
    let cp_active = Arc::new(AtomicUsize::new(0));
    let auth_cmd_active = Arc::new(AtomicUsize::new(0));
    let audit_active = Arc::new(AtomicUsize::new(0));
    let shell_arc = Arc::new(monitor_shell);
    let host_key_arc = host_key.map(Arc::new);
    let monitor_max_cp_bytes = max_cp_bytes.unwrap_or(MAX_CP_FILE_BYTES);
    let auth_cmd_arc = Arc::new(auth_cmd);
    let audit_log_arc = audit_log;

    let h = std::thread::spawn(move || {
        #[cfg(unix)]
        let _dir_guard = dir_guard;

        while !stop.load(Ordering::Relaxed) {
            #[cfg(unix)]
            let accepted = match listener.accept() {
                Ok((conn, _)) => {
                    let Ok(peer_uid) = unix_peer_uid(&conn) else {
                        drop(conn);
                        continue;
                    };
                    let uid_ok = peer_uid == allowed_monitor_uid
                        || allowed_worker_uid.is_some_and(|wu| peer_uid == wu);
                    if !uid_ok {
                        drop(conn);
                        continue;
                    }
                    Ok(BrokerStream::Unix(conn))
                }
                Err(e) => Err(e),
            };
            #[cfg(not(unix))]
            let accepted = match listener.accept() {
                Ok((conn, peer)) => {
                    if !peer.ip().is_loopback() {
                        drop(conn);
                        continue;
                    }
                    Ok(BrokerStream::Tcp(conn))
                }
                Err(e) => Err(e),
            };

            match accepted {
                Ok(conn) => {
                    let Some(preauth_slot) =
                        ActiveSlotGuard::try_acquire(&preauth_active, MAX_BROKER_PREAUTH_CONNS)
                    else {
                        drop(conn);
                        continue;
                    };
                    let t = Zeroizing::new(*tok_srv);
                    let ea = exec_active.clone();
                    let pa = pty_active.clone();
                    let sa = sign_active.clone();
                    let ca = cp_active.clone();
                    let aca = auth_cmd_active.clone();
                    let aua = audit_active.clone();
                    let sh = shell_arc.clone();
                    let hk = host_key_arc.clone();
                    let ac = auth_cmd_arc.clone();
                    let al = audit_log_arc.clone();
                    let st = stop.clone();
                    std::thread::spawn(move || {
                        handle_broker_conn(
                            conn,
                            preauth_slot,
                            &t,
                            &sh,
                            ac.as_ref().as_ref(),
                            allow_root_users,
                            hk.as_deref(),
                            al.as_deref(),
                            monitor_max_cp_bytes,
                            &ea,
                            &pa,
                            &sa,
                            &ca,
                            &aca,
                            &aua,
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
