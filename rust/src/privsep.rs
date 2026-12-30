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

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::daemon::ActiveSlotGuard;
use crate::mote2_crypto::ct_eq_32;
use crate::mote2_runtime::{
    fmt_rt_err, is_would_block, run_noninteractive_exec_with_stdin, RtErr, MAX_EXEC_CAPTURE_BYTES,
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
const BOOTSTRAP_MAGIC: &[u8; 4] = b"MPB1";
const MAX_IPC_CMD_LEN: usize = 4096;
const MAX_BROKER_CONNS: usize = 32;
const BROKER_REQ_DEADLINE: Duration = Duration::from_secs(15);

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
        let dn = libc::open(b"/dev/null\0".as_ptr().cast(), libc::O_RDONLY);
        if dn >= 0 && dn != 0 {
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

        // Forward SIGHUP from the --privsep monitor parent to the worker child so
        // `kill -HUP <monitor_pid>` hot-reloads authorized_keys instead of killing the monitor.
        static PRIVSEP_CHILD_PID: std::sync::atomic::AtomicI32 =
            std::sync::atomic::AtomicI32::new(0);
        extern "C" fn forward_sighup_to_worker(_sig: libc::c_int) {
            let child = PRIVSEP_CHILD_PID.load(Ordering::Relaxed);
            if child > 0 {
                unsafe {
                    let _ = libc::kill(child, libc::SIGHUP);
                }
            }
        }
        PRIVSEP_CHILD_PID.store(pid, Ordering::Release);
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward_sighup_to_worker as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            let _ = libc::sigemptyset(&mut sa.sa_mask);
            let _ = libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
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
        self.run_exec_inner(command, restricted, stdin_data)
            .map_err(fmt_rt_err)
    }

    #[cold]
    #[inline(never)]
    fn run_exec_inner(
        &self,
        command: &str,
        restricted: bool,
        stdin_data: &[u8],
    ) -> Result<(u32, Vec<u8>, Vec<u8>), RtErr> {
        if !self.addr.ip().is_loopback() || self.addr.port() == 0 {
            return Err(RtErr::Msg("privsep broker must be loopback"));
        }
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
            .and_then(|_| conn.write_all(&[u8::from(restricted)]))
            .and_then(|_| conn.write_all(&(cmd_b.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(cmd_b))
            .and_then(|_| conn.write_all(&(stdin_data.len() as u32).to_le_bytes()))
            .and_then(|_| conn.write_all(stdin_data))
            .and_then(|_| conn.flush())
            .map_err(|e| RtErr::Io("privsep broker", e))?;

        let mut status_b = [0u8; 1];
        conn.read_exact(&mut status_b)
            .map_err(|e| RtErr::Io("privsep broker", e))?;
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

#[cold]
#[inline(never)]
fn handle_broker_conn(mut conn: TcpStream, expected_token: &[u8; 32]) {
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

    let mut hdr = [0u8; 4 + 32 + 1 + 4];
    if !read_exact_deadline(&mut conn, &mut hdr, deadline) {
        return;
    }
    if &hdr[0..4] != IPC_MAGIC {
        return;
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&hdr[4..36]);
    if !ct_eq_32(&tok, expected_token) {
        return;
    }
    let restricted = hdr[36] != 0;
    let cmd_len = u32::from_le_bytes(hdr[37..41].try_into().unwrap()) as usize;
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

    match run_noninteractive_exec_with_stdin(&cmd, restricted, &stdin_b) {
        Ok((code, out, err)) => {
            let _ = conn.write_all(&[0u8]);
            let _ = conn.write_all(&code.to_le_bytes());
            let _ = conn.write_all(&(out.len() as u32).to_le_bytes());
            let _ = conn.write_all(&(err.len() as u32).to_le_bytes());
            let _ = conn.write_all(&out);
            let _ = conn.write_all(&err);
            let _ = conn.flush();
        }
        Err(msg) => {
            let mb = msg.as_bytes();
            let take = mb.len().min(1024);
            let _ = conn.write_all(&[1u8]);
            let _ = conn.write_all(&(take as u32).to_le_bytes());
            let _ = conn.write_all(&mb[..take]);
            let _ = conn.flush();
        }
    }
}

/// Start the Monitor-side authenticated `exec` broker on `127.0.0.1:0`, returning the
/// `ExecBrokerClient` credentials + background thread handle (concurrency bounded to
/// `MAX_BROKER_CONNS` via `ActiveSlotGuard`).
#[inline(never)]
pub fn spawn_exec_broker(
    stop: Arc<AtomicBool>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), String> {
    spawn_exec_broker_inner(stop).map_err(fmt_rt_err)
}

#[cold]
#[inline(never)]
fn spawn_exec_broker_inner(
    stop: Arc<AtomicBool>,
) -> Result<(ExecBrokerClient, std::thread::JoinHandle<()>), RtErr> {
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
    let active = Arc::new(AtomicUsize::new(0));
    let h = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((conn, peer)) => {
                    if !peer.ip().is_loopback() {
                        drop(conn);
                        continue;
                    }
                    let Some(slot) = ActiveSlotGuard::try_acquire(&active, MAX_BROKER_CONNS) else {
                        drop(conn);
                        continue;
                    };
                    let t = Zeroizing::new(*tok_srv);
                    std::thread::spawn(move || {
                        let _slot = slot;
                        handle_broker_conn(conn, &t);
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
