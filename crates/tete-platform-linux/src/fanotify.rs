//! Real-time Linux `fanotify` Credential Vault Guard monitor.
//!
//! The `fanotify_event_metadata` binary record parser compiles and unit-tests on both
//! Windows and Linux; the live `FanotifyVaultGuard` thread is gated under Linux.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use firewall_ipc::EnterprisePolicyMode;
use tete_core::trust_types::SignatureStatus;
use tete_core::types::SensitiveFileEvent;

/// Decision returned by the Linux `FAN_OPEN_EXEC_PERM` policy evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecDecision {
    Allow,
    AuditAlert,
    Deny,
}

/// Fast-path check for paths that are known untrusted/user-writable execution locations on Linux.
/// Standard root-owned system directories (`/usr/bin`, `/bin`, `/usr/lib`, etc.) are allowed
/// without ever spawning an external package-manager process inside `FAN_OPEN_EXEC_PERM`.
pub fn is_untrusted_linux_exec_path(path: &str) -> bool {
    let trimmed = path.trim();
    if [
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/run/user/",
        "/home/",
        "/root/",
    ]
    .iter()
    .any(|p| trimmed.starts_with(p))
    {
        return true;
    }
    let in_sys = [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/libexec/",
        "/lib/",
        "/lib64/",
        "/snap/",
        "/nix/store/",
    ]
    .iter()
    .any(|p| trimmed.starts_with(p));
    !in_sys
}

/// Evaluate whether a Linux binary execution should be allowed, audited, or denied
/// under the active `EnterprisePolicyMode`.
pub fn evaluate_linux_exec_permission(
    path: &str,
    mode: EnterprisePolicyMode,
    trust: &SignatureStatus,
) -> ExecDecision {
    if mode == EnterprisePolicyMode::Off {
        return ExecDecision::Allow;
    }
    if matches!(trust, SignatureStatus::Signed { .. }) {
        return ExecDecision::Allow;
    }
    if !is_untrusted_linux_exec_path(path) && !matches!(trust, SignatureStatus::Invalid { .. }) {
        return ExecDecision::Allow;
    }
    match mode {
        EnterprisePolicyMode::Audit => ExecDecision::AuditAlert,
        EnterprisePolicyMode::Enforce => ExecDecision::Deny,
        EnterprisePolicyMode::Off => ExecDecision::Allow,
    }
}

/// Encode Linux `struct fanotify_response { fd: i32, response: u32 }` (`FAN_ALLOW=1`, `FAN_DENY=2`).
pub fn encode_fanotify_response(fd: i32, allow: bool) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&fd.to_ne_bytes());
    let resp: u32 = if allow { 0x01 } else { 0x02 };
    out[4..8].copy_from_slice(&resp.to_ne_bytes());
    out
}

/// Minimum size of Linux `struct fanotify_event_metadata` (ABI v3).
pub const FANOTIFY_METADATA_SIZE: usize = 24;
/// `FANOTIFY_METADATA_VERSION` (Linux UAPI).
pub const FANOTIFY_METADATA_VERSION: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifyEventRecord {
    pub mask: u64,
    pub fd: i32,
    pub pid: i32,
}

/// Walk aligned `fanotify_event_metadata` records in `buf`, stopping cleanly on any
/// truncated tail, invalid `event_len`, or unexpected metadata version.
pub fn parse_fanotify_metadata_records(buf: &[u8]) -> Vec<FanotifyEventRecord> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + FANOTIFY_METADATA_SIZE <= buf.len() {
        let rec = &buf[off..];
        let event_len = u32::from_ne_bytes([rec[0], rec[1], rec[2], rec[3]]) as usize;
        let vers = rec[4];
        if event_len < FANOTIFY_METADATA_SIZE
            || off + event_len > buf.len()
            || vers != FANOTIFY_METADATA_VERSION
        {
            break;
        }
        let mask = u64::from_ne_bytes([
            rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
        ]);
        let fd = i32::from_ne_bytes([rec[16], rec[17], rec[18], rec[19]]);
        let pid = i32::from_ne_bytes([rec[20], rec[21], rec[22], rec[23]]);
        out.push(FanotifyEventRecord { mask, fd, pid });
        off += event_len;
    }
    out
}

const MAX_QUEUED_EVENTS: usize = 512;

#[cfg(target_os = "linux")]
pub struct FanotifyVaultGuard {
    queue: Arc<Mutex<VecDeque<SensitiveFileEvent>>>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    running: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl FanotifyVaultGuard {
    /// Start monitoring sensitive credential file opens via `fanotify` (`CAP_SYS_ADMIN` required).
    pub fn start() -> Result<Self, String> {
        use std::collections::HashSet;
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        const FAN_CLASS_NOTIF: libc::c_uint = 0x0;
        const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
        const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
        const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
        const FAN_MARK_MOUNT: libc::c_uint = 0x0000_0010;
        const FAN_OPEN: u64 = 0x0000_0020;

        let fan_fd = unsafe {
            libc::fanotify_init(
                FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            )
        };
        if fan_fd < 0 {
            return Err(format!(
                "fanotify_init failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut marked_devs = HashSet::new();
        let mut marked_any = false;
        let mut last_err = None;
        for mount in ["/home", "/"] {
            let Ok(meta) = std::fs::metadata(mount) else {
                continue;
            };
            if !marked_devs.insert(meta.dev()) {
                continue;
            }
            let Ok(c_path) = CString::new(mount) else {
                continue;
            };
            let rc = unsafe {
                libc::fanotify_mark(
                    fan_fd,
                    FAN_MARK_ADD | FAN_MARK_MOUNT,
                    FAN_OPEN,
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                )
            };
            if rc == 0 {
                marked_any = true;
            } else {
                last_err = Some(std::io::Error::last_os_error().to_string());
            }
        }

        if !marked_any {
            unsafe {
                libc::close(fan_fd);
            }
            return Err(format!(
                "fanotify_mark failed on all candidate mounts: {}",
                last_err.unwrap_or_else(|| "no mounts marked".into())
            ));
        }

        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_QUEUED_EVENTS)));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));

        let q_bg = Arc::clone(&queue);
        let stop_bg = Arc::clone(&stop_flag);
        let run_bg = Arc::clone(&running);
        let self_pid = std::process::id();

        let worker = std::thread::Builder::new()
            .name("tete-linux-fanotify".into())
            .spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                while !stop_bg.load(Ordering::Relaxed) {
                    let mut pfd = libc::pollfd {
                        fd: fan_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
                    if prc <= 0 {
                        if prc < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() != std::io::ErrorKind::Interrupted {
                                break;
                            }
                        }
                        continue;
                    }
                    if (pfd.revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    let n = unsafe {
                        libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n <= 0 {
                        continue;
                    }
                    for rec in parse_fanotify_metadata_records(&buf[..n as usize]) {
                        if rec.fd < 0 {
                            continue;
                        }
                        let resolved = std::fs::read_link(format!("/proc/self/fd/{}", rec.fd))
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned());
                        unsafe {
                            libc::close(rec.fd);
                        }
                        if rec.pid <= 0 || rec.pid as u32 == self_pid {
                            continue;
                        }
                        let Some(file_path) = resolved else {
                            continue;
                        };
                        if let Some(category) =
                            crate::vault_paths::classify_linux_sensitive_path(&file_path)
                        {
                            if let Ok(mut guard) = q_bg.lock() {
                                while guard.len() >= MAX_QUEUED_EVENTS {
                                    guard.pop_front();
                                }
                                guard.push_back(SensitiveFileEvent {
                                    pid: rec.pid as u32,
                                    file_path,
                                    category,
                                });
                            }
                        }
                    }
                }
                unsafe {
                    libc::close(fan_fd);
                }
                run_bg.store(false, Ordering::Relaxed);
            })
            .map_err(|e| {
                unsafe {
                    libc::close(fan_fd);
                }
                format!("spawn fanotify thread failed: {e}")
            })?;

        Ok(Self {
            queue,
            stop_flag,
            running,
            worker: Some(worker),
        })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn drain_events(&self) -> Vec<SensitiveFileEvent> {
        let Ok(mut guard) = self.queue.lock() else {
            return Vec::new();
        };
        guard.drain(..).collect()
    }

    pub fn stop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for FanotifyVaultGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Default)]
pub struct FanotifyVaultGuard {
    queue: Arc<Mutex<VecDeque<SensitiveFileEvent>>>,
}

#[cfg(not(target_os = "linux"))]
impl FanotifyVaultGuard {
    pub fn start() -> Result<Self, String> {
        Err("fanotify Vault Guard is only available on Linux".into())
    }

    pub fn is_running(&self) -> bool {
        false
    }

    pub fn drain_events(&self) -> Vec<SensitiveFileEvent> {
        let _ = MAX_QUEUED_EVENTS;
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn stop(&mut self) {}
}

/// Permission-based Linux `fanotify` (`FAN_CLASS_CONTENT` + `FAN_OPEN_EXEC_PERM`) guard
/// allowing or denying untrusted binary execution at the kernel boundary (fail-open on exit).
#[cfg(target_os = "linux")]
pub struct FanotifyExecGuard {
    mode: Arc<std::sync::atomic::AtomicU8>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    running: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
fn mode_to_u8(mode: EnterprisePolicyMode) -> u8 {
    match mode {
        EnterprisePolicyMode::Off => 0,
        EnterprisePolicyMode::Audit => 1,
        EnterprisePolicyMode::Enforce => 2,
    }
}

#[cfg(target_os = "linux")]
fn u8_to_mode(v: u8) -> EnterprisePolicyMode {
    match v {
        1 => EnterprisePolicyMode::Audit,
        2 => EnterprisePolicyMode::Enforce,
        _ => EnterprisePolicyMode::Off,
    }
}

#[cfg(target_os = "linux")]
impl FanotifyExecGuard {
    pub fn start(initial_mode: EnterprisePolicyMode) -> Result<Self, String> {
        use std::collections::HashSet;
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

        const FAN_CLASS_CONTENT: libc::c_uint = 0x0000_0004;
        const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
        const FAN_NONBLOCK: libc::c_uint = 0x0000_0002;
        const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
        const FAN_MARK_MOUNT: libc::c_uint = 0x0000_0010;
        const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;

        let fan_fd = unsafe {
            libc::fanotify_init(
                FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            )
        };
        if fan_fd < 0 {
            return Err(format!(
                "fanotify_init(CONTENT) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut marked_devs = HashSet::new();
        let mut marked_any = false;
        let mut last_err = None;
        for mount in ["/home", "/tmp"] {
            let Ok(meta) = std::fs::metadata(mount) else {
                continue;
            };
            if !marked_devs.insert(meta.dev()) {
                continue;
            }
            let Ok(c_path) = CString::new(mount) else {
                continue;
            };
            let rc = unsafe {
                libc::fanotify_mark(
                    fan_fd,
                    FAN_MARK_ADD | FAN_MARK_MOUNT,
                    FAN_OPEN_EXEC_PERM,
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                )
            };
            if rc == 0 {
                marked_any = true;
            } else {
                last_err = Some(std::io::Error::last_os_error().to_string());
            }
        }
        if !marked_any {
            unsafe {
                libc::close(fan_fd);
            }
            return Err(format!(
                "fanotify_mark(OPEN_EXEC_PERM) failed: {}",
                last_err.unwrap_or_else(|| "no mounts marked".into())
            ));
        }

        let mode = Arc::new(AtomicU8::new(mode_to_u8(initial_mode)));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let mode_bg = Arc::clone(&mode);
        let stop_bg = Arc::clone(&stop_flag);
        let run_bg = Arc::clone(&running);
        let self_pid = std::process::id();

        let worker = std::thread::Builder::new()
            .name("tete-linux-fanotify-exec".into())
            .spawn(move || {
                let mut buf = vec![0u8; 8 * 1024];
                while !stop_bg.load(Ordering::Relaxed) {
                    let mut pfd = libc::pollfd {
                        fd: fan_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
                    if prc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    let n = unsafe {
                        libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n <= 0 {
                        continue;
                    }
                    let cur_mode = u8_to_mode(mode_bg.load(Ordering::Relaxed));
                    let stopping = stop_bg.load(Ordering::Relaxed);
                    for rec in parse_fanotify_metadata_records(&buf[..n as usize]) {
                        if rec.fd < 0 {
                            continue;
                        }
                        let mut allow = true;
                        if !stopping && rec.pid > 0 && rec.pid as u32 != self_pid {
                            let fd_path = format!("/proc/self/fd/{}", rec.fd);
                            if let Ok(resolved) = std::fs::read_link(&fd_path) {
                                let path_str = resolved.to_string_lossy();
                                // CRITICAL: Never spawn external subprocesses (`dpkg-query`/`rpm`/
                                // `pacman`) inside `FAN_OPEN_EXEC_PERM` — on single-partition `/`
                                // mounts, child `execve()` deadlocks waiting on this very `fan_fd`!
                                // Evaluate trust purely in-process via `stat()` metadata.
                                let sig = match std::fs::metadata(&fd_path) {
                                    Ok(meta) if (meta.mode() & 0o002) != 0 => {
                                        SignatureStatus::Invalid { code: 0x0002 }
                                    }
                                    Ok(meta)
                                        if meta.uid() == 0
                                            && (meta.mode() & 0o022) == 0
                                            && !is_untrusted_linux_exec_path(&path_str) =>
                                    {
                                        SignatureStatus::Signed {
                                            publisher: "Root System Binary".into(),
                                            is_microsoft: true,
                                            thumbprint: None,
                                        }
                                    }
                                    _ => SignatureStatus::Unsigned,
                                };
                                match evaluate_linux_exec_permission(&path_str, cur_mode, &sig) {
                                    ExecDecision::Allow => allow = true,
                                    ExecDecision::AuditAlert => {
                                        tracing::warn!(
                                            pid = rec.pid,
                                            path = %path_str,
                                            "Audit: untrusted execution intercepted"
                                        );
                                        allow = true;
                                    }
                                    ExecDecision::Deny => {
                                        tracing::warn!(
                                            pid = rec.pid,
                                            path = %path_str,
                                            "Blocked untrusted execution (FAN_DENY)"
                                        );
                                        allow = false;
                                    }
                                }
                            }
                        }
                        let resp = encode_fanotify_response(rec.fd, allow);
                        unsafe {
                            let _ = libc::write(
                                fan_fd,
                                resp.as_ptr() as *const libc::c_void,
                                resp.len(),
                            );
                            libc::close(rec.fd);
                        }
                    }
                }
                // Drain any pending permission events with FAN_ALLOW before closing `fan_fd`
                // so no process is left blocked during teardown.
                loop {
                    let n = unsafe {
                        libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n <= 0 {
                        break;
                    }
                    for rec in parse_fanotify_metadata_records(&buf[..n as usize]) {
                        if rec.fd >= 0 {
                            let resp = encode_fanotify_response(rec.fd, true);
                            unsafe {
                                let _ = libc::write(
                                    fan_fd,
                                    resp.as_ptr() as *const libc::c_void,
                                    resp.len(),
                                );
                                libc::close(rec.fd);
                            }
                        }
                    }
                }
                unsafe {
                    libc::close(fan_fd);
                }
                run_bg.store(false, Ordering::Relaxed);
            })
            .map_err(|e| {
                unsafe {
                    libc::close(fan_fd);
                }
                format!("spawn fanotify exec thread failed: {e}")
            })?;

        Ok(Self {
            mode,
            stop_flag,
            running,
            worker: Some(worker),
        })
    }

    pub fn set_mode(&self, mode: EnterprisePolicyMode) {
        self.mode
            .store(mode_to_u8(mode), std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for FanotifyExecGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(not(target_os = "linux"))]
pub struct FanotifyExecGuard;

#[cfg(not(target_os = "linux"))]
impl FanotifyExecGuard {
    pub fn start(_initial_mode: EnterprisePolicyMode) -> Result<Self, String> {
        Err("fanotify execution guard is only available on Linux".into())
    }

    pub fn set_mode(&self, _mode: EnterprisePolicyMode) {}

    pub fn is_running(&self) -> bool {
        false
    }

    pub fn stop(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_record(event_len: u32, vers: u8, mask: u64, fd: i32, pid: i32) -> [u8; 24] {
        let mut rec = [0u8; 24];
        rec[0..4].copy_from_slice(&event_len.to_ne_bytes());
        rec[4] = vers;
        rec[6..8].copy_from_slice(&(24u16).to_ne_bytes());
        rec[8..16].copy_from_slice(&mask.to_ne_bytes());
        rec[16..20].copy_from_slice(&fd.to_ne_bytes());
        rec[20..24].copy_from_slice(&pid.to_ne_bytes());
        rec
    }

    #[test]
    fn parses_aligned_fanotify_records_and_stops_on_invalid_tail() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&encode_record(24, 3, 0x20, 7, 1234));
        buf.extend_from_slice(&encode_record(24, 3, 0x20, 9, 5678));
        // Invalid version stops parsing safely without panic.
        buf.extend_from_slice(&encode_record(24, 2, 0x20, 11, 9999));

        let records = parse_fanotify_metadata_records(&buf);
        assert_eq!(records.len(), 2);
        assert!(!is_untrusted_linux_exec_path("/usr/bin/dpkg-query"));
        assert!(!is_untrusted_linux_exec_path("/bin/sh"));
        assert!(is_untrusted_linux_exec_path("/tmp/dropper"));
        assert!(is_untrusted_linux_exec_path(
            "/home/alice/Downloads/payload"
        ));
        assert!(is_untrusted_linux_exec_path("/dev/shm/x"));
        assert_eq!(
            records,
            vec![
                FanotifyEventRecord {
                    mask: 0x20,
                    fd: 7,
                    pid: 1234,
                },
                FanotifyEventRecord {
                    mask: 0x20,
                    fd: 9,
                    pid: 5678,
                },
            ]
        );

        // Truncated tail and invalid event_len < 24 return empty.
        assert!(parse_fanotify_metadata_records(&buf[..10]).is_empty());
        let bad = encode_record(16, 3, 0x20, 5, 42);
        assert!(parse_fanotify_metadata_records(&bad).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fanotify_start_succeeds_or_reports_permission_error() {
        match FanotifyVaultGuard::start() {
            Ok(mut guard) => {
                assert!(guard.is_running());
                let _ = guard.drain_events();
                guard.stop();
                assert!(!guard.is_running());
            }
            Err(err) => {
                assert!(
                    err.contains("fanotify_init") || err.contains("fanotify_mark"),
                    "unexpected fanotify error: {err}"
                );
            }
        }
    }

    #[test]
    fn evaluates_linux_exec_policy_and_encodes_fanotify_response() {
        let pkg_signed = SignatureStatus::Signed {
            publisher: "Linux Package (coreutils)".into(),
            is_microsoft: true,
            thumbprint: None,
        };
        assert_eq!(
            evaluate_linux_exec_permission(
                "/tmp/evil",
                EnterprisePolicyMode::Off,
                &SignatureStatus::Unsigned
            ),
            ExecDecision::Allow
        );
        assert_eq!(
            evaluate_linux_exec_permission(
                "/usr/bin/ls",
                EnterprisePolicyMode::Enforce,
                &pkg_signed
            ),
            ExecDecision::Allow
        );
        assert_eq!(
            evaluate_linux_exec_permission(
                "/tmp/dropper",
                EnterprisePolicyMode::Audit,
                &SignatureStatus::Unsigned
            ),
            ExecDecision::AuditAlert
        );
        assert_eq!(
            evaluate_linux_exec_permission(
                "/tmp/dropper",
                EnterprisePolicyMode::Enforce,
                &SignatureStatus::Unsigned
            ),
            ExecDecision::Deny
        );
        assert_eq!(
            evaluate_linux_exec_permission(
                "/usr/bin/tampered",
                EnterprisePolicyMode::Enforce,
                &SignatureStatus::Invalid { code: 2 }
            ),
            ExecDecision::Deny
        );

        let allow_bytes = encode_fanotify_response(7, true);
        assert_eq!(
            i32::from_ne_bytes([
                allow_bytes[0],
                allow_bytes[1],
                allow_bytes[2],
                allow_bytes[3]
            ]),
            7
        );
        assert_eq!(
            u32::from_ne_bytes([
                allow_bytes[4],
                allow_bytes[5],
                allow_bytes[6],
                allow_bytes[7]
            ]),
            1
        );
        let deny_bytes = encode_fanotify_response(9, false);
        assert_eq!(
            u32::from_ne_bytes([deny_bytes[4], deny_bytes[5], deny_bytes[6], deny_bytes[7]]),
            2
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fanotify_exec_guard_start_succeeds_or_reports_permission_error() {
        match FanotifyExecGuard::start(EnterprisePolicyMode::Audit) {
            Ok(mut guard) => {
                assert!(guard.is_running());
                guard.set_mode(EnterprisePolicyMode::Enforce);
                guard.stop();
                assert!(!guard.is_running());
            }
            Err(err) => {
                assert!(
                    err.contains("fanotify_init") || err.contains("fanotify_mark"),
                    "unexpected fanotify exec error: {err}"
                );
            }
        }
    }
}
