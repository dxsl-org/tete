//! Linux executable trust verifier based on ownership, permissions, and package manager lookup.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use tete_core::platform::TrustVerifier;
use tete_core::trust_types::SignatureStatus;

pub fn is_system_bin_dir(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/");
    [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/lib/",
        "/lib/",
        "/usr/libexec/",
    ]
    .iter()
    .any(|prefix| s.starts_with(prefix))
}

/// Pure classifier mapping POSIX owner UID, permission mode bits, and optional package owner
/// onto `tete_core::trust_types::SignatureStatus`.
pub fn classify_linux_binary(
    path: &Path,
    owner_uid: u32,
    mode: u32,
    pkg_owner: Option<&str>,
) -> SignatureStatus {
    if mode & 0o002 != 0 {
        return SignatureStatus::Invalid { code: 0x0002 };
    }
    if owner_uid == 0 && (mode & 0o020 == 0) {
        if let Some(pkg) = pkg_owner.map(str::trim).filter(|s| !s.is_empty()) {
            return SignatureStatus::Signed {
                publisher: format!("Linux Package ({pkg})"),
                is_microsoft: is_system_bin_dir(path),
                thumbprint: None,
            };
        }
    }
    SignatureStatus::Unsigned
}

#[cfg(target_os = "linux")]
fn lookup_package_owner(path: &Path) -> Option<String> {
    use std::process::Command;

    let path_str = path.to_str()?;
    // 1. Debian / Ubuntu (`dpkg-query -S`)
    if let Ok(out) = Command::new("dpkg-query").args(["-S", path_str]).output() {
        if out.status.success() {
            let line = String::from_utf8_lossy(&out.stdout);
            if let Some(pkg) = line.lines().next().and_then(|l| l.split(':').next()) {
                let pkg = pkg.trim();
                if !pkg.is_empty() {
                    return Some(pkg.to_string());
                }
            }
        }
    }
    // 2. Fedora / RHEL / openSUSE (`rpm -qf`)
    if let Ok(out) = Command::new("rpm")
        .args(["-qf", "--qf", "%{NAME}", path_str])
        .output()
    {
        if out.status.success() {
            let pkg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !pkg.is_empty() {
                return Some(pkg);
            }
        }
    }
    // 3. Arch Linux (`pacman -Qoq`)
    if let Ok(out) = Command::new("pacman").args(["-Qoq", path_str]).output() {
        if out.status.success() {
            let pkg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !pkg.is_empty() {
                return Some(pkg);
            }
        }
    }
    None
}

type CacheKey = (String, u64, u64);

#[derive(Default)]
pub struct LinuxTrustVerifier {
    cache: Mutex<HashMap<CacheKey, SignatureStatus>>,
}

impl LinuxTrustVerifier {
    pub fn new() -> Self {
        Self::default()
    }
}

impl TrustVerifier for LinuxTrustVerifier {
    fn verify_signature(&self, path: &Path) -> SignatureStatus {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;

            let Ok(meta) = std::fs::metadata(path) else {
                return SignatureStatus::Unsigned;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let key = (path.to_string_lossy().into_owned(), meta.len(), mtime);
            if let Ok(guard) = self.cache.lock() {
                if let Some(cached) = guard.get(&key) {
                    return cached.clone();
                }
            }
            let pkg = if meta.uid() == 0 && (meta.mode() & 0o022 == 0) {
                lookup_package_owner(path)
            } else {
                None
            };
            let status = classify_linux_binary(path, meta.uid(), meta.mode(), pkg.as_deref());
            if let Ok(mut guard) = self.cache.lock() {
                if guard.len() > 4096 {
                    guard.clear();
                }
                guard.insert(key, status.clone());
            }
            status
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.cache, UNIX_EPOCH, path);
            SignatureStatus::Unsigned
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_world_writable_packaged_and_unsigned_binaries() {
        let sys_path = Path::new("/usr/bin/curl");
        assert!(matches!(
            classify_linux_binary(sys_path, 0, 0o100757, Some("curl")),
            SignatureStatus::Invalid { .. }
        ));
        assert!(matches!(
            classify_linux_binary(sys_path, 0, 0o100755, Some("curl")),
            SignatureStatus::Signed {
                publisher,
                is_microsoft: true,
                ..
            } if publisher == "Linux Package (curl)"
        ));
        assert!(matches!(
            classify_linux_binary(Path::new("/tmp/dropper"), 1000, 0o100755, None),
            SignatureStatus::Unsigned
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verifies_system_binary_on_linux() {
        let verifier = LinuxTrustVerifier::new();
        let status = verifier.verify_signature(Path::new("/usr/bin/env"));
        assert!(
            matches!(status, SignatureStatus::Signed { .. }),
            "expected packaged /usr/bin/env to be signed, got {status:?}"
        );
    }
}
