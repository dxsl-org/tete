//! Pure executable path normalization shared by RBAC, SQLite storage, and rule matching.

/// Canonicalize/normalize an executable path for consistent RBAC, DB, and firewall matching:
/// - Strips surrounding quotes and `\\?\` verbatim prefixes.
/// - Preserves POSIX `/` paths (including leading `/`) and resolves `.` / `..` segments cleanly
///   without corrupting them into backslashes.
/// - Normalizes Windows drive (`C:\...`) and UNC (`\\server\share`) paths with `\` separators.
pub fn normalize_rule_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let cleaned = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    };

    let has_drive_prefix = cleaned.len() >= 2
        && cleaned.as_bytes()[0].is_ascii_alphabetic()
        && cleaned.as_bytes()[1] == b':';
    let is_unc = cleaned.starts_with(r"\\");
    let is_posix = cleaned.starts_with('/')
        || (cfg!(unix) && !has_drive_prefix && !is_unc && !cleaned.contains('\\'));

    if is_posix {
        #[cfg(unix)]
        if let Ok(canon) = std::fs::canonicalize(&cleaned) {
            return canon.to_string_lossy().into_owned();
        }
        let leading_slash = cleaned.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for comp in cleaned.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                parts.pop();
            } else {
                parts.push(comp);
            }
        }
        return if leading_slash {
            if parts.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", parts.join("/"))
            }
        } else {
            parts.join("/")
        };
    }

    let replaced = cleaned.replace('/', "\\");
    #[cfg(windows)]
    if let Ok(canon) = std::fs::canonicalize(&replaced) {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
        return s.into_owned();
    }

    // Lexical collapse for Windows paths that do not exist locally.
    let mut parts: Vec<&str> = Vec::new();
    for comp in replaced.split('\\') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            // Keep drive root (`C:`) intact.
            if parts.len() > 1 || (parts.len() == 1 && !parts[0].ends_with(':')) {
                parts.pop();
            }
        } else {
            parts.push(comp);
        }
    }
    if is_unc {
        format!(r"\\{}", parts.join(r"\"))
    } else {
        parts.join(r"\")
    }
}

/// Platform-aware lookup key for executable paths:
/// preserves exact case for POSIX absolute paths (`/usr/bin/App`), and folds ASCII/Unicode
/// case for Windows paths (`C:\Apps\Foo.exe`).
pub fn path_match_key(raw: &str) -> String {
    let norm = normalize_rule_path(raw);
    if norm.starts_with('/') {
        norm
    } else {
        norm.to_lowercase()
    }
}

/// Return the final path component splitting on either `/` or `\`, ignoring trailing separators.
/// Works consistently for both Windows and POSIX paths regardless of the host OS.
pub fn file_name_any_sep(path: &str) -> &str {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    match trimmed.rfind(['/', '\\']) {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Return the parent directory prefix splitting on either `/` or `\`, ignoring trailing separators.
/// Returns `None` when no path separator is present.
pub fn parent_dir_any_sep(path: &str) -> Option<&str> {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    let idx = trimmed.rfind(['/', '\\'])?;
    if idx == 0 {
        Some(&trimmed[..1])
    } else {
        Some(&trimmed[..idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_posix_and_windows_paths_cleanly() {
        assert_eq!(normalize_rule_path("/usr/bin/../bin/curl"), "/usr/bin/curl");
        assert_eq!(normalize_rule_path("/"), "/");
        assert_eq!(
            normalize_rule_path("C:/Windows/System32/../System32/cmd.exe"),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            normalize_rule_path(r"\\?\C:\Program Files\Tete\tete.exe"),
            r"C:\Program Files\Tete\tete.exe"
        );
    }

    #[test]
    fn path_match_key_preserves_posix_case_and_lowercases_windows() {
        assert_eq!(path_match_key("/tmp/MyApp"), "/tmp/MyApp");
        assert_ne!(path_match_key("/tmp/MyApp"), path_match_key("/tmp/myapp"));
        assert_eq!(path_match_key(r"C:\Apps\MyApp.EXE"), r"c:\apps\myapp.exe");
    }
}
