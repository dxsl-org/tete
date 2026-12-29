//! Pure executable path normalization shared by RBAC, SQLite storage, and rule matching.

/// Canonicalize/normalize an executable path for consistent RBAC, DB, and firewall matching:
/// strips surrounding quotes, converts `/` to `\`, strips `\\?\` verbatim prefixes, resolves
/// `.` / `..` segments, and canonicalizes via the OS when the file exists on disk.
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
    let replaced = cleaned.replace('/', "\\");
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

    // Lexical collapse for paths that do not exist locally (e.g. unit tests or unmounted volumes).
    let is_unc = replaced.starts_with(r"\\");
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
