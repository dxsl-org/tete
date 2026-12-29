//! Lightweight size-rotating file logger for 24/7 headless service & GUI diagnostics.
//!
//! Writes UTF-8 tracing output to `<log_dir>\<base_name>.log`, rotating at 5 MiB and keeping
//! 3 backups (`.log.1`, `.log.2`, `.log.3`). Falls back silently to stderr if the directory
//! cannot be written.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_BACKUPS: usize = 3;

struct RollingState {
    path: PathBuf,
    file: Option<File>,
    len: u64,
}

impl RollingState {
    fn open(path: PathBuf) -> Self {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok();
        let len = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map(|m| m.len())
            .unwrap_or(0);
        Self { path, file, len }
    }

    fn rotate(&mut self) {
        self.file = None;
        for idx in (1..=MAX_BACKUPS).rev() {
            let dst = backup_path(&self.path, idx);
            if idx == MAX_BACKUPS {
                let _ = std::fs::remove_file(&dst);
            } else {
                let src = backup_path(&self.path, idx);
                let next = backup_path(&self.path, idx + 1);
                if src.exists() {
                    let _ = std::fs::rename(&src, &next);
                }
            }
        }
        let first_backup = backup_path(&self.path, 1);
        if self.path.exists() {
            let _ = std::fs::rename(&self.path, &first_backup);
        }
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
        self.len = 0;
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.len.saturating_add(buf.len() as u64) >= MAX_LOG_BYTES {
            self.rotate();
        }
        if let Some(ref mut f) = self.file {
            let written = f.write(buf)?;
            self.len = self.len.saturating_add(written as u64);
            Ok(written)
        } else {
            io::stderr().write(buf)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(ref mut f) = self.file {
            f.flush()
        } else {
            io::stderr().flush()
        }
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "tete.log".to_string());
    base.with_file_name(format!("{name}.{idx}"))
}

#[derive(Clone)]
pub struct RollingFileMakeWriter {
    state: Arc<Mutex<RollingState>>,
}

pub struct RollingFileWriter {
    state: Arc<Mutex<RollingState>>,
}

impl<'a> MakeWriter<'a> for RollingFileMakeWriter {
    type Writer = RollingFileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RollingFileWriter {
            state: Arc::clone(&self.state),
        }
    }
}

impl Write for RollingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.state.lock() {
            Ok(mut guard) => guard.write_bytes(buf),
            Err(_) => io::stderr().write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.state.lock() {
            Ok(mut guard) => guard.flush(),
            Err(_) => io::stderr().flush(),
        }
    }
}

/// Initialize global `tracing_subscriber` writing to `<log_dir>\<base_name>.log` (5 MiB × 4 files).
/// Falls back cleanly to stderr if `<log_dir>` cannot be created or opened.
pub fn init_file_and_stderr_logging(log_dir: &Path, base_name: &str, default_filter: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
    let log_path = log_dir.join(format!("{base_name}.log"));
    let state = RollingState::open(log_path);
    if state.file.is_some() {
        let writer = RollingFileMakeWriter {
            state: Arc::new(Mutex::new(state)),
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(writer)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .try_init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_state_creates_and_writes_log_file() {
        let dir = std::env::temp_dir().join(format!("tete_log_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("unit.log");
        let mut state = RollingState::open(path.clone());
        assert!(state.file.is_some());
        state.write_bytes(b"hello log\n").unwrap();
        state.flush().unwrap();
        state.rotate();
        state.write_bytes(b"after rotate\n").unwrap();
        state.flush().unwrap();
        assert!(backup_path(&path, 1).exists());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("after rotate"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
