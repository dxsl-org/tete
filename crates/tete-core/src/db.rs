use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use firewall_ipc::{
    AppUsageSummary, ExclusionKind, FirewallExclusion, FirewallRule, HistoryWindow,
    HourlyBucketPoint, NetworkProfile, RuleAction, RuleDirection, RuleTarget, SecurityFinding,
    SecurityFindingKind, StorageMode, TrustLevel,
};
use rusqlite::{params, Connection, OptionalExtension};

use std::sync::OnceLock;

use crate::path_util::normalize_rule_path;

static UTC_OFFSET_PROVIDER: OnceLock<fn() -> i64> = OnceLock::new();

/// Register a platform-specific local UTC offset provider (seconds east of UTC).
pub fn register_utc_offset_provider(provider: fn() -> i64) {
    let _ = UTC_OFFSET_PROVIDER.set(provider);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSettings {
    pub alert_mode: bool,
    pub quarantine_unknown: bool,
    pub lockdown: bool,
    pub zero_leak_whitelist: bool,
    pub block_doh_bypass: bool,
    pub auto_block_threats: bool,
    pub auto_block_heuristics: bool,
    pub monitor_signed_apps: bool,
    pub managed_mode: bool,
    pub network_profile: NetworkProfile,
    pub security_profile: firewall_ipc::SecurityProfile,
    pub learning_mode_until: Option<i64>,
}

impl Default for ServiceSettings {
    fn default() -> Self {
        Self {
            alert_mode: false,
            quarantine_unknown: false,
            lockdown: false,
            zero_leak_whitelist: false,
            block_doh_bypass: false,
            auto_block_threats: true,
            auto_block_heuristics: false,
            monitor_signed_apps: true,
            managed_mode: false,
            network_profile: NetworkProfile::HomePrivate,
            security_profile: firewall_ipc::SecurityProfile::Dev,
            learning_mode_until: None,
        }
    }
}

impl ServiceSettings {
    /// Apply one of the 4 high-level security profiles while leaving the emergency
    /// `lockdown` kill-switch and `network_profile` intact.
    pub fn apply_profile(&mut self, profile: firewall_ipc::SecurityProfile) {
        use firewall_ipc::SecurityProfile;
        match profile {
            SecurityProfile::Dev => {
                self.alert_mode = false;
                self.quarantine_unknown = false;
                self.zero_leak_whitelist = false;
                self.block_doh_bypass = false;
                self.auto_block_threats = true;
                self.auto_block_heuristics = false;
                self.monitor_signed_apps = true;
                self.managed_mode = false;
            }
            SecurityProfile::Home => {
                self.alert_mode = true;
                self.quarantine_unknown = true;
                self.zero_leak_whitelist = false;
                self.block_doh_bypass = true;
                self.auto_block_threats = true;
                self.auto_block_heuristics = false;
                self.monitor_signed_apps = true;
                self.managed_mode = false;
            }
            SecurityProfile::Enterprise => {
                self.alert_mode = true;
                self.quarantine_unknown = true;
                self.zero_leak_whitelist = true;
                self.block_doh_bypass = true;
                self.auto_block_threats = true;
                self.auto_block_heuristics = true;
                self.monitor_signed_apps = true;
                self.managed_mode = true;
            }
            SecurityProfile::Custom => {}
        }
        self.security_profile = profile;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAppIdentity {
    pub decision: String,
    pub sha256: Option<String>,
    pub signer_thumbprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownAppState {
    NewApp,
    Allowed,
    Blocked,
    Pending,
}

#[derive(Debug, Default)]
pub struct UsageAccumulator {
    /// Key: (bucket_hour_utc, app_path) -> (app_name, rx_bytes, tx_bytes, conn_count)
    entries: HashMap<(i64, String), (String, u64, u64, u64)>,
}

impl UsageAccumulator {
    pub fn record(
        &mut self,
        now_unix: i64,
        app_path: &str,
        app_name: &str,
        rx_delta: u64,
        tx_delta: u64,
        conn_count: u64,
    ) {
        if rx_delta == 0 && tx_delta == 0 && conn_count == 0 {
            return;
        }
        let bucket = (now_unix / 3600) * 3600;
        let norm_path = normalize_rule_path(app_path);
        let entry = self
            .entries
            .entry((bucket, norm_path))
            .or_insert_with(|| (app_name.to_string(), 0, 0, 0));
        entry.1 = entry.1.saturating_add(rx_delta);
        entry.2 = entry.2.saturating_add(tx_delta);
        entry.3 = entry.3.max(conn_count);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn drain(&mut self) -> Vec<(i64, String, String, u64, u64, u64)> {
        self.entries
            .drain()
            .map(|((bucket, path), (name, rx, tx, conns))| (bucket, path, name, rx, tx, conns))
            .collect()
    }
}

pub struct FirewallDb {
    conn: Connection,
}

impl FirewallDb {
    /// Open or create the embedded SQLite database in WAL mode.
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        let db = Self { conn };
        db.configure_and_migrate()?;
        db.prune_old_history(now_unix());
        Ok(db)
    }

    /// Canonical machine-wide managed database path (`C:\ProgramData\Tete\firewall.db`).
    pub fn managed_db_path() -> PathBuf {
        let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Tete").join("firewall.db")
    }

    /// Resolve Portable-first database path (`<exe_dir>\data\firewall.db`), automatically
    /// falling back to `%LOCALAPPDATA%\Tete\firewall.db` when the `.exe` folder
    /// is read-only, write-denied, or inside a protected system install directory (`Program Files`).
    pub fn default_db_location() -> (PathBuf, StorageMode) {
        let (dir, mode) = resolve_portable_data_dir("firewall.db");
        (dir.join("firewall.db"), mode)
    }

    /// Resolve default Portable-first storage path (with automatic `%LOCALAPPDATA%\Tete` fallback).
    pub fn default_db_path() -> PathBuf {
        Self::default_db_location().0
    }

    fn configure_and_migrate(&self) -> rusqlite::Result<()> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS firewall_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_kind TEXT NOT NULL CHECK(target_kind IN ('app', 'domain', 'ip')),
                target_value TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('allow', 'block')),
                direction TEXT NOT NULL DEFAULT 'both' CHECK(direction IN ('outbound', 'inbound', 'both')),
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                note TEXT,
                UNIQUE(target_kind, target_value)
            );

            CREATE TABLE IF NOT EXISTS known_apps (
                app_path TEXT PRIMARY KEY,
                app_name TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                decision TEXT NOT NULL CHECK(decision IN ('allow', 'block', 'pending'))
            );

            CREATE TABLE IF NOT EXISTS traffic_hourly (
                bucket_hour_utc INTEGER NOT NULL,
                app_path TEXT NOT NULL,
                app_name TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket_hour_utc, app_path)
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_hourly_bucket
                ON traffic_hourly(bucket_hour_utc);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_unix INTEGER NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                app_path TEXT NOT NULL,
                app_name TEXT NOT NULL,
                pid INTEGER NOT NULL,
                target TEXT NOT NULL,
                detail TEXT NOT NULL,
                auto_blocked INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_security_findings_ts
                ON security_findings(timestamp_unix);

            CREATE TABLE IF NOT EXISTS exclusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                pattern TEXT NOT NULL,
                note TEXT,
                created_at INTEGER NOT NULL,
                UNIQUE(kind, pattern)
            );
            ",
        )?;
        // Idempotent column migrations for Binary Mutation Guard, Managed Admin Rule Locks & Composite Rules.
        let _ = self
            .conn
            .execute("ALTER TABLE known_apps ADD COLUMN sha256 TEXT", []);
        let _ = self.conn.execute(
            "ALTER TABLE known_apps ADD COLUMN signer_thumbprint TEXT",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE firewall_rules ADD COLUMN locked_by_admin INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = self.conn.execute(
            "ALTER TABLE firewall_rules ADD COLUMN remote_port INTEGER",
            [],
        );
        let _ = self
            .conn
            .execute("ALTER TABLE firewall_rules ADD COLUMN protocol INTEGER", []);
        let _ = self.conn.execute(
            "ALTER TABLE firewall_rules ADD COLUMN expires_at INTEGER",
            [],
        );
        // On Windows (case-insensitive NTFS), deduplicate legacy case-colliding rows and
        // enforce NOCASE uniqueness. On Unix (case-sensitive filesystems), keep exact binary
        // matching for app paths so `/tmp/App` and `/tmp/app` are never conflated!
        #[cfg(windows)]
        {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(
                "
                DELETE FROM firewall_rules
                WHERE id NOT IN (
                    SELECT id FROM (
                        SELECT id, ROW_NUMBER() OVER (
                            PARTITION BY target_kind, LOWER(target_value)
                            ORDER BY locked_by_admin DESC, id DESC
                        ) AS rn
                        FROM firewall_rules
                    ) WHERE rn = 1
                );
                DELETE FROM known_apps
                WHERE rowid NOT IN (
                    SELECT rowid FROM (
                        SELECT rowid, ROW_NUMBER() OVER (
                            PARTITION BY LOWER(app_path)
                            ORDER BY last_seen DESC, rowid DESC
                        ) AS rn
                        FROM known_apps
                    ) WHERE rn = 1
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_firewall_rules_target_nocase
                    ON firewall_rules(target_kind, target_value COLLATE NOCASE);
                CREATE UNIQUE INDEX IF NOT EXISTS idx_known_apps_path_nocase
                    ON known_apps(app_path COLLATE NOCASE);
                ",
            )?;
            tx.commit()?;
        }
        #[cfg(not(windows))]
        {
            self.conn.execute_batch(
                "
                DROP INDEX IF EXISTS idx_firewall_rules_target_nocase;
                DROP INDEX IF EXISTS idx_known_apps_path_nocase;
                ",
            )?;
        }
        Ok(())
    }

    /// Delete hourly usage rows older than 90 days, findings older than 30 days (cap 2,000),
    /// stale pending `known_apps` older than 30 days, and run a passive WAL checkpoint so
    /// `firewall.db` and `firewall.db-wal` remain bounded over months of uptime.
    pub fn prune_old_history(&self, now_unix: i64) {
        let cutoff = now_unix.saturating_sub(90 * 86_400);
        let findings_cutoff = now_unix.saturating_sub(30 * 86_400);
        let _ = self.conn.execute(
            "DELETE FROM traffic_hourly WHERE bucket_hour_utc < ?1",
            params![cutoff],
        );
        let _ = self.conn.execute(
            "DELETE FROM security_findings WHERE timestamp_unix < ?1",
            params![findings_cutoff],
        );
        let _ = self.conn.execute(
            "DELETE FROM security_findings WHERE id NOT IN (
                SELECT id FROM security_findings ORDER BY timestamp_unix DESC, id DESC LIMIT 2000
            )",
            [],
        );
        let _ = self.conn.execute(
            "DELETE FROM known_apps WHERE decision = 'pending' AND last_seen < ?1",
            params![findings_cutoff],
        );
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }

    pub fn insert_finding(&self, finding: &SecurityFinding) -> rusqlite::Result<i64> {
        let kind_json =
            serde_json::to_string(&finding.kind).unwrap_or_else(|_| "\"SuspiciousProcess\"".into());
        let sev_json =
            serde_json::to_string(&finding.severity).unwrap_or_else(|_| "\"Suspicious\"".into());
        self.conn.execute(
            "
            INSERT INTO security_findings (timestamp_unix, kind, severity, app_path, app_name, pid, target, detail, auto_blocked)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ",
            params![
                finding.timestamp_unix,
                kind_json,
                sev_json,
                finding.app_path,
                finding.app_name,
                finding.pid as i64,
                finding.target,
                finding.detail,
                if finding.auto_blocked { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn load_recent_findings(&self, limit: usize) -> rusqlite::Result<Vec<SecurityFinding>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, timestamp_unix, kind, severity, app_path, app_name, pid, target, detail, auto_blocked
            FROM security_findings
            ORDER BY timestamp_unix DESC, id DESC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let id: i64 = row.get(0)?;
            let timestamp_unix: i64 = row.get(1)?;
            let kind_s: String = row.get(2)?;
            let sev_s: String = row.get(3)?;
            let app_path: String = row.get(4)?;
            let app_name: String = row.get(5)?;
            let pid: i64 = row.get(6)?;
            let target: String = row.get(7)?;
            let detail: String = row.get(8)?;
            let auto_blocked_i: i64 = row.get(9)?;
            let kind: SecurityFindingKind =
                serde_json::from_str(&kind_s).unwrap_or(SecurityFindingKind::SuspiciousProcess);
            let severity: TrustLevel =
                serde_json::from_str(&sev_s).unwrap_or(TrustLevel::Suspicious);
            Ok(SecurityFinding {
                id: id.max(0) as u64,
                timestamp_unix,
                kind,
                severity,
                app_path,
                app_name,
                pid: pid.max(0) as u32,
                target,
                detail,
                auto_blocked: auto_blocked_i != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn clear_findings(&self) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM security_findings", [])?;
        Ok(())
    }

    pub fn prune_expired_rules(&self, now_unix: i64) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM firewall_rules WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now_unix],
        )
    }

    pub fn list_exclusions(&self) -> rusqlite::Result<Vec<FirewallExclusion>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, kind, pattern, note, created_at FROM exclusions ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let kind_s: String = row.get(1)?;
            let pattern: String = row.get(2)?;
            let note: Option<String> = row.get(3)?;
            let created_at: i64 = row.get(4)?;
            let kind = ExclusionKind::from_db_str(&kind_s).unwrap_or(ExclusionKind::AppPath);
            Ok(FirewallExclusion {
                id,
                kind,
                pattern,
                note,
                created_at,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn add_exclusion(
        &self,
        kind: ExclusionKind,
        pattern: &str,
        note: Option<String>,
    ) -> rusqlite::Result<FirewallExclusion> {
        let clean = match kind {
            ExclusionKind::AppPath | ExclusionKind::FolderPrefix => normalize_rule_path(pattern),
            _ => pattern.trim().to_string(),
        };
        let now = now_unix();
        self.conn.execute(
            "
            INSERT INTO exclusions (kind, pattern, note, created_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(kind, pattern) DO UPDATE SET note = COALESCE(excluded.note, exclusions.note)
            ",
            params![kind.as_str(), clean, note, now],
        )?;
        self.conn.query_row(
            "SELECT id, kind, pattern, note, created_at FROM exclusions WHERE kind = ?1 AND pattern = ?2",
            params![kind.as_str(), clean],
            |row| {
                Ok(FirewallExclusion {
                    id: row.get(0)?,
                    kind,
                    pattern: row.get(2)?,
                    note: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )
    }

    pub fn remove_exclusion(&self, id: i64) -> rusqlite::Result<()> {
        self.conn
            .execute("DELETE FROM exclusions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn journal_mode(&self) -> rusqlite::Result<String> {
        self.conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
    }

    pub fn upsert_app_rule(
        &self,
        app_path: &str,
        app_name: &str,
        action: RuleAction,
        direction: RuleDirection,
    ) -> rusqlite::Result<FirewallRule> {
        self.upsert_app_rule_with_lock(app_path, app_name, action, direction, false)
    }

    pub fn upsert_app_rule_with_lock(
        &self,
        app_path: &str,
        app_name: &str,
        action: RuleAction,
        direction: RuleDirection,
        locked_by_admin: bool,
    ) -> rusqlite::Result<FirewallRule> {
        let norm_path = normalize_rule_path(app_path);
        let target = RuleTarget::App {
            app_path: norm_path.clone(),
        };
        let tx = self.conn.unchecked_transaction()?;
        let rule = add_rule_with_lock_in_conn(
            &tx,
            &target,
            action,
            direction,
            Some(app_name.to_string()),
            locked_by_admin,
        )?;
        set_known_app_decision_in_conn(&tx, &norm_path, app_name, action.as_str())?;
        tx.commit()?;
        Ok(rule)
    }

    pub fn remove_app_rule(&self, app_path: &str) -> rusqlite::Result<()> {
        let norm_path = normalize_rule_path(app_path);
        let sql_rule = if cfg!(windows) {
            "DELETE FROM firewall_rules WHERE target_kind = 'app' AND target_value = ?1 COLLATE NOCASE"
        } else {
            "DELETE FROM firewall_rules WHERE target_kind = 'app' AND target_value = ?1"
        };
        let sql_known = if cfg!(windows) {
            "DELETE FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
        } else {
            "DELETE FROM known_apps WHERE app_path = ?1"
        };
        self.conn.execute(sql_rule, params![norm_path])?;
        let _ = self.conn.execute(sql_known, params![norm_path]);
        Ok(())
    }

    pub fn add_rule(
        &self,
        target: &RuleTarget,
        action: RuleAction,
        direction: RuleDirection,
        note: Option<String>,
    ) -> rusqlite::Result<FirewallRule> {
        self.add_rule_with_lock(target, action, direction, note, false)
    }

    pub fn add_rule_with_lock(
        &self,
        target: &RuleTarget,
        action: RuleAction,
        direction: RuleDirection,
        note: Option<String>,
        locked_by_admin: bool,
    ) -> rusqlite::Result<FirewallRule> {
        self.add_rule_with_details(
            target,
            action,
            direction,
            note,
            locked_by_admin,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_rule_with_details(
        &self,
        target: &RuleTarget,
        action: RuleAction,
        direction: RuleDirection,
        note: Option<String>,
        locked_by_admin: bool,
        remote_port: Option<u16>,
        protocol: Option<u8>,
        expires_at: Option<i64>,
    ) -> rusqlite::Result<FirewallRule> {
        let tx = self.conn.unchecked_transaction()?;
        let rule = add_rule_with_details_in_conn(
            &tx,
            target,
            action,
            direction,
            note,
            locked_by_admin,
            remote_port,
            protocol,
            expires_at,
        )?;
        tx.commit()?;
        Ok(rule)
    }

    pub fn lock_all_existing_rules_as_admin(&self) -> rusqlite::Result<()> {
        self.conn
            .execute("UPDATE firewall_rules SET locked_by_admin = 1", [])?;
        Ok(())
    }

    pub fn toggle_rule(&self, rule_id: i64, enabled: bool) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE firewall_rules SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, rule_id],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, rule_id: i64) -> rusqlite::Result<()> {
        let app_target: Option<String> = self
            .conn
            .query_row(
                "SELECT target_value FROM firewall_rules WHERE id = ?1 AND target_kind = 'app'",
                params![rule_id],
                |row| row.get(0),
            )
            .optional()?;
        self.conn
            .execute("DELETE FROM firewall_rules WHERE id = ?1", params![rule_id])?;
        if let Some(app_path) = app_target {
            let sql_known = if cfg!(windows) {
                "DELETE FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
            } else {
                "DELETE FROM known_apps WHERE app_path = ?1"
            };
            let _ = self.conn.execute(sql_known, params![app_path]);
        }
        Ok(())
    }

    pub fn clear_all_rules(&self) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM firewall_rules", [])?;
        let _ = self.conn.execute("DELETE FROM known_apps", []);
        Ok(())
    }

    pub fn list_rules(&self) -> rusqlite::Result<Vec<FirewallRule>> {
        let mut stmt = self.conn.prepare_cached(
            "
            SELECT id, target_kind, target_value, action, direction, enabled, created_at, note, locked_by_admin, remote_port, protocol, expires_at
            FROM firewall_rules
            ORDER BY id DESC
            ",
        )?;
        let rows = stmt.query_map([], row_to_rule)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Check if `app_path` has been seen before. If not, registers it as `'pending'`
    /// and returns `KnownAppState::NewApp` so Alert Mode only triggers once per `.exe`.
    pub fn check_or_register_known_app(
        &self,
        app_path: &str,
        app_name: &str,
    ) -> rusqlite::Result<KnownAppState> {
        let now = now_unix();
        let norm_path = normalize_rule_path(app_path);
        let tx = self.conn.unchecked_transaction()?;
        let existing: Option<(String, String)> = {
            let sql = if cfg!(windows) {
                "SELECT app_path, decision FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
            } else {
                "SELECT app_path, decision FROM known_apps WHERE app_path = ?1"
            };
            let mut stmt = tx.prepare_cached(sql)?;
            stmt.query_row(params![norm_path], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?
        };

        let state = match existing.as_ref().map(|(p, d)| (p.as_str(), d.as_str())) {
            Some((stored_path, "allow")) => {
                let mut stmt =
                    tx.prepare_cached("UPDATE known_apps SET last_seen = ?1 WHERE app_path = ?2")?;
                let _ = stmt.execute(params![now, stored_path]);
                KnownAppState::Allowed
            }
            Some((stored_path, "block")) => {
                let mut stmt =
                    tx.prepare_cached("UPDATE known_apps SET last_seen = ?1 WHERE app_path = ?2")?;
                let _ = stmt.execute(params![now, stored_path]);
                KnownAppState::Blocked
            }
            Some(_) => KnownAppState::Pending,
            None => {
                let mut stmt = tx.prepare_cached(
                    "
                    INSERT INTO known_apps (app_path, app_name, first_seen, last_seen, decision)
                    VALUES (?1, ?2, ?3, ?3, 'pending')
                    ",
                )?;
                stmt.execute(params![norm_path, app_name, now])?;
                KnownAppState::NewApp
            }
        };
        tx.commit()?;
        Ok(state)
    }

    pub fn get_known_app_identity(
        &self,
        app_path: &str,
    ) -> rusqlite::Result<Option<KnownAppIdentity>> {
        let norm_path = normalize_rule_path(app_path);
        let sql = if cfg!(windows) {
            "SELECT decision, sha256, signer_thumbprint FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
        } else {
            "SELECT decision, sha256, signer_thumbprint FROM known_apps WHERE app_path = ?1"
        };
        let mut stmt = self.conn.prepare_cached(sql)?;
        stmt.query_row(params![norm_path], |row| {
            Ok(KnownAppIdentity {
                decision: row.get(0)?,
                sha256: row.get(1)?,
                signer_thumbprint: row.get(2)?,
            })
        })
        .optional()
    }

    pub fn update_known_app_identity(
        &self,
        app_path: &str,
        app_name: &str,
        decision: &str,
        sha256: Option<&str>,
        signer_thumbprint: Option<&str>,
    ) -> rusqlite::Result<()> {
        let now = now_unix();
        let norm_path = normalize_rule_path(app_path);
        let tx = self.conn.unchecked_transaction()?;
        let existing: Option<String> = tx
            .query_row(
                if cfg!(windows) {
                    "SELECT app_path FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
                } else {
                    "SELECT app_path FROM known_apps WHERE app_path = ?1"
                },
                params![norm_path],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(stored) = existing {
            tx.execute(
                "
                UPDATE known_apps SET
                    app_name = ?1,
                    last_seen = ?2,
                    decision = ?3,
                    sha256 = COALESCE(?4, sha256),
                    signer_thumbprint = COALESCE(?5, signer_thumbprint)
                WHERE app_path = ?6
                ",
                params![app_name, now, decision, sha256, signer_thumbprint, stored],
            )?;
        } else {
            tx.execute(
                "
                INSERT INTO known_apps (app_path, app_name, first_seen, last_seen, decision, sha256, signer_thumbprint)
                VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)
                ",
                params![norm_path, app_name, now, decision, sha256, signer_thumbprint],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_known_app_decision(
        &self,
        app_path: &str,
        app_name: &str,
        decision: &str,
    ) -> rusqlite::Result<()> {
        let norm_path = normalize_rule_path(app_path);
        let tx = self.conn.unchecked_transaction()?;
        set_known_app_decision_in_conn(&tx, &norm_path, app_name, decision)?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_settings(&self) -> rusqlite::Result<ServiceSettings> {
        let mut settings = ServiceSettings::default();
        let mut stmt = self.conn.prepare("SELECT key, value FROM settings")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (k, v) = row?;
            let b = v == "1" || v.eq_ignore_ascii_case("true");
            match k.as_str() {
                "alert_mode" => settings.alert_mode = b,
                "quarantine_unknown" => settings.quarantine_unknown = b,
                "lockdown" => settings.lockdown = b,
                "zero_leak_whitelist" => settings.zero_leak_whitelist = b,
                "block_doh_bypass" => settings.block_doh_bypass = b,
                "auto_block_threats" => settings.auto_block_threats = b,
                "auto_block_heuristics" => settings.auto_block_heuristics = b,
                "monitor_signed_apps" => settings.monitor_signed_apps = b,
                "managed_mode" => settings.managed_mode = b,
                "network_profile" => settings.network_profile = NetworkProfile::from_db_str(&v),
                "security_profile" => {
                    settings.security_profile = firewall_ipc::SecurityProfile::from_db_str(&v)
                }
                "learning_mode_until" => {
                    settings.learning_mode_until = v.parse::<i64>().ok().filter(|&ts| ts > 0);
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn set_settings(&self, settings: ServiceSettings) -> rusqlite::Result<()> {
        let pairs = [
            ("alert_mode", settings.alert_mode),
            ("quarantine_unknown", settings.quarantine_unknown),
            ("lockdown", settings.lockdown),
            ("zero_leak_whitelist", settings.zero_leak_whitelist),
            ("block_doh_bypass", settings.block_doh_bypass),
            ("auto_block_threats", settings.auto_block_threats),
            ("auto_block_heuristics", settings.auto_block_heuristics),
            ("monitor_signed_apps", settings.monitor_signed_apps),
            ("managed_mode", settings.managed_mode),
        ];
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "
                INSERT INTO settings (key, value) VALUES (?1, ?2)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                ",
            )?;
            for (k, v) in pairs {
                stmt.execute(params![k, if v { "1" } else { "0" }])?;
            }
            stmt.execute(params![
                "network_profile",
                settings.network_profile.as_str()
            ])?;
            stmt.execute(params![
                "security_profile",
                settings.security_profile.as_str()
            ])?;
            let learning_val = settings
                .learning_mode_until
                .filter(|&ts| ts > 0)
                .map(|ts| ts.to_string())
                .unwrap_or_else(|| "0".into());
            stmt.execute(params!["learning_mode_until", learning_val])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn flush_usage_batch(
        &mut self,
        batch: &[(i64, String, String, u64, u64, u64)],
    ) -> rusqlite::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "
                INSERT INTO traffic_hourly (bucket_hour_utc, app_path, app_name, rx_bytes, tx_bytes, conn_count)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(bucket_hour_utc, app_path) DO UPDATE SET
                    app_name = excluded.app_name,
                    rx_bytes = traffic_hourly.rx_bytes + excluded.rx_bytes,
                    tx_bytes = traffic_hourly.tx_bytes + excluded.tx_bytes,
                    conn_count = MAX(traffic_hourly.conn_count, excluded.conn_count)
                ",
            )?;
            for (bucket, path, name, rx, tx_bytes, conns) in batch {
                let norm_path = normalize_rule_path(path);
                stmt.execute(params![
                    bucket,
                    norm_path,
                    name,
                    (*rx).min(i64::MAX as u64) as i64,
                    (*tx_bytes).min(i64::MAX as u64) as i64,
                    (*conns).min(i64::MAX as u64) as i64
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_history(
        &self,
        window: HistoryWindow,
        now_unix: i64,
    ) -> rusqlite::Result<(Vec<AppUsageSummary>, Vec<HourlyBucketPoint>)> {
        let tz_offset = local_utc_offset_secs();
        let cutoff = match window {
            HistoryWindow::Today => (now_unix + tz_offset).div_euclid(86_400) * 86_400 - tz_offset,
            HistoryWindow::Days7 => now_unix - 7 * 86_400,
            HistoryWindow::Days30 => now_unix - 30 * 86_400,
        };

        // Load enabled app rules for badge display; `list_rules` is ordered by `id DESC`
        // so `.entry(...).or_insert(...)` ensures the newest rule wins on any legacy duplicates.
        let mut app_rules: HashMap<String, RuleAction> = HashMap::new();
        for rule in self.list_rules()? {
            if rule.enabled {
                if let RuleTarget::App { app_path } = rule.target {
                    app_rules
                        .entry(normalize_rule_path(&app_path).to_lowercase())
                        .or_insert(rule.action);
                }
            }
        }

        let mut stmt = self.conn.prepare_cached(
            "
            SELECT app_path, app_name, SUM(rx_bytes), SUM(tx_bytes), MAX(conn_count)
            FROM traffic_hourly
            WHERE bucket_hour_utc >= ?1
            GROUP BY LOWER(app_path)
            ORDER BY (SUM(rx_bytes) + SUM(tx_bytes)) DESC
            LIMIT 200
            ",
        )?;

        let mut apps = Vec::new();
        let rows = stmt.query_map(params![cutoff], |row| {
            let app_path: String = row.get(0)?;
            let app_name: String = row.get(1)?;
            let rx: i64 = row.get(2)?;
            let tx: i64 = row.get(3)?;
            let conns: i64 = row.get(4)?;
            Ok((
                app_path,
                app_name,
                rx.max(0) as u64,
                tx.max(0) as u64,
                conns.max(0) as u64,
            ))
        })?;
        for r in rows {
            let (app_path, app_name, rx_bytes, tx_bytes, conn_count) = r?;
            let rule_action = app_rules
                .get(&normalize_rule_path(&app_path).to_lowercase())
                .copied();
            apps.push(AppUsageSummary {
                app_path,
                app_name,
                rx_bytes,
                tx_bytes,
                total_bytes: rx_bytes.saturating_add(tx_bytes),
                conn_count,
                rule_action,
            });
        }

        // Aggregate timeline buckets (local hourly for Today, local daily for 7d / 30d).
        let bucket_span: i64 = match window {
            HistoryWindow::Today => 3600,
            HistoryWindow::Days7 | HistoryWindow::Days30 => 86_400,
        };
        let mut bstmt = self.conn.prepare_cached(
            "
            SELECT ((bucket_hour_utc + ?3) / ?2) * ?2 - ?3 AS slot, SUM(rx_bytes), SUM(tx_bytes)
            FROM traffic_hourly
            WHERE bucket_hour_utc >= ?1
            GROUP BY slot
            ORDER BY slot ASC
            ",
        )?;
        let mut buckets = Vec::new();
        let brows = bstmt.query_map(params![cutoff, bucket_span, tz_offset], |row| {
            let slot: i64 = row.get(0)?;
            let rx: i64 = row.get(1)?;
            let tx: i64 = row.get(2)?;
            Ok((slot, rx.max(0) as u64, tx.max(0) as u64))
        })?;
        let local_now_day = (now_unix + tz_offset).div_euclid(86_400);
        for b in brows {
            let (slot, rx_bytes, tx_bytes) = b?;
            let label = match window {
                HistoryWindow::Today => {
                    let hour = (slot + tz_offset).rem_euclid(86_400) / 3600;
                    format!("{hour:02}:00")
                }
                HistoryWindow::Days7 | HistoryWindow::Days30 => {
                    let local_slot_day = (slot + tz_offset).div_euclid(86_400);
                    let days_ago = (local_now_day - local_slot_day).max(0);
                    if days_ago == 0 {
                        "Today".to_string()
                    } else {
                        format!("-{days_ago}d")
                    }
                }
            };
            buckets.push(HourlyBucketPoint {
                bucket_hour_utc: slot,
                label,
                rx_bytes,
                tx_bytes,
            });
        }

        Ok((apps, buckets))
    }
}

fn normalize_target(target: &RuleTarget) -> rusqlite::Result<(&'static str, String)> {
    match target {
        RuleTarget::App { app_path } => Ok(("app", normalize_rule_path(app_path))),
        RuleTarget::Domain { domain } => {
            Ok(("domain", domain.trim().trim_end_matches('.').to_lowercase()))
        }
        RuleTarget::Ip { ip } => {
            let canonical = firewall_ipc::canonicalize_ip_or_cidr(ip).ok_or_else(|| {
                rusqlite::Error::InvalidParameterName(format!(
                    "Invalid IP address or CIDR target: {ip}"
                ))
            })?;
            Ok(("ip", canonical))
        }
    }
}

fn add_rule_with_lock_in_conn(
    conn: &Connection,
    target: &RuleTarget,
    action: RuleAction,
    direction: RuleDirection,
    note: Option<String>,
    locked_by_admin: bool,
) -> rusqlite::Result<FirewallRule> {
    add_rule_with_details_in_conn(
        conn,
        target,
        action,
        direction,
        note,
        locked_by_admin,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn add_rule_with_details_in_conn(
    conn: &Connection,
    target: &RuleTarget,
    action: RuleAction,
    direction: RuleDirection,
    note: Option<String>,
    locked_by_admin: bool,
    remote_port: Option<u16>,
    protocol: Option<u8>,
    expires_at: Option<i64>,
) -> rusqlite::Result<FirewallRule> {
    let now = now_unix();
    let locked_i: i64 = if locked_by_admin { 1 } else { 0 };
    let port_i: Option<i64> = remote_port.map(i64::from);
    let proto_i: Option<i64> = protocol.map(i64::from);
    let (kind, value) = normalize_target(target)?;

    let existing: Option<(i64, i64)> = conn
        .query_row(
            if cfg!(windows) || kind != "app" {
                "SELECT id, locked_by_admin FROM firewall_rules WHERE target_kind = ?1 AND target_value = ?2 COLLATE NOCASE"
            } else {
                "SELECT id, locked_by_admin FROM firewall_rules WHERE target_kind = ?1 AND target_value = ?2"
            },
            params![kind, value],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let rule_id = if let Some((id, existing_locked)) = existing {
        if existing_locked != 0 && !locked_by_admin {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_AUTH),
                Some("Rule is locked by Administrator".into()),
            ));
        }
        conn.execute(
            "
            UPDATE firewall_rules SET
                target_value = ?1,
                action = ?2,
                direction = ?3,
                enabled = 1,
                note = COALESCE(?4, note),
                locked_by_admin = CASE WHEN ?5 = 1 THEN 1 ELSE locked_by_admin END,
                remote_port = ?6,
                protocol = ?7,
                expires_at = ?8
            WHERE id = ?9
            ",
            params![
                value,
                action.as_str(),
                direction.as_str(),
                note,
                locked_i,
                port_i,
                proto_i,
                expires_at,
                id
            ],
        )?;
        id
    } else {
        conn.execute(
            "
            INSERT INTO firewall_rules (target_kind, target_value, action, direction, enabled, created_at, note, locked_by_admin, remote_port, protocol, expires_at)
            VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10)
            ",
            params![
                kind,
                value,
                action.as_str(),
                direction.as_str(),
                now,
                note,
                locked_i,
                port_i,
                proto_i,
                expires_at
            ],
        )?;
        conn.last_insert_rowid()
    };

    conn.query_row(
        "
        SELECT id, target_kind, target_value, action, direction, enabled, created_at, note, locked_by_admin, remote_port, protocol, expires_at
        FROM firewall_rules
        WHERE id = ?1
        ",
        params![rule_id],
        row_to_rule,
    )
}

fn set_known_app_decision_in_conn(
    conn: &Connection,
    norm_path: &str,
    app_name: &str,
    decision: &str,
) -> rusqlite::Result<()> {
    let now = now_unix();
    let existing: Option<String> = conn
        .query_row(
            if cfg!(windows) {
                "SELECT app_path FROM known_apps WHERE app_path = ?1 COLLATE NOCASE"
            } else {
                "SELECT app_path FROM known_apps WHERE app_path = ?1"
            },
            params![norm_path],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(stored) = existing {
        conn.execute(
            "UPDATE known_apps SET app_name = ?1, last_seen = ?2, decision = ?3 WHERE app_path = ?4",
            params![app_name, now, decision, stored],
        )?;
    } else {
        conn.execute(
            "
            INSERT INTO known_apps (app_path, app_name, first_seen, last_seen, decision)
            VALUES (?1, ?2, ?3, ?3, ?4)
            ",
            params![norm_path, app_name, now, decision],
        )?;
    }
    Ok(())
}

fn local_utc_offset_secs() -> i64 {
    UTC_OFFSET_PROVIDER.get().map_or(0, |f| f())
}

fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<FirewallRule> {
    let id: i64 = row.get(0)?;
    let kind: String = row.get(1)?;
    let value: String = row.get(2)?;
    let action_s: String = row.get(3)?;
    let dir_s: String = row.get(4)?;
    let enabled_i: i64 = row.get(5)?;
    let created_at: i64 = row.get(6)?;
    let note: Option<String> = row.get(7)?;
    let locked_i: i64 = row.get(8).unwrap_or(0);
    let remote_port: Option<u16> = row
        .get::<_, Option<i64>>(9)
        .unwrap_or(None)
        .and_then(|v| u16::try_from(v).ok());
    let protocol: Option<u8> = row
        .get::<_, Option<i64>>(10)
        .unwrap_or(None)
        .and_then(|v| u8::try_from(v).ok());
    let expires_at: Option<i64> = row.get::<_, Option<i64>>(11).unwrap_or(None);

    let target = match kind.as_str() {
        "app" => RuleTarget::App { app_path: value },
        "domain" => RuleTarget::Domain { domain: value },
        _ => RuleTarget::Ip { ip: value },
    };
    let action = RuleAction::from_db_str(&action_s).unwrap_or(RuleAction::Block);
    let direction = RuleDirection::from_db_str(&dir_s).unwrap_or(RuleDirection::Both);

    Ok(FirewallRule {
        id,
        target,
        action,
        direction,
        enabled: enabled_i != 0,
        created_at,
        note,
        locked_by_admin: locked_i != 0,
        hit_count: 0,
        remote_port,
        protocol,
        expires_at,
    })
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// True when `dir` is located inside a protected system installation root
/// (Windows: `Program Files`, `Program Files (x86)`, `Windows`; Linux/Unix: `/usr`, `/bin`,
/// `/sbin`, `/opt/tete`, `/lib`, `/etc`) where portable `./data` must not be written.
pub fn is_system_install_dir(dir: &Path) -> bool {
    let strip_prefix = |p: &Path| {
        let s = p
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let mut candidates = vec![strip_prefix(dir)];
    if let Ok(canon) = std::fs::canonicalize(dir) {
        candidates.push(strip_prefix(&canon));
    }
    let mut roots: Vec<String> = vec![
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
        r"c:\windows".into(),
    ];
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
    ] {
        if let Ok(val) = std::env::var(var) {
            let v = val.replace('/', "\\").trim_end_matches('\\').to_lowercase();
            if !v.is_empty() && !roots.contains(&v) {
                roots.push(v);
            }
        }
    }
    let unix_roots = ["/usr", "/bin", "/sbin", "/opt/tete", "/lib", "/etc"];
    candidates.iter().any(|norm| {
        if roots
            .iter()
            .any(|root| norm == root || norm.starts_with(&format!("{root}\\")))
        {
            return true;
        }
        let slash = norm.replace('\\', "/");
        unix_roots
            .iter()
            .any(|root| slash == *root || slash.starts_with(&format!("{root}/")))
    })
}

/// Verify that `dir` can be created and written to (creating, flushing, and removing a unique
/// probe file) AND that `dir.join(target_filename)` (plus any existing SQLite `-wal`/`-shm`
/// sidecars) is not read-only if it already exists.
pub fn probe_dir_and_file_writable(dir: &Path, target_filename: &str) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    for suffix in ["", "-wal", "-shm"] {
        let target = dir.join(format!("{target_filename}{suffix}"));
        if target.exists() {
            if !target.is_file() {
                return false;
            }
            let is_ro = std::fs::metadata(&target)
                .map(|m| m.permissions().readonly())
                .unwrap_or(true);
            if is_ro {
                return false;
            }
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&target)
                .is_err()
            {
                return false;
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".tete_write_probe_{}_{}",
        std::process::id(),
        nanos
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(mut file) => {
            use std::io::Write;
            let ok = file.write_all(b"ok").is_ok() && file.flush().is_ok();
            drop(file);
            let _ = std::fs::remove_file(&probe);
            ok
        }
        Err(_) => false,
    }
}

/// Deterministic Portable-first data directory resolver:
/// 1. If `exe_path` is NOT inside `Program Files`/`Windows`, tries `<exe_dir>\data\`.
/// 2. If `<exe_dir>\data\` cannot be created/written (read-only folder, share, ISO, locked NTFS,
///    or read-only target file), automatically switches to `%LOCALAPPDATA%\Tete\`,
///    seeding any bundled read-only `<exe_dir>\data\<target_filename>` on first fallback.
pub fn resolve_portable_data_dir_with_env(
    exe_path: &Path,
    local_appdata: Option<&Path>,
    target_filename: &str,
) -> (PathBuf, StorageMode) {
    let exe_dir = exe_path.parent().unwrap_or_else(|| Path::new("."));
    let in_sys_dir = is_system_install_dir(exe_dir) || is_system_install_dir(exe_path);
    if !in_sys_dir {
        let portable_dir = exe_dir.join("data");
        if probe_dir_and_file_writable(&portable_dir, target_filename) {
            return (portable_dir, StorageMode::PortableExeDir);
        }
    }

    let fallback_base = local_appdata
        .map(PathBuf::from)
        .or_else(|| {
            #[cfg(unix)]
            {
                if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                    return Some(PathBuf::from(xdg));
                }
                if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                    return Some(PathBuf::from(home).join(".local").join("share"));
                }
            }
            std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
        })
        .unwrap_or_else(std::env::temp_dir);
    let fallback_dir = fallback_base.join("Tete");
    let _ = std::fs::create_dir_all(&fallback_dir);

    // Seed bundled read-only file into writable %LOCALAPPDATA%\Tete (or XDG data dir) on first run.
    if !in_sys_dir {
        let bundled = exe_dir.join("data").join(target_filename);
        let dest = fallback_dir.join(target_filename);
        if bundled.is_file() && !dest.exists() && std::fs::copy(&bundled, &dest).is_ok() {
            if let Ok(meta) = std::fs::metadata(&dest) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    // reason: Windows-only app; clears FILE_ATTRIBUTE_READONLY on a copied seed DB
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(&dest, perms);
                }
            }
        }
    }

    (fallback_dir, StorageMode::LocalAppDataFallback)
}

/// Resolve the active Portable-first data directory for the current running executable.
pub fn resolve_portable_data_dir(target_filename: &str) -> (PathBuf, StorageMode) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("tete.exe"));
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_portable_data_dir_with_env(&exe, local.as_deref(), target_filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> (PathBuf, FirewallDb) {
        let dir = std::env::temp_dir().join("tete_tests");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("{name}_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        let db = FirewallDb::open(&path).expect("open db");
        (path, db)
    }

    #[test]
    fn sqlite_wal_rules_known_apps_and_history_queries() {
        let (path, mut db) = temp_db("wal_ledger");
        assert_eq!(db.journal_mode().unwrap().to_lowercase(), "wal");

        // 1. Rules CRUD (App, Domain, IP)
        let app_rule = db
            .upsert_app_rule(
                r"C:\Apps\browser.exe",
                "browser.exe",
                RuleAction::Block,
                RuleDirection::Both,
            )
            .unwrap();
        let dom_rule = db
            .add_rule(
                &RuleTarget::Domain {
                    domain: "ads.example.com".into(),
                },
                RuleAction::Block,
                RuleDirection::Outbound,
                None,
            )
            .unwrap();
        assert_eq!(db.list_rules().unwrap().len(), 2);
        db.toggle_rule(dom_rule.id, false).unwrap();
        let rules = db.list_rules().unwrap();
        assert!(!rules.iter().find(|r| r.id == dom_rule.id).unwrap().enabled);
        assert!(rules.iter().find(|r| r.id == app_rule.id).unwrap().enabled);

        // 2. Known apps Alert Mode deduplication
        assert_eq!(
            db.check_or_register_known_app(r"C:\Apps\new.exe", "new.exe")
                .unwrap(),
            KnownAppState::NewApp
        );
        assert_eq!(
            db.check_or_register_known_app(r"C:\Apps\new.exe", "new.exe")
                .unwrap(),
            KnownAppState::Pending
        );
        db.set_known_app_decision(r"C:\Apps\new.exe", "new.exe", "allow")
            .unwrap();
        assert_eq!(
            db.check_or_register_known_app(r"C:\Apps\new.exe", "new.exe")
                .unwrap(),
            KnownAppState::Allowed
        );

        // 3. Hourly usage batching & Today / 7d / 30d queries
        let now: i64 = 1_750_000_000;
        let today_bucket = (now / 3600) * 3600;
        let three_days_ago = now - 3 * 86_400;
        let twenty_days_ago = now - 20 * 86_400;

        let mut acc = UsageAccumulator::default();
        acc.record(
            today_bucket,
            r"C:\Apps\browser.exe",
            "browser.exe",
            5000,
            1000,
            4,
        );
        acc.record(
            three_days_ago,
            r"C:\Apps\sync.exe",
            "sync.exe",
            20_000,
            4000,
            2,
        );
        acc.record(
            twenty_days_ago,
            r"C:\Apps\old.exe",
            "old.exe",
            100_000,
            10_000,
            1,
        );
        db.flush_usage_batch(&acc.drain()).unwrap();

        let (today_apps, today_buckets) = db.query_history(HistoryWindow::Today, now).unwrap();
        assert_eq!(today_apps.len(), 1);
        assert_eq!(today_apps[0].app_name, "browser.exe");
        assert_eq!(today_apps[0].total_bytes, 6000);
        assert_eq!(today_apps[0].rule_action, Some(RuleAction::Block));
        assert_eq!(today_buckets.len(), 1);

        let (d7_apps, _) = db.query_history(HistoryWindow::Days7, now).unwrap();
        assert_eq!(d7_apps.len(), 2);
        assert_eq!(d7_apps[0].app_name, "sync.exe");

        let (d30_apps, _) = db.query_history(HistoryWindow::Days30, now).unwrap();
        assert_eq!(d30_apps.len(), 3);
        assert_eq!(d30_apps[0].app_name, "old.exe");

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn portable_data_dir_writes_next_to_exe_and_falls_back_on_readonly() {
        let base = std::env::temp_dir().join(format!("tete_portable_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mock_local = base.join("mock_localappdata");
        std::fs::create_dir_all(&mock_local).unwrap();

        // 1. Writable portable directory -> uses `<exe_dir>\data`
        let ok_dir = base.join("portable_ok");
        std::fs::create_dir_all(&ok_dir).unwrap();
        let ok_exe = ok_dir.join("tete.exe");
        let (resolved1, mode1) =
            resolve_portable_data_dir_with_env(&ok_exe, Some(&mock_local), "firewall.db");
        assert_eq!(mode1, StorageMode::PortableExeDir);
        assert_eq!(resolved1, ok_dir.join("data"));
        let db1 = FirewallDb::open(resolved1.join("firewall.db")).unwrap();
        assert_eq!(db1.journal_mode().unwrap().to_lowercase(), "wal");
        drop(db1);

        // 2. Unwritable `<exe_dir>\data` (blocked by regular file) -> falls back to `%LOCALAPPDATA%\Tete`
        let blocked_dir = base.join("portable_blocked");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        std::fs::write(blocked_dir.join("data"), b"not-a-dir").unwrap();
        let blocked_exe = blocked_dir.join("tete.exe");
        let (resolved2, mode2) =
            resolve_portable_data_dir_with_env(&blocked_exe, Some(&mock_local), "firewall.db");
        assert_eq!(mode2, StorageMode::LocalAppDataFallback);
        assert_eq!(resolved2, mock_local.join("Tete"));

        // 3. Read-only pre-seeded `data\firewall.db` -> falls back & seeds writable copy in `%LOCALAPPDATA%\Tete`
        let iso_dir = base.join("portable_iso");
        let iso_data = iso_dir.join("data");
        std::fs::create_dir_all(&iso_data).unwrap();
        let iso_db_path = iso_data.join("firewall.db");
        {
            let seed = FirewallDb::open(&iso_db_path).unwrap();
            seed.add_rule(
                &RuleTarget::Domain {
                    domain: "seeded.example".into(),
                },
                RuleAction::Block,
                RuleDirection::Both,
                None,
            )
            .unwrap();
        }
        let mut perms = std::fs::metadata(&iso_db_path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&iso_db_path, perms).unwrap();

        let mock_local_iso = base.join("mock_localappdata_iso");
        std::fs::create_dir_all(&mock_local_iso).unwrap();
        let iso_exe = iso_dir.join("tete.exe");
        let (resolved3, mode3) =
            resolve_portable_data_dir_with_env(&iso_exe, Some(&mock_local_iso), "firewall.db");
        assert_eq!(mode3, StorageMode::LocalAppDataFallback);
        assert_eq!(resolved3, mock_local_iso.join("Tete"));
        let fallback_db = FirewallDb::open(resolved3.join("firewall.db")).unwrap();
        assert_eq!(fallback_db.list_rules().unwrap().len(), 1);
        // Must be writable (read-only bit cleared on fallback copy)
        fallback_db
            .add_rule(
                &RuleTarget::Ip {
                    ip: "198.51.100.1".into(),
                },
                RuleAction::Block,
                RuleDirection::Both,
                None,
            )
            .unwrap();
        drop(fallback_db);

        // 4. Protected `Program Files` install dir -> falls back to `%LOCALAPPDATA%\Tete`
        let pf_exe = PathBuf::from(r"C:\Program Files\Tete\tete.exe");
        let (resolved4, mode4) =
            resolve_portable_data_dir_with_env(&pf_exe, Some(&mock_local), "ui_prefs.json");
        assert_eq!(mode4, StorageMode::LocalAppDataFallback);
        assert_eq!(resolved4, mock_local.join("Tete"));

        // Restore writable bit before cleanup
        if let Ok(meta) = std::fs::metadata(&iso_db_path) {
            let mut p = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            // reason: Windows-only test cleanup of FILE_ATTRIBUTE_READONLY
            p.set_readonly(false);
            let _ = std::fs::set_permissions(&iso_db_path, p);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn case_insensitive_dedup_max_conn_and_history_retention() {
        let (path, mut db) = temp_db("phase3_sqlite");

        // 1. Platform-aware path matching across rules & known_apps:
        // Windows folds case (`C:\Apps\Demo.exe` == `c:/apps/demo.exe`);
        // Unix preserves exact case so `/tmp/App` and `/tmp/app` are distinct.
        #[cfg(windows)]
        {
            db.upsert_app_rule(
                r"C:\Apps\Demo.exe",
                "Demo.exe",
                RuleAction::Allow,
                RuleDirection::Both,
            )
            .unwrap();
            db.upsert_app_rule(
                r"c:/apps/demo.exe",
                "Demo.exe",
                RuleAction::Block,
                RuleDirection::Both,
            )
            .unwrap();
            let rules = db.list_rules().unwrap();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].action, RuleAction::Block);
            assert_eq!(
                db.check_or_register_known_app(r"C:\APPS\DEMO.EXE", "Demo.exe")
                    .unwrap(),
                KnownAppState::Blocked
            );
        }
        #[cfg(not(windows))]
        {
            db.upsert_app_rule("/tmp/App", "App", RuleAction::Allow, RuleDirection::Both)
                .unwrap();
            db.upsert_app_rule("/tmp/app", "app", RuleAction::Block, RuleDirection::Both)
                .unwrap();
            let rules = db.list_rules().unwrap();
            assert_eq!(rules.len(), 2);
            assert_eq!(
                db.check_or_register_known_app("/tmp/App", "App").unwrap(),
                KnownAppState::Allowed
            );
            assert_eq!(
                db.check_or_register_known_app("/tmp/app", "app").unwrap(),
                KnownAppState::Blocked
            );
            db.upsert_app_rule(
                r"C:\Apps\Demo.exe",
                "Demo.exe",
                RuleAction::Block,
                RuleDirection::Both,
            )
            .unwrap();
        }

        // 2. MAX(conn_count) across multiple hours & 90-day retention pruning
        let now = now_unix();
        let h1 = (now / 3600) * 3600 - 3600;
        let h2 = (now / 3600) * 3600;
        let ancient = now - 100 * 86_400;
        let mut acc = UsageAccumulator::default();
        acc.record(h1, r"C:\Apps\Demo.exe", "Demo.exe", 100, 50, 7);
        acc.record(h2, r"c:\apps\demo.exe", "Demo.exe", 200, 60, 3);
        acc.record(ancient, r"C:\Apps\Ancient.exe", "Ancient.exe", 999, 999, 1);
        db.flush_usage_batch(&acc.drain()).unwrap();

        let (apps_7d, _) = db.query_history(HistoryWindow::Days7, now).unwrap();
        assert_eq!(apps_7d.len(), 1);
        assert_eq!(apps_7d[0].total_bytes, 410);
        assert_eq!(
            apps_7d[0].conn_count, 7,
            "expected MAX(conn_count), not SUM"
        );
        assert_eq!(apps_7d[0].rule_action, Some(RuleAction::Block));

        db.prune_old_history(now);
        let remaining_ancient: i64 = db
            .conn
            .query_row(
                "SELECT COUNT(*) FROM traffic_hourly WHERE bucket_hour_utc < ?1",
                params![now - 90 * 86_400],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining_ancient, 0);

        // 3. Settings auto_block_heuristics defaults to false and monitor_signed_apps defaults to true
        let mut settings = db.get_settings().unwrap();
        assert!(!settings.auto_block_heuristics);
        assert!(settings.auto_block_threats);
        assert!(settings.monitor_signed_apps);
        settings.auto_block_heuristics = true;
        settings.monitor_signed_apps = false;
        db.set_settings(settings).unwrap();
        let reloaded = db.get_settings().unwrap();
        assert!(reloaded.auto_block_heuristics);
        assert!(!reloaded.monitor_signed_apps);

        // 4. Persisted security_findings insert / load / prune / clear
        let f_recent = SecurityFinding {
            id: 0,
            timestamp_unix: now,
            kind: SecurityFindingKind::DnsDga,
            severity: TrustLevel::Suspicious,
            app_path: r"C:\Apps\Demo.exe".into(),
            app_name: "Demo.exe".into(),
            pid: 1234,
            target: "xkqz12345.biz".into(),
            detail: "High entropy".into(),
            auto_blocked: false,
        };
        let f_old = SecurityFinding {
            timestamp_unix: now - 40 * 86_400,
            ..f_recent.clone()
        };
        db.insert_finding(&f_old).unwrap();
        let inserted_id = db.insert_finding(&f_recent).unwrap();
        assert!(inserted_id > 0);
        db.prune_old_history(now);
        let loaded = db.load_recent_findings(50).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].kind, SecurityFindingKind::DnsDga);
        assert_eq!(loaded[0].target, "xkqz12345.biz");
        db.clear_findings().unwrap();
        assert!(db.load_recent_findings(50).unwrap().is_empty());

        // 5. Phase 3: composite rules, expiry pruning, network profile, and exclusions CRUD
        let timed = db
            .add_rule_with_details(
                &RuleTarget::Ip {
                    ip: "203.0.113.55".into(),
                },
                RuleAction::Block,
                RuleDirection::Outbound,
                Some("Temp port block".into()),
                false,
                Some(443),
                Some(6),
                Some(now - 5),
            )
            .unwrap();
        assert_eq!(timed.remote_port, Some(443));
        assert_eq!(timed.protocol, Some(6));
        assert_eq!(db.prune_expired_rules(now).unwrap(), 1);

        let mut st = db.get_settings().unwrap();
        assert_eq!(st.network_profile, NetworkProfile::HomePrivate);
        st.network_profile = NetworkProfile::PublicStrict;
        db.set_settings(st).unwrap();
        assert_eq!(
            db.get_settings().unwrap().network_profile,
            NetworkProfile::PublicStrict
        );

        let ex = db
            .add_exclusion(
                ExclusionKind::FolderPrefix,
                r"D:\Projects\target",
                Some("dev".into()),
            )
            .unwrap();
        assert_eq!(db.list_exclusions().unwrap().len(), 1);
        db.remove_exclusion(ex.id).unwrap();
        assert!(db.list_exclusions().unwrap().is_empty());

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
