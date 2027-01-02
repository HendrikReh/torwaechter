use crate::policy::Exchange;
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub records: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_time: Option<i64>,
}
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
pub fn random_id() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("random source unavailable"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}
fn passphrase(path: &Path) -> Result<Zeroizing<String>> {
    if let Ok(s) = std::env::var("TORWAECHTER_PASSPHRASE") {
        ensure!(s.len() >= 16, "passphrase must contain at least 16 bytes");
        return Ok(Zeroizing::new(s));
    }
    #[cfg(target_os = "macos")]
    {
        use security_framework::passwords::{get_generic_password, set_generic_password};
        let service = "org.torwaechter.recorder";
        let account = std::path::absolute(path)?.to_string_lossy().to_string();
        match get_generic_password(service, &account) {
            Ok(k) => Ok(Zeroizing::new(
                String::from_utf8(k).map_err(|_| anyhow::anyhow!("invalid Keychain entry"))?,
            )),
            Err(e) if e.code() == -25300 && !path.exists() => {
                let key = Zeroizing::new(random_id()?);
                set_generic_password(service, &account, key.as_bytes())?;
                Ok(key)
            }
            Err(e) => Err(e).context("unlock the database Keychain entry"),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        bail!("TORWAECHTER_PASSPHRASE required")
    }
}

/// Recorded traffic is sensitive local data. A database that already exists (or was
/// copied in) keeps its previous mode, so restrict it and its sidecars to the owner.
/// Opens with `O_NOFOLLOW` and calls `fchmod` on the opened file descriptor to avoid
/// symlink TOCTOU races, preserving read-only owner permissions (e.g. 0444 -> 0400).
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut candidates = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        candidates.push(sidecar.into());
    }
    for candidate in candidates {
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(file) => file,
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ELOOP) =>
            {
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata()?;
        let mode = meta.permissions().mode();
        if meta.file_type().is_file() && mode & 0o7177 != 0 {
            let restricted = mode & 0o600;
            if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(restricted)) {
                if err.kind() == std::io::ErrorKind::ReadOnlyFilesystem {
                    eprintln!(
                        "warning: could not tighten permissions on {}: {err}",
                        candidate.display()
                    );
                } else {
                    return Err(err.into());
                }
            }
        }
    }
    Ok(())
}

pub struct Store(Connection);
impl Store {
    pub fn open(path: &Path, create: bool) -> Result<Self> {
        if !create && !path.is_file() {
            bail!("recording database does not exist")
        }
        let key = passphrase(path)?;
        Self::keyed(path, &key, !path.exists())
    }
    pub fn batch(&mut self, operation: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        let tx = self.0.unchecked_transaction()?;
        operation(self)?;
        tx.commit()?;
        Ok(())
    }
    pub fn keyed(path: &Path, key: &str, new: bool) -> Result<Self> {
        if new {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
        }
        restrict_permissions(path)?;
        let db = Connection::open(path)?;
        db.pragma_update(None, "key", key)?;
        let version: String = db
            .query_row("PRAGMA cipher_version", [], |row| row.get(0))
            .context("SQLCipher is required")?;
        ensure!(!version.is_empty(), "SQLCipher unavailable");
        db.busy_timeout(std::time::Duration::from_secs(3))?;
        db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS body_key(id INTEGER PRIMARY KEY, material BLOB NOT NULL);

            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, session TEXT NOT NULL, stamp INTEGER NOT NULL, data TEXT NOT NULL, size INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS by_session ON events(session,id);
            CREATE INDEX IF NOT EXISTS by_time ON events(stamp);
            CREATE TABLE IF NOT EXISTS session_meta(session TEXT PRIMARY KEY, label TEXT NOT NULL, updated_at INTEGER NOT NULL);").context("cannot open encrypted recordings (check key)")?;
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='event_search')",
            [],
            |r| r.get(0),
        )?;
        if !exists {
            db.execute_batch("BEGIN IMMEDIATE; INSERT OR IGNORE INTO body_key VALUES(1,randomblob(32));
             CREATE TABLE IF NOT EXISTS bodies(event INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE, data BLOB NOT NULL);
             CREATE VIRTUAL TABLE IF NOT EXISTS event_search USING fts5(data,content='events',content_rowid='id');
             CREATE TRIGGER IF NOT EXISTS index_event AFTER INSERT ON events BEGIN
               INSERT INTO event_search(rowid,data) VALUES(new.id,new.data);
             END;
             CREATE TRIGGER IF NOT EXISTS remove_event AFTER DELETE ON events BEGIN
               INSERT INTO event_search(event_search,rowid,data) VALUES('delete',old.id,old.data);
             END;
             INSERT INTO event_search(event_search) VALUES('rebuild'); COMMIT;")?;
        }
        restrict_permissions(path)?;
        Ok(Self(db))
    }
    pub fn add(&self, r: &Exchange) -> Result<()> {
        let mut data = serde_json::to_string(r)?;
        let size = data.len();
        let mut payload = None;
        if size > 16384 && (r.request.body.is_some() || r.response.body.is_some()) {
            let mut summary = r.clone();
            payload = Some(serde_json::to_vec(&(
                summary.request.body.take(),
                summary.response.body.take(),
            ))?);
            data = serde_json::to_string(&summary)?;
        }
        let tx = if payload.is_some() && self.0.is_autocommit() {
            Some(self.0.unchecked_transaction()?)
        } else {
            None
        };
        self.0.execute(
            "INSERT INTO events(session,stamp,data,size) VALUES(?,?,?,?)",
            params![r.session, r.time, data, size as i64],
        )?;
        if let Some(bytes) = payload {
            let id = self.0.last_insert_rowid();
            let cipher = crate::payload::seal(&self.0, id, bytes)?;
            self.0.execute(
                "INSERT INTO bodies(event,data) VALUES(?,?)",
                params![id, cipher],
            )?;
        }
        if let Some(tx) = tx {
            tx.commit()?
        }
        Ok(())
    }
    pub fn trim(&mut self, days: u32, quota: i64) -> Result<usize> {
        let tx = self.0.transaction()?;
        let mut n = tx.execute(
            "DELETE FROM events WHERE stamp < ?",
            [now() - i64::from(days) * 86_400_000],
        )?;
        let mut total: i64 =
            tx.query_row("SELECT COALESCE(sum(size),0) FROM events", [], |r| r.get(0))?;
        if total > quota {
            let mut last = 0;
            {
                let mut rows = tx.prepare("SELECT id,size FROM events ORDER BY id")?;
                for row in rows.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
                    let (id, size) = row?;
                    total -= size;
                    last = id;
                    n += 1;
                    if total <= quota {
                        break;
                    }
                }
            }
            tx.execute("DELETE FROM events WHERE id<=?", [last])?;
        }
        tx.execute(
            "DELETE FROM session_meta WHERE session NOT IN (SELECT DISTINCT session FROM events)",
            [],
        )?;
        tx.commit()?;
        Ok(n)
    }
    pub fn delete(&self, id: &str) -> Result<usize> {
        let tx = self.0.unchecked_transaction()?;
        let removed = tx.execute("DELETE FROM events WHERE session=?", [id])?;
        tx.execute("DELETE FROM session_meta WHERE session=?", [id])?;
        tx.commit()?;
        Ok(removed)
    }
    pub fn set_session_label(&self, session: &str, label: &str) -> Result<Option<String>> {
        let clean_session = session.trim();
        ensure!(!clean_session.is_empty(), "session id cannot be empty");
        let clean_label: String = label
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(120)
            .collect();
        if clean_label.is_empty() {
            self.0
                .execute("DELETE FROM session_meta WHERE session=?", [clean_session])?;
            return Ok(None);
        }
        self.0.execute(
            "INSERT INTO session_meta(session,label,updated_at) VALUES(?,?,?)
             ON CONFLICT(session) DO UPDATE SET label=excluded.label, updated_at=excluded.updated_at",
            params![clean_session, clean_label, now()],
        )?;
        Ok(Some(clean_label))
    }
    pub fn sessions(&self) -> Result<Vec<SessionInfo>> {
        let mut stmt = self.0.prepare(
            "SELECT s.session, m.label, COALESCE(e.cnt, 0), e.first_time, e.last_time
             FROM (
                 SELECT DISTINCT session FROM events
                 UNION
                 SELECT session FROM session_meta
             ) s
             LEFT JOIN session_meta m ON m.session = s.session
             LEFT JOIN (
                 SELECT session, COUNT(*) AS cnt, MIN(stamp) AS first_time, MAX(stamp) AS last_time
                 FROM events
                 GROUP BY session
             ) e ON e.session = s.session
             ORDER BY COALESCE(e.last_time, m.updated_at, 0) DESC, s.session ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SessionInfo {
                session: row.get(0)?,
                label: row.get(1)?,
                records: row.get::<_, i64>(2)?.max(0) as usize,
                first_time: row.get(3)?,
                last_time: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }
    pub fn visit(
        &self,
        session: Option<&str>,
        limit: u32,
        mut f: impl FnMut(Exchange) -> Result<()>,
    ) -> Result<()> {
        self.search(session, limit, &crate::filter::Filter::parse("")?, &mut f)
    }
    pub fn search(
        &self,
        session: Option<&str>,
        limit: u32,
        filter: &crate::filter::Filter,
        mut f: impl FnMut(Exchange) -> Result<()>,
    ) -> Result<()> {
        if limit == 0 {
            return Ok(());
        }
        let mut sql = String::from(
            "SELECT e.id,e.data,b.data FROM events e LEFT JOIN bodies b ON e.id=b.event WHERE 1",
        );
        let mut params = Vec::new();
        if let Some(s) = session {
            sql.push_str(" AND e.session=?");
            params.push(s.to_owned())
        }
        if let Some(term) = filter.phrase() {
            sql.push_str(
                " AND e.id IN (SELECT rowid FROM event_search WHERE event_search MATCH ?)",
            );
            params.push(term)
        }
        sql.push_str(" ORDER BY e.id DESC");
        let mut stmt = self.0.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(params))?;
        let mut seen = 0;
        while let Some(row) = rows.next()? {
            let mut r: Exchange = serde_json::from_str(&row.get::<_, String>(1)?)?;
            if let Some(mut blob) = row.get::<_, Option<Vec<u8>>>(2)? {
                let len = crate::payload::open(&self.0, row.get(0)?, &mut blob)?;
                (r.request.body, r.response.body) = serde_json::from_slice(&blob[..len])?;
            }
            if filter.matches(&r) {
                f(r)?;
                seen += 1;
                if seen == limit {
                    break;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Filter;
    #[test]
    fn encrypted_payload_and_retention() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.db");
        let mut db = Store::keyed(&path, "ephemeral testing passphrase", true)?;
        let mut r = Exchange {
            time: now(),
            session: "lab".into(),
            path: "/uniqueexample".into(),
            ..Default::default()
        };
        r.response.body = Some(serde_json::json!({"event":"abcdef".repeat(5000)}));
        db.add(&r)?;
        let mut count = 0;
        db.search(
            None,
            1,
            &Filter::parse("text matches uniqueexample")?,
            |item| {
                assert_eq!(r.response.body, item.response.body);
                count += 1;
                Ok(())
            },
        )?;
        assert_eq!(count, 1);
        let mut raw: Vec<u8> =
            db.0.query_row("SELECT data FROM bodies", [], |row| row.get(0))?;
        assert!(!raw.windows(6).any(|s| s == b"abcdef"));
        raw[1] ^= 1;
        assert!(crate::payload::open(&db.0, 1, &mut raw).is_err());
        assert_eq!(db.trim(30, 10)?, 1);
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM bodies", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        r.time = 0;
        db.add(&r)?;
        assert_eq!(db.trim(30, 100_000)?, 1);
        Ok(())
    }

    #[test]
    fn existing_database_permissions_are_restricted() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("loose.db");
        drop(Store::keyed(&path, "ephemeral testing passphrase", true)?);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let wal = dir.path().join("loose.db-wal");
        std::fs::write(&wal, b"")?;
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644))?;

        // Reopening through Store::keyed tightens existing DB and sidecar permissions.
        drop(Store::keyed(&path, "ephemeral testing passphrase", false)?);
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::metadata(&wal)?.permissions().mode() & 0o777, 0o600);

        // Read-only files preserve owner read-only mode (0444 -> 0400) and symlinks are skipped.
        let ro_path = dir.path().join("readonly.db");
        std::fs::write(&ro_path, b"")?;
        std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o444))?;
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"keep")?;
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644))?;
        let journal = dir.path().join("readonly.db-journal");
        symlink(&outside, &journal)?;

        restrict_permissions(&ro_path)?;
        assert_eq!(
            std::fs::metadata(&ro_path)?.permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            std::fs::metadata(&outside)?.permissions().mode() & 0o777,
            0o644
        );
        Ok(())
    }

    #[test]
    fn session_meta_rename_list_clear_and_delete_cleanup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sessions.db");
        let mut db = Store::keyed(&path, "ephemeral testing passphrase", true)?;
        let r1 = Exchange {
            time: now() - 5000,
            session: "sess-alpha".into(),
            host: "api.anthropic.com".into(),
            method: "POST".into(),
            ..Default::default()
        };
        let r2 = Exchange {
            time: now(),
            session: "sess-beta".into(),
            host: "claude.ai".into(),
            method: "GET".into(),
            ..Default::default()
        };
        db.add(&r1)?;
        db.add(&r2)?;

        // Rename normalizes whitespace/control chars and persists in SQLCipher
        let saved = db.set_session_label("sess-alpha", "  Claude Code\n\t Cold Start  ")?;
        assert_eq!(saved.as_deref(), Some("Claude Code Cold Start"));

        let list = db.sessions()?;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].session, "sess-beta");
        assert_eq!(list[0].label, None);
        assert_eq!(list[0].records, 1);
        assert_eq!(list[1].session, "sess-alpha");
        assert_eq!(list[1].label.as_deref(), Some("Claude Code Cold Start"));
        assert_eq!(list[1].records, 1);

        // Clearing label removes row from session_meta
        assert_eq!(db.set_session_label("sess-alpha", "   ")?, None);
        let cleared = db.sessions()?;
        assert_eq!(
            cleared
                .iter()
                .find(|s| s.session == "sess-alpha")
                .and_then(|s| s.label.clone()),
            None
        );

        // Re-set label then delete session: both events and session_meta row vanish
        db.set_session_label("sess-alpha", "Before MCP")?;
        assert_eq!(db.delete("sess-alpha")?, 1);
        let after_delete = db.sessions()?;
        assert_eq!(after_delete.len(), 1);
        assert_eq!(after_delete[0].session, "sess-beta");

        // Label on a session whose events get trimmed is also pruned
        db.set_session_label("sess-beta", "Trim Target")?;
        let old = Exchange {
            time: 0,
            session: "sess-old".into(),
            ..Default::default()
        };
        db.add(&old)?;
        db.set_session_label("sess-old", "Expired Run")?;
        assert!(db.trim(30, 100_000)? >= 1);
        let after_trim = db.sessions()?;
        assert!(after_trim.iter().all(|s| s.session != "sess-old"));
        Ok(())
    }

    #[test]
    #[ignore = "explicit local release benchmark with temporary storage"]
    fn million_records() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut db = Store::keyed(
            &dir.path().join("bench.db"),
            "ephemeral testing passphrase",
            true,
        )?;
        let mut r = Exchange {
            session: "benchmark".into(),
            time: now(),
            host: "origin.invalid".into(),
            method: "GET".into(),
            ..Default::default()
        };
        for _ in 0..100 {
            db.batch(|dest| {
                let mut stmt = dest.0.prepare_cached(
                    "INSERT INTO events(session,stamp,data,size) VALUES(?,?,?,?)",
                )?;
                for i in 0..10000 {
                    r.path = if i == 0 { "/rarebenchmark" } else { "/common" }.into();
                    let data = serde_json::to_string(&r)?;
                    stmt.execute(params![r.session, r.time, data, data.len() as i64])?;
                }
                Ok(())
            })?;
        }
        let query = Filter::parse("text matches rarebenchmark")?;
        let mut times = vec![];
        for _ in 0..11 {
            let start = std::time::Instant::now();
            let mut n = 0;
            db.search(None, 100, &query, |_| {
                n += 1;
                Ok(())
            })?;
            assert_eq!(n, 100);
            times.push(start.elapsed().as_micros());
        }
        times.sort();
        println!(
            "1M rows, 100 matching rows, median {} us, slowest {} us",
            times[5], times[10]
        );
        Ok(())
    }
}
