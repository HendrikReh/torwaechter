use crate::policy::Exchange;
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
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
        let db = Connection::open(path)?;
        db.pragma_update(None, "key", key)?;
        let version: String = db
            .query_row("PRAGMA cipher_version", [], |row| row.get(0))
            .context("SQLCipher is required")?;
        ensure!(!version.is_empty(), "SQLCipher unavailable");
        db.busy_timeout(std::time::Duration::from_secs(3))?;
        db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, session TEXT NOT NULL, stamp INTEGER NOT NULL, data TEXT NOT NULL, size INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS by_session ON events(session,id);
            CREATE INDEX IF NOT EXISTS by_time ON events(stamp);").context("cannot open encrypted recordings (check key)")?;
        Ok(Self(db))
    }
    pub fn add(&self, r: &Exchange) -> Result<()> {
        let data = serde_json::to_string(r)?;
        self.0.execute(
            "INSERT INTO events(session,stamp,data,size) VALUES(?,?,?,?)",
            params![r.session, r.time, data, data.len() as i64],
        )?;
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
        tx.commit()?;
        Ok(n)
    }
    pub fn delete(&self, id: &str) -> Result<usize> {
        Ok(self.0.execute("DELETE FROM events WHERE session=?", [id])?)
    }
    pub fn visit(
        &self,
        session: Option<&str>,
        limit: u32,
        mut f: impl FnMut(Exchange) -> Result<()>,
    ) -> Result<()> {
        let mut stmt = self.0.prepare(
            "SELECT data FROM events WHERE (?1 IS NULL OR session=?1) ORDER BY id DESC LIMIT ?2",
        )?;
        for entry in stmt.query_map(params![session, i64::from(limit)], |row| {
            row.get::<_, String>(0)
        })? {
            f(serde_json::from_str(&entry?)?)?
        }
        Ok(())
    }
}
