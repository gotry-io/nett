//! Hub storage (design/hub.md section 8): SQLite with explicitly set cache and mmap limits; queries
//! are checked at compile time with `sqlx::query!`, and the offline data is in `.sqlx/` at the
//! repository root.

use std::path::Path;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

/// SQLite's page cache limit (KiB, a negative number means by size) and mmap limit: the Hub's
/// steady-state use is ≤ 30-50 MB (hard rule 14).
const CACHE_KIB: i64 = 2048;
const MMAP_BYTES: i64 = 0;
pub(crate) const MAX_CONNECTIONS: u32 = 4;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("database migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

#[derive(Debug, Clone)]
pub struct Db {
    pool: SqlitePool,
}

#[derive(Debug, Clone)]
pub struct HubRow {
    pub url: String,
    pub trust_anchors: Option<String>,
}

/// The site as stored: the state the Hub composes from (the last push with the Hub-side events
/// applied), and the push itself as it arrived (design/hub.md section 4).
#[derive(Debug, Clone)]
pub struct SiteRow {
    pub generation: i64,
    pub state: String,
    pub pushed: Option<String>,
    pub signature: Option<String>,
    pub revision: Option<i64>,
    pub restored: bool,
}

/// A signed push to store with the state it made.
#[derive(Debug, Clone)]
pub struct PushRow<'a> {
    pub pushed: &'a str,
    pub signature: &'a str,
    pub revision: i64,
}

/// A token: its hash, and the signer it belongs to.
#[derive(Debug, Clone)]
pub struct TokenRow {
    pub hash: Vec<u8>,
    pub signer_id: Option<String>,
}

/// Events that happen on the Hub side and that the site has not yet fetched.
#[derive(Debug, Clone)]
pub struct UpdateRow {
    pub node_id: String,
    pub enrolled: Option<String>,
    pub left_at: Option<i64>,
}

/// One event of a machine (design/hub.md section 8).
#[derive(Debug, Clone)]
pub struct EventRow {
    pub at: i64,
    pub kind: String,
    pub detail: String,
}

/// Events kept per machine, and for how long.
pub const EVENTS_PER_NODE: i64 = 100;
pub const EVENTS_KEPT_SECS: i64 = 30 * 24 * 3600;

#[derive(Debug, Clone)]
pub struct NodeRow {
    pub node_id: String,
    pub last_seen: i64,
    pub nett_version: Option<String>,
    pub platform: Option<String>,
    pub applied_generation: Option<i64>,
    pub ack_result: Option<String>,
    pub ack_reason: Option<String>,
    pub status: Option<String>,
    pub status_at: Option<i64>,
    pub learned: Option<String>,
    pub upgrade_result: Option<String>,
    pub upgrade_reason: Option<String>,
    pub backup_sha256: Option<Vec<u8>>,
    pub backup_at: Option<i64>,
}

impl Db {
    pub async fn open(path: &Path) -> Result<Self, DbError> {
        // Open by file name: spaces and `?` in the path are not treated as part of a URL
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .pragma("cache_size", (-CACHE_KIB).to_string())
            .pragma("mmap_size", MMAP_BYTES.to_string())
            // Temporary data is kept in memory: the container's root file system is read-only and
            // has no writable temporary directory
            .pragma("temp_store", "memory")
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Initializes or regenerates the link code: only when no site is linked yet (after `nett-hub
    /// reset`).
    pub async fn set_link(
        &self,
        url: &str,
        secret_hash: &[u8],
        expires_at: i64,
    ) -> Result<bool, DbError> {
        let linked = sqlx::query!("SELECT trust_anchors FROM hub WHERE id = 1")
            .fetch_optional(&self.pool)
            .await?
            .and_then(|r| r.trust_anchors)
            .is_some();
        if linked {
            return Ok(false);
        }
        sqlx::query!(
            "INSERT INTO hub (id, url, link_secret_hash, link_expires_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET url = ?1, link_secret_hash = ?2, link_expires_at = ?3,
                 link_signer = NULL",
            url,
            secret_hash,
            expires_at
        )
        .execute(&self.pool)
        .await?;
        Ok(true)
    }

    /// A link code for a signing computer of a linked site that has no token yet (design/hub.md
    /// section 3.1); it replaces any link code not yet used.
    pub async fn set_signer_link(
        &self,
        secret_hash: &[u8],
        expires_at: i64,
        signer_id: &str,
    ) -> Result<bool, DbError> {
        let done = sqlx::query!(
            "UPDATE hub SET link_secret_hash = ?1, link_expires_at = ?2, link_signer = ?3
             WHERE id = 1 AND trust_anchors IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM tokens WHERE signer_id = ?3)",
            secret_hash,
            expires_at,
            signer_id
        )
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn hub(&self) -> Result<Option<HubRow>, DbError> {
        Ok(
            sqlx::query_as!(HubRow, "SELECT url, trust_anchors FROM hub WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The signer the current link code is for, if there is one.
    pub async fn link_signer(&self) -> Result<Option<String>, DbError> {
        Ok(sqlx::query!("SELECT link_signer FROM hub WHERE id = 1")
            .fetch_optional(&self.pool)
            .await?
            .and_then(|r| r.link_signer))
    }

    /// Link: when the random secret in the link code matches, has not expired and has not been
    /// used, pins the trust anchor and saves the hash of the site's first token. The link code
    /// can be used only once: it is cleared in the same transaction.
    pub async fn link(
        &self,
        secret_hash: &[u8],
        now: i64,
        trust_anchors: &str,
        token_id: &str,
        token_hash: &[u8],
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query!(
            "UPDATE hub SET link_secret_hash = NULL, link_expires_at = NULL, trust_anchors = ?3
             WHERE id = 1 AND link_secret_hash = ?1 AND link_expires_at > ?2
                 AND trust_anchors IS NULL AND link_signer IS NULL",
            secret_hash,
            now,
            trust_anchors
        )
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        sqlx::query!(
            "INSERT INTO tokens (id, hash) VALUES (?1, ?2)",
            token_id,
            token_hash
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Links a signing computer with its link code: saves the hash of its token, the signer's only
    /// one. Returns the signer, or `None` when the code is wrong, expired or used.
    pub async fn link_signer_token(
        &self,
        secret_hash: &[u8],
        now: i64,
        token_id: &str,
        token_hash: &[u8],
    ) -> Result<Option<String>, DbError> {
        let mut tx = self.pool.begin().await?;
        let Some(signer) = sqlx::query!(
            "SELECT link_signer FROM hub
             WHERE id = 1 AND link_secret_hash = ?1 AND link_expires_at > ?2
                 AND trust_anchors IS NOT NULL",
            secret_hash,
            now
        )
        .fetch_optional(&mut *tx)
        .await?
        .and_then(|r| r.link_signer) else {
            return Ok(None);
        };
        sqlx::query!(
            "UPDATE hub SET link_secret_hash = NULL, link_expires_at = NULL, link_signer = NULL
             WHERE id = 1"
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO tokens (id, hash, signer_id) VALUES (?1, ?2, ?3)",
            token_id,
            token_hash,
            signer
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(signer))
    }

    pub async fn token(&self, id: &str) -> Result<Option<TokenRow>, DbError> {
        Ok(sqlx::query_as!(
            TokenRow,
            "SELECT hash, signer_id FROM tokens WHERE id = ?1",
            id
        )
        .fetch_optional(&self.pool)
        .await?)
    }

    /// The token issued at link time belongs to the signer that signs a push made with it; that
    /// signer keeps no other token.
    pub async fn bind_token(&self, id: &str, signer_id: &str) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query!(
            "UPDATE tokens SET signer_id = ?2 WHERE id = ?1 AND signer_id IS NULL",
            id,
            signer_id
        )
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 1 {
            sqlx::query!(
                "DELETE FROM tokens WHERE signer_id = ?2 AND id != ?1",
                id,
                signer_id
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn site(&self) -> Result<Option<SiteRow>, DbError> {
        Ok(sqlx::query!(
            "SELECT generation, state, pushed, signature, revision, restored FROM site WHERE id = 1"
        )
        .fetch_optional(&self.pool)
        .await?
        .map(|r| SiteRow {
            generation: r.generation,
            state: r.state,
            pushed: r.pushed,
            signature: r.signature,
            revision: r.revision,
            restored: r.restored != 0,
        }))
    }

    /// Stores the state a Hub-side event made; the push it started from stays.
    pub async fn put_site(&self, generation: i64, state: &str, now: i64) -> Result<(), DbError> {
        sqlx::query!(
            "INSERT INTO site (id, generation, state, pushed_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET generation = ?1, state = ?2, pushed_at = ?3",
            generation,
            state,
            now
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Stores a push and the state it made at once: the push as it arrived (none from a release
    /// before signatures), the trust anchors when they changed, and with them the end of the
    /// tokens and the link code of the signers they no longer name. The token `pushed_with` made
    /// the push, which only the holder of the recovery key can make when it removes a signer: it
    /// stays, belonging to no signer.
    pub async fn put_push(
        &self,
        generation: i64,
        state: &str,
        now: i64,
        push: Option<&PushRow<'_>>,
        anchors: Option<(&str, &[String])>,
        pushed_with: &str,
    ) -> Result<(), DbError> {
        let (pushed, signature, revision) = match push {
            Some(p) => (Some(p.pushed), Some(p.signature), Some(p.revision)),
            None => (None, None, None),
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO site (id, generation, state, pushed_at, pushed, signature, revision, restored)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 0)
             ON CONFLICT (id) DO UPDATE SET generation = ?1, state = ?2, pushed_at = ?3,
                 pushed = ?4, signature = ?5, revision = ?6, restored = 0",
            generation,
            state,
            now,
            pushed,
            signature,
            revision
        )
        .execute(&mut *tx)
        .await?;
        if let Some((anchors, signers)) = anchors {
            sqlx::query!("UPDATE hub SET trust_anchors = ?1 WHERE id = 1", anchors)
                .execute(&mut *tx)
                .await?;
            let held = sqlx::query!("SELECT id, signer_id FROM tokens WHERE signer_id IS NOT NULL")
                .fetch_all(&mut *tx)
                .await?;
            for t in held {
                if t.signer_id.is_none_or(|s| signers.contains(&s)) {
                    continue;
                }
                if t.id == pushed_with {
                    sqlx::query!("UPDATE tokens SET signer_id = NULL WHERE id = ?1", t.id)
                        .execute(&mut *tx)
                        .await?;
                } else {
                    sqlx::query!("DELETE FROM tokens WHERE id = ?1", t.id)
                        .execute(&mut *tx)
                        .await?;
                }
            }
            let link = sqlx::query!("SELECT link_signer FROM hub WHERE id = 1")
                .fetch_optional(&mut *tx)
                .await?
                .and_then(|r| r.link_signer);
            if link.is_some_and(|s| !signers.contains(&s)) {
                sqlx::query!(
                    "UPDATE hub SET link_secret_hash = NULL, link_expires_at = NULL,
                         link_signer = NULL WHERE id = 1"
                )
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// After `nett-hub restore`: the next push may come from a computer's copy of a higher
    /// revision than the backup holds (design/hub.md section 8.2).
    pub async fn set_restored(&self) -> Result<(), DbError> {
        sqlx::query!("UPDATE site SET restored = 1 WHERE id = 1")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn seen(&self, node_id: &str, now: i64, version: &str) -> Result<(), DbError> {
        sqlx::query!(
            "INSERT INTO nodes (node_id, last_seen, nett_version) VALUES (?1, ?2, ?3)
             ON CONFLICT (node_id) DO UPDATE SET last_seen = ?2, nett_version = ?3",
            node_id,
            now,
            version
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_platform(&self, node_id: &str, platform: &str) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET platform = ?2 WHERE node_id = ?1",
            node_id,
            platform
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_ack(
        &self,
        node_id: &str,
        generation: i64,
        result: &str,
        reason: &str,
    ) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET applied_generation = ?2, ack_result = ?3, ack_reason = ?4 WHERE node_id = ?1",
            node_id,
            generation,
            result,
            reason
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_status(&self, node_id: &str, status: &str, now: i64) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET status = ?2, status_at = ?3 WHERE node_id = ?1",
            node_id,
            status,
            now
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn nodes(&self) -> Result<Vec<NodeRow>, DbError> {
        Ok(sqlx::query_as!(
            NodeRow,
            "SELECT node_id, last_seen, nett_version, platform, applied_generation, ack_result,
                    ack_reason, status, status_at, learned, upgrade_result, upgrade_reason,
                    backup_sha256, backup_at
             FROM nodes ORDER BY node_id"
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Records an event of a machine and drops what the retention policy no longer keeps.
    pub async fn add_event(
        &self,
        node_id: &str,
        at: i64,
        kind: &str,
        detail: &str,
    ) -> Result<(), DbError> {
        let oldest = at - EVENTS_KEPT_SECS;
        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO events (node_id, at, kind, detail) VALUES (?1, ?2, ?3, ?4)",
            node_id,
            at,
            kind,
            detail
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "DELETE FROM events WHERE node_id = ?1 AND id NOT IN
                 (SELECT id FROM events WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2)",
            node_id,
            EVENTS_PER_NODE
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!("DELETE FROM events WHERE at < ?1", oldest)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// A machine's most recent events, newest first.
    pub async fn events(&self, node_id: &str, limit: i64) -> Result<Vec<EventRow>, DbError> {
        Ok(sqlx::query_as!(
            EventRow,
            "SELECT at, kind, detail FROM events WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2",
            node_id,
            limit
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// The machine's answer to the release manifest (design/release.md section 7).
    /// The machine holds the Hub backup with this hash (design/hub.md section 8.2).
    pub async fn set_backup_held(
        &self,
        node_id: &str,
        sha256: &[u8],
        at: i64,
    ) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET backup_sha256 = ?2, backup_at = ?3 WHERE node_id = ?1",
            node_id,
            sha256,
            at
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Closes every connection; the last one folds the write-ahead log into the database.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// A consistent copy of the whole database in `path` (SQLite `VACUUM INTO`): the file must not
    /// exist.
    pub async fn snapshot(&self, path: &Path) -> Result<(), DbError> {
        let path = path.to_string_lossy().into_owned();
        sqlx::query!("VACUUM INTO ?1", path)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_upgrade(
        &self,
        node_id: &str,
        result: &str,
        reason: &str,
    ) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET upgrade_result = ?2, upgrade_reason = ?3 WHERE node_id = ?1",
            node_id,
            result,
            reason
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_learned(&self, node_id: &str, learned: &str) -> Result<(), DbError> {
        sqlx::query!(
            "UPDATE nodes SET learned = ?2 WHERE node_id = ?1",
            node_id,
            learned
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The admission material submitted when a machine enrolls.
    pub async fn put_enrolled(&self, node_id: &str, material: &str) -> Result<(), DbError> {
        sqlx::query!(
            "INSERT INTO node_updates (node_id, enrolled) VALUES (?1, ?2)
             ON CONFLICT (node_id) DO UPDATE SET enrolled = ?2",
            node_id,
            material
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A machine leaves on its own.
    pub async fn put_left(&self, node_id: &str, now: i64) -> Result<(), DbError> {
        sqlx::query!(
            "INSERT INTO node_updates (node_id, left_at) VALUES (?1, ?2)
             ON CONFLICT (node_id) DO UPDATE SET left_at = ?2",
            node_id,
            now
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn updates(&self) -> Result<Vec<UpdateRow>, DbError> {
        Ok(sqlx::query_as!(
            UpdateRow,
            "SELECT node_id, enrolled, left_at FROM node_updates ORDER BY node_id"
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Events the site already contains: the admission material of enrollment (`enrolled`), and
    /// leave (`left`). The row is deleted when both are gone.
    pub async fn acknowledge(
        &self,
        node_id: &str,
        enrolled: bool,
        left: bool,
    ) -> Result<(), DbError> {
        if enrolled {
            sqlx::query!(
                "UPDATE node_updates SET enrolled = NULL WHERE node_id = ?1",
                node_id
            )
            .execute(&self.pool)
            .await?;
        }
        if left {
            sqlx::query!(
                "UPDATE node_updates SET left_at = NULL WHERE node_id = ?1",
                node_id
            )
            .execute(&self.pool)
            .await?;
        }
        sqlx::query!(
            "DELETE FROM node_updates WHERE node_id = ?1 AND enrolled IS NULL AND left_at IS NULL",
            node_id
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Machines not in the site are no longer kept (retention policy: one row per machine).
    pub async fn prune(&self, keep: &[String]) -> Result<(), DbError> {
        for row in self.nodes().await? {
            if !keep.contains(&row.node_id) {
                sqlx::query!("DELETE FROM nodes WHERE node_id = ?1", row.node_id)
                    .execute(&self.pool)
                    .await?;
                sqlx::query!("DELETE FROM events WHERE node_id = ?1", row.node_id)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// `nett-hub reset`: invalidates the link with the site and deletes the site and the data of
    /// each machine.
    pub async fn reset(&self) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query!("DELETE FROM site").execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM nodes").execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM node_updates")
            .execute(&mut *tx)
            .await?;
        sqlx::query!("DELETE FROM events").execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM tokens").execute(&mut *tx).await?;
        sqlx::query!(
            "UPDATE hub SET link_secret_hash = NULL, link_expires_at = NULL, trust_anchors = NULL,
                 link_signer = NULL"
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
