//! 公開範囲の必要親を予算付きで探索し、確認位置を保存する。

use super::*;
use std::time::Instant;

pub(super) const LARGE_PUBLIC_RECORD_SCHEMA: &str = "
CREATE TABLE replication_public_record_steps (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL,
 genesis BLOB NOT NULL,
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 stale INTEGER NOT NULL DEFAULT 0 CHECK(stale IN (0,1)),
 position INTEGER NOT NULL DEFAULT 0 CHECK(position>=0),
 queued INTEGER NOT NULL DEFAULT 0 CHECK(queued>=0),
 outcome TEXT NOT NULL DEFAULT 'pending' CHECK(outcome IN ('pending','unknown','complete')),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(knowledge,genesis,scope,profile,source_generation,mode)
 REFERENCES replication_public_scopes(knowledge,genesis,scope,profile,source_generation,mode)
 ON DELETE CASCADE,
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
 ON DELETE CASCADE
) STRICT;
CREATE INDEX replication_public_record_namespace ON replication_public_record_steps(namespace);
CREATE TABLE replication_public_record_queue (
 step_id INTEGER NOT NULL REFERENCES replication_public_record_steps(id) ON DELETE CASCADE,
 record BLOB NOT NULL CHECK(length(record)=32),
 checked INTEGER NOT NULL DEFAULT 0 CHECK(checked IN (0,1)),
 PRIMARY KEY(step_id,record)
) STRICT, WITHOUT ROWID;
CREATE INDEX replication_public_record_pending
 ON replication_public_record_queue(step_id,record) WHERE checked=0;
CREATE TRIGGER replication_public_record_visibility
 AFTER INSERT ON disclosure_history
 BEGIN
     UPDATE replication_public_record_steps SET stale=1
     WHERE namespace=NEW.namespace AND stale=0;
 END;
CREATE TRIGGER replication_public_record_replace
 AFTER UPDATE OF record_ids ON replication_listings
 WHEN OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     DELETE FROM replication_public_record_steps WHERE source_generation=OLD.source_generation
       AND profile=OLD.profile AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;";

const MAX_QUEUED: usize = 1_000_000;
const MAX_PARENTS: usize = 256;

pub(super) fn is_complete(conn: &Connection, key: &ScopeKey, count: usize) -> Result<bool> {
    if source_registry::schema_version(conn)? < PUBLIC_RECORD_SCHEMA_VERSION {
        return Ok(false);
    }
    let Some(namespace) = large_payload::namespace(conn, key)? else {
        return Ok(false);
    };
    Ok(load_progress(conn, key, namespace)?
        .is_some_and(|progress| progress.outcome == "complete" && progress.position == count))
}

struct Progress {
    id: i64,
    position: usize,
    queued: usize,
    outcome: String,
}

fn load_progress(
    conn: &Connection,
    key: &ScopeKey,
    namespace: [u8; 32],
) -> Result<Option<Progress>> {
    Ok(conn
        .query_row(
            "SELECT id,position,queued,outcome FROM replication_public_record_steps
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6 AND namespace=?7 AND stale=0",
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.scope,
                key.mode,
                namespace
            ],
            |row| {
                Ok(Progress {
                    id: row.get(0)?,
                    position: row.get(1)?,
                    queued: row.get(2)?,
                    outcome: row.get(3)?,
                })
            },
        )
        .optional()?)
}

/// 公開用の照合進捗。unknownは欠落と非開示を区別しない。
pub struct PublicRecordProgress {
    pub listed_count: usize,
    pub listed_processed: usize,
    pub outcome: String,
}

pub(super) fn step(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    ids: &[[u8; 32]],
    limit: usize,
    mut new_rows: usize,
    deadline: Instant,
) -> Result<PublicRecordProgress> {
    let namespace = large_payload::namespace(tx, key)?.ok_or(StorageError::BudgetExceeded)?;
    let genesis = key.selection.genesis.bytes;
    let mut progress = if let Some(saved) = load_progress(tx, key, namespace)? {
        saved
    } else {
        tx.execute(
            "DELETE FROM replication_public_record_steps WHERE source_generation=?1 AND profile=?2
             AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            key.params(),
        )?;
        tx.execute(
            "INSERT INTO replication_public_record_steps
             (source_generation,profile,knowledge,genesis,scope,mode,namespace)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                genesis,
                key.scope,
                key.mode,
                namespace
            ],
        )?;
        let id = tx.last_insert_rowid();
        let mut queued = 0;
        if !ids.is_empty() && ids.binary_search(&genesis).is_err() {
            queued = tx.execute(
                "INSERT INTO replication_public_record_queue(step_id,record) VALUES(?1,?2)",
                params![id, genesis],
            )?;
            new_rows -= queued;
        }
        Progress {
            id,
            position: 0,
            queued,
            outcome: "pending".to_owned(),
        }
    };
    if progress.position > ids.len() || progress.queued > MAX_QUEUED {
        return Err(StorageError::Corrupt);
    }
    if progress.outcome == "pending" {
        let mut query = coverage_query(tx)?;
        let mut enqueue = tx.prepare_cached(
            "INSERT INTO replication_public_record_queue(step_id,record) VALUES(?1,?2)
             ON CONFLICT(step_id,record) DO NOTHING",
        )?;
        let mut pending = tx.prepare_cached(
            "SELECT record FROM replication_public_record_queue
             WHERE step_id=?1 AND checked=0 ORDER BY record LIMIT 1",
        )?;
        let mut mark_checked = tx.prepare_cached(
            "UPDATE replication_public_record_queue SET checked=1 WHERE step_id=?1 AND record=?2",
        )?;
        for _ in 0..limit {
            if Instant::now() >= deadline || new_rows < MAX_PARENTS {
                break;
            }
            let record: [u8; 32] = if let Some(&id) = ids.get(progress.position) {
                id
            } else if let Some(id) = pending
                .query_row([progress.id], |row| row.get(0))
                .optional()?
            {
                id
            } else {
                break;
            };
            let input = [record];
            let mut rows = query.query(params![
                input.as_flattened(),
                key.selection.knowledge.bytes,
                genesis,
                key.disclosure_scope(),
                true
            ])?;
            let mut edges = 0;
            let mut got_row = false;
            while let Some(row) = rows.next()? {
                got_row = true;
                if row.get::<_, Option<[u8; 32]>>(0)?.is_none() {
                    progress.outcome = "unknown".to_owned();
                    break;
                }
                if let Some(parent) = row.get::<_, Option<[u8; 32]>>(3)? {
                    edges += 1;
                    if edges > MAX_PARENTS {
                        return Err(StorageError::Corrupt);
                    }
                    if ids.binary_search(&parent).is_err() {
                        let added = enqueue.execute(params![progress.id, parent])?;
                        new_rows -= added;
                        progress.queued += added;
                        if progress.queued > MAX_QUEUED {
                            return Err(StorageError::BudgetExceeded);
                        }
                    }
                }
            }
            if !got_row {
                return Err(StorageError::Corrupt);
            }
            if progress.outcome == "unknown" {
                break;
            }
            if progress.position < ids.len() {
                progress.position += 1;
            } else {
                mark_checked.execute(params![progress.id, record])?;
            }
        }
        if progress.outcome == "pending"
            && progress.position == ids.len()
            && pending
                .query_row([progress.id], |row| row.get::<_, [u8; 32]>(0))
                .optional()?
                .is_none()
        {
            progress.outcome = "complete".to_owned();
        }
        tx.execute(
            "UPDATE replication_public_record_steps SET position=?1,queued=?2,outcome=?3 WHERE id=?4",
            params![
                progress.position,
                progress.queued,
                progress.outcome,
                progress.id
            ],
        )?;
    }
    Ok(PublicRecordProgress {
        listed_count: ids.len(),
        listed_processed: progress.position,
        outcome: progress.outcome,
    })
}

impl RecordStore {
    /// 明示開示した確定一覧と必要親について、公開用の照合を進める。
    pub fn run_source_public_record_step(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> std::result::Result<Option<PublicRecordProgress>, ListedRecordError> {
        if !(1..=listing::MAX_IDS).contains(&limit) {
            return Err(StorageError::BudgetExceeded.into());
        }
        let deadline = Instant::now() + Timeouts::default().total;
        let limits = Limits::default();
        let mut store = Self::open_locked(path, limits)?;
        if state(&store.conn)? != StartupState::Clean {
            return Err(StorageError::NeedsReview.into());
        }
        if inspection::checkpoint(&store.conn, limits.sql_inspection)?.pending() {
            return Err(StorageError::InspectionPending.into());
        }
        if cleanup::pending(&store.conn, limits.sql_inspection)? {
            return Err(StorageError::CleanupPending.into());
        }
        let version = source_registry::schema_version(&store.conn)?;
        if version < SCHEMA_VERSION || source_registry::load(&store.conn, name)?.is_none() {
            return Ok(None);
        }
        let key = ScopeKey::load(&store.conn, name, selection)?;
        let capacity = store.capacity()?;
        let room = capacity
            .available
            .saturating_sub(capacity.reserved_floor.saturating_add(65_536));
        let new_rows = (room / 768).min(listing::MAX_IDS as u64) as usize;
        if new_rows <= MAX_PARENTS {
            return Err(StorageError::Capacity.into());
        }
        let tx = store.conn.transaction().map_err(StorageError::from)?;
        let Some(before) = facts(&tx, &key)? else {
            return Ok(None);
        };
        let ids = complete_listing_ids(&tx, &key)?.ok_or(ListedRecordError::NoListing)?;
        if version < PUBLIC_RECORD_SCHEMA_VERSION {
            if version < PUBLIC_PAYLOAD_SCHEMA_VERSION {
                tx.execute_batch(large_payload::LARGE_PUBLIC_PAYLOAD_SCHEMA)
                    .map_err(StorageError::from)?;
            }
            tx.execute_batch(LARGE_PUBLIC_RECORD_SCHEMA)
                .map_err(StorageError::from)?;
            tx.pragma_update(None, "user_version", PUBLIC_RECORD_SCHEMA_VERSION)
                .map_err(StorageError::from)?;
        }
        let progress = step(&tx, &key, &ids, limit, new_rows, deadline)?;
        refresh_generation(&tx, &key, Some(before))?;
        tx.commit().map_err(StorageError::from)?;
        Ok(Some(progress))
    }
}
