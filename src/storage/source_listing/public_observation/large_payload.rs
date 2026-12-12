//! 大きな確定一覧の公開本文状態を、停止中に分割して集計する。

use super::*;
use std::time::Instant;

pub(in crate::storage) const LARGE_PUBLIC_PAYLOAD_SCHEMA: &str = "
CREATE TABLE replication_public_payload_steps (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL,
 genesis BLOB NOT NULL,
 scope TEXT NOT NULL,
 mode TEXT NOT NULL CHECK(mode='with_payloads'),
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 stale INTEGER NOT NULL DEFAULT 0 CHECK(stale IN (0,1)),
 position INTEGER NOT NULL DEFAULT 0 CHECK(position>=0),
 unknown INTEGER NOT NULL DEFAULT 0 CHECK(unknown IN (0,1)),
 missing INTEGER NOT NULL DEFAULT 0 CHECK(missing>=0 AND missing<=position),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(knowledge,genesis,scope,profile,source_generation,mode)
 REFERENCES replication_public_scopes(knowledge,genesis,scope,profile,source_generation,mode)
 ON DELETE CASCADE,
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
 ON DELETE CASCADE
) STRICT;
CREATE INDEX replication_public_payload_namespace ON replication_public_payload_steps(namespace);
CREATE TRIGGER replication_public_payload_visibility
 AFTER INSERT ON disclosure_history
 BEGIN
     UPDATE replication_public_payload_steps SET stale=1
     WHERE namespace=NEW.namespace AND stale=0;
 END;
CREATE TABLE replication_public_payload_missing (
 step_id INTEGER NOT NULL REFERENCES replication_public_payload_steps(id) ON DELETE CASCADE,
 blob BLOB NOT NULL CHECK(length(blob)=32),
 PRIMARY KEY(step_id,blob)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER replication_public_payload_replace
 AFTER UPDATE OF record_ids ON replication_listings
 WHEN OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     DELETE FROM replication_public_payload_steps WHERE source_generation=OLD.source_generation
       AND profile=OLD.profile AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;";

// 公開Recordの変更だけを参照する。観測結果の掲載だけでは集計根拠を失効させない。
fn namespace(conn: &Connection, key: &ScopeKey) -> Result<Option<[u8; 32]>> {
    Ok(conn
        .query_row(
            "SELECT namespace FROM disclosure_generations
             WHERE knowledge_id=?1 AND scope_genesis=?2",
            params![key.selection.knowledge.bytes, key.disclosure_scope()],
            |row| row.get(0),
        )
        .optional()?)
}

struct Progress {
    id: i64,
    position: usize,
    unknown: bool,
    missing: usize,
}

fn existing(conn: &Connection, key: &ScopeKey, namespace: [u8; 32]) -> Result<Option<Progress>> {
    Ok(conn
        .query_row(
            "SELECT id,position,unknown,missing FROM replication_public_payload_steps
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
                    unknown: row.get(2)?,
                    missing: row.get(3)?,
                })
            },
        )
        .optional()?)
}

pub(super) fn read(conn: &Connection, key: &ScopeKey, count: usize) -> Result<Coverage> {
    if key.selection.mode != listing::Mode::WithPayloads
        || source_registry::schema_version(conn)? < PUBLIC_PAYLOAD_SCHEMA_VERSION
    {
        return Ok(Coverage::default());
    }
    let Some(namespace) = namespace(conn, key)? else {
        return Ok(Coverage::default());
    };
    let Some(progress) = existing(conn, key, namespace)? else {
        return Ok(Coverage::default());
    };
    if progress.position != count {
        return Ok(Coverage::default());
    }
    Ok(Coverage {
        records_complete: None,
        payloads_complete: match (progress.missing == 0, progress.unknown) {
            (false, _) => Some(false),
            (true, false) => Some(true),
            (true, true) => None,
        },
        missing_payloads: (!progress.unknown).then_some(progress.missing),
    })
}

fn step(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    ids: &[[u8; 32]],
    limit: usize,
    deadline: Instant,
) -> Result<usize> {
    let namespace = namespace(tx, key)?.ok_or(StorageError::BudgetExceeded)?;
    let mut progress = if let Some(saved) = existing(tx, key, namespace)? {
        saved
    } else {
        tx.execute(
            "DELETE FROM replication_public_payload_steps WHERE source_generation=?1 AND profile=?2
             AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            key.params(),
        )?;
        tx.execute(
            "INSERT INTO replication_public_payload_steps
             (source_generation,profile,knowledge,genesis,scope,mode,namespace)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.scope,
                key.mode,
                namespace
            ],
        )?;
        Progress {
            id: tx.last_insert_rowid(),
            position: 0,
            unknown: false,
            missing: 0,
        }
    };
    if progress.position > ids.len() {
        return Err(StorageError::Corrupt);
    }
    let start = progress.position;
    let mut query = coverage_query(tx)?;
    let mut add_missing = tx.prepare_cached(
        "INSERT INTO replication_public_payload_missing(step_id,blob) VALUES(?1,?2)
         ON CONFLICT(step_id,blob) DO NOTHING",
    )?;
    for batch in ids[start..ids.len().min(start + limit)].chunks(COVERAGE_BATCH_SIZE) {
        if Instant::now() >= deadline {
            break;
        }
        let checked = payload_batch(&mut query, key, batch, |blob| {
            progress.missing += add_missing.execute(params![progress.id, blob])?;
            Ok(())
        })?;
        progress.unknown |= !checked;
        progress.position += batch.len();
    }
    if progress.position != start {
        tx.execute(
            "UPDATE replication_public_payload_steps SET position=?1,unknown=?2,missing=?3 WHERE id=?4",
            params![
                progress.position,
                progress.unknown,
                progress.missing,
                progress.id
            ],
        )?;
    }
    Ok(progress.position)
}

impl RecordStore {
    /// 明示開示済みの大規模範囲について、掲載本文の公開用集計を進める。
    pub fn run_source_public_payload_step(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> std::result::Result<Option<(Option<usize>, usize)>, ListedRecordError> {
        if selection.mode != listing::Mode::WithPayloads {
            return Err(ListedRecordError::BlobNeedsPayloadMode);
        }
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
        if version < SCHEMA_VERSION
            || source_registry::load(&store.conn, name)?.is_none()
        {
            return Ok(None);
        }
        let key = ScopeKey::load(&store.conn, name, selection)?;
        let capacity = store.capacity()?;
        if capacity.available
            <= capacity
                .reserved_floor
                .saturating_add(65_536 + (limit as u64) * 768)
        {
            return Err(StorageError::Capacity.into());
        }
        let tx = store.conn.transaction().map_err(StorageError::from)?;
        let Some(before) = facts(&tx, &key)? else {
            return Ok(None);
        };
        let ids = complete_listing_ids(&tx, &key)?.ok_or(ListedRecordError::NoListing)?;
        if ids.len() <= MAX_COVERAGE_RECORDS {
            return Ok(Some((None, ids.len())));
        }
        if version < PUBLIC_PAYLOAD_SCHEMA_VERSION {
            tx.execute_batch(LARGE_PUBLIC_PAYLOAD_SCHEMA)
                .map_err(StorageError::from)?;
            tx.pragma_update(None, "user_version", PUBLIC_PAYLOAD_SCHEMA_VERSION)
                .map_err(StorageError::from)?;
        }
        let position = step(&tx, &key, &ids, limit, deadline)?;
        refresh_generation(&tx, &key, Some(before))?;
        tx.commit().map_err(StorageError::from)?;
        Ok(Some((Some(position), ids.len())))
    }
}
