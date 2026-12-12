//! 確定一覧全体のRecord保持を、停止中に予算付きで集計する。

use super::{
    completeness::{ExaminedRecord, RecordScan},
    *,
};
use std::time::Instant;

pub const MAX_RECORD_COVERAGE_STEP_IDS: usize = listing::MAX_IDS;
const MAX_TRACKED: usize = 1_000_000;

pub(in crate::storage) const RECORD_COVERAGE_SCHEMA: &str = "
CREATE TABLE replication_record_coverage (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 record_epoch INTEGER NOT NULL CHECK(record_epoch>=0),
 root_cursor INTEGER NOT NULL DEFAULT 0 CHECK(root_cursor BETWEEN 0 AND 100000),
 checked INTEGER NOT NULL DEFAULT 0 CHECK(checked BETWEEN 0 AND 1000000),
 missing INTEGER NOT NULL DEFAULT 0 CHECK(missing>=0),
 mismatched INTEGER NOT NULL DEFAULT 0 CHECK(mismatched>=0 AND missing+mismatched<=checked),
 finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0,1)),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;
CREATE TABLE replication_record_coverage_queue (
 coverage INTEGER NOT NULL REFERENCES replication_record_coverage(id) ON DELETE CASCADE,
 record_id BLOB NOT NULL CHECK(length(record_id)=32),
 pending INTEGER NOT NULL DEFAULT 1 CHECK(pending IN (0,1)),
 PRIMARY KEY(coverage,record_id)
) STRICT;
CREATE INDEX replication_record_coverage_pending ON replication_record_coverage_queue(coverage,record_id)
 WHERE pending=1;";

pub struct RecordCoverageProgress {
    pub listed_cursor: usize,
    pub checked_records: usize,
    pub missing_records: usize,
    pub scope_mismatches: usize,
    pub finished: bool,
}

impl RecordCoverageProgress {
    pub fn records_complete(&self) -> Option<bool> {
        self.finished
            .then_some(self.missing_records == 0 && self.scope_mismatches == 0)
    }
}

pub(super) fn prepare_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < RECORD_COVERAGE_SCHEMA_VERSION {
        observation::prepare_schema(tx, version)?;
        tx.execute_batch(RECORD_COVERAGE_SCHEMA)?;
        tx.pragma_update(None, "user_version", RECORD_COVERAGE_SCHEMA_VERSION)?;
    }
    Ok(())
}

pub(super) fn clear(tx: &Transaction<'_>, key: &ScopeKey) -> Result<()> {
    tx.execute(
        "DELETE FROM replication_record_coverage WHERE source_generation=?1 AND profile=?2
        AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
        key.params(),
    )?;
    Ok(())
}

pub(super) fn load(
    conn: &Connection,
    key: &ScopeKey,
) -> Result<Option<(i64, RecordCoverageProgress)>> {
    load_for_state(conn, key, "clean")
}

pub(super) fn load_for_state(
    conn: &Connection,
    key: &ScopeKey,
    storage_state: &str,
) -> Result<Option<(i64, RecordCoverageProgress)>> {
    Ok(conn
        .query_row(
            "SELECT c.id,c.root_cursor,c.checked,c.missing,c.mismatched,c.finished
         FROM replication_record_coverage c, storage_state s, evaluation_state e
         WHERE c.source_generation=?1 AND c.profile=?2 AND c.knowledge=?3 AND c.genesis=?4
           AND c.scope=?5 AND c.mode=?6 AND s.singleton=1 AND e.singleton=1
           AND c.namespace=s.namespace AND c.record_epoch=e.record_epoch AND s.state=?7",
            {
                let [source, profile, knowledge, genesis, scope, mode] = key.params();
                [
                    source,
                    profile,
                    knowledge,
                    genesis,
                    scope,
                    mode,
                    &storage_state,
                ]
            },
            |row| {
                Ok((
                    row.get(0)?,
                    RecordCoverageProgress {
                        listed_cursor: row.get(1)?,
                        checked_records: row.get(2)?,
                        missing_records: row.get(3)?,
                        scope_mismatches: row.get(4)?,
                        finished: row.get(5)?,
                    },
                ))
            },
        )
        .optional()?)
}

fn start(tx: &Transaction<'_>, key: &ScopeKey) -> Result<(i64, RecordCoverageProgress)> {
    clear(tx, key)?;
    tx.execute(
        "INSERT INTO replication_record_coverage(source_generation,profile,knowledge,genesis,scope,mode,namespace,record_epoch)
         SELECT ?1,?2,?3,?4,?5,?6,s.namespace,e.record_epoch FROM storage_state s,evaluation_state e
         WHERE s.singleton=1 AND e.singleton=1",
        key.params(),
    )?;
    load(tx, key)?.ok_or(StorageError::Corrupt)
}

fn enqueue(
    conn: &Connection,
    id: i64,
    record_id: [u8; 32],
    remaining_rows: &mut usize,
) -> Result<bool> {
    let added = conn.execute(
        "INSERT INTO replication_record_coverage_queue(coverage,record_id) VALUES(?1,?2)
         ON CONFLICT(coverage,record_id) DO NOTHING",
        params![id, record_id],
    )?;
    *remaining_rows = remaining_rows
        .checked_sub(added)
        .ok_or(StorageError::BudgetExceeded)?;
    Ok(added == 1)
}

fn next_pending(conn: &Connection, id: i64) -> Result<Option<[u8; 32]>> {
    Ok(conn
        .query_row(
            "SELECT record_id FROM replication_record_coverage_queue
         WHERE coverage=?1 AND pending=1 ORDER BY record_id LIMIT 1",
            [id],
            |row| row.get(0),
        )
        .optional()?)
}

fn step(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    ids: &[[u8; 32]],
    limit: usize,
    deadline: Instant,
    scan_bytes: u64,
    room: usize,
) -> Result<RecordCoverageProgress> {
    let (id, mut progress) = match load(tx, key)? {
        Some(job) => job,
        None => start(tx, key)?,
    };
    if progress.listed_cursor > ids.len()
        || progress.finished && progress.listed_cursor != ids.len()
    {
        return Err(StorageError::Corrupt);
    }
    if progress.finished {
        return Ok(progress);
    }
    let tracked: usize = tx.query_row(
        "SELECT count(*) FROM replication_record_coverage_queue",
        [],
        |row| row.get(0),
    )?;
    let mut remaining_rows = MAX_TRACKED
        .checked_sub(tracked)
        .ok_or(StorageError::Corrupt)?
        .min(room);
    let mut records = RecordScan::new(tx, key.selection, scan_bytes, ids.is_empty())?;
    let mut remaining_ids = MAX_RECORD_COVERAGE_STEP_IDS;
    for _ in 0..limit {
        if Instant::now() >= deadline || remaining_ids == 0 {
            break;
        }
        remaining_ids -= 1;
        let record_id = if let Some(queued) = next_pending(tx, id)? {
            queued
        } else if let Some(&listed) = ids.get(progress.listed_cursor) {
            progress.listed_cursor += 1;
            if !enqueue(tx, id, listed, &mut remaining_rows)? {
                continue;
            }
            listed
        } else {
            break;
        };
        let examined = match records.examine(record_id) {
            Ok(record) => record,
            Err(StorageError::BudgetExceeded) => break,
            Err(err) => return Err(err),
        };
        if Instant::now() >= deadline {
            break;
        }
        let parents = match examined {
            ExaminedRecord::Present { parents, .. } => parents,
            ExaminedRecord::Missing => {
                progress.missing_records += 1;
                Vec::new()
            }
            ExaminedRecord::ScopeMismatch => {
                progress.scope_mismatches += 1;
                Vec::new()
            }
        };
        let Some(left) = remaining_ids.checked_sub(parents.len()) else {
            break;
        };
        remaining_ids = left;
        for parent in parents {
            enqueue(tx, id, parent, &mut remaining_rows)?;
        }
        if tx.execute(
            "UPDATE replication_record_coverage_queue SET pending=0 WHERE coverage=?1 AND record_id=?2 AND pending=1",
            params![id, record_id],
        )? != 1 {
            return Err(StorageError::Corrupt);
        }
        progress.checked_records += 1;
    }
    progress.finished = progress.listed_cursor == ids.len() && next_pending(tx, id)?.is_none();
    if tx.execute(
        "UPDATE replication_record_coverage SET root_cursor=?2,checked=?3,missing=?4,mismatched=?5,finished=?6 WHERE id=?1",
        params![id, progress.listed_cursor, progress.checked_records, progress.missing_records, progress.scope_mismatches, progress.finished],
    )? != 1 {
        return Err(StorageError::Corrupt);
    }
    if progress.finished {
        tx.execute(
            "DELETE FROM replication_record_coverage_queue WHERE coverage=?1",
            [id],
        )?;
    }
    Ok(progress)
}

impl RecordStore {
    /// 一次保存を読み、同じ同期範囲の集計位置だけを確定する。
    pub fn run_source_record_coverage_step(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> std::result::Result<Option<RecordCoverageProgress>, ListedRecordError> {
        if !(1..=MAX_RECORD_COVERAGE_STEP_IDS).contains(&limit) {
            return Err(StorageError::BudgetExceeded.into());
        }
        let deadline = Instant::now() + Timeouts::default().total;
        let limits = Limits::default();
        // 一次保存には書き込まない診断なので、全Recordの起動検査をここで繰り返さない。
        let mut store = Self::open_locked(path, limits)?;
        if state(&store.conn)? != StartupState::Clean {
            return Err(StorageError::NeedsReview.into());
        }
        if cleanup::pending(&store.conn, limits.sql_inspection)? {
            return Err(StorageError::CleanupPending.into());
        }
        let version = source_registry::schema_version(&store.conn)?;
        if version < REGISTRY_SCHEMA_VERSION || source_registry::load(&store.conn, name)?.is_none()
        {
            return Ok(None);
        }
        let key = ScopeKey::load(&store.conn, name, selection)?;
        let ids = complete_listing_ids(&store.conn, &key)?.ok_or(ListedRecordError::NoListing)?;
        if version >= RECORD_COVERAGE_SCHEMA_VERSION {
            if let Some((_, progress)) =
                load(&store.conn, &key)?.filter(|(_, progress)| progress.finished)
            {
                if progress.listed_cursor != ids.len() {
                    return Err(StorageError::Corrupt.into());
                }
                return Ok(Some(progress));
            }
        }
        let capacity = store.capacity()?;
        let reserve = capacity
            .available
            .saturating_sub(capacity.reserved_floor.saturating_add(65536));
        if reserve < 512 {
            return Err(StorageError::Capacity.into());
        }
        let room = usize::try_from(reserve / 512).unwrap_or(usize::MAX);
        let tx = store.conn.transaction().map_err(StorageError::from)?;
        prepare_schema(&tx, version)?;
        let progress = step(&tx, &key, &ids, limit, deadline, limits.scan_bytes, room)?;
        tx.commit().map_err(StorageError::from)?;
        Ok(Some(progress))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        evaluation::tests as samples,
        tests::{Temp, fixture},
    };

    #[test]
    fn source_record_coverage_resumes_after_byte_budget() {
        let temp = Temp::new();
        let path = temp.data();
        let genesis = fixture();
        let parent = samples::rev(&[], 0, "parent");
        let child = samples::rev(&[parent.id()], 0, "child");
        let mut writer = temp.store().begin().unwrap();
        for record in [&genesis, &parent, &child] {
            writer.insert(record).unwrap();
        }
        writer.finish().unwrap();
        let name = SourceName::parse("test-source").unwrap();
        SourceRegistration::check(name.clone(), "https://example.org", &[], &[])
            .unwrap()
            .register_stopped(&path)
            .unwrap();
        let selection = Selection {
            knowledge: child.revision_references().unwrap().knowledge_id,
            genesis: genesis.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        let ids = [child.id().bytes];
        let bytes = genesis.bytes().len() + parent.bytes().len().max(child.bytes().len());
        let run = |seed_listing| {
            let mut store = RecordStore::open_locked(&path, Limits::default()).unwrap();
            let key = ScopeKey::load(&store.conn, &name, selection).unwrap();
            let tx = store.conn.transaction().unwrap();
            if seed_listing {
                let [source, profile, knowledge, genesis, scope, mode] = key.params();
                tx.execute(
                    "INSERT INTO replication_listings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        source,
                        profile,
                        knowledge,
                        genesis,
                        scope,
                        mode,
                        format!("st1_{}", "a".repeat(52)),
                        "2099-12-11T00:00:00.000Z",
                        "2026-12-11T00:00:00.000Z",
                        ids[0]
                    ],
                )
                .unwrap();
            }
            let progress = step(
                &tx,
                &key,
                &ids,
                MAX_RECORD_COVERAGE_STEP_IDS,
                Instant::now() + Timeouts::default().total,
                bytes as u64,
                MAX_TRACKED,
            )
            .unwrap();
            tx.commit().unwrap();
            progress
        };
        let first = run(true);
        assert_eq!(first.listed_cursor, 1);
        assert!((1..=2).contains(&first.checked_records));
        assert_eq!(first.records_complete(), None);
        let resumed = run(false);
        assert_eq!(resumed.checked_records, 3);
        assert_eq!(resumed.records_complete(), Some(true));
    }
}
