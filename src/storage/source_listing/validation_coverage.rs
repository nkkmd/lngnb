//! 現在の依存評価と真正Blobの根拠を、同じ同期範囲ごとに分割して集計する。

use super::{
    completeness::{ExaminedRecord, RecordScan, ValidationCoverage},
    payload_coverage, *,
};
use std::time::Instant;

const MAX_TRACKED: usize = 1_000_000;

pub(in crate::storage) const VALIDATION_COVERAGE_SCHEMA: &str = "
CREATE TABLE replication_validation_coverage (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 record_epoch INTEGER NOT NULL CHECK(record_epoch>=0),
 payload_epoch INTEGER NOT NULL CHECK(payload_epoch>=0),
 evaluation_generation INTEGER NOT NULL CHECK(evaluation_generation>=0),
 cursor INTEGER NOT NULL DEFAULT 0 CHECK(cursor BETWEEN 0 AND 100000),
 valid INTEGER NOT NULL DEFAULT 0 CHECK(valid>=0),
 invalid INTEGER NOT NULL DEFAULT 0 CHECK(invalid>=0),
 pending INTEGER NOT NULL DEFAULT 0 CHECK(pending>=0),
 incomplete INTEGER NOT NULL DEFAULT 0 CHECK(incomplete IN (0,1)),
 finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0,1)),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;
CREATE TABLE replication_validation_coverage_queue (
 coverage INTEGER NOT NULL REFERENCES replication_validation_coverage(id) ON DELETE CASCADE,
 record_id BLOB NOT NULL CHECK(length(record_id)=32),
 pending INTEGER NOT NULL DEFAULT 1 CHECK(pending IN (0,1)),
 PRIMARY KEY(coverage,record_id)
) STRICT;
CREATE INDEX replication_validation_coverage_pending ON replication_validation_coverage_queue(coverage,record_id)
 WHERE pending=1;
CREATE TABLE replication_validation_coverage_evidence (
 coverage INTEGER NOT NULL REFERENCES replication_validation_coverage(id) ON DELETE CASCADE,
 blob_id BLOB NOT NULL CHECK(length(blob_id)=32),
 length INTEGER CHECK(length>=0),
 stamp TEXT CHECK(length(stamp) BETWEEN 1 AND 512),
 CHECK((length IS NULL)=(stamp IS NULL)),
 PRIMARY KEY(coverage,blob_id)
) STRICT;";

pub struct ValidationCoverageProgress {
    pub listed_cursor: usize,
    pub assessment: &'static str,
    pub complete: Option<bool>,
    pub counts: Option<ValidationCoverage>,
}

struct Job {
    id: i64,
    cursor: usize,
    counts: ValidationCoverage,
    incomplete: bool,
    finished: bool,
}

pub(super) fn clear(tx: &Transaction<'_>, key: &ScopeKey) -> Result<()> {
    tx.execute(
        "DELETE FROM replication_validation_coverage WHERE source_generation=?1 AND profile=?2
         AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
        key.params(),
    )?;
    Ok(())
}

fn load(conn: &Connection, key: &ScopeKey) -> Result<Option<Job>> {
    load_for_state(conn, key, "clean")
}

fn load_for_state(conn: &Connection, key: &ScopeKey, storage_state: &str) -> Result<Option<Job>> {
    Ok(conn.query_row(
        "SELECT c.id,c.cursor,c.valid,c.invalid,c.pending,c.incomplete,c.finished
         FROM replication_validation_coverage c, storage_state s, evaluation_state e
         WHERE c.source_generation=?1 AND c.profile=?2 AND c.knowledge=?3 AND c.genesis=?4
         AND c.scope=?5 AND c.mode=?6 AND s.singleton=1 AND e.singleton=1 AND s.state=?7
         AND c.namespace=s.namespace AND c.record_epoch=e.record_epoch AND c.payload_epoch=e.payload_epoch
         AND e.dirty=0 AND c.evaluation_generation=e.generation",
        {
            let [source, profile, knowledge, genesis, scope, mode] = key.params();
            [source,profile,knowledge,genesis,scope,mode,&storage_state]
        }, |r| Ok(Job {
            id:r.get(0)?, cursor:r.get(1)?,
            counts: ValidationCoverage { valid:r.get(2)?, invalid:r.get(3)?, pending:r.get(4)? },
            incomplete:r.get(5)?, finished:r.get(6)?,
        }),
    ).optional()?)
}

fn start(tx: &Transaction<'_>, key: &ScopeKey) -> Result<Job> {
    clear(tx, key)?;
    tx.execute(
        "INSERT INTO replication_validation_coverage
         (source_generation,profile,knowledge,genesis,scope,mode,namespace,record_epoch,payload_epoch,evaluation_generation)
         SELECT ?1,?2,?3,?4,?5,?6,s.namespace,e.record_epoch,e.payload_epoch,e.generation
         FROM storage_state s,evaluation_state e WHERE s.singleton=1 AND e.singleton=1 AND e.dirty=0",
        key.params(),
    )?;
    load(tx, key)?.ok_or(StorageError::Corrupt)
}

fn describe(
    conn: &Connection,
    root: &OwnedFd,
    job: &Job,
    listed: usize,
    deadline: Instant,
) -> Result<ValidationCoverageProgress> {
    if job.cursor > listed || job.finished && job.cursor != listed {
        return Err(StorageError::Corrupt);
    }
    let mut status = ValidationCoverageProgress {
        listed_cursor: job.cursor,
        assessment: "partial",
        complete: None,
        counts: None,
    };
    if !job.finished {
        return Ok(status);
    }
    let dir = blobs::blob_directory(root, "blobs")?;
    let directory = fingerprint(&std::fs::metadata(anchored(&dir, "."))?);
    let mut query = conn.prepare(
        "SELECT blob_id,stamp FROM replication_validation_coverage_evidence
         WHERE coverage=?1 AND stamp IS NOT NULL ORDER BY blob_id",
    )?;
    let mut rows = query.query([job.id])?;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline {
            status.assessment = "budget";
            return Ok(status);
        }
        let id: [u8; 32] = row.get(0)?;
        let stamp: String = row.get(1)?;
        if payload_coverage::stamp(&dir, &id)?.as_ref() != Some(&stamp) {
            status.assessment = "stale";
            return Ok(status);
        }
    }
    if Instant::now() >= deadline {
        status.assessment = "budget";
        return Ok(status);
    }
    let current = blobs::blob_directory(root, "blobs")?;
    if fingerprint(&std::fs::metadata(anchored(&current, "."))?) != directory {
        status.assessment = "stale";
        return Ok(status);
    }
    status.assessment = "current";
    status.complete = Some(!job.incomplete && job.counts.pending == 0);
    status.counts = Some(job.counts);
    Ok(status)
}

pub(super) fn read(
    conn: &Connection,
    root: &OwnedFd,
    key: &ScopeKey,
    listed: usize,
    deadline: Instant,
) -> Result<Option<ValidationCoverageProgress>> {
    read_for_state(conn, root, key, listed, deadline, "clean")
}

pub(super) fn read_for_state(
    conn: &Connection,
    root: &OwnedFd,
    key: &ScopeKey,
    listed: usize,
    deadline: Instant,
    storage_state: &str,
) -> Result<Option<ValidationCoverageProgress>> {
    load_for_state(conn, key, storage_state)?
        .as_ref()
        .map(|job| describe(conn, root, job, listed, deadline))
        .transpose()
}

fn enqueue(conn: &Connection, job: i64, record: [u8; 32], room: &mut usize) -> Result<bool> {
    let added = conn.execute(
        "INSERT INTO replication_validation_coverage_queue(coverage,record_id) VALUES(?1,?2)
         ON CONFLICT(coverage,record_id) DO NOTHING",
        params![job, record],
    )?;
    *room = room
        .checked_sub(added)
        .ok_or(StorageError::BudgetExceeded)?;
    Ok(added == 1)
}

fn next(conn: &Connection, job: i64) -> Result<Option<[u8; 32]>> {
    Ok(conn.query_row(
        "SELECT record_id FROM replication_validation_coverage_queue WHERE coverage=?1 AND pending=1 ORDER BY record_id LIMIT 1",
        [job], |r| r.get(0),
    ).optional()?)
}

enum Decision {
    Valid,
    Invalid,
    Pending,
}

struct Proofs<'a> {
    tx: &'a Transaction<'a>,
    root: &'a OwnedFd,
    dir: OwnedFd,
    deadline: Instant,
    bytes: u64,
    room: usize,
}

impl Proofs<'_> {
    fn decide(
        &mut self,
        job: i64,
        record: [u8; 32],
        payload: Option<([u8; 32], u64)>,
    ) -> Result<Decision> {
        let row: Option<(String, Option<String>)> = self
            .tx
            .query_row(
                "SELECT validation,reason FROM evaluations WHERE record_id=?1",
                [record],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row
            .as_ref()
            .map(|(state, reason)| (state.as_str(), reason.as_deref()))
        {
            Some(("valid", _)) => Ok(Decision::Valid),
            Some(("pending", _)) | None => Ok(Decision::Pending),
            Some(("invalid", Some("declared_length_mismatch"))) => {
                let (id, declared) = payload.ok_or(StorageError::Corrupt)?;
                let prior: Option<Option<u64>> = self.tx.query_row(
                    "SELECT length FROM replication_validation_coverage_evidence WHERE coverage=?1 AND blob_id=?2",
                    params![job,id], |r| r.get(0),
                ).optional()?;
                let actual = if let Some(actual) = prior {
                    actual
                } else {
                    let remaining = self.room.checked_sub(1).ok_or(StorageError::Capacity)?;
                    let (length, stamp) = payload_coverage::verify(
                        self.tx,
                        self.root,
                        &self.dir,
                        id,
                        self.deadline,
                        &mut self.bytes,
                    )?;
                    self.tx.execute(
                        "INSERT INTO replication_validation_coverage_evidence VALUES(?1,?2,?3,?4)",
                        params![job, id, length, stamp],
                    )?;
                    self.room = remaining;
                    length
                };
                Ok(if actual.is_some_and(|n| n != declared) {
                    Decision::Invalid
                } else {
                    Decision::Pending
                })
            }
            Some(("invalid", _)) => Ok(Decision::Invalid),
            _ => Err(StorageError::Corrupt),
        }
    }
}

fn step(
    tx: &Transaction<'_>,
    root: &OwnedFd,
    key: &ScopeKey,
    ids: &[[u8; 32]],
    limit: usize,
    deadline: Instant,
    limits: Limits,
) -> Result<ValidationCoverageProgress> {
    let mut job = match load(tx, key)? {
        Some(job) => job,
        None => start(tx, key)?,
    };
    if job.finished {
        let result = describe(tx, root, &job, ids.len(), deadline)?;
        if result.assessment != "stale" {
            return Ok(result);
        }
        job = start(tx, key)?;
    }
    if job.cursor > ids.len() {
        return Err(StorageError::Corrupt);
    }
    let tracked: usize = tx.query_row(
        "SELECT count(*) FROM replication_validation_coverage_queue",
        [],
        |r| r.get(0),
    )?;
    let evidence: usize = tx.query_row(
        "SELECT count(*) FROM replication_validation_coverage_evidence",
        [],
        |r| r.get(0),
    )?;
    let mut room = MAX_TRACKED
        .checked_sub(tracked)
        .ok_or(StorageError::Corrupt)?;
    let mut proofs = Proofs {
        tx,
        root,
        dir: blobs::blob_directory(root, "blobs")?,
        deadline,
        bytes: limits.scan_blob_bytes,
        room: MAX_TRACKED
            .checked_sub(evidence)
            .ok_or(StorageError::Corrupt)?,
    };
    let mut records = RecordScan::new(tx, key.selection, limits.scan_bytes, ids.is_empty())?;
    let mut remaining = listing::MAX_IDS;
    for _ in 0..limit {
        if Instant::now() >= deadline || remaining == 0 {
            break;
        }
        remaining -= 1;
        let record = if let Some(queued) = next(tx, job.id)? {
            queued
        } else if let Some(&listed) = ids.get(job.cursor) {
            job.cursor += 1;
            if !enqueue(tx, job.id, listed, &mut room)? {
                continue;
            }
            listed
        } else {
            break;
        };
        match records.examine(record) {
            Ok(ExaminedRecord::Present { parents, payload }) => {
                let Some(left) = remaining.checked_sub(parents.len()) else {
                    break;
                };
                if Instant::now() >= deadline {
                    break;
                }
                let decision = match proofs.decide(job.id, record, payload) {
                    Ok(decision) => decision,
                    Err(StorageError::BudgetExceeded) => break,
                    Err(err) => return Err(err),
                };
                remaining = left;
                for parent in parents {
                    enqueue(tx, job.id, parent, &mut room)?;
                }
                match decision {
                    Decision::Valid => job.counts.valid += 1,
                    Decision::Invalid => job.counts.invalid += 1,
                    Decision::Pending => job.counts.pending += 1,
                }
            }
            Ok(ExaminedRecord::Missing | ExaminedRecord::ScopeMismatch) => job.incomplete = true,
            Err(StorageError::BudgetExceeded) => break,
            Err(err) => return Err(err),
        }
        if tx.execute(
            "UPDATE replication_validation_coverage_queue SET pending=0 WHERE coverage=?1 AND record_id=?2 AND pending=1",
            params![job.id,record],
        )?!=1 { return Err(StorageError::Corrupt); }
    }
    job.finished = job.cursor == ids.len() && next(tx, job.id)?.is_none();
    if tx.execute(
        "UPDATE replication_validation_coverage SET cursor=?2,valid=?3,invalid=?4,pending=?5,incomplete=?6,finished=?7 WHERE id=?1",
        params![job.id,job.cursor,job.counts.valid,job.counts.invalid,job.counts.pending,job.incomplete,job.finished],
    )?!=1 { return Err(StorageError::Corrupt); }
    if job.finished {
        tx.execute(
            "DELETE FROM replication_validation_coverage_queue WHERE coverage=?1",
            [job.id],
        )?;
    }
    describe(tx, root, &job, ids.len(), deadline)
}

impl RecordStore {
    pub fn run_source_validation_coverage_step(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> std::result::Result<Option<ValidationCoverageProgress>, ListedRecordError> {
        if !(1..=listing::MAX_IDS).contains(&limit) {
            return Err(StorageError::BudgetExceeded.into());
        }
        let limits = Limits::default();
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
        Ok(Some(store.validation_coverage_step(&key, limit, version)?))
    }

    pub(super) fn validation_coverage_step(
        &mut self,
        key: &ScopeKey,
        limit: usize,
        version: i64,
    ) -> std::result::Result<ValidationCoverageProgress, ListedRecordError> {
        let deadline = Instant::now() + Timeouts::default().total;
        let limits = self.limits;
        let ids = complete_listing_ids(&self.conn, key)?.ok_or(ListedRecordError::NoListing)?;
        if ids.is_empty() {
            return Ok(ValidationCoverageProgress {
                listed_cursor: 0,
                assessment: "current",
                complete: Some(true),
                counts: Some(ValidationCoverage::default()),
            });
        }
        if !evaluation_current(&self.conn)? {
            return Ok(ValidationCoverageProgress {
                listed_cursor: 0,
                assessment: "awaiting_evaluation",
                complete: Some(false),
                counts: None,
            });
        }
        let capacity = self.capacity()?;
        if capacity.available
            <= capacity
                .reserved_floor
                .saturating_add(65536 + (listing::MAX_IDS as u64) * 768)
        {
            return Err(StorageError::Capacity.into());
        }
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        prepare_schema(&tx, version)?;
        let result = step(&tx, &self.dir, key, &ids, limit, deadline, limits)?;
        tx.commit().map_err(StorageError::from)?;
        Ok(result)
    }
}

fn evaluation_current(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT dirty=0 AND generation IS NOT NULL FROM evaluation_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?)
}

pub(super) fn prepare_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < VALIDATION_COVERAGE_SCHEMA_VERSION {
        payload_coverage::prepare_schema(tx, version)?;
        tx.execute_batch(VALIDATION_COVERAGE_SCHEMA)?;
        tx.pragma_update(None, "user_version", VALIDATION_COVERAGE_SCHEMA_VERSION)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        id::blob_id,
        storage::{
            evaluation::tests as samples,
            tests::{Temp, fixture},
        },
    };

    #[test]
    fn source_validation_coverage_resumes_after_evidence_budget() {
        let temp = Temp::new();
        let path = temp.data();
        let origin = fixture();
        let bytes = samples::bytes();
        let revision = samples::rev(&[], bytes.len() as u64 + 1, "invalid");
        let mut writer = temp.store().begin().unwrap();
        writer.insert(&origin).unwrap();
        writer.insert(&revision).unwrap();
        writer.put_blob(blob_id(&bytes), &bytes[..]).unwrap();
        writer.revalidate(Default::default()).unwrap();
        writer.finish().unwrap();
        let name = SourceName::parse("test-source").unwrap();
        SourceRegistration::check(name.clone(), "https://example.org", &[], &[])
            .unwrap()
            .register_stopped(&path)
            .unwrap();
        let selection = Selection {
            knowledge: revision.revision_references().unwrap().knowledge_id,
            genesis: origin.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        let ids = [revision.id().bytes];
        let run = |seed, scan_blob_bytes| {
            let mut store = RecordStore::open_locked(&path, Limits::default()).unwrap();
            let key = ScopeKey::load(&store.conn, &name, selection).unwrap();
            let tx = store.conn.transaction().unwrap();
            if seed {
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
            let outcome = step(
                &tx,
                &store.dir,
                &key,
                &ids,
                listing::MAX_IDS,
                Instant::now() + Timeouts::default().total,
                Limits {
                    scan_blob_bytes,
                    ..Limits::default()
                },
            )
            .unwrap();
            tx.commit().unwrap();
            outcome
        };
        let first = run(true, bytes.len() as u64 - 1);
        assert_eq!(first.listed_cursor, 1);
        assert!(first.complete.is_none() && first.counts.is_none());
        let resumed = run(false, bytes.len() as u64);
        assert_eq!(resumed.complete, Some(true));
        let counts = resumed.counts.unwrap();
        assert_eq!((counts.valid, counts.invalid, counts.pending), (1, 1, 0));

        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        for limit in [Limits::default().scan_records, 0] {
            writer.store.limits.scan_records = limit;
            let runtime = writer
                .store
                .observe_runtime_coverage(
                    &name,
                    selection,
                    ids.len(),
                    Instant::now() + Timeouts::default().total,
                )
                .unwrap();
            assert_eq!(runtime.records_complete, (limit > 0).then_some(true));
            assert_eq!(runtime.validation_complete, Some(true));
            let counts = runtime.validation.unwrap();
            assert_eq!((counts.valid, counts.invalid, counts.pending), (1, 1, 0));
        }
        writer.finish().unwrap();
    }
}
