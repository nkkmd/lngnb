//! 確定一覧の掲載Revisionが必要とするBlobの保持を分割して確認する。

use super::{
    completeness::{ExaminedRecord, PayloadCoverage, RecordScan},
    *,
};
use std::time::Instant;

const MAX_FACTS: usize = 1_000_000;

pub(in crate::storage) const PAYLOAD_COVERAGE_SCHEMA: &str = "
CREATE TABLE replication_payload_coverage (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL CHECK(mode='with_payloads'),
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 record_epoch INTEGER NOT NULL CHECK(record_epoch>=0),
 payload_epoch INTEGER NOT NULL CHECK(payload_epoch>=0),
 cursor INTEGER NOT NULL DEFAULT 0 CHECK(cursor BETWEEN 0 AND 100000),
 unknown INTEGER NOT NULL DEFAULT 0 CHECK(unknown IN (0,1)),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;
CREATE TABLE replication_payload_coverage_facts (
 coverage INTEGER NOT NULL REFERENCES replication_payload_coverage(id) ON DELETE CASCADE,
 blob_id BLOB NOT NULL CHECK(length(blob_id)=32),
 length INTEGER CHECK(length>=0),
 stamp TEXT CHECK(length(stamp) BETWEEN 1 AND 512),
 mismatch INTEGER NOT NULL CHECK(mismatch IN (0,1)),
 CHECK((length IS NULL)=(stamp IS NULL) AND (length IS NOT NULL OR mismatch=0)),
 PRIMARY KEY(coverage,blob_id)
) STRICT;";

pub struct PayloadCoverageProgress {
    pub listed_cursor: usize,
    pub finished: bool,
    pub assessment: &'static str,
    pub result: Option<PayloadCoverage>,
}

struct Job {
    id: i64,
    cursor: usize,
    unknown: bool,
}

type BlobFact = (Option<u64>, Option<String>);

pub(super) fn clear(tx: &Transaction<'_>, key: &ScopeKey) -> Result<()> {
    tx.execute(
        "DELETE FROM replication_payload_coverage WHERE source_generation=?1 AND profile=?2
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
        "SELECT c.id,c.cursor,c.unknown FROM replication_payload_coverage c, storage_state s, evaluation_state e
         WHERE c.source_generation=?1 AND c.profile=?2 AND c.knowledge=?3 AND c.genesis=?4
         AND c.scope=?5 AND c.mode=?6 AND s.singleton=1 AND e.singleton=1 AND s.state=?7
         AND c.namespace=s.namespace AND c.record_epoch=e.record_epoch AND c.payload_epoch=e.payload_epoch",
        {
            let [source, profile, knowledge, genesis, scope, mode] = key.params();
            [source,profile,knowledge,genesis,scope,mode,&storage_state]
        }, |r| Ok(Job { id:r.get(0)?, cursor:r.get(1)?, unknown:r.get(2)? }),
    ).optional()?)
}

fn start(tx: &Transaction<'_>, key: &ScopeKey) -> Result<Job> {
    clear(tx, key)?;
    tx.execute(
        "INSERT INTO replication_payload_coverage
         (source_generation,profile,knowledge,genesis,scope,mode,namespace,record_epoch,payload_epoch)
         SELECT ?1,?2,?3,?4,?5,?6,s.namespace,e.record_epoch,e.payload_epoch
         FROM storage_state s,evaluation_state e WHERE s.singleton=1 AND e.singleton=1",
        key.params(),
    )?;
    load(tx, key)?.ok_or(StorageError::Corrupt)
}

pub(super) fn stamp(dir: &OwnedFd, id: &[u8; 32]) -> Result<Option<String>> {
    match blobs::checked_file(dir, &blobs::hex(id)) {
        Ok(file) => Ok(Some(fingerprint(&file.metadata()?))),
        Err(StorageError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn summarize(
    conn: &Connection,
    root: &OwnedFd,
    dir: &OwnedFd,
    job: &Job,
    listed: usize,
    deadline: Instant,
) -> Result<PayloadCoverageProgress> {
    if job.cursor > listed {
        return Err(StorageError::Corrupt);
    }
    let mut progress = PayloadCoverageProgress {
        listed_cursor: job.cursor,
        finished: job.cursor == listed,
        assessment: "partial",
        result: None,
    };
    if !progress.finished {
        return Ok(progress);
    }
    let directory_stamp = fingerprint(&std::fs::metadata(anchored(dir, "."))?);

    let mut query = conn.prepare(
        "SELECT blob_id,length,stamp,mismatch FROM replication_payload_coverage_facts
         WHERE coverage=?1 ORDER BY blob_id",
    )?;
    let mut rows = query.query([job.id])?;
    let (mut missing, mut mismatches) = (0, 0);
    let mut seen = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline {
            progress.assessment = "budget";
            return Ok(progress);
        }
        seen += 1;
        if seen > listed {
            return Err(StorageError::Corrupt);
        }
        let id: [u8; 32] = row.get(0)?;
        let length: Option<u64> = row.get(1)?;
        let expected: Option<String> = row.get(2)?;
        let mismatch: bool = row.get(3)?;
        if length.is_some() && stamp(dir, &id)? != expected {
            progress.assessment = "stale";
            return Ok(progress);
        }
        missing += usize::from(length.is_none());
        mismatches += usize::from(mismatch);
    }
    if Instant::now() >= deadline {
        progress.assessment = "budget";
        return Ok(progress);
    }
    let current = blobs::blob_directory(root, "blobs")?;
    if fingerprint(&std::fs::metadata(anchored(&current, "."))?) != directory_stamp {
        progress.assessment = "stale";
        return Ok(progress);
    }
    progress.assessment = "current";
    progress.result = Some(PayloadCoverage {
        complete: !job.unknown && missing == 0 && mismatches == 0,
        missing: (!job.unknown).then_some(missing),
        length_mismatches: mismatches,
    });
    Ok(progress)
}

pub(super) fn read(
    conn: &Connection,
    root: &OwnedFd,
    key: &ScopeKey,
    listed: usize,
    deadline: Instant,
) -> Result<Option<PayloadCoverageProgress>> {
    read_for_state(conn, root, key, listed, deadline, "clean")
}

pub(super) fn read_for_state(
    conn: &Connection,
    root: &OwnedFd,
    key: &ScopeKey,
    listed: usize,
    deadline: Instant,
    storage_state: &str,
) -> Result<Option<PayloadCoverageProgress>> {
    let Some(job) = load_for_state(conn, key, storage_state)? else {
        return Ok(None);
    };
    let dir = blobs::blob_directory(root, "blobs")?;
    summarize(conn, root, &dir, &job, listed, deadline).map(Some)
}

pub(super) fn verify(
    conn: &Connection,
    root: &OwnedFd,
    dir: &OwnedFd,
    id: [u8; 32],
    deadline: Instant,
    bytes: &mut u64,
) -> Result<BlobFact> {
    let before = stamp(dir, &id)?;
    let found = RecordStore::verified_blob_until(
        conn,
        root,
        *bytes,
        Id {
            kind: Kind::Blob,
            bytes: id,
        },
        Some(deadline),
    )?;
    if let Some((file, length)) = found {
        let checked = fingerprint(&file.metadata()?);
        if before.as_ref() != Some(&checked) || stamp(dir, &id)?.as_ref() != Some(&checked) {
            return Err(StorageError::Corrupt);
        }
        *bytes -= length;
        Ok((Some(length), Some(checked)))
    } else {
        Ok((None, None))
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
) -> Result<PayloadCoverageProgress> {
    let dir = blobs::blob_directory(root, "blobs")?;
    let mut job = match load(tx, key)? {
        Some(job) => job,
        None => start(tx, key)?,
    };
    if job.cursor >= ids.len() {
        let progress = summarize(tx, root, &dir, &job, ids.len(), deadline)?;
        if progress.assessment != "stale" {
            return Ok(progress);
        }
        job = start(tx, key)?;
    }
    let facts: usize = tx.query_row(
        "SELECT count(*) FROM replication_payload_coverage_facts",
        [],
        |r| r.get(0),
    )?;
    let mut room = MAX_FACTS.checked_sub(facts).ok_or(StorageError::Corrupt)?;
    let mut records = RecordScan::new(tx, key.selection, limits.scan_bytes, ids.is_empty())?;
    let mut bytes = limits.scan_blob_bytes;
    for &record in ids[job.cursor..].iter().take(limit) {
        if Instant::now() >= deadline {
            break;
        }
        let declaration = match records.examine(record) {
            Ok(ExaminedRecord::Present { payload, .. }) => payload,
            Ok(ExaminedRecord::Missing | ExaminedRecord::ScopeMismatch) => {
                job.unknown |= record != key.selection.genesis.bytes;
                None
            }
            Err(StorageError::BudgetExceeded) => break,
            Err(err) => return Err(err),
        };
        if let Some((id, declared)) = declaration {
            let prior: Option<BlobFact> = tx.query_row(
                "SELECT length,stamp FROM replication_payload_coverage_facts WHERE coverage=?1 AND blob_id=?2",
                params![job.id,id], |r| Ok((r.get(0)?,r.get(1)?)),
            ).optional()?;
            let (length, stamp) = if let Some(fact) = prior {
                fact
            } else {
                room = room.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
                match verify(tx, root, &dir, id, deadline, &mut bytes) {
                    Ok(fact) => fact,
                    Err(StorageError::BudgetExceeded) => break,
                    Err(err) => return Err(err),
                }
            };
            tx.execute(
                "INSERT INTO replication_payload_coverage_facts VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(coverage,blob_id) DO UPDATE SET mismatch=max(mismatch,excluded.mismatch)",
                params![job.id,id,length,stamp,length.is_some_and(|actual| actual != declared)],
            )?;
        }
        job.cursor += 1;
    }
    if tx.execute(
        "UPDATE replication_payload_coverage SET cursor=?2,unknown=?3 WHERE id=?1",
        params![job.id, job.cursor, job.unknown],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    summarize(tx, root, &dir, &job, ids.len(), deadline)
}

pub(super) fn prepare_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < PAYLOAD_COVERAGE_SCHEMA_VERSION {
        record_coverage::prepare_schema(tx, version)?;
        tx.execute_batch(PAYLOAD_COVERAGE_SCHEMA)?;
        tx.pragma_update(None, "user_version", PAYLOAD_COVERAGE_SCHEMA_VERSION)?;
    }
    Ok(())
}

impl RecordStore {
    /// 確定一覧の本文宣言とローカルBlobを読み、集計の進捗だけを書き込む。
    pub fn run_source_payload_coverage_step(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> std::result::Result<Option<PayloadCoverageProgress>, ListedRecordError> {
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
        let capacity = store.capacity()?;
        if capacity.available
            <= capacity
                .reserved_floor
                .saturating_add(65536 + (limit as u64) * 768)
        {
            return Err(StorageError::Capacity.into());
        }
        let tx = store.conn.transaction().map_err(StorageError::from)?;
        prepare_schema(&tx, version)?;
        let result = step(&tx, &store.dir, &key, &ids, limit, deadline, limits)?;
        tx.commit().map_err(StorageError::from)?;
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cbor::Value,
        id::blob_id,
        storage::{
            evaluation::tests as samples,
            tests::{Temp, fixture},
        },
    };

    #[test]
    fn source_payload_coverage_resumes_after_blob_budget() {
        let temp = Temp::new();
        let path = temp.data();
        let genesis = fixture();
        let bodies = [b"first blob".as_slice(), b"another blob".as_slice()];
        let records = bodies.map(|body| {
            let mut value = samples::rev(&[], body.len() as u64, "listed")
                .body()
                .clone();
            let Value::Map(fields) = &mut value else {
                panic!()
            };
            let payload = &mut fields
                .iter_mut()
                .find(|(key, _)| key == "payload")
                .unwrap()
                .1;
            samples::set(
                payload,
                "blob_id",
                Value::Bytes(blob_id(body).bytes.to_vec()),
            );
            LocalRecord::sign(value, &samples::key()).unwrap()
        });
        let mut writer = temp.store().begin().unwrap();
        writer.insert(&genesis).unwrap();
        for (body, record) in bodies.into_iter().zip(&records) {
            writer.insert(record).unwrap();
            writer.put_blob(blob_id(body), body).unwrap();
        }
        writer.finish().unwrap();
        let name = SourceName::parse("test-source").unwrap();
        SourceRegistration::check(name.clone(), "https://example.org", &[], &[])
            .unwrap()
            .register_stopped(&path)
            .unwrap();
        let selection = Selection {
            knowledge: records[0].revision_references().unwrap().knowledge_id,
            genesis: genesis.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::WithPayloads,
        };
        let mut ids = records.map(|record| record.id().bytes);
        ids.sort_unstable();
        let limits = Limits {
            scan_blob_bytes: bodies[1].len() as u64,
            ..Limits::default()
        };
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
                        ids.concat()
                    ],
                )
                .unwrap();
            }
            let report = step(
                &tx,
                &store.dir,
                &key,
                &ids,
                listing::MAX_IDS,
                Instant::now() + Timeouts::default().total,
                limits,
            )
            .unwrap();
            tx.commit().unwrap();
            report
        };
        let partial = run(true);
        assert_eq!(partial.listed_cursor, 1);
        assert!(!partial.finished && partial.result.is_none());
        let resumed = run(false);
        assert_eq!(resumed.listed_cursor, 2);
        assert!(resumed.result.unwrap().complete);
    }
}
