//! 管理者が明示した同期範囲の確定一覧を保存する。

use super::*;
use crate::{
    record::{PROFILE, RecordKind},
    replication::{
        blob as remote_blob, info,
        listing::{self, CheckedPage, Position, Requests, Selection},
        record as remote_record,
        transport::Timeouts,
    },
};
use rusqlite::ToSql;
use std::collections::HashSet;

mod completeness;
mod observation;
mod parents;
mod payload_coverage;
mod public_observation;
mod record_coverage;
mod restore;
mod retry;
mod schedule;
mod validation_coverage;
pub use observation::{DEFAULT_FRESHNESS_SECONDS, DiscoveryStatus};
pub(super) use observation::{FreshnessClock, OBSERVATION_SCHEMA};
pub(super) use parents::PARENT_SCHEMA;
pub use parents::ParentStep;
pub(super) use payload_coverage::PAYLOAD_COVERAGE_SCHEMA;
pub use payload_coverage::PayloadCoverageProgress;
pub(super) use public_observation::PUBLIC_OBSERVATION_SCHEMA;
pub use public_observation::PublicRecordProgress;
pub(super) use record_coverage::RECORD_COVERAGE_SCHEMA;
pub use record_coverage::{MAX_RECORD_COVERAGE_STEP_IDS, RecordCoverageProgress};
pub use restore::LegacyPublicObservationReview;
pub(super) use restore::{
    CheckedRestoreListings, check_detached_coverage_empty, check_detached_relist_evidence,
    check_initial_relist_layout, check_relist_normal_layout, check_relist_staging_evidence,
    check_relist_staging_evidence_prefix, check_reviewed_relist_evidence,
    checked_public_observations, checked_record_attempts, checked_relist_review_clock,
    checked_restore_listings, checked_restore_listings_at, checked_schedule_attempts,
    detach_relist_ledgers, discard_restored_coverage, discard_restored_progress,
    extend_restore_relist_evidence, prepare_relist_normal_layout, stage_restore_relist_candidates,
};
pub(super) use retry::RETRY_SCHEMA;
pub(super) use schedule::checked_schedule_generations;
#[cfg(test)]
pub(super) use schedule::prepare_attempt_schema_for_test;
pub use schedule::{
    ScheduledListingError, ScheduledListingOutcome, SourceSchedule, SourceScheduleStatus,
};
pub(super) use validation_coverage::VALIDATION_COVERAGE_SCHEMA;
pub use validation_coverage::ValidationCoverageProgress;

// 対象の通常版で導入済みのDDLだけで比較用DBを作る。
pub(super) fn prepare_ordinary_reference_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if !(PRE_REGISTRY_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION).contains(&version) {
        return Err(StorageError::UnsupportedFormat);
    }
    prepare_initial_schema_at(tx, version)?;
    if version >= PUBLIC_RECORD_SCHEMA_VERSION {
        public_observation::prepare_record_schema(tx, SCHEMA_VERSION)?;
    } else if version >= PUBLIC_PAYLOAD_SCHEMA_VERSION {
        tx.execute_batch(public_observation::LARGE_PUBLIC_PAYLOAD_SCHEMA)?;
    }
    if version >= SOURCE_SCHEDULE_SCHEMA_VERSION {
        schedule::prepare_schedule_schema(tx, PUBLIC_RECORD_SCHEMA_VERSION)?;
    }
    schedule::prepare_attempt_reference_schema(tx, version)
}

pub(super) use restore::{RESTORE_COVERAGE_TABLES, prepare_staging_reference_schema};

// 初回58の比較基準用memory DBに、通常初期化DDLから57までの
// 同じschema移行と復元保全表DDLを適用する。実データの移行や通常利用の許可ではない。
pub(super) fn prepare_relist_reference_schema(tx: &Transaction<'_>) -> Result<()> {
    schedule::prepare_schedule_schema(tx, SCHEMA_VERSION)?;
    schedule::prepare_schedule_phase_schema(tx, SOURCE_SCHEDULE_SCHEMA_VERSION)?;
    restore::prepare_relist_reference_history_schema(tx)
}

// 復元fixtureでも通常の公開用集計のschema移行を使う。
#[cfg(test)]
pub(super) fn prepare_public_coverage_schema_for_test(
    conn: &mut Connection,
    target: i64,
) -> Result<()> {
    let version = source_registry::schema_version(conn)?;
    let tx = conn.transaction()?;
    if target == PUBLIC_RECORD_SCHEMA_VERSION {
        public_observation::prepare_record_schema(&tx, version)?;
    } else if target == PUBLIC_PAYLOAD_SCHEMA_VERSION && version < target {
        tx.execute_batch(public_observation::LARGE_PUBLIC_PAYLOAD_SCHEMA)?;
        tx.pragma_update(None, "user_version", target)?;
    } else if target != version {
        return Err(StorageError::UnsupportedFormat);
    }
    tx.commit()?;
    Ok(())
}

const MAX_LISTINGS: u32 = 1024;
const MAX_RETAINED_IDS: usize = 100_000;
pub const MAX_RECORD_QUEUE_LIMIT: usize = 500;
pub(super) const SCHEMA: &str = "
CREATE TABLE replication_listings (
 source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
 mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
 snapshot TEXT NOT NULL CHECK(length(snapshot)=56),
 expires_at TEXT NOT NULL CHECK(length(expires_at)=24),
 observed_at TEXT NOT NULL CHECK(length(observed_at)=24),
 record_ids BLOB NOT NULL CHECK(length(record_ids)<=3200000 AND length(record_ids)%32=0),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;";

// schema 41の確定一覧は掲載ID上限が320000 bytesだった。
// 42以降の通常DDLと区別し、旧版の構造照合・移行前検査で共用する。
pub(super) fn complete_listing_schema_41() -> String {
    SCHEMA.replace("length(record_ids)<=3200000", "length(record_ids)<=320000")
}

pub(super) const PROGRESS_SCHEMA: &str = "
CREATE TABLE replication_listing_progress (
 id INTEGER PRIMARY KEY,
 source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
 mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
 snapshot TEXT NOT NULL CHECK(length(snapshot)=56),
 expires_at TEXT NOT NULL CHECK(length(expires_at)=24),
 started_at TEXT NOT NULL CHECK(length(started_at)=24),
 page_size INTEGER NOT NULL CHECK(page_size BETWEEN 1 AND 500),
 UNIQUE(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;
CREATE TABLE replication_listing_pages (
 progress INTEGER NOT NULL REFERENCES replication_listing_progress(id) ON DELETE CASCADE,
 offset INTEGER NOT NULL CHECK(offset BETWEEN 0 AND 99999),
 cursor TEXT NOT NULL CHECK(length(cursor)=56),
 ids BLOB NOT NULL CHECK(length(ids) BETWEEN 32 AND 16000 AND length(ids)%32=0),
 PRIMARY KEY(progress,offset),
 UNIQUE(progress,cursor)
) STRICT;";

pub(super) fn check_schema(conn: &Connection, version: i64) -> Result<()> {
    // 通常schemaへ接続するまでは、形式印だけの変更でも起動を許可しない。
    let staging: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
         WHERE lower(name) IN ('restore_relist_candidates','restore_relist_listing_evidence',
                               'restore_relist_observation_evidence','restore_relist_progress_evidence',
                               'restore_relist_page_evidence','restore_relist_frontier_evidence',
                               'restore_relist_attempt_evidence','restore_relist_schedule_evidence',
                               'restore_relist_resolution','restore_relist_review_clock'))",
        [],
        |row| row.get(0),
    )?;
    if staging {
        return Err(StorageError::UnsupportedFormat);
    }
    check_operational_schema(conn, version)
}

// 復元準備の再検査専用。通常利用の形式検査は必ずcheck_schemaを通す。
pub(super) fn check_operational_schema(conn: &Connection, version: i64) -> Result<()> {
    for (table, supported_since) in [
        ("replication_listings", COMPLETE_LISTING_SCHEMA_VERSION),
        (
            "replication_listing_progress",
            LISTING_PROGRESS_SCHEMA_VERSION,
        ),
        ("replication_listing_pages", LISTING_PROGRESS_SCHEMA_VERSION),
        ("replication_record_attempts", RECORD_RETRY_SCHEMA_VERSION),
        (
            "replication_parent_frontier",
            PARENT_FRONTIER_SCHEMA_VERSION,
        ),
        (
            "replication_listing_observations",
            LISTING_OBSERVATION_SCHEMA_VERSION,
        ),
        (
            "replication_record_coverage",
            RECORD_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_record_coverage_queue",
            RECORD_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_payload_coverage",
            PAYLOAD_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_payload_coverage_facts",
            PAYLOAD_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_validation_coverage",
            VALIDATION_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_validation_coverage_queue",
            VALIDATION_COVERAGE_SCHEMA_VERSION,
        ),
        (
            "replication_validation_coverage_evidence",
            VALIDATION_COVERAGE_SCHEMA_VERSION,
        ),
        ("replication_public_sources", SCHEMA_VERSION),
        ("replication_public_scopes", SCHEMA_VERSION),
        (
            "replication_public_payload_steps",
            PUBLIC_PAYLOAD_SCHEMA_VERSION,
        ),
        (
            "replication_public_payload_missing",
            PUBLIC_PAYLOAD_SCHEMA_VERSION,
        ),
        (
            "replication_public_record_steps",
            PUBLIC_RECORD_SCHEMA_VERSION,
        ),
        (
            "replication_public_record_queue",
            PUBLIC_RECORD_SCHEMA_VERSION,
        ),
        ("replication_schedules", SOURCE_SCHEDULE_SCHEMA_VERSION),
        (
            "replication_schedule_attempts",
            SOURCE_ATTEMPT_SCHEMA_VERSION,
        ),
    ] {
        let present: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [table],
            |row| row.get(0),
        )?;
        if present != (version >= supported_since) {
            return Err(StorageError::Corrupt);
        }
    }
    if version >= PUBLIC_PAYLOAD_SCHEMA_VERSION {
        let triggers: usize = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='trigger'
             AND name IN ('replication_public_payload_visibility','replication_public_payload_replace')",
            [],
            |row| row.get(0),
        )?;
        if triggers != 2 {
            return Err(StorageError::Corrupt);
        }
    }
    if version >= SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION {
        let trigger: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger'
             AND name='replication_schedule_payload_removed')",
            [],
            |row| row.get(0),
        )?;
        if !trigger {
            return Err(StorageError::Corrupt);
        }
    }
    if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        let trigger: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger'
             AND name='replication_schedule_listing_changed')",
            [],
            |row| row.get(0),
        )?;
        if !trigger {
            return Err(StorageError::Corrupt);
        }
    }
    if version >= PUBLIC_RECORD_SCHEMA_VERSION {
        let triggers: usize = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='trigger'
             AND name IN ('replication_public_record_visibility','replication_public_record_replace')",
            [],
            |row| row.get(0),
        )?;
        if triggers != 2 {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

fn upgrade(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version >= RECORD_RETRY_SCHEMA_VERSION {
        return Ok(());
    }
    if version < LISTING_PROGRESS_SCHEMA_VERSION {
        if version == COMPLETE_LISTING_SCHEMA_VERSION {
            tx.execute_batch(
                "ALTER TABLE replication_listings RENAME TO replication_listings_41;",
            )?;
        }
        tx.execute_batch(SCHEMA)?;
        if version == COMPLETE_LISTING_SCHEMA_VERSION {
            tx.execute_batch(
                "INSERT INTO replication_listings SELECT * FROM replication_listings_41;
                 DROP TABLE replication_listings_41;",
            )?;
        }
        tx.execute_batch(PROGRESS_SCHEMA)?;
    }
    tx.execute_batch(RETRY_SCHEMA)?;
    tx.pragma_update(None, "user_version", RECORD_RETRY_SCHEMA_VERSION)?;
    Ok(())
}

pub enum ListingOutcome {
    Complete(Vec<Id>),
    Partial { count: usize, expires_at: String },
}

pub enum ListingRunError {
    Storage(StorageError),
    Remote(info::Error),
}

impl From<StorageError> for ListingRunError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<info::Error> for ListingRunError {
    fn from(error: info::Error) -> Self {
        Self::Remote(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ListedRecordOutcome {
    Stored,
    AlreadyStored,
}

pub enum NextListedRecordOutcome {
    Fetched(Id, ListedRecordOutcome),
    Waiting(usize),
    Empty,
}

#[derive(Clone, Copy)]
struct BlobDeclaration {
    id: Id,
    length: u64,
}

pub enum ListedRecordError {
    Storage(StorageError),
    NotListed,
    NoListing,
    ChildNotStored,
    NotRequiredParent,
    BlobNeedsPayloadMode,
    BlobNeedsRevision,
    BlobLength,
    BlobRemote(info::Error),
    Remote(remote_record::Error),
}

impl From<StorageError> for ListedRecordError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<remote_record::Error> for ListedRecordError {
    fn from(error: remote_record::Error) -> Self {
        Self::Remote(error)
    }
}

pub struct RecordQueue {
    pub listed_count: usize,
    pub locally_present_count: usize,
    pub missing_ids: Vec<Id>,
    pub waiting_count: usize,
    pub waiting_records: Vec<retry::WaitingRecord>,
    first_ready: Option<Id>,
    next_ready_at: Option<i64>,
}

struct ScopeKey {
    source_generation: i64,
    selection: Selection,
    scope: &'static str,
    mode: &'static str,
}

impl ScopeKey {
    fn load(conn: &Connection, name: &SourceName, selection: Selection) -> Result<Self> {
        if selection.knowledge.kind != Kind::Knowledge || selection.genesis.kind != Kind::Record {
            return Err(StorageError::Corrupt);
        }
        Ok(Self {
            source_generation: conn.query_row(
                "SELECT generation FROM replication_sources WHERE name=?1",
                [name.as_str()],
                |row| row.get(0),
            )?,
            selection,
            scope: selection.scope.as_str(),
            mode: selection.mode.as_str(),
        })
    }

    fn record_params<'a>(&'a self, id: &'a [u8; 32]) -> [&'a dyn ToSql; 7] {
        let [source, profile, knowledge, genesis, scope, mode] = self.params();
        [source, profile, knowledge, genesis, scope, mode, id]
    }

    fn params(&self) -> [&dyn ToSql; 6] {
        [
            &self.source_generation,
            &PROFILE,
            &self.selection.knowledge.bytes,
            &self.selection.genesis.bytes,
            &self.scope,
            &self.mode,
        ]
    }
}

struct Progress {
    key: i64,
    page_size: usize,
    started_at: String,
    position: Position,
    ids: Vec<Id>,
    cursors: HashSet<String>,
}

pub(super) fn clock(conn: &Connection) -> Result<String> {
    Ok(
        conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')", [], |r| {
            r.get(0)
        })?,
    )
}

fn progress_key(conn: &Connection, key: &ScopeKey) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT id FROM replication_listing_progress WHERE source_generation=?1 AND profile=?2
             AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            key.params(),
            |row| row.get(0),
        )
        .optional()?)
}

fn load_progress(conn: &Connection, key: i64) -> Result<Progress> {
    let (snapshot, expiry, started_at, page_size): (String, String, String, usize) = conn
        .query_row(
            "SELECT snapshot,expires_at,started_at,page_size FROM replication_listing_progress
             WHERE id=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    if super::listing::parse_token(&snapshot, "st1_").is_none()
        || !listing::valid_expiry(&expiry)
        || !listing::valid_expiry(&started_at)
        || started_at >= expiry
        || !(1..=listing::MAX_PAGE_SIZE).contains(&page_size)
    {
        return Err(StorageError::Corrupt);
    }
    let mut statement = conn.prepare(
        "SELECT offset,cursor,ids FROM replication_listing_pages WHERE progress=?1 ORDER BY offset",
    )?;
    let mut rows = statement.query([key])?;
    let mut ids: Vec<Id> = Vec::new();
    let mut cursors = HashSet::new();
    let mut cursor = String::new();
    while let Some(row) = rows.next()? {
        let offset: usize = row.get(0)?;
        cursor = row.get(1)?;
        let bytes: Vec<u8> = row.get(2)?;
        if offset != ids.len()
            || bytes.is_empty()
            || bytes.len() > page_size * 32
            || super::listing::parse_token(&cursor, "cu1_").is_none()
            || !cursors.insert(cursor.clone())
            || ids.len() + bytes.len() / 32 > MAX_RETAINED_IDS
        {
            return Err(StorageError::Corrupt);
        }
        for chunk in bytes.chunks(32) {
            let bytes = chunk.try_into().map_err(|_| StorageError::Corrupt)?;
            if ids.last().is_some_and(|id| id.bytes >= bytes) {
                return Err(StorageError::Corrupt);
            }
            ids.push(Id {
                kind: Kind::Record,
                bytes,
            });
        }
    }
    if ids.is_empty() {
        return Err(StorageError::Corrupt);
    }
    Ok(Progress {
        key,
        page_size,
        started_at,
        position: Position {
            snapshot,
            expiry,
            cursor,
        },
        ids,
        cursors,
    })
}

// 確定一覧の期限は形式だけを確認する。期限経過は取得対象の失効ではない。
fn check_listing_header(snapshot: &str, expiry: &str, observed: &str) -> Result<()> {
    if super::listing::parse_token(snapshot, "st1_").is_none()
        || !listing::valid_expiry(expiry)
        || !listing::valid_expiry(observed)
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

struct CompleteListing {
    snapshot: String,
    ids: Vec<[u8; 32]>,
}

// 旧schemaでは表自体が存在しない。新しい通常schemaへ接続するまで
// 起動検査はこの表のある領域を拒否する。
fn relist_candidates_present(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
         WHERE lower(name)='restore_relist_candidates')",
        [],
        |row| row.get(0),
    )?)
}

fn relist_pending(conn: &Connection, key: &ScopeKey) -> Result<bool> {
    if !relist_candidates_present(conn)? {
        return Ok(false);
    }
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.restore_relist_candidates
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
           AND genesis=?4 AND scope=?5 AND mode=?6)",
        key.params(),
        |row| row.get(0),
    )?)
}

fn require_relist_ready(conn: &Connection, key: &ScopeKey) -> Result<()> {
    if relist_pending(conn, key)? {
        return Err(StorageError::RestoreRelistPending);
    }
    Ok(())
}

fn checked_complete_listing(conn: &Connection, key: &ScopeKey) -> Result<Option<CompleteListing>> {
    require_relist_ready(conn, key)?;
    load_complete_listing(conn, key)
}

// 復元準備の分類だけは保存済み候補から独立に旧一覧を検査する。
fn load_complete_listing(conn: &Connection, key: &ScopeKey) -> Result<Option<CompleteListing>> {
    if source_registry::schema_version(conn)? < COMPLETE_LISTING_SCHEMA_VERSION {
        return Ok(None);
    }
    let saved = conn
        .query_row(
            "SELECT snapshot,expires_at,observed_at,
                    CASE WHEN length(record_ids)<=?7 THEN record_ids END
             FROM replication_listings WHERE source_generation=?1 AND profile=?2
             AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.scope,
                key.mode,
                32 * MAX_RETAINED_IDS,
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((snapshot, expiry, observed, bytes)) = saved else {
        return Ok(None);
    };
    check_listing_header(&snapshot, &expiry, &observed)?;
    let bytes = bytes.ok_or(StorageError::Corrupt)?;
    let chunks = bytes.chunks_exact(32);
    if !chunks.remainder().is_empty() {
        return Err(StorageError::Corrupt);
    }
    let ids: Vec<[u8; 32]> = chunks
        .map(|chunk| chunk.try_into().expect("32-byte chunk"))
        .collect();
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(StorageError::Corrupt);
    }
    Ok(Some(CompleteListing { snapshot, ids }))
}

fn complete_listing_ids(conn: &Connection, key: &ScopeKey) -> Result<Option<Vec<[u8; 32]>>> {
    Ok(checked_complete_listing(conn, key)?.map(|saved| saved.ids))
}

fn record_queue(conn: &Connection, key: &ScopeKey, limit: usize) -> Result<Option<RecordQueue>> {
    let Some(ids) = complete_listing_ids(conn, key)? else {
        return Ok(None);
    };
    let mut statement = conn.prepare("SELECT EXISTS(SELECT 1 FROM records WHERE id=?1)")?;
    let now = retry::clock(conn)?;
    let attempts = retry::load(conn, key)?;
    let mut queue = RecordQueue {
        listed_count: ids.len(),
        locally_present_count: 0,
        missing_ids: Vec::new(),
        waiting_count: 0,
        waiting_records: Vec::new(),
        first_ready: None,
        next_ready_at: None,
    };
    for bytes in ids {
        let present: bool = statement.query_row([&bytes], |row| row.get(0))?;
        if present {
            queue.locally_present_count += 1;
            continue;
        }
        let id = Id {
            kind: Kind::Record,
            bytes,
        };
        if queue.missing_ids.len() < limit {
            queue.missing_ids.push(id);
        }
        if let Some(attempt) = attempts.get(&bytes).filter(|attempt| attempt.waiting(now)) {
            queue.waiting_count += 1;
            if let Some(next) = attempt.retry_at() {
                queue.next_ready_at = Some(
                    queue
                        .next_ready_at
                        .map_or(next, |current| current.min(next)),
                );
            }
            if queue.waiting_records.len() < limit {
                queue
                    .waiting_records
                    .push(retry::WaitingRecord::new(id, attempt));
            }
        } else {
            queue.first_ready.get_or_insert(id);
        }
    }
    Ok(Some(queue))
}

#[derive(Default)]
struct FetchPolicy {
    expected_kind: Option<RecordKind>,
    manual: bool,
    deadline: Option<std::time::Instant>,
}

fn check_parent(
    record: &LocalRecord,
    selection: Selection,
    kind: RecordKind,
    genesis: Option<&LocalRecord>,
) -> std::result::Result<(), remote_record::Error> {
    remote_record::check_scope(record, selection)?;
    if record.kind() != kind {
        return Err(remote_record::Error::ScopeMismatch);
    }
    if kind == RecordKind::Revision {
        if let Some(genesis) = genesis {
            record
                .check_genesis(genesis)
                .map_err(remote_record::Error::Record)?;
        }
    }
    Ok(())
}

impl RecordStore {
    /// 停止中の同じ排他を保持したまま、照合に使う同期元を返す。
    pub fn source_for_listing(&self, name: &SourceName) -> Result<Option<SourceRegistration>> {
        match self.startup_state()? {
            StartupState::Clean => (),
            StartupState::NeedsReview => return Err(StorageError::NeedsReview),
            StartupState::InspectionPending => return Err(StorageError::InspectionPending),
        }
        if cleanup::pending(&self.conn, self.limits.sql_inspection)? {
            return Err(StorageError::CleanupPending);
        }
        if source_registry::schema_version(&self.conn)? == PRE_REGISTRY_SCHEMA_VERSION {
            return Ok(None);
        }
        source_registry::load(&self.conn, name)
    }

    fn source_scope(&self, source: &SourceRegistration, selection: Selection) -> Result<ScopeKey> {
        if self.source_for_listing(source.name())?.as_ref() != Some(source) {
            return Err(StorageError::SourceNameConflict);
        }
        ScopeKey::load(&self.conn, source.name(), selection)
    }

    /// 停止中の確定一覧と通常保存領域から未取得IDを求める。
    pub fn read_source_record_queue(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        limit: usize,
    ) -> Result<Option<RecordQueue>> {
        if !(1..=MAX_RECORD_QUEUE_LIMIT).contains(&limit) {
            return Err(StorageError::BudgetExceeded);
        }
        Self::read_stopped_snapshot(path, |conn| {
            if source_registry::schema_version(conn)? < COMPLETE_LISTING_SCHEMA_VERSION
                || source_registry::load(conn, name)?.is_none()
            {
                return Ok(None);
            }
            let key = ScopeKey::load(conn, name, selection)?;
            record_queue(conn, &key, limit)
        })
    }

    /// 同じ排他下で未取得の先頭一件を選び、通常の保存経路へ渡す。
    pub fn fetch_next_listed_record(
        self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
    ) -> std::result::Result<NextListedRecordOutcome, ListedRecordError> {
        let key = self.source_scope(source, selection)?;
        let queue = record_queue(&self.conn, &key, 1)?.ok_or(ListedRecordError::NoListing)?;
        let Some(id) = queue.first_ready else {
            return Ok(if queue.waiting_count > 0 {
                NextListedRecordOutcome::Waiting(queue.waiting_count)
            } else {
                NextListedRecordOutcome::Empty
            });
        };
        let outcome =
            self.fetch_record_with_attempt(source, ca, &key, id, FetchPolicy::default())?;
        Ok(NextListedRecordOutcome::Fetched(id, outcome))
    }

    /// 確定一覧または保存済みの探索で到達したRevisionから、直接依存する一件を取得する。
    pub fn fetch_listed_record_parent(
        self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        child: Id,
        parent: Id,
    ) -> std::result::Result<ListedRecordOutcome, ListedRecordError> {
        if child.kind != Kind::Record || parent.kind != Kind::Record {
            return Err(ListedRecordError::NotRequiredParent);
        }
        let key = self.source_scope(source, selection)?;
        let ids = complete_listing_ids(&self.conn, &key)?.ok_or(ListedRecordError::NoListing)?;
        if ids.binary_search(&child.bytes).is_err() && !parents::expanded(&self.conn, &key, child)?
        {
            return Err(ListedRecordError::NotListed);
        }
        let child = self
            .record(child)?
            .ok_or(ListedRecordError::ChildNotStored)?;
        remote_record::check_scope(&child, selection)?;
        if child.kind() != RecordKind::Revision {
            return Err(ListedRecordError::NotRequiredParent);
        }
        let parents = child.parents().map_err(remote_record::Error::Record)?;
        let kind = if parents.binary_search(&parent.bytes).is_ok() {
            RecordKind::Revision
        } else if parent == selection.genesis {
            RecordKind::Genesis
        } else {
            return Err(ListedRecordError::NotRequiredParent);
        };

        let genesis = self.record(selection.genesis)?;
        if let Some(genesis) = &genesis {
            child
                .check_genesis(genesis)
                .map_err(remote_record::Error::Record)?;
        }
        if let Some(record) = self.record(parent)? {
            check_parent(&record, selection, kind, genesis.as_ref())?;
            return Ok(ListedRecordOutcome::AlreadyStored);
        }
        self.fetch_record_with_attempt(
            source,
            ca,
            &key,
            parent,
            FetchPolicy {
                expected_kind: Some(kind),
                manual: true,
                ..Default::default()
            },
        )
    }

    fn fetch_record_with_attempt(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        key: &ScopeKey,
        id: Id,
        policy: FetchPolicy,
    ) -> std::result::Result<ListedRecordOutcome, ListedRecordError> {
        let version = source_registry::schema_version(&self.conn)?;
        self.listing_write_capacity(version, 0)?;
        let attempts = retry::start(&mut self.conn, key, id, version, policy.manual)?;
        let record = match self.checked_remote_record(source, ca, key.selection, id, policy) {
            Ok(record) => record,
            Err(ListedRecordError::Remote(error)) => {
                retry::fail(&self.conn, key, id, attempts, &error)?;
                return Err(error.into());
            }
            Err(error) => return Err(error),
        };
        self.save_remote_record(key, &record, Some(attempts))
    }

    /// 確定一覧の署名済みRevisionにある本文を一件だけ取得・保持する。
    pub fn fetch_listed_blob(
        self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        id: Id,
    ) -> std::result::Result<BlobStored, ListedRecordError> {
        if selection.mode != listing::Mode::WithPayloads {
            return Err(ListedRecordError::BlobNeedsPayloadMode);
        }
        if id.kind != Kind::Record {
            return Err(ListedRecordError::BlobNeedsRevision);
        }
        let key = self.source_scope(source, selection)?;
        let ids = complete_listing_ids(&self.conn, &key)?.ok_or(ListedRecordError::NoListing)?;
        if ids.binary_search(&id.bytes).is_err() {
            return Err(ListedRecordError::NotListed);
        }
        let blob = self.blob_declaration(&key, id)?;
        if let Some(stored) = self.verified_listed_blob(blob)? {
            return Ok(stored);
        }
        self.fetch_missing_listed_blob(source, ca, selection, blob, |_, _| Ok(()))
    }

    fn blob_declaration(
        &self,
        key: &ScopeKey,
        id: Id,
    ) -> std::result::Result<BlobDeclaration, ListedRecordError> {
        let selection = key.selection;
        let revision = self.record(id)?.ok_or(ListedRecordError::ChildNotStored)?;
        remote_record::check_scope(&revision, selection)?;
        let (blob, declared) = revision
            .payload()
            .map_err(remote_record::Error::Record)?
            .ok_or(ListedRecordError::BlobNeedsRevision)?;
        if let Some(genesis) = self.record(selection.genesis)? {
            revision
                .check_genesis(&genesis)
                .map_err(remote_record::Error::Record)?;
        }

        Ok(BlobDeclaration {
            id: Id {
                kind: Kind::Blob,
                bytes: blob,
            },
            length: declared,
        })
    }

    fn verified_listed_blob(
        &self,
        blob: BlobDeclaration,
    ) -> std::result::Result<Option<BlobStored>, ListedRecordError> {
        let found =
            Self::verified_blob(&self.conn, &self.dir, self.limits.scan_blob_bytes, blob.id)?;
        match found {
            Some((_, actual)) if actual != blob.length => Err(ListedRecordError::BlobLength),
            Some((_, actual)) => Ok(Some(BlobStored {
                id: blob.id,
                byte_length: actual,
                newly_retained: false,
            })),
            None => Ok(None),
        }
    }

    fn fetch_missing_listed_blob(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        blob: BlobDeclaration,
        on_remote_failure: impl FnOnce(&mut Self, &info::Error) -> Result<()>,
    ) -> std::result::Result<BlobStored, ListedRecordError> {
        self.blob_write_reserve(0, 0, 0)?;
        let bytes = match remote_blob::fetch(
            source.endpoint(),
            ca,
            selection,
            blob.id,
            self.limits.max_blob_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                on_remote_failure(&mut self, &error)?;
                return Err(ListedRecordError::BlobRemote(error));
            }
        };
        let mut writer = self.begin()?;
        match writer.put_blob(blob.id, &bytes[..]) {
            Ok(stored) => {
                writer.finish()?;
                // 正しいBlob IDの本文は、宣言長に反していても評価根拠として保持する。
                if stored.byte_length != blob.length {
                    return Err(ListedRecordError::BlobLength);
                }
                Ok(stored)
            }
            Err(
                error @ (StorageError::BlobHashMismatch
                | StorageError::Capacity
                | StorageError::BudgetExceeded),
            ) => {
                writer.finish()?;
                Err(error.into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// 確定一覧の一件を受信側で局所検査し、通常の保存writerへ渡す。
    pub fn fetch_listed_record(
        self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        id: Id,
    ) -> std::result::Result<ListedRecordOutcome, ListedRecordError> {
        if id.kind != Kind::Record
            || selection.knowledge.kind != Kind::Knowledge
            || selection.genesis.kind != Kind::Record
        {
            return Err(remote_record::Error::ScopeMismatch.into());
        }
        let key = self.source_scope(source, selection)?;
        if complete_listing_ids(&self.conn, &key)?
            .is_none_or(|ids| ids.binary_search(&id.bytes).is_err())
        {
            return Err(ListedRecordError::NotListed);
        }
        if let Some(record) = self.record(id)? {
            remote_record::check_scope(&record, selection)?;
            return Ok(ListedRecordOutcome::AlreadyStored);
        }
        let record =
            self.checked_remote_record(source, ca, selection, id, FetchPolicy::default())?;
        self.save_remote_record(&key, &record, None)
    }

    fn checked_remote_record(
        &self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        id: Id,
        policy: FetchPolicy,
    ) -> std::result::Result<LocalRecord, ListedRecordError> {
        let record = remote_record::fetch(source.endpoint(), ca, selection, id, policy.deadline)?;
        if policy
            .expected_kind
            .is_some_and(|kind| record.kind() != kind)
        {
            return Err(remote_record::Error::ScopeMismatch.into());
        }
        if record.kind() == RecordKind::Revision {
            if let Some(genesis) = self.record(selection.genesis)? {
                record
                    .check_genesis(&genesis)
                    .map_err(remote_record::Error::Record)?;
            }
        }
        Ok(record)
    }

    fn save_remote_record(
        self,
        key: &ScopeKey,
        record: &LocalRecord,
        attempts: Option<u32>,
    ) -> std::result::Result<ListedRecordOutcome, ListedRecordError> {
        let version = source_registry::schema_version(&self.conn)?;
        let mut writer = self.begin()?;
        match writer.insert_inner(record, "store_record", |tx| {
            if version >= RECORD_RETRY_SCHEMA_VERSION {
                retry::clear(tx, key, &record.id().bytes)?;
            }
            Ok(())
        }) {
            Ok(true) => {
                writer.finish()?;
                Ok(ListedRecordOutcome::Stored)
            }
            Ok(false) => {
                writer.finish()?;
                Ok(ListedRecordOutcome::AlreadyStored)
            }
            Err(error @ (StorageError::BudgetExceeded | StorageError::Capacity)) => {
                if let Some(attempts) = attempts {
                    let reason = match error {
                        StorageError::BudgetExceeded => "storage_budget",
                        _ => "storage_capacity",
                    };
                    retry::finish_failure(
                        &writer.store.conn,
                        key,
                        record.id(),
                        attempts,
                        reason,
                        None,
                    )?;
                }
                writer.finish()?;
                Err(error.into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// 停止中の排他下で、照合済みのページ境界から一覧の照合を進める。
    pub fn run_source_listing(
        &mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        page_size: usize,
    ) -> std::result::Result<ListingOutcome, ListingRunError> {
        let key = self.source_scope(source, selection)?;
        let version = source_registry::schema_version(&self.conn)?;
        // 再照合前の保全処理が接続されるまでは、旧一覧の不整合を
        // 部分ページの再開や新一覧による上書きで消さない。
        let _ = checked_complete_listing(&self.conn, &key)?;
        self.listing_write_capacity(version, 0)?;
        observation::start(&mut self.conn, &key, version)?;
        let result = self.continue_source_listing(source, ca, &key, page_size);
        match &result {
            Ok(ListingOutcome::Complete(_)) => (),
            Ok(ListingOutcome::Partial { .. }) => {
                let tx = self.conn.transaction().map_err(StorageError::from)?;
                let before = public_observation::facts(&tx, &key)?;
                observation::finish(&tx, &key, "incomplete", Some("job_budget"), before)?;
                tx.commit().map_err(StorageError::from)?;
            }
            Err(error @ ListingRunError::Remote(_)) => {
                observation::fail(&mut self.conn, &key, error)?;
            }
            Err(error @ ListingRunError::Storage(_)) => {
                // 現在の失敗理由を優先し、観測の更新に失敗した場合は開始時の未完了を保つ。
                let _ = observation::fail(&mut self.conn, &key, error);
            }
        }
        result
    }

    fn continue_source_listing(
        &mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        key: &ScopeKey,
        page_size: usize,
    ) -> std::result::Result<ListingOutcome, ListingRunError> {
        let mut requests = Requests::start(
            source.endpoint(),
            ca,
            Timeouts::default(),
            key.selection,
            page_size,
        )?;
        let mut progress = None;
        if let Some(id) = progress_key(&self.conn, key)? {
            match load_progress(&self.conn, id) {
                Ok(saved) => progress = Some(saved),
                Err(StorageError::Corrupt) => self.discard_listing_progress(id)?,
                Err(error) => return Err(error.into()),
            }
        }
        let mut seen_this_job = 0;
        let mut restarted_after_conflict = false;
        loop {
            let now = clock(&self.conn)?;
            if progress.as_ref().is_some_and(|saved| {
                now >= saved.position.expiry
                    || now < saved.started_at
                    || saved.page_size > requests.max_page_size
            }) {
                let saved = progress.take().expect("checked progress");
                self.discard_listing_progress(saved.key)?;
            }
            let size = progress
                .as_ref()
                .map_or(requests.page_size, |saved| saved.page_size);
            if seen_this_job + size > listing::MAX_IDS || requests.budget_reached() {
                return partial(progress.as_ref());
            }
            let after = progress.as_ref().map(|saved| &saved.position);
            let previous = progress
                .as_ref()
                .and_then(|saved| saved.ids.last())
                .map(|id| id.bytes);
            let page = match requests.page(size, after, previous) {
                Ok(page) => page,
                Err(info::Error::HttpStatus(409)) if progress.is_some() => {
                    let saved = progress.take().expect("checked progress");
                    self.discard_listing_progress(saved.key)?;
                    if restarted_after_conflict {
                        return Err(info::Error::HttpStatus(409).into());
                    }
                    restarted_after_conflict = true;
                    continue;
                }
                Err(info::Error::Transport(_) | info::Error::PolicyLimit)
                    if requests.budget_reached() && progress.is_some() =>
                {
                    return partial(progress.as_ref());
                }
                Err(error) => return Err(error.into()),
            };
            seen_this_job += page.ids.len();
            let now = clock(&self.conn)?;
            if now >= page.expiry
                || progress
                    .as_ref()
                    .is_some_and(|saved| now < saved.started_at)
            {
                if let Some(saved) = progress {
                    self.discard_listing_progress(saved.key)?;
                }
                return Err(info::Error::Malformed.into());
            }
            let offset = progress.as_ref().map_or(0, |saved| saved.ids.len());
            let total = offset + page.ids.len();
            if total > MAX_RETAINED_IDS || total == MAX_RETAINED_IDS && page.next.is_some() {
                return Err(info::Error::PolicyLimit.into());
            }
            if page.next.as_ref().is_some_and(|cursor| {
                progress
                    .as_ref()
                    .is_some_and(|saved| saved.cursors.contains(cursor))
            }) {
                return Err(info::Error::Malformed.into());
            }
            let Some(next) = &page.next else {
                let progress_id = progress.as_ref().map(|saved| saved.key);
                let mut ids = progress.map_or_else(Vec::new, |saved| saved.ids);
                ids.extend(&page.ids);
                self.commit_listing(key, &page, &ids, progress_id)?;
                return Ok(ListingOutcome::Complete(ids));
            };
            let id =
                self.save_listing_page(key, &page, now.as_str(), size, progress.as_ref(), next)?;
            let saved = progress.get_or_insert_with(|| Progress {
                key: id,
                page_size: size,
                started_at: now,
                position: Position {
                    snapshot: page.snapshot.clone(),
                    expiry: page.expiry.clone(),
                    cursor: String::new(),
                },
                ids: Vec::new(),
                cursors: HashSet::new(),
            });
            saved.position.cursor.clone_from(next);
            saved.cursors.insert(next.clone());
            saved.ids.extend(page.ids);
        }
    }

    fn listing_write_capacity(&self, version: i64, bytes: usize) -> Result<()> {
        let old_bytes: u64 = if version == COMPLETE_LISTING_SCHEMA_VERSION {
            self.conn.query_row(
                "SELECT coalesce(sum(length(record_ids)),0) FROM replication_listings",
                [],
                |row| row.get(0),
            )?
        } else {
            0
        };
        let capacity = self.capacity()?;
        let headroom = 65536 + 4 * bytes as u64 + 3 * old_bytes;
        if capacity.available <= capacity.reserved_floor.saturating_add(headroom) {
            return Err(StorageError::Capacity);
        }
        Ok(())
    }

    fn discard_listing_progress(&mut self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM replication_listing_progress WHERE id=?1", [id])?;
        Ok(())
    }

    fn save_listing_page(
        &mut self,
        key: &ScopeKey,
        page: &CheckedPage,
        now: &str,
        size: usize,
        saved: Option<&Progress>,
        next: &str,
    ) -> Result<i64> {
        let bytes: Vec<u8> = page.ids.iter().flat_map(|id| id.bytes).collect();
        let version = source_registry::schema_version(&self.conn)?;
        self.listing_write_capacity(version, bytes.len())?;
        let offset = saved.map_or(0, |saved| saved.ids.len());
        let tx = self.conn.transaction()?;
        upgrade(&tx, version)?;
        let id = if let Some(saved) = saved {
            saved.key
        } else {
            let count: u32 = tx.query_row(
                "SELECT count(*) FROM (SELECT 1 FROM replication_listing_progress LIMIT ?1)",
                [MAX_LISTINGS],
                |row| row.get(0),
            )?;
            if count >= MAX_LISTINGS {
                return Err(StorageError::BudgetExceeded);
            }
            tx.execute(
                "INSERT INTO replication_listing_progress
                 (source_generation,profile,knowledge,genesis,scope,mode,snapshot,expires_at,started_at,page_size)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    key.source_generation,
                    PROFILE,
                    key.selection.knowledge.bytes,
                    key.selection.genesis.bytes,
                    key.scope,
                    key.mode,
                    page.snapshot,
                    page.expiry,
                    now,
                    size,
                ],
            )?;
            tx.last_insert_rowid()
        };
        tx.execute(
            "INSERT INTO replication_listing_pages(progress,offset,cursor,ids) VALUES(?1,?2,?3,?4)",
            params![id, offset, next, bytes],
        )?;
        tx.commit()?;
        Ok(id)
    }

    fn commit_listing(
        &mut self,
        key: &ScopeKey,
        page: &CheckedPage,
        ids: &[Id],
        progress_id: Option<i64>,
    ) -> Result<()> {
        let bytes: Vec<u8> = ids.iter().flat_map(|id| id.bytes).collect();
        let version = source_registry::schema_version(&self.conn)?;
        self.listing_write_capacity(version, bytes.len())?;
        let tx = self.conn.transaction()?;
        require_relist_ready(&tx, key)?;
        upgrade(&tx, version)?;
        let count: u32 = tx.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM replication_listings LIMIT ?1)",
            [MAX_LISTINGS],
            |row| row.get(0),
        )?;
        let before = public_observation::facts(&tx, key)?;
        let changed = tx.execute(
            "INSERT INTO replication_listings
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8,strftime('%Y-%m-%dT%H:%M:%fZ','now'),?9
             WHERE ?10 OR EXISTS (
                 SELECT 1 FROM replication_listings WHERE source_generation=?1 AND profile=?2
                 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6
             )
             ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode) DO UPDATE SET
                 snapshot=excluded.snapshot, expires_at=excluded.expires_at,
                 observed_at=excluded.observed_at, record_ids=excluded.record_ids",
            params![
                key.source_generation,
                PROFILE,
                &key.selection.knowledge.bytes,
                &key.selection.genesis.bytes,
                key.scope,
                key.mode,
                page.snapshot,
                page.expiry,
                bytes,
                count < MAX_LISTINGS,
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::BudgetExceeded);
        }
        if let Some(id) = progress_id {
            tx.execute("DELETE FROM replication_listing_progress WHERE id=?1", [id])?;
        }
        parents::clear(&tx, key)?;
        if version >= RECORD_COVERAGE_SCHEMA_VERSION {
            record_coverage::clear(&tx, key)?;
        }
        if version >= PAYLOAD_COVERAGE_SCHEMA_VERSION {
            payload_coverage::clear(&tx, key)?;
        }
        if version >= VALIDATION_COVERAGE_SCHEMA_VERSION {
            validation_coverage::clear(&tx, key)?;
        }
        retry::prune(&tx, key, ids)?;
        observation::finish(&tx, key, "success", None, before)?;
        tx.commit()?;
        Ok(())
    }
}

fn partial(progress: Option<&Progress>) -> std::result::Result<ListingOutcome, ListingRunError> {
    match progress {
        Some(saved) => Ok(ListingOutcome::Partial {
            count: saved.ids.len(),
            expires_at: saved.position.expiry.clone(),
        }),
        None => Err(info::Error::PolicyLimit.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests::Temp;

    #[test]
    fn inconsistent_complete_listing_is_not_reused_or_overwritten() {
        let temp = Temp::new();
        drop(temp.store());
        let path = temp.data();
        let name = SourceName::parse("test-source").unwrap();
        let source =
            SourceRegistration::check(name.clone(), "https://example.org", &[], &[]).unwrap();
        source.register_stopped(&path).unwrap();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: [0; 32],
            },
            genesis: Id {
                kind: Kind::Record,
                bytes: [0; 32],
            },
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        RecordStore::set_source_schedule(&path, &name, selection, std::num::NonZeroU32::new(60))
            .unwrap()
            .unwrap();
        // 通常の起動検査を完了した保存領域で一覧検査そのものを確認する。
        let open_checked = || {
            let store = RecordStore::open(&path, Limits::default()).unwrap();
            assert_eq!(store.startup_state().unwrap(), StartupState::Clean);
            assert_eq!(
                store.source_for_listing(&name).unwrap().as_ref(),
                Some(&source)
            );
            store
        };
        let mut store = open_checked();
        let key = ScopeKey::load(&store.conn, &name, selection).unwrap();
        let other = ScopeKey::load(
            &store.conn,
            &name,
            Selection {
                mode: listing::Mode::WithPayloads,
                ..selection
            },
        )
        .unwrap();
        let snapshot = format!("st1_{}", "a".repeat(52));
        for item in [&key, &other] {
            let [source, profile, knowledge, genesis, scope, mode] = item.params();
            store
                .conn
                .execute(
                    "INSERT INTO replication_listings
                     VALUES(?1,?2,?3,?4,?5,?6,?7,'2000-01-01T00:10:00.000Z',
                            '2000-01-01T00:01:00.000Z',zeroblob(32))",
                    params![source, profile, knowledge, genesis, scope, mode, snapshot],
                )
                .unwrap();
        }
        store
            .conn
            .execute_batch(
                "INSERT INTO replication_listing_progress
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,
                        snapshot,'9999-01-01T00:00:00.000Z',observed_at,2
                 FROM replication_listings WHERE mode='metadata';
                 INSERT INTO replication_listing_observations
                 SELECT source_generation,profile,knowledge,genesis,scope,mode,
                        observed_at,observed_at,'success',NULL
                 FROM replication_listings WHERE mode='metadata';",
            )
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE replication_listing_progress SET snapshot=?1",
                [format!("st1_b{}", "a".repeat(51))],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO replication_listing_pages VALUES(1,0,?1,zeroblob(32))",
                [format!("cu1_{}", "a".repeat(52))],
            )
            .unwrap();
        let version = source_registry::schema_version(&store.conn).unwrap();
        assert_eq!(
            complete_listing_ids(&store.conn, &key).unwrap(),
            Some(vec![[0; 32]])
        );
        for damage in [
            "snapshot=printf('%056d',0)",
            "expires_at=printf('%024d',0)",
            "record_ids=zeroblob(64)",
        ] {
            store
                .conn
                .execute(
                    "UPDATE replication_listings SET snapshot=?1,
                     expires_at='2000-01-01T00:10:00.000Z',record_ids=zeroblob(32)
                     WHERE mode='metadata'",
                    [&snapshot],
                )
                .unwrap();
            store
                .conn
                .execute_batch(&format!(
                    "UPDATE replication_listings SET {damage} WHERE mode='metadata'"
                ))
                .unwrap();
            assert!(matches!(
                record_queue(&store.conn, &key, 1),
                Err(StorageError::Corrupt)
            ));
            assert!(matches!(
                store.run_source_listing(&source, None, selection, 1),
                Err(ListingRunError::Storage(StorageError::Corrupt))
            ));
            if !damage.starts_with("record_ids") {
                assert!(matches!(
                    observation::read_listing(&store.conn, &key, version, 86400, None),
                    Err(StorageError::Corrupt)
                ));
            }
            assert_eq!(
                complete_listing_ids(&store.conn, &other).unwrap(),
                Some(vec![[0; 32]])
            );
            assert_eq!(
                store
                    .conn
                    .query_row(
                        "SELECT result FROM replication_listing_observations",
                        [],
                        |row| row.get::<_, String>(0),
                    )
                    .unwrap(),
                "success"
            );
            assert!(matches!(
                store.run_scheduled_listing(&name, None, selection, 1),
                Err(ScheduledListingError::Listing(ListingRunError::Storage(
                    StorageError::Corrupt
                )))
            ));
            store = open_checked();
            assert_eq!(
                source_registry::schema_version(&store.conn).unwrap(),
                version
            );
            assert!(matches!(
                checked_complete_listing(&store.conn, &key),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(
                store
                    .conn
                    .query_row(
                        "SELECT count(*) FROM replication_listing_progress p
                         JOIN replication_listing_pages g ON p.id=g.progress",
                        [],
                        |row| row.get::<_, u32>(0),
                    )
                    .unwrap(),
                1
            );
        }
        // 形式上正規の旧一覧でも、再照合候補の目印があれば再利用しない。
        store
            .conn
            .execute(
                "UPDATE replication_listings SET record_ids=zeroblob(32) WHERE mode='metadata'",
                [],
            )
            .unwrap();
        let tx = store.conn.transaction().unwrap();
        stage_restore_relist_candidates(
            &tx,
            &restore::CheckedRestoreListings {
                unconfirmed: vec![restore::UnconfirmedListing {
                    source_generation: key.source_generation,
                    selection,
                }],
                discard_progress: vec![1],
                progress_checked_at: None,
            },
            std::time::Instant::now() + std::time::Duration::from_secs(10),
            |_| Ok(()),
        )
        .unwrap();
        tx.commit().unwrap();
        assert!(matches!(
            record_queue(&store.conn, &key, 1),
            Err(StorageError::RestoreRelistPending)
        ));
        assert!(matches!(
            observation::read_listing(&store.conn, &key, version, 86400, None),
            Err(StorageError::RestoreRelistPending)
        ));
        assert_eq!(
            complete_listing_ids(&store.conn, &other).unwrap(),
            Some(vec![[0; 32]])
        );
        assert!(matches!(
            store.run_source_listing(&source, None, selection, 1),
            Err(ListingRunError::Storage(StorageError::RestoreRelistPending))
        ));
        assert!(matches!(
            store.run_scheduled_listing(&name, None, selection, 1),
            Err(ScheduledListingError::Listing(ListingRunError::Storage(
                StorageError::RestoreRelistPending
            )))
        ));
        // 専用形式印がなくても起動できない。通常schemaへの接続は後続。
        assert!(matches!(
            RecordStore::open(&path, Limits::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        let conn = Connection::open(path.join(DB)).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM replication_listing_pages",
                [],
                |row| row.get::<_, u32>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT result FROM replication_listing_observations",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "success"
        );
    }
}
