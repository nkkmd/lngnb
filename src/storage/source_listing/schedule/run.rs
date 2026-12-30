//! 定期設定に基づく一覧照合、取得、依存評価を進める。

use super::*;

const ATTEMPT_SCHEMA: &str = "
CREATE TABLE replication_schedule_attempts (
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL,
 genesis BLOB NOT NULL,
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 last_clock INTEGER NOT NULL CHECK(last_clock>=0),
 next_attempt INTEGER NOT NULL CHECK(next_attempt>=last_clock),
 outcome TEXT NOT NULL CHECK(outcome IN ('running','partial','complete','failed')),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_schedules(source_generation,profile,knowledge,genesis,scope,mode)
 ON DELETE CASCADE
) STRICT, WITHOUT ROWID;";

const RECORD_PHASE_SCHEMA: &str = "
ALTER TABLE replication_schedule_attempts
 ADD COLUMN record_snapshot TEXT CHECK(record_snapshot IS NULL OR length(record_snapshot)=56);
CREATE TRIGGER replication_schedule_listing_changed
 AFTER UPDATE OF snapshot,record_ids ON replication_listings
 WHEN OLD.snapshot IS NOT NEW.snapshot OR OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     UPDATE replication_schedule_attempts SET record_snapshot=NULL
     WHERE source_generation=OLD.source_generation AND profile=OLD.profile
       AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;";

const PARENT_PHASE_SCHEMA: &str = "
ALTER TABLE replication_schedule_attempts
 ADD COLUMN parent_index INTEGER CHECK(parent_index IS NULL OR parent_index BETWEEN 0 AND 100000);
ALTER TABLE replication_schedule_attempts
 ADD COLUMN parent_blocked INTEGER NOT NULL DEFAULT 0 CHECK(parent_blocked IN (0,1));
ALTER TABLE replication_schedule_attempts
 ADD COLUMN parent_owned INTEGER CHECK(parent_owned IS NULL OR parent_owned IN (0,1));
DROP TRIGGER replication_schedule_listing_changed;
CREATE TRIGGER replication_schedule_listing_changed
 AFTER UPDATE OF snapshot,record_ids ON replication_listings
 WHEN OLD.snapshot IS NOT NEW.snapshot OR OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     UPDATE replication_schedule_attempts SET record_snapshot=NULL,parent_index=NULL,parent_blocked=0,parent_owned=NULL
     WHERE source_generation=OLD.source_generation AND profile=OLD.profile
       AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;";

const PAYLOAD_PHASE_SCHEMA: &str = "
ALTER TABLE replication_schedule_attempts
 ADD COLUMN payload_index INTEGER CHECK(payload_index IS NULL OR payload_index BETWEEN 0 AND 100000);
ALTER TABLE replication_schedule_attempts
 ADD COLUMN payload_blocked INTEGER NOT NULL DEFAULT 0 CHECK(payload_blocked IN (0,1));
ALTER TABLE replication_schedule_attempts
 ADD COLUMN payload_attempts INTEGER NOT NULL DEFAULT 0 CHECK(payload_attempts BETWEEN 0 AND 4);
DROP TRIGGER replication_schedule_listing_changed;
CREATE TRIGGER replication_schedule_listing_changed
 AFTER UPDATE OF snapshot,record_ids ON replication_listings
 WHEN OLD.snapshot IS NOT NEW.snapshot OR OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     UPDATE replication_schedule_attempts
     SET record_snapshot=NULL,parent_index=NULL,parent_blocked=0,parent_owned=NULL,
         payload_index=NULL,payload_blocked=0,payload_attempts=0
     WHERE source_generation=OLD.source_generation AND profile=OLD.profile
       AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;
CREATE TRIGGER replication_schedule_payload_removed
 AFTER DELETE ON blobs
 BEGIN
     UPDATE replication_schedule_attempts
     SET payload_index=0,payload_blocked=0,payload_attempts=0
     WHERE payload_index IS NOT NULL;
 END;";

const EVALUATION_PHASE_SCHEMA: &str = "
ALTER TABLE replication_schedule_attempts
 ADD COLUMN evaluation INTEGER NOT NULL DEFAULT 0 CHECK(evaluation IN (0,1));
DROP TRIGGER replication_schedule_listing_changed;
CREATE TRIGGER replication_schedule_listing_changed
 AFTER UPDATE OF snapshot,record_ids ON replication_listings
 WHEN OLD.snapshot IS NOT NEW.snapshot OR OLD.record_ids IS NOT NEW.record_ids
 BEGIN
     UPDATE replication_schedule_attempts
     SET record_snapshot=NULL,parent_index=NULL,parent_blocked=0,parent_owned=NULL,
         payload_index=NULL,payload_blocked=0,payload_attempts=0,evaluation=0
     WHERE source_generation=OLD.source_generation AND profile=OLD.profile
       AND knowledge=OLD.knowledge AND genesis=OLD.genesis
       AND scope=OLD.scope AND mode=OLD.mode;
 END;
DROP TRIGGER replication_schedule_payload_removed;
CREATE TRIGGER replication_schedule_payload_removed
 AFTER DELETE ON blobs
 BEGIN
     UPDATE replication_schedule_attempts
     SET payload_index=0,payload_blocked=0,payload_attempts=0,evaluation=0
     WHERE payload_index IS NOT NULL;
 END;";

// 復元試験は実際のschema定義を使い、過去版も通信なしに準備する。
#[cfg(test)]
pub(in crate::storage) fn prepare_attempt_schema_for_test(
    conn: &mut Connection,
    target: i64,
) -> Result<()> {
    let tx = conn.transaction()?;
    prepare_attempt_reference_schema(&tx, target)?;
    tx.commit()?;
    Ok(())
}

// 比較用の空DBにだけ、対象版までの通常の定期実行DDLを適用する。
pub(in crate::storage) fn prepare_attempt_reference_schema(
    tx: &Transaction<'_>,
    target: i64,
) -> Result<()> {
    for (version, schema) in [
        (SOURCE_ATTEMPT_SCHEMA_VERSION, ATTEMPT_SCHEMA),
        (SOURCE_RECORD_PHASE_SCHEMA_VERSION, RECORD_PHASE_SCHEMA),
        (SOURCE_PARENT_PHASE_SCHEMA_VERSION, PARENT_PHASE_SCHEMA),
        (SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION, PAYLOAD_PHASE_SCHEMA),
        (
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            EVALUATION_PHASE_SCHEMA,
        ),
    ] {
        if target >= version {
            tx.execute_batch(schema)?;
            tx.pragma_update(None, "user_version", version)?;
        }
    }
    Ok(())
}

// 通常更新と復元の巻戻し試行でDDLを共用する。commitは呼出側が行う。
pub(in crate::storage) fn prepare_schedule_phase_schema(
    tx: &Transaction<'_>,
    version: i64,
) -> Result<()> {
    if version < SOURCE_ATTEMPT_SCHEMA_VERSION {
        tx.execute_batch(ATTEMPT_SCHEMA)
            .map_err(StorageError::from)?;
        tx.pragma_update(None, "user_version", SOURCE_ATTEMPT_SCHEMA_VERSION)
            .map_err(StorageError::from)?;
    }
    if version < SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        tx.execute_batch(RECORD_PHASE_SCHEMA)
            .map_err(StorageError::from)?;
        tx.pragma_update(None, "user_version", SOURCE_RECORD_PHASE_SCHEMA_VERSION)
            .map_err(StorageError::from)?;
    }
    if version < SOURCE_PARENT_PHASE_SCHEMA_VERSION {
        tx.execute_batch(PARENT_PHASE_SCHEMA)?;
    }
    if version < SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION {
        tx.execute_batch(PAYLOAD_PHASE_SCHEMA)?;
    }
    tx.execute_batch(EVALUATION_PHASE_SCHEMA)?;
    tx.pragma_update(None, "user_version", SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)?;
    Ok(())
}

const PAYLOAD_RETRY_DELAYS: [i64; 4] = [5, 30, 120, 5];
const INTERRUPTED_DELAY: i64 = 60;
const PARTIAL_DELAY: i64 = 5;

// 実行処理が保存し得る待機だけを受け入れる。Record・親の個別再試行に
// 由来する待機は別台帳を参照するため、この段階では正の時間だけを確認する。
pub(in crate::storage) fn valid_attempt_delay(
    version: i64,
    outcome: &str,
    delay: i64,
    interval: u32,
) -> bool {
    if delay <= 0 || interval == 0 {
        return false;
    }
    match outcome {
        "running" => {
            delay == INTERRUPTED_DELAY
                || version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION && delay == PARTIAL_DELAY
                || version >= SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION
                    && PAYLOAD_RETRY_DELAYS.contains(&delay)
        }
        "failed" => delay == i64::from(interval),
        "partial" if version < SOURCE_PARENT_PHASE_SCHEMA_VERSION => delay == PARTIAL_DELAY,
        "complete" if version < SOURCE_RECORD_PHASE_SCHEMA_VERSION => delay == i64::from(interval),
        "partial" | "complete" => true,
        _ => false,
    }
}

pub(in crate::storage) fn valid_step_delay(delay: i64) -> bool {
    delay == PARTIAL_DELAY
}

// 保存済みの試行回数は通信開始時に増やすため、対応する待機を照合する。
pub(in crate::storage) fn valid_payload_attempt_delay(attempts: usize, delay: i64) -> bool {
    attempts
        .checked_sub(1)
        .and_then(|index| PAYLOAD_RETRY_DELAYS.get(index))
        .is_some_and(|expected| *expected == delay)
}

pub enum ScheduledListingOutcome {
    Disabled,
    NotDue { next_attempt: i64 },
    TimeUncertain,
    Listing(ListingOutcome),
    RecordFetched(Id, ListedRecordOutcome),
    RecordsWaiting(usize),
    ListedRecordsComplete,
    Parent(ParentStep),
    ParentsComplete,
    ParentsBlocked,
    Payload(BlobStored),
    PayloadBlocked(Id),
    PayloadsComplete,
    PayloadsBlocked,
    EvaluationPending,
    EvaluationCommitted,
    Validation(ValidationCoverageProgress),
}

pub enum ScheduledListingError {
    Listing(ListingRunError),
    Record(ListedRecordError),
}

impl From<StorageError> for ScheduledListingError {
    fn from(error: StorageError) -> Self {
        Self::Listing(error.into())
    }
}

pub(super) fn clear(tx: &Transaction<'_>, key: &ScopeKey, version: i64) -> Result<()> {
    if version >= SOURCE_ATTEMPT_SCHEMA_VERSION {
        tx.execute(
            "DELETE FROM replication_schedule_attempts WHERE source_generation=?1
             AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            key.params(),
        )?;
    }
    Ok(())
}

struct Observation {
    last_clock: i64,
    next_attempt: i64,
    record_snapshot: Option<String>,
    parent: Option<ParentPosition>,
    payload: Option<PayloadPosition>,
    evaluation: bool,
}

#[derive(Clone, Copy)]
struct ParentPosition {
    index: usize,
    blocked: bool,
    owned: Option<bool>,
}

#[derive(Clone, Copy, Default)]
struct PayloadPosition {
    index: usize,
    blocked: bool,
    attempts: usize,
}

struct Checkpoint<'a> {
    snapshot: &'a str,
    parent: Option<ParentPosition>,
    payload: Option<PayloadPosition>,
    evaluation: bool,
}

fn observation(conn: &Connection, key: &ScopeKey, version: i64) -> Result<Option<Observation>> {
    if version < SOURCE_ATTEMPT_SCHEMA_VERSION {
        return Ok(None);
    }
    let snapshot = if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        "record_snapshot"
    } else {
        "NULL"
    };
    let parent = if version >= SOURCE_PARENT_PHASE_SCHEMA_VERSION {
        "parent_index,parent_blocked,parent_owned"
    } else {
        "NULL,0,NULL"
    };
    let payload = if version >= SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION {
        "payload_index,payload_blocked,payload_attempts"
    } else {
        "NULL,0,0"
    };
    let evaluation = if version >= SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
        "evaluation"
    } else {
        "0"
    };
    Ok(conn
        .query_row(
            &format!(
                "SELECT last_clock,next_attempt,{snapshot},{parent},{payload},{evaluation}
                 FROM replication_schedule_attempts
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                   AND scope=?5 AND mode=?6"
            ),
            key.params(),
            |row| {
                let index: Option<usize> = row.get(3)?;
                let blocked = row.get(4)?;
                let owned = row.get(5)?;
                let payload_index: Option<usize> = row.get(6)?;
                let payload_blocked = row.get(7)?;
                let payload_attempts = row.get(8)?;
                Ok(Observation {
                    last_clock: row.get(0)?,
                    next_attempt: row.get(1)?,
                    record_snapshot: row.get(2)?,
                    parent: index.map(|index| ParentPosition {
                        index,
                        blocked,
                        owned,
                    }),
                    payload: payload_index.map(|index| PayloadPosition {
                        index,
                        blocked: payload_blocked,
                        attempts: payload_attempts,
                    }),
                    evaluation: row.get(9)?,
                })
            },
        )
        .optional()?)
}

fn listing_snapshot(conn: &Connection, key: &ScopeKey) -> Result<Option<String>> {
    // 評価段階も含め、保存済みsnapshotだけの一致で再開しない。
    Ok(checked_complete_listing(conn, key)?.map(|saved| saved.snapshot))
}

fn now(conn: &Connection) -> Result<i64> {
    let seconds: i64 = conn.query_row("SELECT unixepoch('now')", [], |row| row.get(0))?;
    if seconds < 0 {
        return Err(StorageError::Corrupt);
    }
    Ok(seconds)
}

fn save(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    observed: i64,
    delay: i64,
    outcome: &str,
    checkpoint: Option<Checkpoint<'_>>,
) -> Result<()> {
    let [source, profile, knowledge, genesis, scope, mode] = key.params();
    let next = observed.checked_add(delay).ok_or(StorageError::Corrupt)?;
    let record_snapshot = checkpoint.as_ref().map(|value| value.snapshot);
    let parent = checkpoint.as_ref().and_then(|value| value.parent);
    let payload = checkpoint.as_ref().and_then(|value| value.payload);
    let evaluation = checkpoint.is_some_and(|value| value.evaluation);
    tx.execute(
        "INSERT INTO replication_schedule_attempts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
         ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
         DO UPDATE SET last_clock=excluded.last_clock,next_attempt=excluded.next_attempt,
                       outcome=excluded.outcome,record_snapshot=excluded.record_snapshot,
                       parent_index=excluded.parent_index,parent_blocked=excluded.parent_blocked,
                       parent_owned=excluded.parent_owned,payload_index=excluded.payload_index,
                       payload_blocked=excluded.payload_blocked,payload_attempts=excluded.payload_attempts,
                       evaluation=excluded.evaluation",
        params![
            source,
            profile,
            knowledge,
            genesis,
            scope,
            mode,
            observed,
            next,
            outcome,
            record_snapshot,
            parent.map(|value| value.index),
            parent.is_some_and(|value| value.blocked),
            parent.and_then(|value| value.owned),
            payload.map(|value| value.index),
            payload.is_some_and(|value| value.blocked),
            payload.map_or(0, |value| value.attempts),
            evaluation,
        ],
    )?;
    Ok(())
}

impl RecordStore {
    /// 停止中の排他下で、明示設定された範囲の一覧照合または掲載Record取得を進める。
    pub fn run_scheduled_listing(
        mut self,
        name: &SourceName,
        ca: Option<&Path>,
        selection: Selection,
        page_size: usize,
    ) -> std::result::Result<Option<ScheduledListingOutcome>, ScheduledListingError> {
        if !(1..=listing::MAX_PAGE_SIZE).contains(&page_size) {
            return Err(StorageError::BudgetExceeded.into());
        }
        let Some(source) = self.source_for_listing(name)? else {
            return Ok(None);
        };
        let key = ScopeKey::load(&self.conn, name, selection)?;
        require_relist_ready(&self.conn, &key)?;
        let version = source_registry::schema_version(&self.conn)?;
        let Some(schedule) = read(&self.conn, &key, version)? else {
            return Ok(Some(ScheduledListingOutcome::Disabled));
        };
        let started = now(&self.conn)?;
        let configured: i64 = self
            .conn
            .query_row("SELECT unixepoch(?1)", [&schedule.configured_at], |row| {
                row.get(0)
            })
            .map_err(StorageError::from)?;
        if started < configured {
            return Ok(Some(ScheduledListingOutcome::TimeUncertain));
        }
        let interval = i64::from(schedule.interval_seconds.get());
        if let Some(previous) = observation(&self.conn, &key, version)? {
            if started < previous.last_clock {
                return Ok(Some(ScheduledListingOutcome::TimeUncertain));
            }
            if started < previous.next_attempt {
                return Ok(Some(ScheduledListingOutcome::NotDue {
                    next_attempt: previous.next_attempt,
                }));
            }
            if let Some(snapshot) = previous.record_snapshot {
                if listing_snapshot(&self.conn, &key)?.as_ref() == Some(&snapshot) {
                    self.prepare_schedule_phase(version)?;
                    let checkpoint = Checkpoint {
                        snapshot: &snapshot,
                        parent: previous.parent,
                        payload: previous.payload,
                        evaluation: previous.evaluation,
                    };
                    let outcome = if checkpoint.evaluation {
                        self.run_scheduled_evaluation(&key, checkpoint, started, interval)?
                    } else if checkpoint.payload.is_some() {
                        self.run_scheduled_payloads(&source, ca, &key, checkpoint, started)?
                    } else if checkpoint.parent.is_some() {
                        self.run_scheduled_parents(&source, ca, &key, checkpoint, started)?
                    } else {
                        self.run_scheduled_records(&source, ca, &key, &snapshot, started, interval)?
                    };
                    return Ok(Some(outcome));
                }
            }
        }
        // 旧一覧の不整合で停止する場合は、定期試行の元の位置・時刻も残す。
        let _ = checked_complete_listing(&self.conn, &key)?;
        self.prepare_schedule_phase(version)?;
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        save(&tx, &key, started, INTERRUPTED_DELAY, "running", None)?;
        tx.commit().map_err(StorageError::from)?;

        let result = self.run_source_listing(&source, ca, selection, page_size);
        let (outcome, delay) = match &result {
            Ok(ListingOutcome::Complete(_)) => ("complete", PARTIAL_DELAY),
            Ok(ListingOutcome::Partial { .. }) => ("partial", PARTIAL_DELAY),
            Err(_) => ("failed", interval),
        };
        let finish = (|| {
            let finished = now(&self.conn)?.max(started);
            let tx = self.conn.transaction()?;
            let snapshot = if matches!(&result, Ok(ListingOutcome::Complete(_))) {
                Some(listing_snapshot(&tx, &key)?.ok_or(StorageError::Corrupt)?)
            } else {
                None
            };
            let checkpoint = snapshot.as_deref().map(|snapshot| Checkpoint {
                snapshot,
                parent: None,
                payload: None,
                evaluation: false,
            });
            save(&tx, &key, finished, delay, outcome, checkpoint)?;
            tx.commit()?;
            Ok::<(), StorageError>(())
        })();
        match result {
            Ok(listing) => {
                finish?;
                Ok(Some(ScheduledListingOutcome::Listing(listing)))
            }
            // エラーの観測を確定できなければ、開始時の中断待機が残る。
            Err(error) => Err(ScheduledListingError::Listing(error)),
        }
    }

    fn prepare_schedule_phase(&mut self, version: i64) -> Result<()> {
        self.listing_write_capacity(version, 0)?;
        if version >= SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        prepare_schedule_phase_schema(&tx, version)?;
        tx.commit()?;
        Ok(())
    }

    fn run_scheduled_records(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        key: &ScopeKey,
        snapshot: &str,
        started: i64,
        interval: i64,
    ) -> std::result::Result<ScheduledListingOutcome, ScheduledListingError> {
        let queue = record_queue(&self.conn, key, 1)?.ok_or(StorageError::Corrupt)?;
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        if let Some(id) = queue.first_ready {
            save(
                &tx,
                key,
                started,
                PARTIAL_DELAY,
                "running",
                Some(Checkpoint {
                    snapshot,
                    parent: None,
                    payload: None,
                    evaluation: false,
                }),
            )?;
            tx.commit().map_err(StorageError::from)?;
            // 保存writerが同じ領域排他を引き継ぐ。接続・待機は既存の一件取得と共通。
            let outcome = self
                .fetch_record_with_attempt(source, ca, key, id, FetchPolicy::default())
                .map_err(ScheduledListingError::Record)?;
            return Ok(ScheduledListingOutcome::RecordFetched(id, outcome));
        }
        let (result, delay, checkpoint) = if queue.waiting_count == 0 {
            (
                ScheduledListingOutcome::ListedRecordsComplete,
                PARTIAL_DELAY,
                Some(Checkpoint {
                    snapshot,
                    parent: Some(ParentPosition {
                        index: 0,
                        blocked: false,
                        owned: None,
                    }),
                    payload: None,
                    evaluation: false,
                }),
            )
        } else {
            let (delay, checkpoint) = queue.next_ready_at.map_or((interval, None), |next| {
                (
                    (next - started).max(1),
                    Some(Checkpoint {
                        snapshot,
                        parent: None,
                        payload: None,
                        evaluation: false,
                    }),
                )
            });
            (
                ScheduledListingOutcome::RecordsWaiting(queue.waiting_count),
                delay,
                checkpoint,
            )
        };
        save(&tx, key, started, delay, "complete", checkpoint)?;
        tx.commit().map_err(StorageError::from)?;
        Ok(result)
    }

    fn run_scheduled_parents(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        key: &ScopeKey,
        checkpoint: Checkpoint<'_>,
        started: i64,
    ) -> std::result::Result<ScheduledListingOutcome, ScheduledListingError> {
        let mut position = checkpoint.parent.ok_or(StorageError::Corrupt)?;
        let ids = complete_listing_ids(&self.conn, key)?.ok_or(StorageError::Corrupt)?;
        if position.index > ids.len() {
            return Err(StorageError::Corrupt.into());
        }
        if ids.get(position.index) == Some(&key.selection.genesis.bytes) {
            position.index += 1;
        }
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        let Some(&bytes) = ids.get(position.index) else {
            let fetch_payloads =
                !position.blocked && key.selection.mode == listing::Mode::WithPayloads;
            let next = Checkpoint {
                snapshot: checkpoint.snapshot,
                parent: None,
                payload: fetch_payloads.then(PayloadPosition::default),
                evaluation: !fetch_payloads,
            };
            save(&tx, key, started, PARTIAL_DELAY, "complete", Some(next))?;
            tx.commit().map_err(StorageError::from)?;
            return Ok(if position.blocked {
                ScheduledListingOutcome::ParentsBlocked
            } else {
                ScheduledListingOutcome::ParentsComplete
            });
        };
        let root = Id {
            kind: Kind::Record,
            bytes,
        };
        if position.owned.is_none() {
            position.owned = Some(!parents::has_frontier(&tx, key, root)?);
        }
        let snapshot = checkpoint.snapshot;
        save(
            &tx,
            key,
            started,
            PARTIAL_DELAY,
            "running",
            Some(Checkpoint {
                snapshot,
                parent: Some(position),
                payload: None,
                evaluation: false,
            }),
        )?;
        tx.commit().map_err(StorageError::from)?;
        let finish = |store: &mut Self, result: &ParentStep| {
            let finished = now(&store.conn)?.max(started);
            let mut delay = PARTIAL_DELAY;
            match result {
                ParentStep::Drained => position.index += 1,
                ParentStep::Rejected => {
                    position.index += 1;
                    position.blocked = true;
                }
                ParentStep::Waiting { .. } => {
                    if let Some(next) = parents::next_retry_for_root(&store.conn, key, root)? {
                        delay = (next - finished).max(1);
                    } else {
                        position.index += 1;
                        position.blocked = true;
                    }
                }
                ParentStep::Partial { .. } | ParentStep::Stored { .. } => (),
            }
            let tx = store.conn.transaction()?;
            if matches!(result, ParentStep::Drained) && position.owned == Some(true) {
                parents::reclaim_drained(&tx, key, root)?;
            }
            if ids.get(position.index) != Some(&root.bytes) {
                position.owned = None;
            }
            save(
                &tx,
                key,
                finished,
                delay,
                "partial",
                Some(Checkpoint {
                    snapshot,
                    parent: Some(position),
                    payload: None,
                    evaluation: false,
                }),
            )?;
            tx.commit()?;
            Ok(())
        };
        self.run_parent_step_with(source, ca, key.selection, root, true, finish)
            .map(ScheduledListingOutcome::Parent)
            .map_err(ScheduledListingError::Record)
    }

    fn run_scheduled_payloads(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        key: &ScopeKey,
        checkpoint: Checkpoint<'_>,
        started: i64,
    ) -> std::result::Result<ScheduledListingOutcome, ScheduledListingError> {
        if key.selection.mode != listing::Mode::WithPayloads {
            return Err(StorageError::Corrupt.into());
        }
        let mut position = checkpoint.payload.ok_or(StorageError::Corrupt)?;
        let ids = complete_listing_ids(&self.conn, key)?.ok_or(StorageError::Corrupt)?;
        if position.index > ids.len() {
            return Err(StorageError::Corrupt.into());
        }
        if ids.get(position.index) == Some(&key.selection.genesis.bytes) {
            position.index += 1;
        }
        let Some(&bytes) = ids.get(position.index) else {
            let tx = self.conn.transaction().map_err(StorageError::from)?;
            let next = Checkpoint {
                payload: Some(position),
                evaluation: true,
                ..checkpoint
            };
            save(&tx, key, started, PARTIAL_DELAY, "complete", Some(next))?;
            tx.commit().map_err(StorageError::from)?;
            return Ok(if position.blocked {
                ScheduledListingOutcome::PayloadsBlocked
            } else {
                ScheduledListingOutcome::PayloadsComplete
            });
        };
        let revision = Id {
            kind: Kind::Record,
            bytes,
        };
        let snapshot = checkpoint.snapshot;
        let local = self
            .blob_declaration(key, revision)
            .and_then(|blob| Ok((blob, self.verified_listed_blob(blob)?)));
        match local {
            Ok((_, Some(stored))) => {
                self.finish_payload_position(key, snapshot, started, position, false)?;
                Ok(ScheduledListingOutcome::Payload(stored))
            }
            Ok((blob, None)) => {
                let Some(&delay) = PAYLOAD_RETRY_DELAYS.get(position.attempts) else {
                    self.finish_payload_position(key, snapshot, started, position, true)?;
                    return Ok(ScheduledListingOutcome::PayloadBlocked(revision));
                };
                position.attempts += 1;
                let tx = self.conn.transaction().map_err(StorageError::from)?;
                save(
                    &tx,
                    key,
                    started,
                    delay,
                    "running",
                    Some(Checkpoint {
                        snapshot,
                        parent: None,
                        payload: Some(position),
                        evaluation: false,
                    }),
                )?;
                tx.commit().map_err(StorageError::from)?;
                self.fetch_missing_listed_blob(source, ca, key.selection, blob, |store, error| {
                    let finished = now(&store.conn)?.max(started);
                    match error {
                        info::Error::Transport(_)
                        | info::Error::HttpStatus(408 | 429 | 500..=599) => {
                            let tx = store.conn.transaction()?;
                            save(
                                &tx,
                                key,
                                finished,
                                delay,
                                "partial",
                                Some(Checkpoint {
                                    snapshot,
                                    parent: None,
                                    payload: Some(position),
                                    evaluation: false,
                                }),
                            )?;
                            tx.commit()?;
                            Ok(())
                        }
                        _ => store.finish_payload_position(key, snapshot, finished, position, true),
                    }
                })
                .map(ScheduledListingOutcome::Payload)
                .map_err(ScheduledListingError::Record)
            }
            Err(
                ListedRecordError::BlobLength
                | ListedRecordError::BlobNeedsRevision
                | ListedRecordError::ChildNotStored
                | ListedRecordError::Remote(_),
            ) => {
                self.finish_payload_position(key, snapshot, started, position, true)?;
                Ok(ScheduledListingOutcome::PayloadBlocked(revision))
            }
            Err(error) => Err(ScheduledListingError::Record(error)),
        }
    }

    fn run_scheduled_evaluation(
        mut self,
        key: &ScopeKey,
        checkpoint: Checkpoint<'_>,
        started: i64,
        interval: i64,
    ) -> std::result::Result<ScheduledListingOutcome, ScheduledListingError> {
        let progress = self
            .validation_coverage_step(
                key,
                listing::MAX_IDS,
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            )
            .map_err(ScheduledListingError::Record)?;
        if progress.assessment != "awaiting_evaluation" {
            let (delay, next) = if progress.assessment == "partial" {
                (PARTIAL_DELAY, Some(checkpoint))
            } else {
                (interval, None)
            };
            let finished = now(&self.conn)?.max(started);
            let tx = self.conn.transaction().map_err(StorageError::from)?;
            save(&tx, key, finished, delay, "complete", next)?;
            tx.commit().map_err(StorageError::from)?;
            return Ok(ScheduledListingOutcome::Validation(progress));
        }

        let tx = self.conn.transaction().map_err(StorageError::from)?;
        save(
            &tx,
            key,
            started,
            PARTIAL_DELAY,
            "running",
            Some(checkpoint),
        )?;
        tx.commit().map_err(StorageError::from)?;
        let mut job = self.evaluation_job()?;
        job.keep_local();
        let limits = EvaluationLimits::default();
        let result = (|| {
            if !job
                .prepare(limits, EvaluationInputBudget::default())?
                .complete
            {
                return Ok(ScheduledListingOutcome::EvaluationPending);
            }
            let blobs = job.prepare_blobs(limits, EvaluationBlobBudget::default())?;
            if blobs.storage_fault {
                return Err(StorageError::Corrupt);
            }
            if !blobs.checks_complete {
                return Ok(ScheduledListingOutcome::EvaluationPending);
            }
            let progress = job.step(limits, EvaluationStepBudget::default())?;
            Ok(if progress.processed_complete {
                ScheduledListingOutcome::EvaluationCommitted
            } else {
                ScheduledListingOutcome::EvaluationPending
            })
        })();
        match result {
            Ok(_) | Err(StorageError::BudgetExceeded | StorageError::Capacity) => {
                job.finish_local_step()?
            }
            Err(_) => (),
        }
        Ok(result?)
    }

    fn finish_payload_position(
        &mut self,
        key: &ScopeKey,
        snapshot: &str,
        at: i64,
        mut position: PayloadPosition,
        blocked: bool,
    ) -> Result<()> {
        position.index += 1;
        position.blocked |= blocked;
        position.attempts = 0;
        let tx = self.conn.transaction()?;
        save(
            &tx,
            key,
            at,
            PARTIAL_DELAY,
            "partial",
            Some(Checkpoint {
                snapshot,
                parent: None,
                payload: Some(position),
                evaluation: false,
            }),
        )?;
        tx.commit()?;
        Ok(())
    }
}
