//! 定期設定に基づく一覧照合とRecord取得を進める。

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

const INTERRUPTED_DELAY: i64 = 60;
const PARTIAL_DELAY: i64 = 5;

pub enum ScheduledListingOutcome {
    Disabled,
    NotDue { next_attempt: i64 },
    TimeUncertain,
    Listing(ListingOutcome),
    RecordFetched(Id, ListedRecordOutcome),
    RecordsWaiting(usize),
    ListedRecordsComplete,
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
    Ok(conn
        .query_row(
            &format!(
                "SELECT last_clock,next_attempt,{snapshot} FROM replication_schedule_attempts
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                   AND scope=?5 AND mode=?6"
            ),
            key.params(),
            |row| {
                Ok(Observation {
                    last_clock: row.get(0)?,
                    next_attempt: row.get(1)?,
                    record_snapshot: row.get(2)?,
                })
            },
        )
        .optional()?)
}

fn listing_snapshot(conn: &Connection, key: &ScopeKey) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT snapshot FROM replication_listings WHERE source_generation=?1
             AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
            key.params(),
            |row| row.get(0),
        )
        .optional()?)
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
    record_snapshot: Option<&str>,
) -> Result<()> {
    let [source, profile, knowledge, genesis, scope, mode] = key.params();
    let next = observed.checked_add(delay).ok_or(StorageError::Corrupt)?;
    tx.execute(
        "INSERT INTO replication_schedule_attempts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
         ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
         DO UPDATE SET last_clock=excluded.last_clock,next_attempt=excluded.next_attempt,
                       outcome=excluded.outcome,record_snapshot=excluded.record_snapshot",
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
            record_snapshot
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
                    let outcome = self
                        .run_scheduled_records(&source, ca, &key, &snapshot, started, interval)?;
                    return Ok(Some(outcome));
                }
            }
        }
        self.listing_write_capacity(version, 0)?;
        let tx = self.conn.transaction().map_err(StorageError::from)?;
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
            save(&tx, &key, finished, delay, outcome, snapshot.as_deref())?;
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
        self.listing_write_capacity(SOURCE_RECORD_PHASE_SCHEMA_VERSION, 0)?;
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        if let Some(id) = queue.first_ready {
            save(&tx, key, started, PARTIAL_DELAY, "running", Some(snapshot))?;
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
                interval,
                None,
            )
        } else {
            let (delay, checkpoint) = queue.next_ready_at.map_or((interval, None), |next| {
                ((next - started).max(1), Some(snapshot))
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
}
