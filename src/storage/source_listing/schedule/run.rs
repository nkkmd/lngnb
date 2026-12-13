//! 定期設定に基づく一覧照合の一ステップを実行する。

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

const INTERRUPTED_DELAY: i64 = 60;
const PARTIAL_DELAY: i64 = 5;

pub enum ScheduledListingOutcome {
    Disabled,
    NotDue { next_attempt: i64 },
    TimeUncertain,
    Listing(ListingOutcome),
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

fn observation(conn: &Connection, key: &ScopeKey, version: i64) -> Result<Option<(i64, i64)>> {
    if version < SOURCE_ATTEMPT_SCHEMA_VERSION {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT last_clock,next_attempt FROM replication_schedule_attempts
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6",
            key.params(),
            |row| Ok((row.get(0)?, row.get(1)?)),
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
) -> Result<()> {
    let [source, profile, knowledge, genesis, scope, mode] = key.params();
    let next = observed.checked_add(delay).ok_or(StorageError::Corrupt)?;
    tx.execute(
        "INSERT INTO replication_schedule_attempts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
         DO UPDATE SET last_clock=excluded.last_clock,next_attempt=excluded.next_attempt,
                       outcome=excluded.outcome",
        params![
            source, profile, knowledge, genesis, scope, mode, observed, next, outcome
        ],
    )?;
    Ok(())
}

impl RecordStore {
    /// 停止中の排他下で、明示設定された範囲の期限を判定して一覧照合を進める。
    pub fn run_scheduled_listing(
        &mut self,
        name: &SourceName,
        ca: Option<&Path>,
        selection: Selection,
        page_size: usize,
    ) -> std::result::Result<Option<ScheduledListingOutcome>, ListingRunError> {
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
        if let Some((last_clock, next_attempt)) = observation(&self.conn, &key, version)? {
            if started < last_clock {
                return Ok(Some(ScheduledListingOutcome::TimeUncertain));
            }
            if started < next_attempt {
                return Ok(Some(ScheduledListingOutcome::NotDue { next_attempt }));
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
        save(&tx, &key, started, INTERRUPTED_DELAY, "running")?;
        tx.commit().map_err(StorageError::from)?;

        let result = self.run_source_listing(&source, ca, selection, page_size);
        let interval = i64::from(schedule.interval_seconds.get());
        let (outcome, delay) = match &result {
            Ok(ListingOutcome::Complete(_)) => ("complete", interval),
            Ok(ListingOutcome::Partial { .. }) => ("partial", PARTIAL_DELAY),
            Err(_) => ("failed", interval),
        };
        let finish = (|| {
            let finished = now(&self.conn)?.max(started);
            let tx = self.conn.transaction()?;
            save(&tx, &key, finished, delay, outcome)?;
            tx.commit()?;
            Ok::<(), StorageError>(())
        })();
        match result {
            Ok(listing) => {
                finish?;
                Ok(Some(ScheduledListingOutcome::Listing(listing)))
            }
            // エラーの観測を確定できなければ、開始時の中断待機が残る。
            Err(error) => Err(error),
        }
    }
}
