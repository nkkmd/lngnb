//! 明示選択された同期範囲の定期実行設定を管理する。

use super::*;
use std::num::NonZeroU32;

mod run;

pub use run::{ScheduledListingError, ScheduledListingOutcome};

pub(super) const SCHEDULE_SCHEMA: &str = "
CREATE TABLE replication_schedules (
 source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
 mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
 interval_seconds INTEGER NOT NULL CHECK(interval_seconds BETWEEN 1 AND 4294967295),
 configured_at TEXT NOT NULL CHECK(length(configured_at)=24),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT, WITHOUT ROWID;";

/// 同期元・プロファイル・Knowledge・Genesis・公開区分・モードに束縛した設定。
pub struct SourceSchedule {
    pub interval_seconds: NonZeroU32,
    pub configured_at: String,
}

pub struct SourceScheduleStatus {
    pub schedule: Option<SourceSchedule>,
    pub changed: bool,
}

fn read(conn: &Connection, key: &ScopeKey, version: i64) -> Result<Option<SourceSchedule>> {
    if version < SOURCE_SCHEDULE_SCHEMA_VERSION {
        return Ok(None);
    }
    conn.query_row(
        "SELECT interval_seconds,configured_at FROM replication_schedules
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
           AND scope=?5 AND mode=?6",
        key.params(),
        |row| Ok((row.get::<_, u32>(0)?, row.get(1)?)),
    )
    .optional()?
    .map(|(interval, configured_at)| {
        Ok(SourceSchedule {
            interval_seconds: NonZeroU32::new(interval).ok_or(StorageError::Corrupt)?,
            configured_at,
        })
    })
    .transpose()
}

impl RecordStore {
    /// 停止中の指定範囲の設定を読む。未登録の同期元はNoneを返す。
    pub fn read_source_schedule(
        path: &Path,
        name: &SourceName,
        selection: Selection,
    ) -> Result<Option<SourceScheduleStatus>> {
        Self::read_stopped_snapshot(path, |conn| {
            let version = source_registry::schema_version(conn)?;
            if version < REGISTRY_SCHEMA_VERSION || source_registry::load(conn, name)?.is_none() {
                return Ok(None);
            }
            let key = ScopeKey::load(conn, name, selection)?;
            Ok(Some(SourceScheduleStatus {
                schedule: read(conn, &key, version)?,
                changed: false,
            }))
        })
    }

    /// 停止中の指定範囲の定期実行設定を更新する。
    pub fn set_source_schedule(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        interval: Option<NonZeroU32>,
    ) -> Result<Option<SourceScheduleStatus>> {
        let limits = Limits::default();
        let mut store = Self::open_locked(path, limits)?;
        if state(&store.conn)? != StartupState::Clean {
            return Err(StorageError::NeedsReview);
        }
        if inspection::checkpoint(&store.conn, limits.sql_inspection)?.pending() {
            return Err(StorageError::InspectionPending);
        }
        if cleanup::pending(&store.conn, limits.sql_inspection)? {
            return Err(StorageError::CleanupPending);
        }
        let version = source_registry::schema_version(&store.conn)?;
        if version < REGISTRY_SCHEMA_VERSION || source_registry::load(&store.conn, name)?.is_none()
        {
            return Ok(None);
        }
        let key = ScopeKey::load(&store.conn, name, selection)?;
        let previous = read(&store.conn, &key, version)?;
        let old = previous.as_ref().map(|saved| saved.interval_seconds);
        if old == interval {
            return Ok(Some(SourceScheduleStatus {
                schedule: previous,
                changed: false,
            }));
        }
        let capacity = store.capacity()?;
        if capacity.available <= capacity.reserved_floor.saturating_add(65_536) {
            return Err(StorageError::Capacity);
        }
        let tx = store.conn.transaction()?;
        if version < SOURCE_SCHEDULE_SCHEMA_VERSION {
            public_observation::prepare_record_schema(&tx, version)?;
            tx.execute_batch(SCHEDULE_SCHEMA)?;
            tx.pragma_update(None, "user_version", SOURCE_SCHEDULE_SCHEMA_VERSION)?;
        }
        run::clear(&tx, &key, version)?;
        let updated = if let Some(interval_seconds) = interval {
            let configured_at = clock(&tx)?;
            let [source, profile, knowledge, genesis, scope, mode] = key.params();
            let changed = tx.execute(
                "INSERT INTO replication_schedules
                 SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE ?9
                   OR (SELECT count(*) FROM replication_schedules)<?10
                 ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
                 DO UPDATE SET interval_seconds=excluded.interval_seconds,configured_at=excluded.configured_at",
                params![
                    source,
                    profile,
                    knowledge,
                    genesis,
                    scope,
                    mode,
                    interval_seconds.get(),
                    configured_at,
                    old.is_some(),
                    MAX_LISTINGS
                ],
            )?;
            if changed != 1 {
                return Err(StorageError::BudgetExceeded);
            }
            Some(SourceSchedule {
                interval_seconds,
                configured_at,
            })
        } else {
            if tx.execute(
                "DELETE FROM replication_schedules WHERE source_generation=?1
                 AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
            )? != 1
            {
                return Err(StorageError::Corrupt);
            }
            None
        };
        advance(&tx)?;
        let old_seconds = old.map_or(0, NonZeroU32::get);
        let new_seconds = interval.map_or(0, NonZeroU32::get);
        audit(
            &tx,
            Some(&selection.knowledge.bytes),
            "clean",
            "clean",
            &format!(
                "source_schedule:{}:{}:{}:{}:{old_seconds}:{new_seconds}",
                key.source_generation, selection.genesis, key.scope, key.mode
            ),
        )?;
        tx.commit()?;
        Ok(Some(SourceScheduleStatus {
            schedule: updated,
            changed: true,
        }))
    }
}
