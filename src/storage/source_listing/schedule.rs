//! 明示選択された同期範囲の定期実行設定を管理する。

use super::*;
use std::{collections::BTreeMap, num::NonZeroU32, time::Instant};

mod run;

#[cfg(test)]
pub(in crate::storage) use run::prepare_attempt_schema_for_test;
pub use run::{ScheduledListingError, ScheduledListingOutcome};
pub(super) use run::{
    prepare_attempt_reference_schema, prepare_schedule_phase_schema, valid_attempt_delay,
    valid_payload_attempt_delay, valid_step_delay,
};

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

// 通常設定と復元試行でschema作成だけを共用し、設定行は作成しない。
pub(super) fn prepare_schedule_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < SOURCE_SCHEDULE_SCHEMA_VERSION {
        public_observation::prepare_record_schema(tx, version)?;
        tx.execute_batch(SCHEDULE_SCHEMA)?;
        tx.pragma_update(None, "user_version", SOURCE_SCHEDULE_SCHEMA_VERSION)?;
    }
    Ok(())
}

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

type RestoredKey = (i64, [u8; 32], [u8; 32], String, String);

/// 過去の有効化・変更・無効化を確定順に照合し、現在設定と突き合わせる。
/// 設定時刻は保存値のまま維持し、自動実行や再評価は行わない。
pub(in crate::storage) fn checked_schedule_generations(
    conn: &Connection,
    sources: &[i64],
    deadline: Instant,
) -> Result<Vec<i64>> {
    if source_registry::schema_version(conn)? < SOURCE_SCHEDULE_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let namespace = publication_history::namespace_condition(conn)?;
    let mut statement = conn.prepare(&format!(
        "SELECT h.generation,h.target,h.reason,h.at,
                ({namespace}) AND h.old_state='clean' AND h.new_state='clean'
                AND h.rules='lngnb-validation-1'
                AND strftime('%Y-%m-%dT%H:%M:%fZ',h.at,'+0 seconds') IS h.at
         FROM history h JOIN storage_state s ON s.singleton=1
         WHERE h.reason GLOB 'source_schedule:*' ORDER BY h.generation"
    ))?;
    let mut rows = statement.query([])?;
    let mut generations = Vec::new();
    let mut active = BTreeMap::<RestoredKey, (u32, String)>::new();
    let max_history = Limits::default().scan_records;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || generations.len() as u64 >= max_history {
            return Err(StorageError::BudgetExceeded);
        }
        let generation: i64 = row.get(0)?;
        let knowledge: [u8; 32] = row.get(1)?;
        let reason: String = row.get(2)?;
        let at: String = row.get(3)?;
        if !row.get::<_, bool>(4)? || reason.len() > 180 {
            return Err(StorageError::Corrupt);
        }
        let fields: Vec<_> = reason.split(':').collect();
        let ["source_schedule", source, genesis, scope, mode, old, new] = fields.as_slice() else {
            return Err(StorageError::Corrupt);
        };
        let source: i64 = source.parse().map_err(|_| StorageError::Corrupt)?;
        let genesis = Id::parse(Kind::Record, genesis).map_err(|_| StorageError::Corrupt)?;
        let old: u32 = old.parse().map_err(|_| StorageError::Corrupt)?;
        let new: u32 = new.parse().map_err(|_| StorageError::Corrupt)?;
        if !sources.contains(&source)
            || source >= generation
            || listing::Scope::parse(scope).is_none()
            || listing::Mode::parse(mode).is_none()
            || old == new
            || reason != format!("source_schedule:{source}:{genesis}:{scope}:{mode}:{old}:{new}")
        {
            return Err(StorageError::Corrupt);
        }
        let key = (
            source,
            knowledge,
            genesis.bytes,
            scope.to_string(),
            mode.to_string(),
        );
        if active.get(&key).map_or(0, |value| value.0) != old {
            return Err(StorageError::Corrupt);
        }
        if new == 0 {
            active.remove(&key);
        } else {
            active.insert(key, (new, at));
            if active.len() > MAX_LISTINGS as usize {
                return Err(StorageError::BudgetExceeded);
            }
        }
        generations.push(generation);
    }
    drop(rows);
    drop(statement);
    let mut statement = conn.prepare(
        "SELECT source_generation,knowledge,genesis,scope,mode,interval_seconds,configured_at,
                profile=?1 AND strftime('%Y-%m-%dT%H:%M:%fZ',configured_at,'+0 seconds') IS configured_at
         FROM replication_schedules",
    )?;
    let mut rows = statement.query([PROFILE])?;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let key = (
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
        );
        let (interval, audit_at) = active.remove(&key).ok_or(StorageError::Corrupt)?;
        let configured_at: String = row.get(6)?;
        // 旧監査形式は設定時刻を直接束縛しない。同一transactionの監査時刻より
        // 後の時刻を採用せず、正規表記と元の保存値を保全する。
        let valid_time_and_profile: bool = row.get(7)?;
        if !valid_time_and_profile || row.get::<_, u32>(5)? != interval || configured_at > audit_at
        {
            return Err(StorageError::Corrupt);
        }
    }
    if !active.is_empty() {
        return Err(StorageError::Corrupt);
    }
    Ok(generations)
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
        prepare_schedule_schema(&tx, version)?;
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
