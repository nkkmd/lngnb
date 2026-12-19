//! 一覧照合の成功観測と直近試行を、同じ登録済み範囲ごとに管理する。

use super::*;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(in crate::storage) const OBSERVATION_SCHEMA: &str = "
CREATE TABLE replication_listing_observations (
 source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 last_attempt_at TEXT NOT NULL,
 clock_floor TEXT NOT NULL CHECK(clock_floor>=last_attempt_at),
 result TEXT NOT NULL CHECK(result IN ('success','failure','incomplete')),
 reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 32),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;";

pub struct ListingObservation {
    pub last_success_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub last_attempt_result: Option<String>,
    pub last_attempt_reason: Option<String>,
    pub assessment: &'static str,
    pub age_seconds: Option<u64>,
    pub listed_count: Option<usize>,
}

pub struct DiscoveryStatus {
    pub last_success_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub last_attempt_result: Option<String>,
    pub last_attempt_reason: Option<String>,
    pub assessment: &'static str,
    pub age_seconds: Option<u64>,
    pub listed_count: Option<usize>,
    pub coverage: Option<completeness::Coverage>,
    pub coverage_status: &'static str,
    pub record_coverage: Option<RecordCoverageProgress>,
    pub payload_coverage: Option<PayloadCoverageProgress>,
    pub validation_coverage: Option<ValidationCoverageProgress>,
}

pub(super) fn start(conn: &mut Connection, key: &ScopeKey, version: i64) -> Result<()> {
    let tx = conn.transaction()?;
    prepare_schema(&tx, version)?;
    let before = public_observation::facts(&tx, key)?;
    let now = clock(&tx)?;
    let [source, profile, knowledge, genesis, scope, mode] = key.params();
    let changed = tx.execute(
        "INSERT INTO replication_listing_observations
         SELECT ?1,?2,?3,?4,?5,?6,?7,?7,'incomplete','interrupted_or_unconfirmed'
         WHERE EXISTS(SELECT 1 FROM replication_listing_observations
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
             AND genesis=?4 AND scope=?5 AND mode=?6)
             OR (SELECT count(*) FROM replication_listing_observations)<?8
         ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
         DO UPDATE SET last_attempt_at=excluded.last_attempt_at,
             clock_floor=max(clock_floor,excluded.clock_floor),
             result=excluded.result,reason=excluded.reason",
        params![
            source,
            profile,
            knowledge,
            genesis,
            scope,
            mode,
            now,
            MAX_LISTINGS
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::BudgetExceeded);
    }
    public_observation::refresh_generation(&tx, key, before)?;
    tx.commit()?;
    Ok(())
}

pub(super) fn prepare_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < LISTING_OBSERVATION_SCHEMA_VERSION {
        parents::prepare_schema(tx, version)?;
        tx.execute_batch(OBSERVATION_SCHEMA)?;
        tx.pragma_update(None, "user_version", LISTING_OBSERVATION_SCHEMA_VERSION)?;
    }
    Ok(())
}

pub(super) fn finish(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    result: &str,
    reason: Option<&str>,
    previous: Option<public_observation::Facts>,
) -> Result<()> {
    let now = clock(tx)?;
    let [source, profile, knowledge, genesis, scope, mode] = key.params();
    let changed = tx.execute(
        "UPDATE replication_listing_observations SET clock_floor=max(clock_floor,?7),
             result=?8,reason=?9
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
         AND scope=?5 AND mode=?6",
        params![
            source, profile, knowledge, genesis, scope, mode, now, result, reason
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::Corrupt);
    }
    public_observation::refresh_generation(tx, key, previous)
}

pub(super) fn fail(conn: &mut Connection, key: &ScopeKey, error: &ListingRunError) -> Result<()> {
    let status;
    let reason = match error {
        ListingRunError::Remote(info::Error::Transport(_)) => "transport",
        ListingRunError::Remote(info::Error::HttpStatus(code)) => {
            status = format!("http_{code}");
            &status
        }
        ListingRunError::Remote(info::Error::PolicyLimit) => "policy_limit",
        ListingRunError::Remote(info::Error::Incompatible) => "incompatible",
        ListingRunError::Remote(info::Error::Malformed) => "malformed_response",
        ListingRunError::Storage(_) => "storage",
    };
    let tx = conn.transaction()?;
    let before = public_observation::facts(&tx, key)?;
    finish(&tx, key, "failure", Some(reason), before)?;
    tx.commit()?;
    Ok(())
}

// 保存済み試行の結果と理由は、通常の一覧照合処理で生成する値に限る。
pub(super) fn valid_saved_result(result: &str, reason: Option<&str>) -> bool {
    match (result, reason) {
        ("success", None) => true,
        ("incomplete", Some("interrupted_or_unconfirmed" | "job_budget")) => true,
        (
            "failure",
            Some("transport" | "policy_limit" | "incompatible" | "malformed_response" | "storage"),
        ) => true,
        ("failure", Some(reason)) => reason.strip_prefix("http_").is_some_and(|code| {
            (1..=3).contains(&code.len())
                && code.bytes().all(|b| b.is_ascii_digit())
                && (code.len() == 1 || !code.starts_with('0'))
                && code != "200"
        }),
        _ => false,
    }
}

struct Attempt {
    time: String,
    floor: String,
    result: String,
    reason: Option<String>,
}

pub const DEFAULT_FRESHNESS_SECONDS: u64 = 24 * 60 * 60;

/// 稼働開始時のUTCを起点に、同じ稼働中の経過を単調時計で測る。
pub(in crate::storage) struct FreshnessClock {
    epoch: Option<Duration>,
    start: Instant,
}

impl FreshnessClock {
    pub(in crate::storage) fn start() -> Self {
        Self {
            epoch: SystemTime::now().duration_since(UNIX_EPOCH).ok(),
            start: Instant::now(),
        }
    }

    fn checked_epoch(&self, wall: i64, elapsed: Duration) -> Option<i64> {
        let estimate = self.epoch?.checked_add(elapsed)?;
        let seconds = i64::try_from(estimate.as_secs()).ok()?;
        // SQLiteとRustのサンプルは同時ではなく、観測時刻は秒に丸める。
        (wall.abs_diff(seconds) <= 1).then_some(seconds)
    }
}

impl RecordStore {
    /// 確定一覧の観測と直近の照合試行を、停止中の読取りだけで確認する。
    pub fn read_source_discovery_status(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        threshold_seconds: u64,
    ) -> Result<Option<DiscoveryStatus>> {
        Self::read_stopped_snapshot_with_directory(path, |conn, directory| {
            let version = source_registry::schema_version(conn)?;
            if version < REGISTRY_SCHEMA_VERSION || source_registry::load(conn, name)?.is_none() {
                return Ok(None);
            }
            let key = ScopeKey::load(conn, name, selection)?;
            let listing = read_listing(conn, &key, version, threshold_seconds, None)?;
            let listed_count = listing.listed_count;
            let deadline = Instant::now() + Timeouts::default().total;
            let payload_coverage = match listed_count {
                Some(count)
                    if version >= PAYLOAD_COVERAGE_SCHEMA_VERSION
                        && selection.mode == listing::Mode::WithPayloads =>
                {
                    payload_coverage::read(conn, directory, &key, count, deadline)?
                }
                _ => None,
            };
            let validation_coverage = match listed_count {
                Some(count) if version >= VALIDATION_COVERAGE_SCHEMA_VERSION => {
                    validation_coverage::read(conn, directory, &key, count, deadline)?
                }
                _ => None,
            };
            let (coverage, coverage_status) = match complete_listing_ids(conn, &key)? {
                None => (None, "unobserved"),
                Some(ids) => {
                    match completeness::scan(
                        conn,
                        directory,
                        selection,
                        &ids,
                        Limits::default(),
                        deadline,
                    ) {
                        Ok(result) => {
                            let status = if result.blob_scan_limited {
                                "blob_budget"
                            } else {
                                "checked"
                            };
                            (Some(result), status)
                        }
                        Err(StorageError::BudgetExceeded) => (None, "record_budget"),
                        Err(err) => return Err(err),
                    }
                }
            };
            let record_coverage =
                if version >= RECORD_COVERAGE_SCHEMA_VERSION && listed_count.is_some() {
                    record_coverage::load(conn, &key)?.map(|(_, progress)| progress)
                } else {
                    None
                };
            if let Some(progress) = &record_coverage {
                if listed_count.is_none_or(|count| {
                    progress.listed_cursor > count
                        || progress.finished && progress.listed_cursor != count
                }) {
                    return Err(StorageError::Corrupt);
                }
            }
            Ok(Some(DiscoveryStatus {
                last_success_at: listing.last_success_at,
                last_attempt_at: listing.last_attempt_at,
                last_attempt_result: listing.last_attempt_result,
                last_attempt_reason: listing.last_attempt_reason,
                assessment: listing.assessment,
                age_seconds: listing.age_seconds,
                listed_count: listing.listed_count,
                coverage,
                coverage_status,
                record_coverage,
                payload_coverage,
                validation_coverage,
            }))
        })
    }
}

pub(super) fn read_listing(
    conn: &Connection,
    key: &ScopeKey,
    version: i64,
    threshold_seconds: u64,
    running_clock: Option<&FreshnessClock>,
) -> Result<ListingObservation> {
    require_relist_ready(conn, key)?;
    let now = clock(conn)?;
    let running_clock = running_clock.map(|clock| (clock, clock.start.elapsed()));
    let attempt =
        if version < LISTING_OBSERVATION_SCHEMA_VERSION {
            None
        } else {
            conn.query_row(
            "SELECT last_attempt_at,clock_floor,result,reason FROM replication_listing_observations
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
             AND scope=?5 AND mode=?6",
            key.params(),
            |row| Ok(Attempt {
                time: row.get(0)?,
                floor: row.get(1)?,
                result: row.get(2)?,
                reason: row.get(3)?,
            }),
        ).optional()?
        };
    let complete = if version < COMPLETE_LISTING_SCHEMA_VERSION {
        None
    } else {
        let [source, profile, knowledge, genesis, scope, mode] = key.params();
        conn.query_row(
            "SELECT observed_at,length(record_ids),unixepoch(?7),unixepoch(observed_at),
                    snapshot,expires_at
             FROM replication_listings
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
             AND scope=?5 AND mode=?6",
            params![source, profile, knowledge, genesis, scope, mode, now],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
    };
    let (last_success_at, listed_count, age_seconds, assessment) = match complete {
        None => (None, None, None, "unobserved"),
        Some((time, len, wall, observed, snapshot, expiry)) => {
            check_listing_header(&snapshot, &expiry, &time)?;
            if len % 32 != 0 || len > 32 * MAX_RETAINED_IDS {
                return Err(StorageError::Corrupt);
            }
            let uncertain = now < time || attempt.as_ref().is_some_and(|a| now < a.floor);
            let current = match running_clock {
                Some((clock, elapsed)) => clock.checked_epoch(wall, elapsed),
                None => Some(wall),
            };
            let age = current
                .filter(|_| !uncertain)
                .and_then(|epoch| epoch.checked_sub(observed))
                .and_then(|elapsed| u64::try_from(elapsed).ok());
            let assessment = match age {
                None => "time_uncertain",
                Some(age) if age >= threshold_seconds => "recheck_recommended",
                Some(_) => "within_threshold",
            };
            (Some(time), Some(len / 32), age, assessment)
        }
    };
    let (last_attempt_at, last_attempt_result, last_attempt_reason) = attempt
        .map(|item| (Some(item.time), Some(item.result), item.reason))
        .unwrap_or((None, None, None));
    Ok(ListingObservation {
        last_success_at,
        last_attempt_at,
        last_attempt_result,
        last_attempt_reason,
        assessment,
        age_seconds,
        listed_count,
    })
}

impl RecordWriter {
    pub(in crate::storage) fn observe_source_listing(
        &self,
        name: &SourceName,
        selection: Selection,
        threshold_seconds: u64,
    ) -> Result<Option<ListingObservation>> {
        let conn = &self.store.conn;
        let version = source_registry::schema_version(conn)?;
        if version < REGISTRY_SCHEMA_VERSION || source_registry::load(conn, name)?.is_none() {
            return Ok(None);
        }
        let key = ScopeKey::load(conn, name, selection)?;
        read_listing(
            conn,
            &key,
            version,
            threshold_seconds,
            Some(&self.freshness_clock),
        )
        .map(Some)
    }
}

#[derive(Default)]
pub(in crate::storage) struct RuntimeCoverage {
    pub records_complete: Option<bool>,
    pub missing_records: Option<usize>,
    pub payloads_complete: Option<bool>,
    pub missing_payloads: Option<usize>,
    pub validation_complete: Option<bool>,
    pub validation: Option<completeness::ValidationCoverage>,
}

impl RecordStore {
    /// 正常起動後に同じwriterを借りている管理照会だけから使う。
    pub(in crate::storage) fn observe_runtime_coverage(
        &self,
        name: &SourceName,
        selection: Selection,
        listed: usize,
        deadline: Instant,
    ) -> Result<RuntimeCoverage> {
        let conn = &self.conn;
        let key = ScopeKey::load(conn, name, selection)?;
        let version = source_registry::schema_version(conn)?;
        let limits = Limits {
            scan_records: self.limits.scan_records.min(128),
            scan_bytes: self.limits.scan_bytes.min(1024 * 1024),
            scan_blob_bytes: self.limits.scan_blob_bytes.min(1024 * 1024),
            ..self.limits
        };
        let mut result = RuntimeCoverage::default();
        if listed as u64 <= limits.scan_records && Instant::now() < deadline {
            let ids = complete_listing_ids(conn, &key)?.ok_or(StorageError::Corrupt)?;
            match completeness::scan(conn, &self.dir, selection, &ids, limits, deadline) {
                Ok(current) => {
                    result.records_complete = Some(current.records_complete());
                    result.missing_records = Some(current.missing_records);
                    result.validation_complete = current.validation_complete();
                    result.validation = current.validation;
                    if let Some(payload) = current.payloads {
                        result.payloads_complete = Some(payload.complete);
                        result.missing_payloads = payload.missing;
                    }
                }
                Err(StorageError::BudgetExceeded) => (),
                Err(error) => return Err(error),
            }
        }
        if result.records_complete.is_none()
            && version >= RECORD_COVERAGE_SCHEMA_VERSION
            && Instant::now() < deadline
        {
            if let Some((_, coverage)) = record_coverage::load_for_state(conn, &key, "running")? {
                if coverage.listed_cursor > listed
                    || coverage.finished && coverage.listed_cursor != listed
                {
                    return Err(StorageError::Corrupt);
                }
                result.records_complete = coverage.records_complete();
                result.missing_records = coverage.finished.then_some(coverage.missing_records);
            }
        }
        if result.payloads_complete.is_none()
            && selection.mode == listing::Mode::WithPayloads
            && version >= PAYLOAD_COVERAGE_SCHEMA_VERSION
            && Instant::now() < deadline
        {
            if let Some(payload) = payload_coverage::read_for_state(
                conn, &self.dir, &key, listed, deadline, "running",
            )?
            .and_then(|progress| progress.result)
            {
                result.payloads_complete = Some(payload.complete);
                result.missing_payloads = payload.missing;
            }
        }
        if result.validation_complete.is_none()
            && version >= VALIDATION_COVERAGE_SCHEMA_VERSION
            && Instant::now() < deadline
        {
            if let Some(progress) = validation_coverage::read_for_state(
                conn, &self.dir, &key, listed, deadline, "running",
            )? {
                result.validation_complete = progress.complete;
                result.validation = progress.counts;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_freshness_uses_elapsed_time_and_checks_utc() {
        let start = Instant::now();
        let clock = FreshnessClock {
            epoch: Some(Duration::from_millis(100_750)),
            start,
        };
        let elapsed = Duration::from_millis(9_500);
        assert_eq!(clock.checked_epoch(110, elapsed), Some(110));
        assert_eq!(clock.checked_epoch(109, elapsed), Some(110));
        assert_eq!(clock.checked_epoch(111, elapsed), Some(110));
        assert_eq!(clock.checked_epoch(105, elapsed), None);
        assert_eq!(clock.checked_epoch(160, elapsed), None);
        let unknown = FreshnessClock { epoch: None, start };
        assert_eq!(unknown.checked_epoch(110, elapsed), None);
    }
}
