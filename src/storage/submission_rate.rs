//! A8.3 Record/Blob PUTの共通頻度予算。ローカル取込みは消費しない。
use super::*;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(super) const SUBMISSION_WINDOW_NANOS: i64 = 60_000_000_000;

pub enum SubmissionSource {
    Open(IpAddr),
    /// 認証済みトークンの一方向照合値。
    Restricted([u8; 32]),
}

pub struct SubmissionRateLimits {
    pub open_per_source: u32,
    pub open_total: u32,
    pub restricted_per_token: u32,
    pub restricted_total: u32,
}

impl Default for SubmissionRateLimits {
    fn default() -> Self {
        Self {
            open_per_source: 30,
            open_total: 150,
            restricted_per_token: 60,
            restricted_total: 300,
        }
    }
}

pub(super) struct RateClock {
    start: Instant,
    resumed: bool,
}

impl Default for RateClock {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            resumed: false,
        }
    }
}

impl RecordWriter {
    /// PUTを1回計上する。Ok(false)は頻度超過、保存障害はErr。
    pub fn reserve_submission_attempt(
        &mut self,
        source: SubmissionSource,
        limits: &SubmissionRateLimits,
    ) -> Result<bool> {
        self.reserve_submission_at(source, limits, self.rate_clock.start.elapsed())
    }

    fn reserve_submission_at(
        &mut self,
        source: SubmissionSource,
        limits: &SubmissionRateLimits,
        elapsed: Duration,
    ) -> Result<bool> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let (mode, key, per_source, total) = match source {
            SubmissionSource::Open(ip) => {
                let key = match ip.to_canonical() {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                (0, key, limits.open_per_source, limits.open_total)
            }
            SubmissionSource::Restricted(key) => (
                1,
                key.to_vec(),
                limits.restricted_per_token,
                limits.restricted_total,
            ),
        };
        let now = i64::try_from(elapsed.as_nanos()).map_err(|_| StorageError::BudgetExceeded)?;
        let result = (|| {
            let tx = self.store.conn.transaction()?;
            if !self.rate_clock.resumed {
                // 前writerの単調時計との経過は証明できない。残枠を引き継ぎ、
                // 旧イベントを現writerの開始から丸60秒間保持する。
                tx.execute("UPDATE submission_rate_events SET tick=0", [])?;
            }
            tx.execute(
                "DELETE FROM submission_rate_events WHERE tick<=?1",
                [now - SUBMISSION_WINDOW_NANOS],
            )?;
            let (all, same): (u32,u32) = tx.query_row(
                "SELECT count(*),count(CASE WHEN source=?2 THEN 1 END) FROM submission_rate_events WHERE mode=?1",
                params![mode,key], |r| Ok((r.get(0)?,r.get(1)?)),
            )?;
            let allowed = all < total && same < per_source;
            if allowed {
                tx.execute(
                    "INSERT INTO submission_rate_events(mode,source,tick) VALUES(?1,?2,?3)",
                    params![mode, key, now],
                )?;
            }
            tx.commit()?;
            Ok(allowed)
        })();
        if result.is_ok() {
            self.rate_clock.resumed = true;
        } else {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests::{Temp, logical_snapshot};
    use SubmissionSource::*;

    fn open(last: u8) -> SubmissionSource {
        Open([127, 0, 0, last].into())
    }

    #[test]
    fn rolling_windows_cover_both_modes_and_survive_restart() {
        let tmp = Temp::new();
        let limits = SubmissionRateLimits {
            open_per_source: 2,
            open_total: 3,
            restricted_per_token: 1,
            restricted_total: 2,
        };
        let mut w = tmp.store().begin().unwrap();
        let unrelated = |conn: &Connection| {
            logical_snapshot(conn)
                .into_iter()
                .filter(|(name, _)| name != "submission_rate_events")
                .collect::<Vec<_>>()
        };
        let before = unrelated(&w.store.conn);
        let mut put = |src, ms| {
            w.reserve_submission_at(src, &limits, Duration::from_millis(ms))
                .unwrap()
        };
        assert!(put(open(1), 500));
        assert!(put(open(1), 59_999));
        assert!(!put(Open("::ffff:127.0.0.1".parse().unwrap()), 60_000));
        assert!(put(open(2), 60_000));
        assert!(!put(open(3), 60_499));
        assert!(put(open(3), 60_500));
        assert!(put(Restricted([1; 32]), 60_500));
        assert!(!put(Restricted([1; 32]), 60_500));
        assert!(put(Restricted([2; 32]), 60_500));
        assert!(!put(Restricted([3; 32]), 60_500));
        assert_eq!(before, unrelated(&w.store.conn));
        w.finish().unwrap();
        let mut w = RecordStore::open(&tmp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        assert!(
            !w.reserve_submission_at(open(4), &limits, Duration::from_nanos(59_999_999_999))
                .unwrap()
        );
        assert!(
            w.reserve_submission_at(open(4), &limits, Duration::from_secs(60))
                .unwrap()
        );
    }

    #[test]
    fn failed_reservation_rolls_back_pruning_and_stops_writer() {
        let tmp = Temp::new();
        let mut w = tmp.store().begin().unwrap();
        let limits = SubmissionRateLimits::default();
        assert!(
            w.reserve_submission_at(open(1), &limits, Duration::ZERO)
                .unwrap()
        );
        w.store.conn.execute_batch("CREATE TEMP TRIGGER refuse BEFORE INSERT ON submission_rate_events BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(
            w.reserve_submission_at(open(2), &limits, Duration::from_secs(60))
                .is_err()
        );
        assert_eq!(before, logical_snapshot(&w.store.conn));
        assert!(w.reserve_submission_attempt(open(2), &limits).is_err());
        assert!(w.finish().is_err());
    }
}
