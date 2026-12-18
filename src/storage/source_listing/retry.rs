//! 確定一覧と署名済みの親参照に対する取得試行と待機状態。

use super::*;
use std::collections::HashMap;

const MAX_ATTEMPTS: u32 = 4;
pub(super) const ABANDONED_ATTEMPT_SECONDS: i64 = 180;

pub(in crate::storage) const RETRY_SCHEMA: &str = "
CREATE TABLE replication_record_attempts (
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 record_id BLOB NOT NULL CHECK(length(record_id)=32),
 attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 4),
 last_at INTEGER NOT NULL CHECK(last_at>=0),
 next_at INTEGER CHECK(next_at IS NULL OR (next_at>=last_at AND attempts<4)),
 reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 32),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode,record_id),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;";

pub struct WaitingRecord {
    pub id: Id,
    pub attempts: u32,
    pub last_attempt_unix: i64,
    pub next_attempt_unix: Option<i64>,
    pub reason: String,
}

impl WaitingRecord {
    pub(super) fn new(id: Id, attempt: &Attempt) -> Self {
        Self {
            id,
            attempts: attempt.count,
            last_attempt_unix: attempt.last,
            next_attempt_unix: attempt.next,
            reason: attempt.reason.clone(),
        }
    }
}

pub(super) struct Attempt {
    count: u32,
    last: i64,
    next: Option<i64>,
    reason: String,
}

impl Attempt {
    pub(super) fn retry_at(&self) -> Option<i64> {
        self.next
    }

    pub(super) fn waiting(&self, now: i64) -> bool {
        now < self.last || self.next.is_none_or(|next| now < next)
    }
}

pub(super) fn clock(conn: &Connection) -> Result<i64> {
    let now: i64 = conn.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    if now < 0 {
        return Err(StorageError::Corrupt);
    }
    Ok(now)
}

pub(super) fn load(conn: &Connection, key: &ScopeKey) -> Result<HashMap<[u8; 32], Attempt>> {
    if source_registry::schema_version(conn)? < RECORD_RETRY_SCHEMA_VERSION {
        return Ok(HashMap::new());
    }
    let mut stmt = conn.prepare(
        "SELECT record_id,attempts,last_at,next_at,reason FROM replication_record_attempts
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
         AND scope=?5 AND mode=?6 LIMIT 100001",
    )?;
    let mut rows = stmt.query(key.params())?;
    let mut attempts = HashMap::new();
    while let Some(row) = rows.next()? {
        if attempts.len() >= MAX_RETAINED_IDS {
            return Err(StorageError::Corrupt);
        }
        let attempt = Attempt {
            count: row.get(1)?,
            last: row.get(2)?,
            next: row.get(3)?,
            reason: row.get(4)?,
        };
        if !(1..=MAX_ATTEMPTS).contains(&attempt.count)
            || attempt.last < 0
            || attempt
                .next
                .is_some_and(|next| next < attempt.last || attempt.count == MAX_ATTEMPTS)
        {
            return Err(StorageError::Corrupt);
        }
        attempts.insert(row.get(0)?, attempt);
    }
    Ok(attempts)
}

pub(super) fn start(
    conn: &mut Connection,
    key: &ScopeKey,
    id: Id,
    version: i64,
    manual: bool,
) -> Result<u32> {
    let tx = conn.transaction()?;
    upgrade(&tx, version)?;
    let now = clock(&tx)?;
    let next = now.saturating_add(ABANDONED_ATTEMPT_SECONDS);
    let attempts = tx
        .query_row(
            "INSERT INTO replication_record_attempts
             SELECT ?1,?2,?3,?4,?5,?6,?7,1,?8,?9,'in_progress'
             WHERE EXISTS(SELECT 1 FROM replication_record_attempts
               WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6 AND record_id=?7)
             OR (SELECT count(*) FROM replication_record_attempts
               WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6) < ?12
             ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode,record_id)
             DO UPDATE SET attempts=CASE WHEN ?11 THEN attempts ELSE attempts+1 END,
                 last_at=excluded.last_at,
                 next_at=CASE WHEN attempts + (NOT ?11) < ?10 THEN excluded.next_at END,
                 reason=excluded.reason
             WHERE last_at<=excluded.last_at
               AND (?11 OR (attempts<?10 AND next_at<=excluded.last_at))
             RETURNING attempts",
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.scope,
                key.mode,
                id.bytes,
                now,
                next,
                MAX_ATTEMPTS,
                manual,
                MAX_RETAINED_IDS,
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(StorageError::BudgetExceeded)?;
    tx.commit()?;
    Ok(attempts)
}

fn retryable_http(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

// 完了時の時計は保存していない。逆行時にはlastへ丸めるため、通信失敗の
// 待機を開始時刻との差から再現しない。中断待機と理由ごとの再試行可否は照合できる。
pub(super) fn valid_saved_attempt(count: u32, last: i64, next: Option<i64>, reason: &str) -> bool {
    if !(1..=MAX_ATTEMPTS).contains(&count)
        || last < 0
        || next.is_some_and(|at| at < last || count == MAX_ATTEMPTS)
    {
        return false;
    }
    if reason == "in_progress" {
        return next
            == (count < MAX_ATTEMPTS).then(|| last.saturating_add(ABANDONED_ATTEMPT_SECONDS));
    }
    let retryable = if let Some(code) = reason.strip_prefix("http_") {
        let Ok(status) = code.parse::<u16>() else {
            return false;
        };
        if status > 999 || status == 200 || code != status.to_string() {
            return false;
        }
        retryable_http(status)
    } else {
        match reason {
            "transport" => true,
            "policy_limit"
            | "incompatible"
            | "malformed_response"
            | "scope_mismatch"
            | "storage_budget"
            | "storage_capacity"
            | "invalid_format"
            | "invalid_id"
            | "record_id_mismatch"
            | "invalid_signature"
            | "unsupported_profile"
            | "unsupported_kind"
            | "genesis_mismatch"
            | "wrong_publisher" => false,
            _ => return false,
        }
    };
    next.is_some() == (retryable && count < MAX_ATTEMPTS)
}

pub(super) fn fail(
    conn: &Connection,
    key: &ScopeKey,
    id: Id,
    attempts: u32,
    error: &remote_record::Error,
) -> Result<()> {
    let (reason, retryable) = match error {
        remote_record::Error::Remote(info::Error::Transport(_)) => ("transport".to_owned(), true),
        remote_record::Error::Remote(info::Error::HttpStatus(status)) => (
            format!("http_{status}"),
            retryable_http(*status),
        ),
        remote_record::Error::Remote(info::Error::PolicyLimit) => {
            ("policy_limit".to_owned(), false)
        }
        remote_record::Error::Remote(info::Error::Incompatible) => {
            ("incompatible".to_owned(), false)
        }
        remote_record::Error::Remote(info::Error::Malformed) => {
            ("malformed_response".to_owned(), false)
        }
        remote_record::Error::Record(error) => (error.to_string(), false),
        remote_record::Error::ScopeMismatch => ("scope_mismatch".to_owned(), false),
    };
    let next = if retryable && attempts < MAX_ATTEMPTS {
        let backoff = [5, 30, 120][attempts as usize - 1];
        Some(clock(conn)?.saturating_add(backoff))
    } else {
        None
    };
    finish_failure(conn, key, id, attempts, &reason, next)
}

pub(super) fn finish_failure(
    conn: &Connection,
    key: &ScopeKey,
    id: Id,
    attempts: u32,
    reason: &str,
    next: Option<i64>,
) -> Result<()> {
    let changed = conn.execute(
        "UPDATE replication_record_attempts SET next_at=max(?8,last_at),reason=?9
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
         AND scope=?5 AND mode=?6 AND record_id=?7 AND attempts=?10",
        params![
            key.source_generation,
            PROFILE,
            key.selection.knowledge.bytes,
            key.selection.genesis.bytes,
            key.scope,
            key.mode,
            id.bytes,
            next,
            reason,
            attempts,
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

pub(super) fn clear(conn: &Connection, key: &ScopeKey, id: &[u8; 32]) -> Result<()> {
    conn.execute(
        "DELETE FROM replication_record_attempts WHERE source_generation=?1 AND profile=?2
         AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6 AND record_id=?7",
        key.record_params(id),
    )?;
    Ok(())
}

pub(super) fn prune(conn: &Connection, key: &ScopeKey, ids: &[Id]) -> Result<()> {
    for id in load(conn, key)?.keys() {
        if ids.binary_search_by_key(id, |id| id.bytes).is_err() {
            clear(conn, key, id)?;
        }
    }
    Ok(())
}
