//! A8.2。受付ごとの資格照合と保存段階の読取り。
use super::*;
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use std::time::Instant;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// commitが成功した受付。秘密をDebugや通常ログに含めない。
pub struct SubmissionReceipt {
    pub id: String,
    pub secret: Zeroizing<String>,
}

pub type RecordReceipt = SubmissionReceipt;
pub const DEFAULT_MAX_RECEIPTS: u64 = 100_000;

/// 管理用の本文照合結果。各隔離Revisionの宣言に対して判定する。
#[derive(Debug, PartialEq, Eq)]
pub enum QuarantinePayload {
    NoPayload,
    Missing,
    Retained,
    LengthMismatch { declared: u64, actual: u64 },
}

fn inspect_payload(
    conn: &Connection,
    root: &OwnedFd,
    budget: u64,
    id: Id,
    deadline: Option<Instant>,
) -> Result<QuarantinePayload> {
    let mut scan_key = id.bytes.to_vec();
    scan_key.push(1);
    let checked = RecordStore::checked_stored_record(conn, &scan_key)?;
    let Some((bytes, declared)) = checked.payload().map_err(|_| StorageError::Corrupt)? else {
        return Ok(QuarantinePayload::NoPayload);
    };
    let Some((_, actual)) = RecordStore::verified_blob_until(
        conn,
        root,
        budget,
        Id {
            kind: Kind::Blob,
            bytes,
        },
        deadline,
    )?
    else {
        return Ok(QuarantinePayload::Missing);
    };
    Ok(if actual == declared {
        QuarantinePayload::Retained
    } else {
        QuarantinePayload::LengthMismatch { declared, actual }
    })
}

/// 同じトランザクションで参照を採用し、仮保存と合わせた隔離容量を確認する。
fn adopt_payload(
    tx: &Transaction<'_>,
    record: Id,
    byte_limit: u64,
    budget: SqlInspectionBudget,
) -> Result<()> {
    tx.execute(
        "UPDATE quarantine_records SET adopted=1 WHERE id=?1 AND adopted=0",
        [record.bytes],
    )?;
    let size: u64 = sql_inspection::run(tx, budget, || {
        Ok(tx.query_row(
            "SELECT coalesce(sum(byte_length),0) FROM quarantine_blob_usage",
            [],
            |r| r.get(0),
        )?)
    })?;
    if size > byte_limit {
        return Err(StorageError::Capacity);
    }
    Ok(())
}

impl RecordStore {
    /// 採用済みの隔離入力について現在の本文を再検査する管理用内部照合。
    pub fn quarantine_payload(&self, record: Id) -> Result<Option<QuarantinePayload>> {
        if record.kind != Kind::Record {
            return Ok(None);
        }
        let tx = self.conn.unchecked_transaction()?;
        let adopted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM quarantine_records WHERE id=?1 AND adopted=1)",
            [record.bytes],
            |r| r.get(0),
        )?;
        let result = if adopted {
            Some(inspect_payload(
                &tx,
                &self.dir,
                self.limits.scan_blob_bytes,
                record,
                None,
            )?)
        } else {
            None
        };
        tx.commit()?;
        Ok(result)
    }
}

impl RecordWriter {
    /// 受付票に反映せず、保存済み本文を待つ隔離参照を少しずつ採用する。
    /// 再開位置は走査のためだけに使い、未採用行自体はDBに残る。
    pub(crate) fn adopt_next_pending_payload(
        &mut self,
        after: Option<[u8; 32]>,
        byte_limit: u64,
        deadline: Instant,
    ) -> Result<Option<[u8; 32]>> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let now = Instant::now();
        let budget = self
            .store
            .limits
            .sql_inspection
            .within(now, deadline.saturating_duration_since(now));
        let after = after.as_ref().map_or(&[][..], |id| id.as_slice());
        let (cursor, candidate) = sql_inspection::run(&self.store.conn, budget, || {
            let mut query = self.store.conn.prepare(
                "SELECT q.id, q.adopted=0 AND EXISTS(SELECT 1 FROM blobs b WHERE b.id=q.payload_id)
                 FROM quarantine_records q WHERE q.id>?1 ORDER BY q.id LIMIT 32",
            )?;
            let mut rows = query.query([after])?;
            let mut cursor = None;
            while let Some(row) = rows.next()? {
                let id = row.get::<_, [u8; 32]>(0)?;
                cursor = Some(id);
                if row.get::<_, bool>(1)? {
                    return Ok((cursor, Some(id)));
                }
            }
            Ok((cursor, None))
        })?;
        if let Some(bytes) = candidate {
            let record = Id {
                kind: Kind::Record,
                bytes,
            };
            match self.adopt_quarantine_record_until(record, byte_limit, Some(deadline)) {
                Ok(Some(
                    QuarantinePayload::Retained | QuarantinePayload::LengthMismatch { .. },
                ))
                | Err(StorageError::Capacity | StorageError::BudgetExceeded) => (),
                Ok(_) => return Err(StorageError::Corrupt),
                Err(error) => return Err(error),
            }
        }
        Ok(cursor)
    }

    /// 隔離入力を本文照合・保持の対象へ採用する。投稿者への受付応答とは別の操作。
    pub fn adopt_quarantine_record(
        &mut self,
        record: Id,
        byte_limit: u64,
    ) -> Result<Option<QuarantinePayload>> {
        self.adopt_quarantine_record_until(record, byte_limit, None)
    }

    fn adopt_quarantine_record_until(
        &mut self,
        record: Id,
        byte_limit: u64,
        deadline: Option<Instant>,
    ) -> Result<Option<QuarantinePayload>> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        if record.kind != Kind::Record {
            return Ok(None);
        }
        let check_deadline = || {
            if deadline.is_some_and(|end| Instant::now() >= end) {
                Err(StorageError::BudgetExceeded)
            } else {
                Ok(())
            }
        };
        let result = (|| {
            check_deadline()?;
            let capacity = self.store.capacity()?;
            let tx = self.store.conn.transaction()?;
            let existing: Option<bool> = tx
                .query_row(
                    "SELECT adopted FROM quarantine_records WHERE id=?1",
                    [record.bytes],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(adopted) = existing else {
                return Ok(None);
            };
            let state = inspect_payload(
                &tx,
                &self.store.dir,
                self.store.limits.scan_blob_bytes,
                record,
                deadline,
            )?;
            check_deadline()?;
            if !adopted {
                if capacity.available <= capacity.reserved_floor.saturating_add(65536) {
                    return Err(StorageError::Capacity);
                }
                let mut budget = self.store.limits.sql_inspection;
                if let Some(end) = deadline {
                    let now = Instant::now();
                    budget = budget.within(now, end.saturating_duration_since(now));
                }
                adopt_payload(&tx, record, byte_limit, budget)?;
            }
            check_deadline()?;
            tx.commit()?;
            Ok(Some(state))
        })();
        if result
            .as_ref()
            .is_err_and(|err| !matches!(err, StorageError::BudgetExceeded | StorageError::Capacity))
        {
            self.failed = true;
        }
        result
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReceiptKey {
    pub(super) id: [u8; 32],
    pub(super) verifier: [u8; 32],
}

const RECEIPT_RETENTION_SECONDS: i64 = 7 * 86_400;

fn receipt_verifier(raw: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"lngnb:receipt-secret:1\0")
        .chain_update(raw)
        .finalize()
        .into()
}

fn decode_credential(value: &str, prefix: &str, raw: &mut [u8; 32]) -> Option<()> {
    let encoded = value.strip_prefix(prefix)?;
    if encoded.len() != 52
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return None;
    }
    let uppercase = Zeroizing::new(encoded.to_ascii_uppercase());
    BASE32_NOPAD.decode_mut(uppercase.as_bytes(), raw).ok()?;
    Some(())
}

#[derive(Clone, Copy)]
enum LinkedRetention {
    Evidence = 1,
    Retained = 2,
}

struct LinkedBlobReceipt {
    hold_id: [u8; 32],
    removed: bool,
}

pub(crate) struct ReceiptStatus {
    pub(crate) object_id: Id,
    pub(crate) expires_at: Option<String>,
    pub(crate) expired: bool,
    pub(crate) persisted: bool,
    pub(crate) linked_retention: Option<&'static str>,
}

impl RecordWriter {
    pub(crate) fn receipt_status(
        &self,
        receipt_id: &str,
        secret: &str,
    ) -> Result<Option<ReceiptStatus>> {
        self.receipt_status_at(receipt_id, secret, blobs::unix_now()?)
    }

    fn receipt_status_at(
        &self,
        receipt_id: &str,
        secret: &str,
        now: i64,
    ) -> Result<Option<ReceiptStatus>> {
        let Some(credentials) = ReceiptKey::decode(receipt_id, secret) else {
            return Ok(None);
        };
        let receipt = self
            .store
            .conn
            .query_row(
                "SELECT verifier,record_id,received_at,NULL,NULL,0,NULL,NULL
                 FROM submission_receipts WHERE id=?1 AND record_id IS NOT NULL
                 UNION ALL
                 SELECT verifier,NULL,0,blob_id,expires_at,removed,retention,retention_start
                 FROM blob_receipt_facts WHERE id=?1",
                [credentials.id],
                |row| {
                    Ok((
                        row.get::<_, [u8; 32]>(0)?,
                        row.get::<_, Option<[u8; 32]>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<[u8; 32]>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            saved,
            record,
            received_at,
            blob,
            expires,
            removed,
            retention,
            blob_retention_start,
        )) = receipt
        else {
            return Ok(None);
        };
        if !bool::from(credentials.verifier.ct_eq(&saved)) {
            return Ok(None);
        }
        let linked_retention = match retention.filter(|_| !removed) {
            None => None,
            Some(1) => Some("evidence"),
            Some(2) => Some("retained"),
            Some(_) => return Err(StorageError::Corrupt),
        };
        let (kind, bytes, expires_at, expired, persisted) = match (record, blob, expires) {
            (Some(record), None, None) => {
                // 受付後の管理評価や公開状態によって当該受付の応答を変えない。
                (Kind::Record, record, None, false, true)
            }
            (None, Some(blob), Some(expires)) => (
                Kind::Blob,
                blob,
                Some(expires),
                linked_retention.is_none() && (now >= expires || removed),
                // 整理の確定を参照し、再投稿で元の受付の保存状態は復活させない。
                !removed,
            ),
            _ => return Err(StorageError::Corrupt),
        };
        let retention_start = blob_retention_start.unwrap_or(received_at);
        if now.saturating_sub(retention_start) >= RECEIPT_RETENTION_SECONDS {
            return Ok(None);
        }
        Ok(Some(ReceiptStatus {
            object_id: Id { kind, bytes },
            expires_at: expires_at
                .map(|expires| self.receipt_expiration_utc(expires))
                .transpose()?,
            expired,
            persisted,
            linked_retention,
        }))
    }
}

impl RecordWriter {
    fn prune_expired_receipts_at(&mut self, now: i64, batch: u32) -> Result<u32> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let budget = self.store.limits.sql_inspection;
            let cutoff = now.saturating_sub(RECEIPT_RETENTION_SECONDS);
            let expired_records = sql_inspection::run(&tx, budget, || {
                let mut stmt = tx.prepare(
                    "SELECT id,linked_blob_hold_id,linked_blob_retention,received_at
                     FROM submission_receipts WHERE record_id IS NOT NULL AND received_at<=?1
                     ORDER BY received_at,id LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![cutoff, batch], |r| {
                    Ok((
                        r.get::<_, [u8; 32]>(0)?,
                        r.get::<_, Option<[u8; 32]>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })?;
            for (id, hold, retention, received_at) in &expired_records {
                if let (Some(hold), Some(retention)) = (hold, retention) {
                    if tx.execute(
                        "UPDATE submission_receipts
                         SET retired_link_retention=max(coalesce(retired_link_retention,0),?2),
                             retired_link_at=max(coalesce(retired_link_at,0),?3)
                         WHERE hold_id=?1",
                        params![hold, retention, received_at],
                    )? != 1
                    {
                        return Err(StorageError::Corrupt);
                    }
                }
                delete_receipt(&tx, id)?;
            }

            let record_count = expired_records.len() as u32;
            let expired_blobs = sql_inspection::run(&tx, budget, || {
                let mut stmt = tx.prepare(
                    "SELECT b.id FROM blob_receipt_facts b
                     WHERE b.expires_at<=?1 AND b.retention_start<=?1
                     AND NOT EXISTS (SELECT 1 FROM submission_receipts l
                                     WHERE l.linked_blob_hold_id=b.hold_id)
                     ORDER BY b.expires_at,b.id LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![cutoff, batch - record_count], |r| {
                    r.get::<_, [u8; 32]>(0)
                })?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })?;
            for id in &expired_blobs {
                delete_receipt(&tx, id)?;
            }
            let count = record_count + expired_blobs.len() as u32;
            if count > 0 {
                advance(&tx)?;
                audit(
                    &tx,
                    None,
                    "submission_receipts",
                    "submission_receipts_pruned_local_only",
                    &format!("prune_expired_submission_receipts:{count}"),
                )?;
            }
            tx.commit()?;
            Ok(count)
        })();
        if result
            .as_ref()
            .is_err_and(|error| !matches!(error, StorageError::BudgetExceeded))
        {
            self.failed = true;
        }
        result
    }
}

fn delete_receipt(tx: &Transaction<'_>, id: &[u8; 32]) -> Result<()> {
    if tx.execute("DELETE FROM submission_receipts WHERE id=?1", [id])? != 1 {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

/// 正常停止中の領域で最大1,000件の期限切れ受付票を整理する。評価は開始しない。
pub(super) fn prune_stopped(path: &Path, limits: Limits) -> Result<u32> {
    let now = blobs::unix_now()?;
    let store = RecordStore::open_locked(path, limits)?;
    if state(&store.conn)? != StartupState::Clean {
        return Err(StorageError::NeedsReview);
    }
    if cleanup::pending(&store.conn, store.limits.sql_inspection)? {
        return Err(StorageError::CleanupPending);
    }
    let mut inspection = RecordInspection::from_store(store)?;
    loop {
        let progress = match inspection.step(InspectionBudget::default()) {
            Ok(progress) => progress,
            Err(error @ (StorageError::BudgetExceeded | StorageError::Capacity)) => {
                inspection.pause()?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if inspection.recovery_needs_review() {
            return Err(StorageError::NeedsReview);
        }
        if progress.checks_complete {
            break;
        }
    }
    let mut writer = inspection.into_store()?.begin()?;
    let result = writer.prune_expired_receipts_at(now, 1000);
    if result.is_ok() || matches!(result, Err(StorageError::BudgetExceeded)) {
        writer.finish()?;
    }
    result
}

impl ReceiptKey {
    pub(super) fn issue() -> Result<(Self, RecordReceipt)> {
        let mut id = [0; 32];
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut id).map_err(|_| StorageError::RandomUnavailable)?;
        getrandom::getrandom(raw.as_mut()).map_err(|_| StorageError::RandomUnavailable)?;
        let verifier = receipt_verifier(&raw);
        let mut secret = Zeroizing::new(String::from("rs1_"));
        BASE32_NOPAD.encode_append(raw.as_slice(), &mut secret);
        secret.make_ascii_lowercase();
        let receipt = RecordReceipt {
            id: format!("ri1_{}", BASE32_NOPAD.encode(&id).to_ascii_lowercase()),
            secret,
        };
        Ok((Self { id, verifier }, receipt))
    }

    fn decode(receipt_id: &str, secret: &str) -> Option<Self> {
        let mut id = [0; 32];
        let mut raw = Zeroizing::new([0; 32]);
        decode_credential(receipt_id, "ri1_", &mut id)?;
        decode_credential(secret, "rs1_", &mut raw)?;
        Some(Self {
            id,
            verifier: receipt_verifier(&raw),
        })
    }

    /// 照会期限内の資格と署名本文のBlob IDを同じトランザクションで照合する。
    fn linked_hold(
        &self,
        tx: &Transaction<'_>,
        blob: [u8; 32],
        now: i64,
    ) -> Result<LinkedBlobReceipt> {
        let found = tx
            .query_row(
                "SELECT verifier,hold_id,blob_id,retention_start,removed
                 FROM blob_receipt_facts WHERE id=?1",
                [self.id],
                |r| {
                    Ok((
                        r.get::<_, [u8; 32]>(0)?,
                        r.get::<_, [u8; 32]>(1)?,
                        r.get::<_, [u8; 32]>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((verifier, hold_id, target, retention_start, removed)) = found else {
            return Err(StorageError::InvalidBlobReceipt);
        };
        if !bool::from(self.verifier.ct_eq(&verifier))
            || blob != target
            || now.saturating_sub(retention_start) >= RECEIPT_RETENTION_SECONDS
        {
            return Err(StorageError::InvalidBlobReceipt);
        }
        Ok(LinkedBlobReceipt { hold_id, removed })
    }

    fn persist(
        &self,
        tx: &Transaction<'_>,
        record: &LocalRecord,
        payload: Option<([u8; 32], u64)>,
        linked_hold: Option<[u8; 32]>,
        max_bytes: u64,
        max_receipts: u64,
    ) -> Result<()> {
        let blob = payload.map(|(id, _)| id);
        let length = payload.map(|(_, n)| n);
        tx.execute(
            "INSERT INTO quarantine_records(id,bytes,payload_id,declared_length) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO NOTHING",
            params![record.id().bytes, record.bytes(), blob, length],
        )?;
        let identical: bool = tx.query_row(
            "SELECT bytes=?2 AND payload_id IS ?3 AND declared_length IS ?4 FROM quarantine_records WHERE id=?1",
            params![record.id().bytes, record.bytes(), blob, length],
            |row| row.get(0),
        )?;
        if !identical {
            return Err(StorageError::Corrupt);
        }
        let full: bool = tx.query_row(
            "SELECT (SELECT count(*) FROM submission_receipts)>=?1
             OR (SELECT sum(length(bytes)) FROM quarantine_records)>?2",
            params![max_receipts, max_bytes],
            |row| row.get(0),
        )?;
        if full {
            return Err(StorageError::Capacity);
        }
        tx.execute(
            "INSERT INTO submission_receipts(id,verifier,record_id,linked_blob_hold_id,received_at)
             VALUES(?1,?2,?3,?4,unixepoch())",
            params![self.id, self.verifier, record.id().bytes, linked_hold],
        )?;
        Ok(())
    }
}

impl RecordWriter {
    /// 局所検査済みRecordの内部受付。HTTP投稿の認証や頻度予算を代行しない。
    pub fn receive_record(&mut self, record: &LocalRecord) -> Result<RecordReceipt> {
        self.receive_record_submission(record, None)
    }

    pub(crate) fn receive_record_submission(
        &mut self,
        record: &LocalRecord,
        blob_receipt: Option<(&str, &str)>,
    ) -> Result<RecordReceipt> {
        let link = blob_receipt
            .map(|(id, secret)| {
                ReceiptKey::decode(id, secret).ok_or(StorageError::InvalidBlobReceipt)
            })
            .transpose()?;
        self.receive_record_with_limits(record, 64 * 1024 * 1024, DEFAULT_MAX_RECEIPTS, link)
    }

    fn receive_record_with_limits(
        &mut self,
        record: &LocalRecord,
        max_bytes: u64,
        max_receipts: u64,
        link: Option<ReceiptKey>,
    ) -> Result<RecordReceipt> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let (credentials, receipt) = ReceiptKey::issue()?;
        let result = (|| {
            let capacity = self.store.capacity()?;
            let reserve = record.bytes().len() as u64 * 4 + 65536;
            let payload = record.payload().map_err(|_| StorageError::Corrupt)?;
            let tx = self.store.conn.transaction()?;
            let linked_hold = if let Some(link) = link {
                let (blob, _) = payload.ok_or(StorageError::InvalidBlobReceipt)?;
                Some(link.linked_hold(&tx, blob, blobs::unix_now()?)?)
            } else {
                None
            };
            if capacity.available <= capacity.reserved_floor.saturating_add(reserve) {
                return Err(StorageError::Capacity);
            }
            auto_publication::capture_first_receipt(&tx, record)?;
            credentials.persist(
                &tx,
                record,
                payload,
                linked_hold.as_ref().map(|link| link.hold_id),
                max_bytes,
                max_receipts,
            )?;
            if linked_hold.is_some_and(|link| !link.removed) {
                let retention = match inspect_payload(
                    &tx,
                    &self.store.dir,
                    self.store.limits.scan_blob_bytes,
                    record.id(),
                    None,
                )? {
                    QuarantinePayload::Retained => LinkedRetention::Retained,
                    QuarantinePayload::LengthMismatch { .. } => LinkedRetention::Evidence,
                    QuarantinePayload::Missing | QuarantinePayload::NoPayload => {
                        return Err(StorageError::Corrupt);
                    }
                };
                adopt_payload(
                    &tx,
                    record.id(),
                    TemporaryLimits::default().bytes,
                    self.store.limits.sql_inspection,
                )?;
                if tx.execute(
                    "UPDATE submission_receipts SET linked_blob_retention=?2 WHERE id=?1",
                    params![credentials.id, retention as i64],
                )? != 1
                {
                    return Err(StorageError::Corrupt);
                }
            }
            if let Some((blob, _)) = payload {
                cleanup::cancel(
                    &tx,
                    &blob,
                    "record_reference",
                    self.store.limits.sql_inspection,
                )?;
            }
            tx.commit()?;
            Ok(())
        })();
        if let Err(error) = result {
            if !matches!(
                error,
                StorageError::BudgetExceeded
                    | StorageError::Capacity
                    | StorageError::InvalidBlobReceipt
            ) {
                self.failed = true;
            }
            return Err(error);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use crate::storage::tests::{Temp, fixture, logical_snapshot};

    #[test]
    fn blob_receipt_authentication_and_expiry_boundaries_are_read_only() {
        use super::{
            DEFAULT_MAX_RECEIPTS, OpenBlobBudget, RECEIPT_RETENTION_SECONDS, TemporaryLimits,
        };

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let payload = b"receipt fixture";
        let blob = crate::id::blob_id(payload);
        let mut receive = |ttl| {
            writer
                .receive_open_blob(
                    blob,
                    payload.as_slice(),
                    ttl,
                    TemporaryLimits::default(),
                    OpenBlobBudget::new("127.0.0.1".parse().unwrap()),
                    DEFAULT_MAX_RECEIPTS,
                )
                .unwrap()
        };
        let (first, receipt) = receive(60);
        let (second, other) = receive(120);
        let before = logical_snapshot(&writer.store.conn);
        let lookup = |id, secret, now| writer.receipt_status_at(id, secret, now).unwrap();
        let active = lookup(&receipt.id, &receipt.secret, first.expires_at - 1).unwrap();
        assert_eq!(active.object_id, blob);
        assert!(active.persisted);
        assert!(!active.expired);
        assert!(lookup(&receipt.id, &other.secret, first.expires_at - 1).is_none());
        assert!(lookup(&other.id, &receipt.secret, first.expires_at - 1).is_none());
        assert!(lookup(&receipt.id, "", first.expires_at - 1).is_none());
        let expired = lookup(&receipt.id, &receipt.secret, first.expires_at).unwrap();
        assert!(expired.expired);
        assert!(expired.persisted);
        assert_eq!(expired.expires_at, active.expires_at);
        let still_active = lookup(&other.id, &other.secret, first.expires_at).unwrap();
        assert!(!still_active.expired);
        assert_eq!(
            still_active.expires_at,
            Some(writer.receipt_expiration_utc(second.expires_at).unwrap())
        );
        let end = first.expires_at + RECEIPT_RETENTION_SECONDS;
        assert!(
            lookup(&receipt.id, &receipt.secret, end - 1)
                .unwrap()
                .expired
        );
        assert!(lookup(&receipt.id, &receipt.secret, end).is_none());
        assert_eq!(logical_snapshot(&writer.store.conn), before);
    }

    #[test]
    fn record_receipt_is_private_read_only_and_expires_after_seven_days() {
        use super::{Limits, RECEIPT_RETENTION_SECONDS, RecordStore};
        let temp = Temp::new();
        let record = fixture();
        let mut writer = temp.store().begin().unwrap();
        let first = writer.receive_record(&record).unwrap();
        let second = writer.receive_record(&record).unwrap();
        writer.finish().unwrap();

        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        let now = super::blobs::unix_now().unwrap();
        for (ticket, other) in [(&first, &second), (&second, &first)] {
            let receipt = writer
                .receipt_status_at(&ticket.id, &ticket.secret, now)
                .unwrap()
                .unwrap();
            assert_eq!(receipt.object_id, record.id());
            assert!(receipt.persisted);
            assert!(!receipt.expired);
            assert_eq!(receipt.expires_at, None);
            assert!(
                writer
                    .receipt_status_at(&ticket.id, &other.secret, now)
                    .unwrap()
                    .is_none()
            );
        }
        let mut raw_id = [0; 32];
        super::decode_credential(&first.id, "ri1_", &mut raw_id).unwrap();
        let received: i64 = writer
            .store
            .conn
            .query_row(
                "SELECT received_at FROM submission_receipts WHERE id=?1",
                [raw_id],
                |r| r.get(0),
            )
            .unwrap();
        let end = received + RECEIPT_RETENTION_SECONDS;
        assert!(
            writer
                .receipt_status_at(&first.id, &first.secret, end - 1)
                .unwrap()
                .is_some()
        );
        assert!(
            writer
                .receipt_status_at(&first.id, &first.secret, end)
                .unwrap()
                .is_none()
        );
        assert_eq!(logical_snapshot(&writer.store.conn), before);
        assert!(writer.record(record.id()).unwrap().is_none());
        writer.finish().unwrap();
    }

    #[test]
    fn receipt_prune_preserves_live_linked_blob_and_reclaims_receipt_capacity() {
        use super::*;
        use crate::storage::evaluation::tests::{bytes, rev};
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let payload = bytes();
        let blob = crate::id::blob_id(&payload);
        let revision = rev(&[], 14, "pruned receipt");
        let (hold, blob_receipt) = writer
            .receive_blob_submission(
                blob,
                payload.as_slice(),
                120,
                TemporaryLimits::default(),
                None,
                2,
            )
            .unwrap();
        let linked = writer
            .receive_record_submission(&revision, Some((&blob_receipt.id, &blob_receipt.secret)))
            .unwrap();
        let receipt = ReceiptKey::decode(&linked.id, &linked.secret).unwrap();
        let cutoff = hold.created_at + 1;
        writer
            .store
            .conn
            .execute(
                "UPDATE submission_receipts SET received_at=?2 WHERE id=?1",
                params![receipt.id, cutoff],
            )
            .unwrap();
        let now = cutoff + RECEIPT_RETENTION_SECONDS;
        assert_eq!(writer.prune_expired_receipts_at(now - 1, 1).unwrap(), 0);
        assert!(matches!(
            writer.receive_record_with_limits(&revision, 1024 * 1024, 2, None),
            Err(StorageError::Capacity)
        ));
        assert_eq!(writer.prune_expired_receipts_at(now, 1).unwrap(), 1);
        assert!(
            writer
                .receipt_status_at(&linked.id, &linked.secret, now)
                .unwrap()
                .is_none()
        );
        writer.finish().unwrap();

        let mut writer = RecordStore::open(&tmp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let status = writer
            .receipt_status_at(&blob_receipt.id, &blob_receipt.secret, now)
            .unwrap()
            .unwrap();
        assert_eq!(status.linked_retention, Some("retained"));
        assert!(status.persisted);
        assert_eq!(
            writer.store.quarantine_payload(revision.id()).unwrap(),
            Some(QuarantinePayload::Retained)
        );
        let blob_key = ReceiptKey::decode(&blob_receipt.id, &blob_receipt.secret).unwrap();
        let later = writer
            .receive_record_with_limits(&revision, 1024 * 1024, 2, Some(blob_key))
            .unwrap();
        let later_key = ReceiptKey::decode(&later.id, &later.secret).unwrap();
        let late_check = hold.expires_at + 1;
        writer
            .store
            .conn
            .execute(
                "UPDATE submission_receipts SET received_at=?2 WHERE id=?1",
                params![later_key.id, late_check],
            )
            .unwrap();
        let end = late_check + RECEIPT_RETENTION_SECONDS;
        assert_eq!(writer.prune_expired_receipts_at(end - 1, 10).unwrap(), 0);
        assert_eq!(writer.prune_expired_receipts_at(end, 1).unwrap(), 1);
        let retention_start: i64 = writer
            .store
            .conn
            .query_row(
                "SELECT retention_start FROM blob_receipt_facts WHERE id=?1",
                [blob_key.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retention_start, late_check);
        assert_eq!(writer.prune_expired_receipts_at(end, 10).unwrap(), 1);
        let retained: u64 = writer
            .store
            .conn
            .query_row("SELECT count(*) FROM temporary_blob_holds", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(retained, 1);
        assert_eq!(
            writer.store.quarantine_payload(revision.id()).unwrap(),
            Some(QuarantinePayload::Retained)
        );
        writer.finish().unwrap();
    }

    #[test]
    fn receipt_prune_inspects_more_than_one_step_of_blobs() {
        use super::*;
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let record = fixture();
        writer.insert(&record).unwrap();
        writer.receive_record(&record).unwrap();
        for payload in [b"first".as_slice(), b"other".as_slice()] {
            writer
                .put_blob(crate::id::blob_id(payload), payload)
                .unwrap();
        }
        writer
            .store
            .conn
            .execute("UPDATE submission_receipts SET received_at=0", [])
            .unwrap();
        writer.finish().unwrap();

        let low_blob_budget = Limits {
            scan_blob_bytes: 5,
            ..Limits::default()
        };
        assert!(matches!(
            RecordStore::open(&tmp.data(), low_blob_budget),
            Err(StorageError::BudgetExceeded)
        ));
        assert_eq!(prune_stopped(&tmp.data(), low_blob_budget).unwrap(), 1);
        let store = RecordStore::open(&tmp.data(), Limits::default()).unwrap();
        assert_eq!(store.startup_state().unwrap(), StartupState::Clean);
        assert!(store.record(record.id()).unwrap().is_some());
    }

    #[test]
    fn receipt_prune_rolls_back_link_summary_and_deletion_together() {
        use super::*;
        use crate::storage::evaluation::tests::{bytes, rev};
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let payload = bytes();
        let (hold, blob_receipt) = writer
            .receive_blob_submission(
                crate::id::blob_id(&payload),
                payload.as_slice(),
                120,
                TemporaryLimits::default(),
                None,
                2,
            )
            .unwrap();
        let revision = rev(&[], 14, "rollback");
        writer
            .receive_record_submission(&revision, Some((&blob_receipt.id, &blob_receipt.secret)))
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        writer
            .store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_receipt_prune BEFORE DELETE ON submission_receipts
             BEGIN SELECT RAISE(ABORT,'test'); END;",
            )
            .unwrap();
        assert!(matches!(
            writer.prune_expired_receipts_at(hold.expires_at + RECEIPT_RETENTION_SECONDS, 1),
            Err(StorageError::Sql(_))
        ));
        assert_eq!(logical_snapshot(&writer.store.conn), before);
        assert!(writer.failed);
    }

    #[test]
    fn blob_receipt_link_is_private_exact_and_atomic() {
        use super::{
            Limits, RECEIPT_RETENTION_SECONDS, ReceiptKey, RecordStore, StorageError,
            TemporaryLimits,
        };
        use crate::storage::evaluation::tests::{bytes, rev};
        let temp = Temp::new();
        let data = bytes();
        let blob = crate::id::blob_id(&data);
        let revision = rev(&[], 14, "receipt link");
        let genesis = fixture();
        let mut writer = temp.store().begin().unwrap();
        let (held, ticket) = writer
            .receive_blob_submission(
                blob,
                data.as_slice(),
                60,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        let (_, other) = writer
            .receive_blob_submission(
                blob,
                data.as_slice(),
                120,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        for (record, id, secret) in [
            (&revision, ticket.id.as_str(), other.secret.as_str()),
            (&revision, "invalid", ticket.secret.as_str()),
            (&genesis, ticket.id.as_str(), ticket.secret.as_str()),
        ] {
            assert!(matches!(
                writer.receive_record_submission(record, Some((id, secret))),
                Err(StorageError::InvalidBlobReceipt)
            ));
            assert_eq!(logical_snapshot(&writer.store.conn), before);
        }

        let link = ReceiptKey::decode(&ticket.id, &ticket.secret).unwrap();
        let end = held.expires_at + RECEIPT_RETENTION_SECONDS;
        let tx = writer.store.conn.transaction().unwrap();
        assert!(matches!(
            link.linked_hold(&tx, crate::id::blob_id(b"other blob").bytes, end - 1),
            Err(StorageError::InvalidBlobReceipt)
        ));
        assert_eq!(
            link.linked_hold(&tx, blob.bytes, end - 1).unwrap().hold_id,
            held.hold_id
        );
        assert!(matches!(
            link.linked_hold(&tx, blob.bytes, end),
            Err(StorageError::InvalidBlobReceipt)
        ));
        tx.rollback().unwrap();

        let record_ticket = writer
            .receive_record_submission(&revision, Some((&ticket.id, &ticket.secret)))
            .unwrap();
        let unlinked = writer.receive_record(&revision).unwrap();
        assert!(matches!(
            writer.receive_record_submission(
                &revision,
                Some((&record_ticket.id, &record_ticket.secret))
            ),
            Err(StorageError::InvalidBlobReceipt)
        ));
        assert!(writer.record(revision.id()).unwrap().is_none());
        writer.finish().unwrap();

        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let associated_hold = |id, secret| {
            let key = ReceiptKey::decode(id, secret).unwrap();
            writer
                .store
                .conn
                .query_row(
                    "SELECT linked_blob_hold_id FROM submission_receipts WHERE id=?1",
                    [key.id],
                    |row| row.get::<_, Option<[u8; 32]>>(0),
                )
                .unwrap()
        };
        assert_eq!(
            associated_hold(&record_ticket.id, &record_ticket.secret),
            Some(held.hold_id)
        );
        for receipt in [&unlinked, &ticket, &other] {
            assert_eq!(associated_hold(&receipt.id, &receipt.secret), None);
        }
        assert_eq!(
            writer.store.quarantine_payload(revision.id()).unwrap(),
            Some(super::QuarantinePayload::Retained)
        );
        for (receipt, expected) in [(&ticket, Some("retained")), (&other, None)] {
            let status = writer
                .receipt_status_at(&receipt.id, &receipt.secret, held.expires_at - 1)
                .unwrap()
                .unwrap();
            assert_eq!(status.linked_retention, expected);
            assert!(status.persisted);
        }
        let checked = writer
            .receipt_status_at(&ticket.id, &ticket.secret, held.expires_at + 1)
            .unwrap()
            .unwrap();
        assert!(!checked.expired);
        assert_eq!(checked.linked_retention, Some("retained"));
        let late = held.expires_at + 1;
        let key = ReceiptKey::decode(&record_ticket.id, &record_ticket.secret).unwrap();
        // 期限後に保持が確定した場合を、壁時計に依存せず再現する。
        writer
            .store
            .conn
            .execute(
                "UPDATE submission_receipts SET received_at=?2 WHERE id=?1",
                super::params![key.id, late],
            )
            .unwrap();
        let linked_end = late + RECEIPT_RETENTION_SECONDS;
        assert!(
            writer
                .receipt_status_at(&ticket.id, &ticket.secret, linked_end - 1)
                .unwrap()
                .is_some()
        );
        assert!(
            writer
                .receipt_status_at(&ticket.id, &ticket.secret, linked_end)
                .unwrap()
                .is_none()
        );
        let tx = writer.store.conn.transaction().unwrap();
        assert!(link.linked_hold(&tx, blob.bytes, linked_end - 1).is_ok());
        assert!(matches!(
            link.linked_hold(&tx, blob.bytes, linked_end),
            Err(StorageError::InvalidBlobReceipt)
        ));
        tx.rollback().unwrap();
        let mismatch = rev(&[], 15, "private evidence");
        writer
            .receive_record_submission(&mismatch, Some((&other.id, &other.secret)))
            .unwrap();
        let evidence = writer
            .receipt_status(&other.id, &other.secret)
            .unwrap()
            .unwrap();
        assert_eq!(evidence.linked_retention, Some("evidence"));
        assert_eq!(
            writer.store.quarantine_payload(mismatch.id()).unwrap(),
            Some(super::QuarantinePayload::LengthMismatch {
                declared: 15,
                actual: 14
            })
        );

        writer
            .store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_link BEFORE UPDATE OF linked_blob_retention ON submission_receipts
             WHEN NEW.linked_blob_retention IS NOT NULL
             BEGIN SELECT RAISE(ABORT,'test refusal'); END;",
            )
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        let new_revision = rev(&[], 14, "failed receipt link");
        assert!(
            writer
                .receive_record_submission(&new_revision, Some((&ticket.id, &ticket.secret)))
                .is_err()
        );
        assert_eq!(logical_snapshot(&writer.store.conn), before);
        assert!(writer.finish().is_err());
    }

    #[test]
    fn pending_adoption_resumes_after_reopen_without_reporting_private_results() {
        use super::{Limits, QuarantinePayload, RecordStore, TemporaryLimits};
        use crate::storage::evaluation::tests::{bytes, rev};
        use std::time::{Duration, Instant};
        let temp = Temp::new();
        let blob = crate::id::blob_id(&bytes());
        let records = [
            rev(&[], 14, "existing Blob"),
            rev(&[], 15, "existing evidence"),
        ];
        let mut writer = temp.store().begin().unwrap();
        let (_, blob_ticket) = writer
            .receive_blob_submission(
                blob,
                bytes().as_slice(),
                60,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        let tickets = records.each_ref().map(|record| {
            let ticket = writer.receive_record_submission(record, None).unwrap();
            assert_eq!(writer.store.quarantine_payload(record.id()).unwrap(), None);
            ticket
        });
        writer.finish().unwrap();

        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let deadline = || Instant::now() + Duration::from_secs(2);
        assert!(matches!(
            writer.adopt_quarantine_record_until(records[0].id(), 14, Some(Instant::now())),
            Err(super::StorageError::BudgetExceeded)
        ));
        assert_eq!(
            writer.store.quarantine_payload(records[0].id()).unwrap(),
            None
        );
        let first = writer
            .adopt_next_pending_payload(None, 13, deadline())
            .unwrap()
            .unwrap();
        for record in &records {
            assert_eq!(writer.store.quarantine_payload(record.id()).unwrap(), None);
        }
        // 容量保留中の参照があっても、走査は次の候補へ進む。
        let second = writer
            .adopt_next_pending_payload(Some(first), 14, deadline())
            .unwrap()
            .unwrap();
        assert!(second > first);
        assert_eq!(
            writer
                .adopt_next_pending_payload(Some(second), 14, deadline())
                .unwrap(),
            None
        );
        writer
            .adopt_next_pending_payload(None, 14, deadline())
            .unwrap();

        assert_eq!(
            writer.store.quarantine_payload(records[0].id()).unwrap(),
            Some(QuarantinePayload::Retained)
        );
        assert_eq!(
            writer.store.quarantine_payload(records[1].id()).unwrap(),
            Some(QuarantinePayload::LengthMismatch {
                declared: 15,
                actual: 14
            })
        );
        for ticket in tickets.iter().chain([&blob_ticket]) {
            let status = writer
                .receipt_status(&ticket.id, &ticket.secret)
                .unwrap()
                .unwrap();
            assert!(status.persisted);
            assert_eq!(status.linked_retention, None);
        }
        writer.finish().unwrap();
    }

    #[test]
    fn quarantine_adoption_checks_real_bytes_and_charges_shared_payload_once() {
        use super::{Limits, QuarantinePayload::*, RecordStore, StorageError, TemporaryLimits};
        use crate::storage::evaluation::tests::{bytes, rev};
        for blob_first in [false, true] {
            let t = Temp::new();
            let mut w = t.store().begin().unwrap();
            let good = rev(&[], 14, "correct");
            let bad = rev(&[], 15, "conflict");
            let blob = crate::id::blob_id(&bytes());
            if blob_first {
                w.stage_blob(blob, bytes().as_slice(), 1, TemporaryLimits::default())
                    .unwrap();
            }
            for record in [&good, &bad] {
                w.receive_record(record).unwrap();
            }
            assert_eq!(w.store.quarantine_payload(good.id()).unwrap(), None);
            if blob_first {
                assert!(matches!(
                    w.adopt_quarantine_record(good.id(), 13),
                    Err(StorageError::Capacity)
                ));
                assert_eq!(w.store.quarantine_payload(good.id()).unwrap(), None);
            }
            let expected = if blob_first { Retained } else { Missing };
            assert_eq!(
                w.adopt_quarantine_record(good.id(), 14).unwrap(),
                Some(expected)
            );
            let second = w.adopt_quarantine_record(bad.id(), 14).unwrap();
            assert_eq!(
                second,
                Some(if blob_first {
                    LengthMismatch {
                        declared: 15,
                        actual: 14,
                    }
                } else {
                    Missing
                })
            );
            if !blob_first {
                w.stage_blob(blob, bytes().as_slice(), 1, TemporaryLimits::default())
                    .unwrap();
            }
            assert_eq!(
                w.adopt_quarantine_record(good.id(), 14).unwrap(),
                Some(Retained)
            );
            assert!(w.record(good.id()).unwrap().is_none());
            w.finish().unwrap();
            let store = RecordStore::open(&t.data(), Limits::default()).unwrap();
            assert_eq!(
                store.quarantine_payload(bad.id()).unwrap(),
                Some(LengthMismatch {
                    declared: 15,
                    actual: 14
                })
            );
            let usage: (i64, i64) = store
                .conn
                .query_row(
                    "SELECT count(*),sum(byte_length) FROM quarantine_blob_usage",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(usage, (1, 14));
        }
    }

    #[test]
    fn altered_payload_declaration_is_not_accepted_on_reopen() {
        use super::{Limits, RecordStore, StorageError};
        use crate::storage::evaluation::tests::rev;
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let record = rev(&[], 14, "signed declaration");
        w.receive_record(&record).unwrap();
        w.finish().unwrap();
        let db = rusqlite::Connection::open(t.data().join(super::DB)).unwrap();
        db.execute(
            "UPDATE quarantine_records SET declared_length=declared_length+1",
            [],
        )
        .unwrap();
        drop(db);
        assert!(matches!(
            RecordStore::open(&t.data(), Limits::default()),
            Err(StorageError::Corrupt)
        ));
    }

    #[test]
    fn corrupt_existing_blob_blocks_adoption_but_does_not_change_receipt() {
        use super::{StorageError, TemporaryLimits, blobs};
        use crate::storage::evaluation::tests::{bytes, rev};
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let blob = crate::id::blob_id(&bytes());
        w.stage_blob(blob, bytes().as_slice(), 1, TemporaryLimits::default())
            .unwrap();
        std::fs::write(
            t.data().join("blobs").join(blobs::hex(&blob.bytes)),
            vec![0; 14],
        )
        .unwrap();
        let record = rev(&[], 14, "private receipt");
        w.receive_record(&record).unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.adopt_quarantine_record(record.id(), 14),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(before, logical_snapshot(&w.store.conn));
        assert!(w.finish().is_err());
    }

    #[test]
    fn receipt_retry_changes_only_private_rows() {
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let record = fixture();
        let before = logical_snapshot(&writer.store.conn);
        let first = writer.receive_record(&record).unwrap();
        let second = writer.receive_record(&record).unwrap();
        assert_ne!(first.id, second.id);
        assert_ne!(*first.secret, *second.secret);
        let after = logical_snapshot(&writer.store.conn);
        for ((table, old), (name, new)) in before.iter().zip(&after) {
            assert_eq!(table, name);
            match table.as_str() {
                "quarantine_records" => assert_eq!(new.len(), 1),
                "submission_receipts" => assert_eq!(new.len(), 2),
                "record_inspection" => assert_ne!(old, new),
                _ => assert_eq!(old, new, "{table}"),
            }
        }
        assert!(writer.record(record.id()).unwrap().is_none());
        writer.finish().unwrap();
        let store = super::RecordStore::open(&tmp.data(), super::Limits::default()).unwrap();
        for receipt in [first, second] {
            use sha2::{Digest, Sha256};
            let decode = |payload: &str| {
                data_encoding::BASE32_NOPAD
                    .decode(payload.to_ascii_uppercase().as_bytes())
                    .unwrap()
            };
            let id = decode(receipt.id.strip_prefix("ri1_").unwrap());
            let secret = decode(receipt.secret.strip_prefix("rs1_").unwrap());
            let (bytes, verifier): (Vec<u8>, Vec<u8>) = store.conn.query_row(
                "SELECT q.bytes,r.verifier FROM submission_receipts r JOIN quarantine_records q ON q.id=r.record_id WHERE r.id=?1",
                [id], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert_eq!(bytes, record.bytes());
            let mut expected = b"lngnb:receipt-secret:1".to_vec();
            expected.push(0);
            expected.extend(secret);
            assert_eq!(verifier, Sha256::digest(expected).to_vec());
        }
    }

    #[test]
    fn both_startup_paths_check_quarantine_even_with_a_valid_local_copy() {
        use super::{InspectionBudget, Limits, RecordInspection, RecordStore, StorageError};
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let record = fixture();
        writer.insert(&record).unwrap();
        writer.receive_record(&record).unwrap();
        writer.finish().unwrap();
        let conn = rusqlite::Connection::open(tmp.data().join(super::DB)).unwrap();
        conn.execute(
            "UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            RecordStore::open(&tmp.data(), Limits::default()),
            Err(StorageError::Corrupt)
        ));
        let mut scan = RecordInspection::open(&tmp.data(), Limits::default()).unwrap();
        let one = InspectionBudget {
            records: 1,
            ..InspectionBudget::default()
        };
        assert_eq!(scan.step(one).unwrap().checked_records, 1);
        scan.pause().unwrap();
        let mut scan = RecordInspection::open(&tmp.data(), Limits::default()).unwrap();
        assert!(matches!(scan.step(one), Err(StorageError::Corrupt)));
    }

    #[test]
    fn quota_refusal_preserves_rows_and_retry_budget() {
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        let record = fixture();
        let len = record.bytes().len() as u64;
        let before = logical_snapshot(&writer.store.conn);
        assert!(matches!(
            writer.receive_record_with_limits(&record, len - 1, 2, None),
            Err(super::StorageError::Capacity)
        ));
        assert_eq!(before, logical_snapshot(&writer.store.conn));
        writer
            .receive_record_with_limits(&record, len, 2, None)
            .unwrap();
        writer
            .receive_record_with_limits(&record, len, 2, None)
            .unwrap();
        let full = logical_snapshot(&writer.store.conn);
        assert!(matches!(
            writer.receive_record_with_limits(&record, len, 2, None),
            Err(super::StorageError::Capacity)
        ));
        assert_eq!(full, logical_snapshot(&writer.store.conn));
        writer.finish().unwrap();
    }

    #[test]
    fn failed_receipt_rolls_back_quarantine_bytes() {
        let tmp = Temp::new();
        let mut writer = tmp.store().begin().unwrap();
        writer
            .store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON submission_receipts
             BEGIN SELECT RAISE(ABORT,'test refusal'); END;",
            )
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        assert!(writer.receive_record(&fixture()).is_err());
        assert_eq!(logical_snapshot(&writer.store.conn), before);
        assert!(writer.finish().is_err());
    }
}
