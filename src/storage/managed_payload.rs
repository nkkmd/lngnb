//! A8.3。現在のpinに基づく隔離Revisionの本文管理。単一writerの明示操作。
use super::*;

/// 同じGenesis IDは署名bytesで一つのKnowledgeに束縛される。
const DEFAULT_MANAGED_BYTES: u64 = 1024 * 1024 * 1024;

struct QuarantineCandidate {
    record: LocalRecord,
    genesis: Id,
    payload: Id,
    managed: bool,
    payload_present: bool,
}

impl RecordStore {
    fn quarantine_candidate(&self, id: Id, admitting: bool) -> Result<Option<QuarantineCandidate>> {
        let Some(previous) = self
            .conn
            .query_row(
                "SELECT managed_genesis FROM quarantine_records WHERE id=?1 AND (adopted=1 OR ?2)",
                params![id.bytes, admitting],
                |row| row.get::<_, Option<[u8; 32]>>(0),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut scan_key = id.bytes.to_vec();
        scan_key.push(1);
        let record = Self::checked_stored_record(&self.conn, &scan_key)?;
        let Some((payload, declared)) = record
            .revision_payload()
            .map_err(|_| StorageError::Corrupt)?
        else {
            return Ok(None);
        };
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        let genesis = Id {
            kind: Kind::Record,
            bytes: record.genesis().map_err(|_| StorageError::Corrupt)?,
        };
        if self.saved_pin(knowledge)? != Some(genesis) {
            return Ok(None);
        }
        let anchor = self.record(genesis)?.ok_or(StorageError::Corrupt)?;
        if record.check_genesis(&anchor).is_err() {
            return Ok(None);
        }
        let actual =
            Self::verified_blob(&self.conn, &self.dir, self.limits.scan_blob_bytes, payload)?
                .map(|(_, length)| length);
        match actual {
            Some(length) if length == declared => (),
            None if admitting && declared <= self.limits.max_blob_bytes => (),
            _ => return Ok(None),
        }
        if previous.is_some_and(|prior| prior != genesis.bytes) {
            return Err(StorageError::Corrupt);
        }
        Ok(Some(QuarantineCandidate {
            record,
            genesis,
            payload,
            managed: previous.is_some(),
            payload_present: actual.is_some(),
        }))
    }
}

impl QuarantineCandidate {
    fn register_admission(
        &self,
        tx: &Transaction<'_>,
        budget: SqlInspectionBudget,
        limit: u64,
    ) -> Result<()> {
        let id = self.record.id();
        let previous: Option<[u8; 32]> = tx
            .query_row(
                "SELECT genesis_id FROM quarantine_admissions WHERE record_id=?1",
                [id.bytes],
                |row| row.get(0),
            )
            .optional()?;
        match previous {
            Some(genesis) if genesis != self.genesis.bytes => return Err(StorageError::Corrupt),
            Some(_) if self.managed || !self.payload_present => return Ok(()),
            Some(_) => (),
            None => {
                tx.execute(
                    "INSERT INTO quarantine_admissions(record_id,genesis_id) VALUES(?1,?2)",
                    params![id.bytes, self.genesis.bytes],
                )?;
                advance(tx)?;
                audit(
                    tx,
                    Some(&id.bytes),
                    "admission_unrecorded",
                    "stored_local_only",
                    "register_quarantine_admission",
                )?;
            }
        }
        self.manage(tx, budget, limit)
    }

    fn manage(&self, tx: &Transaction<'_>, budget: SqlInspectionBudget, limit: u64) -> Result<()> {
        if !self.managed && self.payload_present {
            mark_managed(
                tx,
                self.record.id().bytes,
                self.genesis.bytes,
                self.payload.bytes,
            )?;
        }
        let used: u64 = sql_inspection::run(tx, budget, || {
            Ok(tx.query_row(
                "WITH managed(payload_id,declared_length) AS (
                   SELECT payload_id,declared_length FROM quarantine_records WHERE managed_genesis=?1
                   UNION ALL
                   SELECT q.payload_id,q.declared_length FROM quarantine_admissions a
                   JOIN quarantine_records q ON q.id=a.record_id WHERE a.genesis_id=?1
                 )
                 SELECT coalesce(sum(charge),0) FROM (
                   SELECT max(m.declared_length) AS charge FROM managed m
                   LEFT JOIN blobs b ON b.id=m.payload_id
                   WHERE b.id IS NULL OR b.byte_length=m.declared_length
                   GROUP BY m.payload_id
                 )",
                [self.genesis.bytes],
                |row| row.get(0),
            )?)
        })?;
        if used > limit {
            return Err(StorageError::Capacity);
        }
        Ok(())
    }
}

fn mark_managed(
    tx: &Transaction<'_>,
    record: [u8; 32],
    genesis: [u8; 32],
    payload: [u8; 32],
) -> Result<()> {
    advance(tx)?;
    audit(
        tx,
        Some(&record),
        "quarantined_payload",
        "payload_managed_local_only",
        &format!(
            "manage_payload:{}:{}",
            blobs::hex(&genesis),
            blobs::hex(&payload)
        ),
    )?;
    if tx.execute(
        "UPDATE quarantine_records SET adopted=1,managed_genesis=?2,
           managed_generation=(SELECT generation FROM storage_state WHERE singleton=1)
         WHERE id=?1 AND managed_genesis IS NULL",
        params![record, genesis],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

/// 受け入れ時に予約した本文を、真正なbytesの確定と同時に現在の管理範囲へ移す。
pub(super) fn retain_arriving_payload(
    tx: &Transaction<'_>,
    payload: Id,
    length: u64,
    limits: Limits,
) -> Result<()> {
    let start = std::time::Instant::now();
    let candidates = sql_inspection::run(tx, limits.sql_inspection, || {
        let namespace = publication_history::namespace_condition(tx)?;
        let mut stmt = tx.prepare(
            &format!("SELECT q.id,a.genesis_id FROM quarantine_records q
             JOIN quarantine_admissions a ON a.record_id=q.id
             WHERE q.payload_id=?1 AND q.declared_length=?2 AND q.managed_genesis IS NULL
               AND EXISTS (
                 SELECT 1 FROM pin_changes p JOIN history h ON h.generation=p.generation
                 JOIN storage_state s ON s.singleton=1 AND ({namespace})
                 WHERE p.new_genesis=a.genesis_id AND h.new_state='pin_saved_local_only'
                   AND h.generation<=s.generation AND NOT EXISTS (
                     SELECT 1 FROM history newer WHERE newer.target=h.target
                     AND newer.new_state='pin_saved_local_only' AND newer.generation>h.generation
                   )
               )"),
        )?;
        let mut rows = stmt.query(params![payload.bytes, length])?;
        let mut candidates = Vec::new();
        while let Some(row) = rows.next()? {
            if candidates.len() as u64 >= limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
            candidates.push((row.get::<_, [u8; 32]>(0)?, row.get::<_, [u8; 32]>(1)?));
        }
        Ok(candidates)
    })?;
    for (record, genesis) in candidates {
        if start.elapsed() >= limits.sql_inspection.elapsed {
            return Err(StorageError::BudgetExceeded);
        }
        mark_managed(tx, record, genesis, payload.bytes)?;
    }
    Ok(())
}

impl RecordWriter {
    /// 対象参照が現在のpinに基づいて管理されていればtrue。再試行でも資格と実体を再検査する。
    /// 上限Noneは1 GiB。一般公開、仮保存の期限更新、親の正式性の確定は行わない。
    pub fn promote_quarantine_payload(&mut self, id: Id, byte_limit: Option<u64>) -> Result<bool> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        if id.kind != Kind::Record {
            return Ok(false);
        }
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let Some(candidate) = self.store.quarantine_candidate(id, false)? else {
                return Ok(false);
            };
            // 既に確定した管理参照の再照合では容量を加算しない。
            if candidate.managed {
                return Ok(true);
            }
            let capacity = self.store.capacity()?;
            if capacity.available <= capacity.reserved_floor.saturating_add(65536) {
                return Err(StorageError::Capacity);
            }
            candidate.manage(
                &tx,
                self.store.limits.sql_inspection,
                byte_limit.unwrap_or(DEFAULT_MANAGED_BYTES),
            )?;
            tx.commit()?;
            Ok(true)
        })();
        self.stop_on_quarantine_failure(&result);
        result
    }

    /// 現在pinしている発行元の隔離Revisionを受け入れ、未着の本文には宣言長を予約する。
    /// Noneは対象外、Someは通常保存済みを示す。評価・公開は別に確定する。
    pub fn admit_quarantined_revision(
        &mut self,
        id: Id,
        byte_limit: Option<u64>,
    ) -> Result<Option<bool>> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        if !self.began_clean || self.publication_block.is_some() {
            return Err(StorageError::NeedsReview);
        }
        if id.kind != Kind::Record {
            return Ok(None);
        }
        let result = (|| {
            // writerの排他を保持したまま、同じpinの下で本文検査から保存へ進む。
            let Some(candidate) = self.store.quarantine_candidate(id, true)? else {
                return Ok(None);
            };
            let budget = self.store.limits.sql_inspection;
            let limit = byte_limit.unwrap_or(DEFAULT_MANAGED_BYTES);
            if let Some(stored) = self.store.record(id)? {
                if stored.bytes() != candidate.record.bytes() {
                    return Err(StorageError::Corrupt);
                }
                let capacity = self.store.capacity()?;
                if capacity.available <= capacity.reserved_floor.saturating_add(65536) {
                    return Err(StorageError::Capacity);
                }
                let tx = self.store.conn.unchecked_transaction()?;
                candidate.register_admission(&tx, budget, limit)?;
                tx.commit()?;
                return Ok(Some(false));
            }
            self.insert_inner(&candidate.record, "admit_quarantined_revision", |tx| {
                candidate.register_admission(tx, budget, limit)
            })
            .map(Some)
        })();
        self.stop_on_quarantine_failure(&result);
        result
    }

    fn stop_on_quarantine_failure<T>(&mut self, result: &Result<T>) {
        if result
            .as_ref()
            .is_err_and(|e| !matches!(e, StorageError::Capacity | StorageError::BudgetExceeded))
        {
            self.failed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::blob_id;
    use crate::storage::evaluation::tests::{bytes, rev};
    use crate::storage::tests::{Temp, fixture, logical_snapshot};

    fn usage(writer: &RecordWriter) -> u64 {
        writer
            .store
            .conn
            .query_row(
                "SELECT coalesce(sum(byte_length),0) FROM quarantine_blob_usage",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn admission_checks_publisher_pin_and_payload_before_writing() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let parent = rev(&[], 14, "missing parent");
        let candidate = rev(&[parent.id()], 14, "admission");
        let mismatch = rev(&[], 15, "mismatch");
        // 公開試験鍵。実運用に使わない。
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let wrong = LocalRecord::sign(candidate.body().clone(), &key).unwrap();
        let receipt = w.receive_record(&candidate).unwrap();
        for record in [&mismatch, &wrong, &genesis] {
            w.receive_record(record).unwrap();
        }
        w.insert(&genesis).unwrap();
        assert_eq!(
            w.admit_quarantined_revision(candidate.id(), None).unwrap(),
            None
        );
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        w.stage_blob(
            blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits::default(),
        )
        .unwrap();
        let before = logical_snapshot(&w.store.conn);
        for record in [&mismatch, &wrong, &genesis] {
            assert_eq!(
                w.admit_quarantined_revision(record.id(), None).unwrap(),
                None
            );
        }
        assert!(matches!(
            w.admit_quarantined_revision(candidate.id(), Some(13)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(logical_snapshot(&w.store.conn), before);
        assert_eq!(
            w.admit_quarantined_revision(candidate.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            w.admit_quarantined_revision(candidate.id(), Some(14))
                .unwrap(),
            Some(false)
        );
        let status = w
            .receipt_status(&receipt.id, &receipt.secret)
            .unwrap()
            .unwrap();
        assert_eq!(status.object_id, candidate.id());
        assert!(status.persisted);
        assert!(status.linked_retention.is_none());
        let evaluated = w.revalidate(EvaluationLimits::default()).unwrap();
        assert_eq!(
            evaluation::tests::result(&evaluated, candidate.id()).validation,
            Validation::Pending
        );
        w.finish().unwrap();
    }

    #[test]
    fn late_payload_uses_shared_reservation_and_retains_receipt_privacy() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        w.insert(&genesis).unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        let first = rev(&[], 14, "first waiting");
        let shared = rev(&[], 14, "shared reservation");
        let wrong = rev(&[], 15, "wrong length");
        let ticket = w.receive_record(&first).unwrap();
        for record in [&shared, &wrong] {
            w.receive_record(record).unwrap();
        }
        let before = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.admit_quarantined_revision(first.id(), Some(13)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(logical_snapshot(&w.store.conn), before);
        for record in [&first, &shared] {
            assert_eq!(
                w.admit_quarantined_revision(record.id(), Some(14)).unwrap(),
                Some(true)
            );
        }
        assert!(matches!(
            w.admit_quarantined_revision(wrong.id(), Some(14)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(
            w.admit_quarantined_revision(wrong.id(), Some(15)).unwrap(),
            Some(true)
        );
        let snapshot = w.revalidate(EvaluationLimits::default()).unwrap();
        let state = evaluation::tests::result(&snapshot, first.id());
        assert_eq!(state.validation, Validation::Valid);
        assert_eq!(state.payload_status, Some(PayloadStatus::Missing));
        w.finish().unwrap();

        let mut w = RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let payload = bytes();
        let id = blob_id(&payload);
        let (_, blob_ticket) = w
            .receive_blob_submission(
                id,
                payload.as_slice(),
                60,
                TemporaryLimits::default(),
                None,
                DEFAULT_MAX_RECEIPTS,
            )
            .unwrap();
        let managed: u64 = w
            .store
            .conn
            .query_row(
                "SELECT count(*) FROM quarantine_records WHERE managed_genesis=?1",
                [genesis.id().bytes],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(managed, 2);
        let snapshot = w.revalidate(EvaluationLimits::default()).unwrap();
        let state = evaluation::tests::result(&snapshot, first.id());
        assert_eq!(state.validation, Validation::Valid);
        assert_eq!(state.payload_status, Some(PayloadStatus::Verified));
        let state = evaluation::tests::result(&snapshot, wrong.id());
        assert_eq!(state.validation, Validation::Invalid);
        assert_eq!(state.reason, Some(Reason::DeclaredLengthMismatch));
        for ticket in [&ticket, &blob_ticket] {
            let status = w
                .receipt_status(&ticket.id, &ticket.secret)
                .unwrap()
                .unwrap();
            assert!(status.persisted);
            assert!(status.linked_retention.is_none());
        }
        w.finish().unwrap();
        drop(RecordStore::open(&t.data(), Limits::default()).unwrap());
    }

    #[test]
    fn late_payload_and_receipt_roll_back_if_managed_reference_cannot_be_saved() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let revision = rev(&[], 14, "atomic late arrival");
        w.insert(&genesis).unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        w.receive_record(&revision).unwrap();
        assert_eq!(
            w.admit_quarantined_revision(revision.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        w.store.conn.execute_batch(
            "CREATE TEMP TRIGGER deny_managed_reference BEFORE UPDATE OF managed_genesis ON quarantine_records
             WHEN NEW.managed_genesis IS NOT NULL BEGIN SELECT RAISE(ABORT,'test'); END;",
        ).unwrap();
        let before = logical_snapshot(&w.store.conn);
        let data = bytes();
        let result = w.receive_blob_submission(
            blob_id(&data),
            data.as_slice(),
            60,
            TemporaryLimits::default(),
            None,
            DEFAULT_MAX_RECEIPTS,
        );
        assert!(matches!(result, Err(StorageError::Sql(_))));
        assert_eq!(logical_snapshot(&w.store.conn), before);
        assert!(w.failed);
    }

    #[test]
    fn pin_release_before_arrival_keeps_payload_out_of_managed_scope() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let revision = rev(&[], 14, "waiting across release");
        w.insert(&genesis).unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        w.receive_record(&revision).unwrap();
        assert_eq!(
            w.admit_quarantined_revision(revision.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        w.save_pin(knowledge, None, "release").unwrap();
        w.stage_blob(
            blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits::default(),
        )
        .unwrap();
        assert_eq!(usage(&w), 14);
        w.save_pin(knowledge, Some(genesis.id()), "re-pin").unwrap();
        assert_eq!(
            w.admit_quarantined_revision(revision.id(), Some(14))
                .unwrap(),
            Some(false)
        );
        assert_eq!(usage(&w), 0);
        w.finish().unwrap();
    }

    #[test]
    fn admission_rolls_back_copy_and_charges_and_preserves_quota_across_pin_release() {
        use crate::{
            cbor::Value,
            storage::evaluation::tests::{key, set},
        };
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        w.insert(&genesis).unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        let first = rev(&[], 14, "first admission");
        let shared = rev(&[], 14, "shared payload");
        let mut body = rev(&[], 1, "new payload").body().clone();
        let Value::Map(fields) = &mut body else {
            panic!("Revision body map");
        };
        let payload = &mut fields
            .iter_mut()
            .find(|(name, _)| name == "payload")
            .unwrap()
            .1;
        let other = blob_id(b"x");
        set(payload, "blob_id", Value::Bytes(other.bytes.to_vec()));
        let second = LocalRecord::sign(body, &key()).unwrap();
        w.stage_blob(
            blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits::default(),
        )
        .unwrap();
        w.stage_blob(other, b"x".as_slice(), 60, TemporaryLimits::default())
            .unwrap();
        for record in [&first, &shared, &second] {
            w.receive_record(record).unwrap();
        }
        assert_eq!(
            w.admit_quarantined_revision(first.id(), Some(14)).unwrap(),
            Some(true)
        );
        assert_eq!(
            w.admit_quarantined_revision(shared.id(), Some(14)).unwrap(),
            Some(true)
        );
        w.save_pin(knowledge, None, "release").unwrap();
        w.finish().unwrap();
        let mut w = RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "repin").unwrap();
        assert_eq!(usage(&w), 15);
        let released = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.admit_quarantined_revision(second.id(), Some(14)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(logical_snapshot(&w.store.conn), released);
        assert_eq!(
            w.admit_quarantined_revision(first.id(), Some(14)).unwrap(),
            Some(false)
        );
        assert_eq!(usage(&w), 15); // 同じBlobを参照する隔離側のもう一件が残る。
        assert_eq!(
            w.admit_quarantined_revision(shared.id(), Some(14)).unwrap(),
            Some(false)
        );
        assert_eq!(usage(&w), 1);
        let admissions: u64 = w
            .store
            .conn
            .query_row("SELECT count(*) FROM quarantine_admissions", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(admissions, 2);
        let before = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.admit_quarantined_revision(second.id(), Some(14)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(logical_snapshot(&w.store.conn), before);
        w.store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_admission BEFORE INSERT ON history
             WHEN NEW.reason='admit_quarantined_revision'
             BEGIN SELECT RAISE(ABORT,'test'); END;",
            )
            .unwrap();
        assert!(matches!(
            w.admit_quarantined_revision(second.id(), Some(15)),
            Err(StorageError::Sql(_))
        ));
        assert_eq!(logical_snapshot(&w.store.conn), before);
        assert!(w.failed);
    }

    #[test]
    fn promotion_rechecks_pin_and_charges_unique_blobs_without_publishing() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let missing_parent = rev(&[], 14, "not received");
        let first = rev(&[missing_parent.id()], 14, "first");
        let second = rev(&[], 14, "second");
        let blob = blob_id(&bytes());
        w.insert(&genesis).unwrap();
        for record in [&first, &second] {
            w.receive_record(record).unwrap();
            assert!(!w.promote_quarantine_payload(record.id(), None).unwrap());
            w.adopt_quarantine_record(record.id(), 1024).unwrap();
        }
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        assert!(!w.promote_quarantine_payload(first.id(), None).unwrap());
        w.stage_blob(blob, bytes().as_slice(), 60, TemporaryLimits::default())
            .unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.promote_quarantine_payload(first.id(), Some(13)),
            Err(StorageError::Capacity)
        ));
        assert_eq!(before, logical_snapshot(&w.store.conn));
        assert!(w.promote_quarantine_payload(first.id(), Some(14)).unwrap());
        assert_eq!(usage(&w), 14);
        assert!(w.promote_quarantine_payload(second.id(), Some(14)).unwrap());
        assert_eq!(usage(&w), 0);
        let stable = logical_snapshot(&w.store.conn);
        assert!(w.promote_quarantine_payload(first.id(), Some(14)).unwrap());
        assert_eq!(stable, logical_snapshot(&w.store.conn));
        w.stage_blob(
            blob,
            bytes().as_slice(),
            60,
            TemporaryLimits { bytes: 0, holds: 3 },
        )
        .unwrap();
        assert!(w.record(first.id()).unwrap().is_none());
        w.finish().unwrap();
        let mut w = RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        assert_eq!(usage(&w), 0);
        w.save_pin(knowledge, None, "release").unwrap();
        assert_eq!(usage(&w), 14);
        assert!(!w.promote_quarantine_payload(second.id(), None).unwrap());
        w.finish().unwrap();
    }

    #[test]
    fn aggregate_limit_is_per_genesis_and_failed_pin_release_rolls_back() {
        use crate::cbor::Value;
        use crate::storage::evaluation::tests::{key, set};
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let original = fixture();
        let mut other_body = original.body().clone();
        set(&mut other_body, "knowledge_id", Value::Bytes(vec![6; 32]));
        let other = LocalRecord::sign(other_body, &key()).unwrap();
        for genesis in [&original, &other] {
            w.insert(genesis).unwrap();
            w.save_pin(
                Id {
                    kind: Kind::Knowledge,
                    bytes: genesis.identity().knowledge,
                },
                Some(genesis.id()),
                "pin",
            )
            .unwrap();
        }
        let first = rev(&[], 14, "first");
        let mut body = rev(&[], 1, "second").body().clone();
        let Value::Map(fields) = &mut body else {
            panic!()
        };
        let payload = &mut fields.iter_mut().find(|(k, _)| k == "payload").unwrap().1;
        let small = blob_id(b"x");
        set(payload, "blob_id", Value::Bytes(small.bytes.to_vec()));
        let second = LocalRecord::sign(body, &key()).unwrap();
        let mut body = first.body().clone();
        set(
            &mut body,
            "knowledge_id",
            Value::Bytes(other.identity().knowledge.to_vec()),
        );
        set(
            &mut body,
            "genesis_record_id",
            Value::Bytes(other.id().bytes.to_vec()),
        );
        let shared = LocalRecord::sign(body, &key()).unwrap();
        for data in [bytes().as_slice(), b"x".as_slice()] {
            w.stage_blob(blob_id(data), data, 60, TemporaryLimits::default())
                .unwrap();
        }
        for record in [&first, &second, &shared] {
            w.receive_record(record).unwrap();
            w.adopt_quarantine_record(record.id(), 1024).unwrap();
        }
        assert!(w.promote_quarantine_payload(first.id(), Some(14)).unwrap());
        assert!(matches!(
            w.promote_quarantine_payload(second.id(), Some(14)),
            Err(StorageError::Capacity)
        ));
        assert!(w.promote_quarantine_payload(shared.id(), Some(14)).unwrap());
        assert_eq!(usage(&w), 1);
        assert!(w.promote_quarantine_payload(second.id(), Some(15)).unwrap());
        assert_eq!(usage(&w), 0);
        w.store.conn.execute_batch("CREATE TEMP TRIGGER refuse_release BEFORE UPDATE OF managed_genesis ON quarantine_records
            WHEN NEW.managed_genesis IS NULL BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(
            w.save_pin(
                Id {
                    kind: Kind::Knowledge,
                    bytes: original.identity().knowledge
                },
                None,
                "release"
            )
            .is_err()
        );
        assert_eq!(before, logical_snapshot(&w.store.conn));
        assert!(w.finish().is_err());
    }

    #[test]
    fn restored_marker_from_before_pin_withdrawal_is_not_valid_provenance() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let g = fixture();
        let k = Id {
            kind: Kind::Knowledge,
            bytes: g.identity().knowledge,
        };
        w.insert(&g).unwrap();
        w.save_pin(k, Some(g.id()), "pin").unwrap();
        let r = rev(&[], 14, "reopen");
        w.stage_blob(
            blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits::default(),
        )
        .unwrap();
        w.receive_record(&r).unwrap();
        w.adopt_quarantine_record(r.id(), 1024).unwrap();
        assert!(w.promote_quarantine_payload(r.id(), None).unwrap());
        let promoted = w.store.generation().unwrap();
        w.save_pin(k, None, "release").unwrap();
        w.save_pin(k, Some(g.id()), "re-pin").unwrap();
        w.finish().unwrap();
        let db = Connection::open(t.data().join(DB)).unwrap();
        db.execute(
            "UPDATE quarantine_records SET managed_genesis=?1,managed_generation=?2 WHERE id=?3",
            params![g.id().bytes, promoted, r.id().bytes],
        )
        .unwrap();
        drop(db);
        assert!(matches!(
            RecordStore::open(&t.data(), Limits::default()),
            Err(StorageError::Corrupt)
        ));
    }

    #[test]
    fn wrong_signer_conflict_and_corrupt_bytes_never_promote() {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        w.insert(&genesis).unwrap();
        w.save_pin(knowledge, Some(genesis.id()), "pin").unwrap();
        let good = rev(&[], 14, "reference");
        let wrong = LocalRecord::sign(
            good.body().clone(),
            &ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
        )
        .unwrap();
        let bad_length = rev(&[], 15, "mismatch");
        let blob = blob_id(&bytes());
        w.stage_blob(blob, bytes().as_slice(), 60, TemporaryLimits::default())
            .unwrap();
        for record in [&wrong, &bad_length, &good] {
            w.receive_record(record).unwrap();
            w.adopt_quarantine_record(record.id(), 1024).unwrap();
        }
        assert!(!w.promote_quarantine_payload(wrong.id(), None).unwrap());
        assert!(!w.promote_quarantine_payload(bad_length.id(), None).unwrap());
        std::fs::write(
            t.data().join("blobs").join(blobs::hex(&blob.bytes)),
            vec![0; 14],
        )
        .unwrap();
        let before = logical_snapshot(&w.store.conn);
        assert!(matches!(
            w.promote_quarantine_payload(good.id(), None),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(before, logical_snapshot(&w.store.conn));
        assert!(w.finish().is_err());
    }
}
