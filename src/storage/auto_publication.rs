//! 後続Revisionの自動公開規則と初回永続受信の来歴。仕様 §7.2.1。

use super::*;
use crate::record::{PROFILE, RecordIdentity, RecordKind};

fn active_generation(
    conn: &Connection,
    profile: &str,
    knowledge: [u8; 32],
    genesis: [u8; 32],
) -> Result<Option<i64>> {
    let change = conn
        .query_row(
            "SELECT generation,enabled FROM auto_publication_changes
             WHERE profile_id=?1 AND knowledge_id=?2 AND genesis_id=?3
             ORDER BY generation DESC LIMIT 1",
            params![profile, knowledge, genesis],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?;
    Ok(change.and_then(|(generation, enabled)| enabled.then_some(generation)))
}

fn write_change(
    tx: &Transaction<'_>,
    profile: &str,
    knowledge: Id,
    genesis: Id,
    enabled: bool,
) -> Result<()> {
    if tx.execute(
        "INSERT INTO auto_publication_changes(generation,profile_id,knowledge_id,genesis_id,enabled)
         SELECT generation,?1,?2,?3,?4 FROM storage_state WHERE singleton=1",
        params![profile, knowledge.bytes, genesis.bytes, enabled],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

pub(super) fn disable_for_released_pin(
    tx: &Transaction<'_>,
    knowledge: Id,
    previous: Id,
) -> Result<()> {
    if active_generation(tx, PROFILE, knowledge.bytes, previous.bytes)?.is_some() {
        write_change(tx, PROFILE, knowledge, previous, false)?;
    }
    Ok(())
}

pub(super) fn capture_first_receipt(tx: &Transaction<'_>, record: &LocalRecord) -> Result<()> {
    let identity = record.identity();
    if identity.kind != RecordKind::Revision {
        return Ok(());
    }
    let generation = active_generation(
        tx,
        PROFILE,
        identity.knowledge,
        record.genesis().map_err(|_| StorageError::Corrupt)?,
    )?;
    // 別の保存経路に既にある版や、受信来歴の欠けた既存版に後付けしない。
    tx.execute(
        "INSERT INTO revision_first_receipts(record_id,rule_generation)
         SELECT ?1,?2
         WHERE NOT EXISTS(SELECT 1 FROM records WHERE id=?1)
           AND NOT EXISTS(SELECT 1 FROM quarantine_records WHERE id=?1)
         ON CONFLICT(record_id) DO NOTHING",
        params![identity.id.bytes, generation],
    )?;
    Ok(())
}

fn received_generation(
    conn: &Connection,
    identity: RecordIdentity,
    genesis: [u8; 32],
) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT c.generation FROM revision_first_receipts r
             JOIN auto_publication_changes c ON c.generation=r.rule_generation
             WHERE r.record_id=?1 AND c.profile_id=?2 AND c.knowledge_id=?3
               AND c.genesis_id=?4 AND c.enabled=1",
            params![identity.id.bytes, PROFILE, identity.knowledge, genesis],
            |row| row.get(0),
        )
        .optional()?)
}

/// 正常な評価確定でvalidとなるRevisionの資格を同じDBスナップショットで照合する。
pub(super) fn apply_for_valid_revision(
    store: &RecordStore,
    tx: &Transaction<'_>,
    identity: RecordIdentity,
    genesis: [u8; 32],
) -> Result<()> {
    let Some(received) = received_generation(tx, identity, genesis)? else {
        return Ok(());
    };
    if active_generation(tx, PROFILE, identity.knowledge, genesis)? != Some(received) {
        return Ok(());
    }
    let knowledge = Id {
        kind: Kind::Knowledge,
        bytes: identity.knowledge,
    };
    let genesis = Id {
        kind: Kind::Record,
        bytes: genesis,
    };
    if store.saved_pin(knowledge)? == Some(genesis) {
        publication::save_automatic_approval(tx, identity.id, knowledge, genesis, received)?;
    }
    Ok(())
}

impl RecordStore {
    /// 有効な規則の適用世代。未設定・無効化済みは手動承認。
    pub fn auto_publication_generation(
        &self,
        profile: &str,
        knowledge: Id,
        genesis: Id,
    ) -> Result<Option<i64>> {
        check_scope(profile, knowledge, genesis)?;
        active_generation(&self.conn, profile, knowledge.bytes, genesis.bytes)
    }

    /// 初回永続受信で記録した適用世代。現在も有効かは別途照合する。
    pub fn received_auto_publication_generation(
        &self,
        record: &LocalRecord,
    ) -> Result<Option<i64>> {
        let identity = record.identity();
        if identity.kind != RecordKind::Revision {
            return Ok(None);
        }
        let genesis = record.genesis().map_err(|_| StorageError::Corrupt)?;
        received_generation(&self.conn, identity, genesis)
    }
}

fn check_scope(profile: &str, knowledge: Id, genesis: Id) -> Result<()> {
    if profile != PROFILE || knowledge.kind != Kind::Knowledge || genesis.kind != Kind::Record {
        return Err(StorageError::InvalidAutoPublicationTarget);
    }
    Ok(())
}

impl RecordWriter {
    /// 認証済み管理操作向けの内部保存。同じ設定の再適用は世代を進めない。
    pub fn save_auto_publication_rule(
        &mut self,
        profile: &str,
        knowledge: Id,
        genesis: Id,
        enabled: bool,
        reason: &str,
    ) -> Result<bool> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        check_scope(profile, knowledge, genesis)?;
        if reason.trim().is_empty() || reason.len() > 1024 {
            return Err(StorageError::BudgetExceeded);
        }
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            if enabled && self.store.saved_pin(knowledge)? != Some(genesis) {
                return Err(StorageError::InvalidAutoPublicationTarget);
            }
            let previous = active_generation(&tx, profile, knowledge.bytes, genesis.bytes)?;
            if previous.is_some() == enabled {
                return Ok(false);
            }
            let capacity = self.store.capacity()?;
            if capacity.available <= capacity.reserved_floor.saturating_add(65536) {
                return Err(StorageError::Capacity);
            }
            advance(&tx)?;
            audit(
                &tx,
                Some(&knowledge.bytes),
                if previous.is_some() {
                    "enabled"
                } else {
                    "disabled"
                },
                "auto_publication_rule_saved_local_only",
                reason,
            )?;
            write_change(&tx, profile, knowledge, genesis, enabled)?;
            tx.commit()?;
            Ok(true)
        })();
        if result.is_err()
            && !matches!(
                result,
                Err(StorageError::InvalidAutoPublicationTarget | StorageError::Capacity)
            )
        {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cbor::Value,
        storage::{
            evaluation::tests::rev,
            management::{RecordRequest, store_record},
            tests::{Temp, fixture, logical_snapshot},
        },
    };

    fn pinned(writer: &mut RecordWriter) -> (Id, Id) {
        let record = fixture();
        let genesis = record.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        writer.insert(&record).unwrap();
        writer.save_pin(knowledge, Some(genesis), "adopt").unwrap();
        (knowledge, genesis)
    }

    #[test]
    fn first_receipt_keeps_its_generation_across_paths_retries_and_reopen() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let (knowledge, genesis) = pinned(&mut writer);
        let before = rev(&[], 14, "before enable");
        let unknown = rev(&[], 14, "no provenance");
        let first = rev(&[], 14, "first active");
        let disabled = rev(&[], 14, "while disabled");
        let second = rev(&[], 14, "second active");
        let stopped = rev(&[], 14, "explicitly stopped");
        assert_eq!(
            writer
                .store
                .auto_publication_generation(PROFILE, knowledge, genesis)
                .unwrap(),
            None
        );
        writer.receive_record(&before).unwrap();
        writer
            .store
            .conn
            .execute(
                "INSERT INTO records(id,bytes) VALUES(?1,?2)",
                params![unknown.id().bytes, unknown.bytes()],
            )
            .unwrap();

        assert!(
            writer
                .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "enable")
                .unwrap()
        );
        let first_generation = writer
            .store
            .auto_publication_generation(PROFILE, knowledge, genesis)
            .unwrap()
            .unwrap();
        assert!(
            !writer
                .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "retry")
                .unwrap()
        );
        writer.receive_record(&first).unwrap();
        store_record(&mut writer, &stopped).unwrap();
        writer
            .save_manual_publication_change(stopped.id(), ManualPublicationChange::Revoke, "stop")
            .unwrap();
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, false, "disable")
            .unwrap();
        assert_eq!(
            writer
                .store
                .auto_publication_generation(PROFILE, knowledge, genesis)
                .unwrap(),
            None
        );
        store_record(&mut writer, &disabled).unwrap();
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "re-enable")
            .unwrap();

        let store_path = temp.data();
        writer.finish().unwrap();
        let mut writer = RecordStore::open(&store_path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let second_generation = writer
            .store
            .auto_publication_generation(PROFILE, knowledge, genesis)
            .unwrap()
            .unwrap();
        assert!(first_generation < second_generation);
        // 管理IPCと同じ保存要求で、最初は隔離された版をローカルにも保存する。
        for record in [&before, &first, &second] {
            assert!(
                RecordRequest::check(record.bytes())
                    .unwrap()
                    .submit(&mut writer)
                    .unwrap()
                    .inserted
            );
        }
        for record in [&first, &unknown, &disabled, &second, &stopped] {
            writer.receive_record(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        let permission = writer
            .store
            .saved_publication_permission(stopped.id())
            .unwrap()
            .unwrap();
        assert!(permission.explicitly_stopped);
        assert_eq!(permission.permission, PublicationPermission::None);
        writer.finish().unwrap();

        let store = RecordStore::open(&store_path, Limits::default()).unwrap();
        for (record, expected) in [
            (&before, None),
            (&unknown, None),
            (&disabled, None),
            (&first, Some(first_generation)),
            (&second, Some(second_generation)),
            (&stopped, Some(first_generation)),
            (&fixture(), None),
        ] {
            assert_eq!(
                store.received_auto_publication_generation(record).unwrap(),
                expected
            );
        }
        assert_eq!(
            store.saved_publication_permission(first.id()).unwrap(),
            Some(SavedPublicationPermission::default())
        );
        assert_eq!(
            store
                .record_publication(first.id(), DistributionGate::Open)
                .unwrap(),
            RecordPublication::Private
        );
        assert_eq!(
            store
                .record_publication(stopped.id(), DistributionGate::Open)
                .unwrap(),
            RecordPublication::Private
        );
        assert_eq!(
            store
                .record_publication(second.id(), DistributionGate::Open)
                .unwrap(),
            RecordPublication::Public
        );
        let applied: i64 = store.conn.query_row(
            "SELECT rule_generation FROM publication_changes WHERE record_id=?1 AND decision='auto_public'",
            [second.id().bytes],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(applied, second_generation);
    }

    #[test]
    fn replacing_or_releasing_pin_disables_only_the_old_scope() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let (knowledge, original) = pinned(&mut writer);
        // 公開fixture用の別鍵。実運用に使わない。
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let mut body = fixture().body().clone();
        let Value::Map(fields) = &mut body else {
            panic!("Genesis body must be a map");
        };
        for (name, value) in fields {
            if name == "publisher_public_key" {
                *value = Value::Bytes(key.verifying_key().to_bytes().to_vec());
            }
        }
        let replacement = LocalRecord::sign(body, &key).unwrap();
        writer.insert(&replacement).unwrap();
        let new = replacement.id();
        assert!(matches!(
            writer.save_auto_publication_rule(PROFILE, knowledge, new, true, "not pinned"),
            Err(StorageError::InvalidAutoPublicationTarget)
        ));
        writer
            .save_auto_publication_rule(PROFILE, knowledge, original, true, "enable")
            .unwrap();
        assert!(!writer.save_pin(knowledge, Some(original), "retry").unwrap());
        assert!(
            writer
                .store
                .auto_publication_generation(PROFILE, knowledge, original)
                .unwrap()
                .is_some()
        );
        writer.save_pin(knowledge, Some(new), "replace").unwrap();
        for genesis in [original, new] {
            assert_eq!(
                writer
                    .store
                    .auto_publication_generation(PROFILE, knowledge, genesis)
                    .unwrap(),
                None
            );
        }
        writer
            .save_auto_publication_rule(PROFILE, knowledge, new, true, "enable replacement")
            .unwrap();
        writer.save_pin(knowledge, None, "release").unwrap();
        writer
            .save_pin(knowledge, Some(original), "pin again")
            .unwrap();
        writer.finish().unwrap();

        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        assert_eq!(store.saved_pin(knowledge).unwrap(), Some(original));
        for genesis in [original, new] {
            assert_eq!(
                store
                    .auto_publication_generation(PROFILE, knowledge, genesis)
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn pending_waits_and_automatic_approval_preserves_other_publication_decisions() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let (knowledge, genesis) = pinned(&mut writer);
        let parent = rev(&[], 14, "missing parent");
        let child = rev(&[parent.id()], 14, "waiting for parent");
        let restricted = rev(&[], 14, "unconfirmed approval");
        let revoked = rev(&[], 14, "revoked in current generation");
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "enable")
            .unwrap();
        for record in [&child, &restricted, &revoked] {
            writer.insert(record).unwrap();
        }
        writer
            .save_manual_publication_change(
                restricted.id(),
                ManualPublicationChange::ApproveUntrusted,
                "unconfirmed only",
            )
            .unwrap();
        writer
            .save_manual_publication_change(revoked.id(), ManualPublicationChange::Revoke, "stop")
            .unwrap();
        let restricted_permission = writer
            .store
            .saved_publication_permission(restricted.id())
            .unwrap();
        let stopped_permission = writer
            .store
            .saved_publication_permission(revoked.id())
            .unwrap();
        let pending = writer.revalidate(EvaluationLimits::default()).unwrap();
        assert_eq!(
            evaluation::tests::result(&pending, child.id()).validation,
            Validation::Pending
        );
        assert_eq!(
            writer
                .store
                .saved_publication_permission(child.id())
                .unwrap(),
            Some(SavedPublicationPermission::default())
        );

        // 未着本文のほか、非公開の根拠Genesisや親があっても子の許可は独立して扱う。
        // 規則を有効にしたまま親を初受信するが、親には管理者が停止を指定する。
        writer.insert(&parent).unwrap();
        writer
            .save_manual_publication_change(
                parent.id(),
                ManualPublicationChange::Revoke,
                "private parent",
            )
            .unwrap();
        writer.receive_record(&revoked).unwrap();
        let valid = writer.revalidate(EvaluationLimits::default()).unwrap();
        let child_result = evaluation::tests::result(&valid, child.id());
        assert_eq!(child_result.validation, Validation::Valid);
        assert_eq!(child_result.payload_status, Some(PayloadStatus::Missing));
        let approved = writer
            .store
            .saved_publication_permission(child.id())
            .unwrap()
            .unwrap();
        assert_eq!(approved.permission, PublicationPermission::Public);
        assert_eq!(
            writer
                .store
                .saved_publication_permission(restricted.id())
                .unwrap(),
            restricted_permission
        );
        assert_eq!(
            writer
                .store
                .saved_publication_permission(revoked.id())
                .unwrap(),
            stopped_permission
        );
        assert_eq!(
            writer.store.saved_publication_permission(genesis).unwrap(),
            Some(SavedPublicationPermission::default())
        );

        let mut sent = Vec::new();
        assert!(
            writer
                .send_record(
                    child.id(),
                    DistributionGate::Open,
                    PublicationPermission::Public,
                    |bytes| {
                        sent.extend_from_slice(bytes);
                        Ok(())
                    }
                )
                .unwrap()
        );
        assert_eq!(sent, child.bytes());
        assert!(
            !writer
                .send_record(
                    parent.id(),
                    DistributionGate::Open,
                    PublicationPermission::Public,
                    |_| { panic!("parent publication needs its own approval") }
                )
                .unwrap()
        );
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, false, "disable")
            .unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        assert_eq!(
            writer
                .store
                .saved_publication_permission(child.id())
                .unwrap(),
            Some(approved)
        );
        assert!(
            writer
                .send_record(
                    child.id(),
                    DistributionGate::Open,
                    PublicationPermission::Public,
                    |_| Ok(())
                )
                .unwrap()
        );

        writer
            .save_manual_publication_change(child.id(), ManualPublicationChange::Revoke, "withdraw")
            .unwrap();
        writer.receive_record(&child).unwrap();
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "re-enable")
            .unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        assert!(
            writer
                .store
                .saved_publication_permission(child.id())
                .unwrap()
                .unwrap()
                .explicitly_stopped
        );
        assert!(
            !writer
                .send_record(
                    child.id(),
                    DistributionGate::Open,
                    PublicationPermission::Public,
                    |_| panic!("revoked")
                )
                .unwrap()
        );
        writer.finish().unwrap();
    }

    #[test]
    fn automatic_approval_failure_rolls_back_evaluation_and_disclosure() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let (knowledge, genesis) = pinned(&mut writer);
        writer
            .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "enable")
            .unwrap();
        writer.insert(&rev(&[], 14, "atomic publication")).unwrap();
        writer
            .store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER deny_automatic_disclosure BEFORE INSERT ON disclosure_records
             BEGIN SELECT RAISE(ABORT,'test'); END;",
            )
            .unwrap();
        let before = logical_snapshot(&writer.store.conn);
        assert!(matches!(
            writer.revalidate(EvaluationLimits::default()),
            Err(StorageError::Sql(_))
        ));
        assert_eq!(logical_snapshot(&writer.store.conn), before);
        assert!(writer.failed);
    }

    #[test]
    fn failed_receipt_or_pin_change_rolls_back_provenance_and_rule_changes() {
        for (table, pin_change) in [
            ("submission_receipts", false),
            ("auto_publication_changes", true),
            ("records", false),
        ] {
            // 各失敗はwriterを停止させるため、同じ準備を別領域で行う。
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            let (knowledge, genesis) = pinned(&mut writer);
            writer
                .save_auto_publication_rule(PROFILE, knowledge, genesis, true, "enable")
                .unwrap();
            let before = logical_snapshot(&writer.store.conn);
            writer
                .store
                .conn
                .execute_batch(&format!(
                    "CREATE TEMP TRIGGER reject_write BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE(ABORT,'test failure'); END;"
                ))
                .unwrap();
            let record = rev(&[], 14, "failed receipt");
            let result = if pin_change {
                writer.save_pin(knowledge, None, "release").map(|_| ())
            } else if table == "records" {
                writer.insert(&record).map(|_| ())
            } else {
                writer.receive_record(&record).map(|_| ())
            };
            assert!(matches!(result, Err(StorageError::Sql(_))));
            assert_eq!(logical_snapshot(&writer.store.conn), before);
            assert!(writer.failed);
        }
    }
}
