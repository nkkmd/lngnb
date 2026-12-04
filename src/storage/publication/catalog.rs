//! A4.2のCatalog行を、Knowledgeごとの現在候補から組み立てる。

use super::*;
use crate::record::RecordKind;

impl RecordWriter {
    /// 指定したKnowledgeと公開範囲の候補を一つの読取りスナップショットで照合する。
    /// 行は生Revision ID順。公開範囲が見えない場合はNone、公開Genesisだけなら空配列。
    /// 取得結果は読取り時点の状態で、後続の配信やページでの公開資格には使えない。
    pub fn catalog_rows(
        &mut self,
        knowledge: Id,
        scope: FixedRecordScope,
        gate: DistributionGate,
    ) -> Result<Option<Vec<serde_json::Value>>> {
        if gate == DistributionGate::Closed
            || !self.began_clean
            || self.failed
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
            || knowledge.kind != Kind::Knowledge
            || scope
                .publication_target()
                .1
                .is_some_and(|id| id.kind != Kind::Record)
        {
            return Ok(None);
        }
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let rows = sql_inspection::run(&tx, self.store.limits.sql_inspection, || {
                self.store.read_catalog_rows(&tx, knowledge, scope)
            })?;
            tx.commit()?;
            Ok(rows)
        })();
        if result.is_err()
            && !matches!(
                result,
                Err(StorageError::BudgetExceeded | StorageError::EvaluationInputPending)
            )
        {
            self.failed = true;
        }
        result
    }
}

impl RecordStore {
    fn read_catalog_rows(
        &self,
        tx: &Transaction<'_>,
        knowledge: Id,
        scope: FixedRecordScope,
    ) -> Result<Option<Vec<serde_json::Value>>> {
        let (key, label): (&[u8], _) = match &scope {
            FixedRecordScope::Public { .. } => (&[], "public"),
            FixedRecordScope::Untrusted { genesis_id } => (&genesis_id.bytes, "untrusted"),
        };
        let Some((genesis, namespace, generation)) =
            self.current_disclosure(tx, knowledge, scope, key)?
        else {
            let pin = self.saved_pin(knowledge)?;
            let requested = match scope {
                FixedRecordScope::Public { genesis_id } => {
                    pin.filter(|pin| genesis_id.is_none_or(|id| id == *pin))
                }
                FixedRecordScope::Untrusted { genesis_id } => {
                    Some(genesis_id).filter(|id| Some(*id) != pin)
                }
            };
            if let Some(genesis) = requested {
                let previously_visible: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM disclosure_records
                       WHERE knowledge_id=?1 AND visible_scope=?2 AND genesis=?3)",
                    params![knowledge.bytes, key, genesis.bytes],
                    |row| row.get(0),
                )?;
                if previously_visible {
                    return Err(StorageError::EvaluationInputPending);
                }
            }
            return Ok(None);
        };
        let mut state = serde_json::json!({
            "namespace": format!("ns1_{}", data_encoding::BASE32_NOPAD.encode(&namespace).to_ascii_lowercase()),
            "generation": generation.to_string(),
            "scope": label,
        });
        if !key.is_empty() {
            state["candidate_genesis_id"] = genesis.to_string().into();
        }

        let mut statement = tx.prepare(CURRENT_CANDIDATE_STATES)?;
        let mut candidates = statement.query(params![knowledge.bytes, key, genesis.bytes])?;
        let mut rows = Vec::new();
        let mut remaining_bytes = self.limits.scan_bytes;
        while let Some(candidate) = candidates.next()? {
            if rows.len() as u64 >= self.limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
            if !candidate.get::<_, Option<bool>>(3)?.unwrap_or(false) {
                return Err(StorageError::EvaluationInputPending);
            }
            let id = Id {
                kind: Kind::Record,
                bytes: candidate.get(0)?,
            };
            let record = self
                .record_with_byte_budget(id, remaining_bytes)?
                .ok_or(StorageError::Corrupt)?;
            remaining_bytes -= record.bytes().len() as u64;
            if record.kind() != RecordKind::Revision
                || record.identity().knowledge != knowledge.bytes
                || record.genesis().map_err(|_| StorageError::Corrupt)? != genesis.bytes
            {
                return Err(StorageError::Corrupt);
            }
            let mut row = record
                .catalog_metadata()
                .map_err(|_| StorageError::Corrupt)?;
            row.insert("knowledge_id".into(), knowledge.to_string().into());
            row.insert("genesis_record_id".into(), genesis.to_string().into());
            row.insert("revision_id".into(), id.to_string().into());
            row.insert("local_state".into(), state.clone());
            row.insert(
                "payload_status".into(),
                candidate.get::<_, String>(1)?.into(),
            );
            rows.push(serde_json::Value::Object(row));
        }
        let candidate_count = serde_json::Value::from(rows.len().to_string());
        for row in &mut rows {
            row["candidate_count"] = candidate_count.clone();
        }
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        evaluation::tests::{bytes, rev},
        tests::{Temp, fixture},
    };

    #[test]
    fn catalog_rows_keep_visible_branches_separate_and_follow_revocation() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let root = rev(&[], 14, "履歴");
        let left = rev(&[root.id()], 14, "Ａ Ｓtraße");
        let right = rev(&[root.id()], 14, "分岐");
        let private = rev(&[left.id()], 14, "private child");
        let gate = DistributionGate::Open;
        let public = FixedRecordScope::Public { genesis_id: None };
        let untrusted = FixedRecordScope::Untrusted {
            genesis_id: genesis.id(),
        };
        for record in [&genesis, &root, &left, &right, &private] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for record in [&genesis, &left] {
            writer
                .save_manual_publication_change(
                    record.id(),
                    ManualPublicationChange::ApproveUntrusted,
                    "allow",
                )
                .unwrap();
        }
        assert!(
            writer
                .catalog_rows(knowledge, public, gate)
                .unwrap()
                .is_none()
        );
        let unconfirmed = writer
            .catalog_rows(knowledge, untrusted, gate)
            .unwrap()
            .unwrap();
        assert_eq!(unconfirmed.len(), 1);
        assert_eq!(
            unconfirmed[0]["local_state"]["candidate_genesis_id"],
            genesis.id().to_string()
        );
        assert_eq!(unconfirmed[0]["local_state"]["scope"], "untrusted");

        writer
            .save_pin(knowledge, Some(genesis.id()), "pin")
            .unwrap();
        writer
            .save_manual_publication_change(
                genesis.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        assert!(
            writer
                .catalog_rows(knowledge, public, gate)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        for record in [&root, &left, &right] {
            writer
                .save_manual_publication_change(
                    record.id(),
                    ManualPublicationChange::ApprovePublic,
                    "allow",
                )
                .unwrap();
        }
        assert!(
            writer
                .catalog_rows(knowledge, untrusted, gate)
                .unwrap()
                .is_none()
        );
        let rows = writer
            .catalog_rows(knowledge, public, gate)
            .unwrap()
            .unwrap();
        let mut expected = [(&left, "Ａ Ｓtraße"), (&right, "分岐")];
        expected.sort_by_key(|(record, _)| record.id().bytes);
        assert_eq!(rows.len(), expected.len());
        for (row, (record, title)) in rows.iter().zip(expected) {
            assert_eq!(row["revision_id"], record.id().to_string());
            assert_eq!(row["genesis_record_id"], genesis.id().to_string());
            assert_eq!(row["knowledge_id"], knowledge.to_string());
            assert_eq!(row["titles"], serde_json::json!({"en":title}));
            assert!(row["summaries"].is_object());
            assert!(row["languages"].is_array());
            assert!(row["information_type"]["code"].is_string());
            assert!(row.get("extensions").is_none());
            assert!(row.get("schema").is_none());
            assert_eq!(row["candidate_count"], "2");
            assert_eq!(row["payload_status"], "missing");
            assert_eq!(row["local_state"], rows[0]["local_state"]);
        }
        let state = writer
            .knowledge_response(knowledge, public, gate, false)
            .unwrap()
            .unwrap();
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        assert_eq!(rows[0]["local_state"], state["local_state"]);
        assert!(
            writer
                .catalog_rows(knowledge, public, DistributionGate::Closed)
                .unwrap()
                .is_none()
        );
        writer
            .save_manual_publication_change(left.id(), ManualPublicationChange::Revoke, "hide")
            .unwrap();
        let remaining = writer
            .catalog_rows(knowledge, public, gate)
            .unwrap()
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["revision_id"], right.id().to_string());
        assert_eq!(remaining[0]["candidate_count"], "1");
        assert_ne!(remaining[0]["local_state"], rows[0]["local_state"]);
    }

    #[test]
    fn catalog_rows_reject_incomplete_evaluation_and_exhausted_budget() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let payload = bytes();
        let revision = rev(&[], payload.len() as u64 + 1, "mismatch when received");
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let public = FixedRecordScope::Public { genesis_id: None };
        let gate = DistributionGate::Open;
        for record in [&genesis, &revision] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "pin")
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        let previous_budget = writer.store.limits.scan_bytes;
        writer.store.limits.scan_bytes = 1;
        assert!(matches!(
            writer.catalog_rows(knowledge, public, gate),
            Err(StorageError::BudgetExceeded)
        ));
        writer.store.limits.scan_bytes = previous_budget;
        assert_eq!(
            writer
                .catalog_rows(knowledge, public, gate)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        writer
            .put_blob(crate::id::blob_id(&payload), payload.as_slice())
            .unwrap();
        assert!(matches!(
            writer.catalog_rows(knowledge, public, gate),
            Err(StorageError::EvaluationInputPending)
        ));
        let absent = Id {
            kind: Kind::Knowledge,
            bytes: [0; 32],
        };
        assert!(writer.catalog_rows(absent, public, gate).unwrap().is_none());
    }
}
