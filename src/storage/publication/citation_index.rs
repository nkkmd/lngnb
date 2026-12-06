//! A4.5: 通常公開の署名済みRevisionから再構築する引用の内部索引。
use super::*;
use crate::{
    citation::FixedReference,
    record::{RecordKind, citation_extension::revision_citations},
};
use std::time::Instant;

const TEMP_SCHEMA: &str = "
CREATE TEMP TABLE IF NOT EXISTS citation_sources (
    revision BLOB PRIMARY KEY NOT NULL, charge INTEGER NOT NULL
) STRICT;
CREATE TEMP TABLE IF NOT EXISTS citation_edges (
    source BLOB NOT NULL REFERENCES citation_sources(revision) ON DELETE CASCADE,
    knowledge BLOB NOT NULL, genesis BLOB NOT NULL, revision BLOB NOT NULL,
    intent TEXT, PRIMARY KEY(source,knowledge,genesis,revision)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.citation_by_target
    ON citation_edges(knowledge,genesis,revision,source);
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CitationDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PublicCitation {
    pub reference: FixedReference,
    pub intent: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CitationIndexResult {
    pub items: Vec<PublicCitation>,
    /// 未調査の公開版や処理上限により一覧が途中なら未確定。
    pub count: Option<u64>,
}

impl RecordWriter {
    /// 一読取りスナップショットで三IDと通常公開を照合する。
    /// SQLite接続を開き直すと、現行の公開Recordから索引を再構築する。
    pub fn citation_index(
        &mut self,
        reference: FixedReference,
        direction: CitationDirection,
        gate: DistributionGate,
        deadline: Option<Instant>,
    ) -> Result<Option<CitationIndexResult>> {
        if gate == DistributionGate::Closed
            || !self.began_clean
            || self.failed
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
        {
            return Ok(None);
        }
        let started = Instant::now();
        let mut budget = self.store.limits.sql_inspection;
        if let Some(deadline) = deadline {
            budget.elapsed = budget
                .elapsed
                .min(deadline.saturating_duration_since(started));
        }
        let tx = self.store.conn.unchecked_transaction()?;
        let (knowledge, genesis, revision) = reference.ids();
        let scope = FixedRecordScope::Public {
            genesis_id: Some(genesis),
        };
        let Some(target) = sql_inspection::run(&tx, budget, || {
            self.store.fixed_representation(&tx, revision, gate, scope)
        })?
        else {
            return Ok(None);
        };
        if target.state.knowledge != knowledge || target.record.kind() != RecordKind::Revision {
            return Ok(None);
        }
        let result = match direction {
            CitationDirection::Outgoing => self.store.outgoing_citations(
                &tx,
                &target.record,
                budget.within(started, budget.elapsed),
            )?,
            CitationDirection::Incoming => self
                .store
                .incoming_citations(&tx, reference, started, budget)?,
        };
        tx.commit()?;
        Ok(Some(result))
    }
}

impl RecordStore {
    fn outgoing_citations(
        &self,
        tx: &Transaction<'_>,
        record: &LocalRecord,
        budget: SqlInspectionBudget,
    ) -> Result<CitationIndexResult> {
        sql_inspection::run(tx, budget, || {
            let mut check = tx.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM disclosure_records
                   WHERE record_id=?1 AND knowledge_id=?2 AND genesis=?3
                     AND visible_scope=X'' AND record_id<>genesis)",
            )?;
            let mut items = Vec::new();
            let mut remaining = self.limits.scan_bytes;
            for edge in revision_citations(record).unwrap_or_default() {
                let (knowledge, genesis, revision) = edge.target.ids();
                if check.query_row(
                    params![revision.bytes, knowledge.bytes, genesis.bytes],
                    |r| r.get(0),
                )? {
                    if !self.check_visible_citation(tx, edge.target, &mut remaining)? {
                        return Ok(CitationIndexResult { items, count: None });
                    }
                    items.push(PublicCitation {
                        reference: edge.target,
                        intent: edge.intent,
                    });
                }
            }
            Ok(CitationIndexResult {
                count: Some(items.len() as u64),
                items,
            })
        })
    }

    fn incoming_citations(
        &self,
        tx: &Transaction<'_>,
        target: FixedReference,
        started: Instant,
        budget: SqlInspectionBudget,
    ) -> Result<CitationIndexResult> {
        tx.execute_batch(TEMP_SCHEMA)?;
        // 索引を持つ公開範囲が縮小した場合は、容量と索引行を回収する。
        tx.execute(
            "DELETE FROM temp.citation_sources WHERE NOT EXISTS (
               SELECT 1 FROM disclosure_records r
               WHERE r.record_id=citation_sources.revision AND r.visible_scope=X'')",
            [],
        )?;
        self.extend_citation_index(tx, started, budget)?;

        let (knowledge, genesis, revision) = target.ids();
        sql_inspection::run(tx, budget.within(started, budget.elapsed), || {
            let pending: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM disclosure_records r
                   WHERE r.visible_scope=X'' AND r.record_id<>r.genesis
                     AND NOT EXISTS(SELECT 1 FROM temp.citation_sources s WHERE s.revision=r.record_id))",
                [], |r| r.get(0),
            )?;
            let mut stmt = tx.prepare_cached(
                "SELECT r.knowledge_id,r.genesis,r.record_id,e.intent
                 FROM temp.citation_edges e JOIN disclosure_records r ON r.record_id=e.source
                 WHERE e.knowledge=?1 AND e.genesis=?2 AND e.revision=?3
                   AND r.visible_scope=X'' AND (r.knowledge_id<>?1 OR r.genesis<>?2)
                 ORDER BY r.knowledge_id,r.genesis,r.record_id",
            )?;
            let mut rows = stmt.query(params![knowledge.bytes, genesis.bytes, revision.bytes])?;
            let mut items = Vec::new();
            let mut last = None;
            let mut count = 0;
            let mut remaining = self.limits.scan_bytes;
            while let Some(row) = rows.next()? {
                let k = row.get(0)?;
                let g = row.get(1)?;
                let v = row.get(2)?;
                let reference = fixed_ids(k, g, v).ok_or(StorageError::Corrupt)?;
                if !self.check_visible_citation(tx, reference, &mut remaining)? {
                    return Ok(CitationIndexResult { items, count: None });
                }
                if last != Some((k, g)) {
                    count += 1;
                    last = Some((k, g));
                }
                items.push(PublicCitation {
                    reference,
                    intent: row.get(3)?,
                });
            }
            Ok(CitationIndexResult {
                items,
                count: (!pending).then_some(count),
            })
        })
    }

    // 開示台帳の行を現在の配信判定と突き合わせる。不一致は部分結果を返さない。
    fn check_visible_citation(
        &self,
        tx: &Transaction<'_>,
        reference: FixedReference,
        remaining: &mut u64,
    ) -> Result<bool> {
        let (knowledge, genesis, revision) = reference.ids();
        let length: u64 = tx.query_row(
            "SELECT length(bytes) FROM records WHERE id=?1",
            [revision.bytes],
            |r| r.get(0),
        )?;
        let Some(left) = remaining.checked_sub(length) else {
            return Ok(false);
        };
        *remaining = left;
        let scope = FixedRecordScope::Public {
            genesis_id: Some(genesis),
        };
        let Some(view) = self.fixed_representation(tx, revision, DistributionGate::Open, scope)?
        else {
            return Err(StorageError::Corrupt);
        };
        if view.state.knowledge != knowledge || view.record.kind() != RecordKind::Revision {
            return Err(StorageError::Corrupt);
        }
        Ok(true)
    }

    fn extend_citation_index(
        &self,
        tx: &Transaction<'_>,
        started: Instant,
        budget: SqlInspectionBudget,
    ) -> Result<()> {
        let (mut cache_left, candidates) = sql_inspection::run(
            tx,
            budget.within(started, budget.elapsed),
            || {
                let (count, charge): (u64, u64) = tx.query_row(
                    "SELECT count(*),coalesce(sum(charge),0) FROM temp.citation_sources",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let slots = self.limits.scan_records.saturating_sub(count);
                let mut stmt = tx.prepare_cached(
                "SELECT r.knowledge_id,r.genesis,r.record_id FROM disclosure_records r
                 WHERE r.visible_scope=X'' AND r.record_id<>r.genesis
                   AND NOT EXISTS(SELECT 1 FROM temp.citation_sources s WHERE s.revision=r.record_id)
                 ORDER BY r.knowledge_id,r.genesis,r.record_id LIMIT ?1",
            )?;
                let mut rows = stmt.query([i64::try_from(slots).unwrap_or(i64::MAX)])?;
                let mut candidates = Vec::new();
                while let Some(row) = rows.next()? {
                    candidates.push(
                        fixed_ids(row.get(0)?, row.get(1)?, row.get(2)?)
                            .ok_or(StorageError::Corrupt)?,
                    );
                }
                Ok((self.limits.scan_bytes.saturating_sub(charge), candidates))
            },
        )?;
        let mut input_left = self.limits.scan_bytes;
        for candidate in candidates {
            if started.elapsed() >= budget.elapsed {
                break;
            }
            let (knowledge, genesis, revision) = candidate.ids();
            let record = match self.record_with_byte_budget(revision, input_left) {
                Ok(Some(record)) => record,
                Err(StorageError::BudgetExceeded) => break,
                Ok(None) => return Err(StorageError::Corrupt),
                Err(error) => return Err(error),
            };
            if record.kind() != RecordKind::Revision
                || record.identity().knowledge != knowledge.bytes
                || record.genesis().map_err(|_| StorageError::Corrupt)? != genesis.bytes
            {
                return Err(StorageError::Corrupt);
            }
            input_left -= record.bytes().len() as u64;
            let edges = revision_citations(&record).unwrap_or_default();
            // 元版行・辺・逆引き索引をまとめて容量予算へ計上する。
            let charge = 128 + 768 * edges.len() as u64;
            let Some(remaining) = cache_left.checked_sub(charge) else {
                break;
            };
            cache_left = remaining;
            tx.execute(
                "INSERT INTO temp.citation_sources VALUES(?1,?2)",
                params![revision.bytes, charge],
            )?;
            let mut insert =
                tx.prepare_cached("INSERT INTO temp.citation_edges VALUES(?1,?2,?3,?4,?5)")?;
            for edge in edges {
                let (k, g, v) = edge.target.ids();
                insert.execute(params![
                    revision.bytes,
                    k.bytes,
                    g.bytes,
                    v.bytes,
                    edge.intent
                ])?;
            }
        }
        Ok(())
    }
}

fn fixed_ids(knowledge: [u8; 32], genesis: [u8; 32], revision: [u8; 32]) -> Option<FixedReference> {
    FixedReference::new(
        Id {
            kind: Kind::Knowledge,
            bytes: knowledge,
        },
        Id {
            kind: Kind::Record,
            bytes: genesis,
        },
        Id {
            kind: Kind::Record,
            bytes: revision,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cbor::Value,
        record::citation_extension::{CitationEntry, add_to_metadata},
        storage::{
            evaluation::tests::{key, rev, set},
            tests::{Temp, fixture},
        },
    };

    fn genesis(byte: u8) -> LocalRecord {
        let mut body = fixture().body().clone();
        set(&mut body, "knowledge_id", Value::Bytes(vec![byte; 32]));
        LocalRecord::sign(body, &key()).unwrap()
    }

    fn revision(
        genesis: &LocalRecord,
        parents: &[Id],
        title: &str,
        targets: &[FixedReference],
    ) -> LocalRecord {
        let mut body = rev(parents, 14, title).body().clone();
        set(
            &mut body,
            "knowledge_id",
            Value::Bytes(genesis.identity().knowledge.to_vec()),
        );
        set(
            &mut body,
            "genesis_record_id",
            Value::Bytes(genesis.id().bytes.to_vec()),
        );
        let Value::Map(ref mut fields) = body else {
            unreachable!()
        };
        let (_, metadata) = fields
            .iter_mut()
            .find(|(name, _)| name == "metadata")
            .unwrap();
        add_to_metadata(
            metadata,
            targets
                .iter()
                .map(|&target| CitationEntry {
                    target,
                    intent: Some("追試".into()),
                })
                .collect(),
        )
        .unwrap();
        LocalRecord::sign(body, &key()).unwrap()
    }

    fn reference(record: &LocalRecord) -> FixedReference {
        let refs = record.revision_references().unwrap();
        FixedReference::new(refs.knowledge_id, refs.genesis_record_id, record.id()).unwrap()
    }

    fn published(writer: &mut RecordWriter, record: &LocalRecord, permit: ManualPublicationChange) {
        writer
            .save_manual_publication_change(record.id(), permit, "citation test")
            .unwrap();
    }

    #[test]
    fn index_counts_distinct_public_documents_and_rebuilds_after_reopen() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let [a, b, c, d] = [genesis(0x10), genesis(0x20), genesis(0x30), genesis(0x40)];
        let first = revision(&a, &[], "A1", &[]);
        let second = revision(&a, &[first.id()], "A2", &[reference(&first)]);
        let b1 = revision(&b, &[], "B1", &[reference(&second)]);
        let b2 = revision(&b, &[b1.id()], "B2", &[reference(&second)]);
        let c1 = revision(&c, &[], "C1", &[reference(&second), reference(&first)]);
        let hidden = revision(&d, &[], "D1", &[reference(&second)]);
        let wrong = FixedReference::new(reference(&second).ids().0, b.id(), second.id()).unwrap();
        let c2 = revision(&c, &[c1.id()], "C2", &[wrong]);
        let records = [&a, &b, &c, &d, &first, &second, &b1, &b2, &c1, &c2, &hidden];
        for record in records {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for g in [&a, &b, &c] {
            writer
                .save_pin(
                    Id {
                        kind: Kind::Knowledge,
                        bytes: g.identity().knowledge,
                    },
                    Some(g.id()),
                    "citation test",
                )
                .unwrap();
        }
        for record in [&first, &second, &b1, &b2, &c1, &c2] {
            published(&mut writer, record, ManualPublicationChange::ApprovePublic);
        }
        published(
            &mut writer,
            &hidden,
            ManualPublicationChange::ApproveUntrusted,
        );

        let incoming = |writer: &mut RecordWriter, record: &LocalRecord| {
            writer
                .citation_index(
                    reference(record),
                    CitationDirection::Incoming,
                    DistributionGate::Open,
                    None,
                )
                .unwrap()
        };
        let outgoing = |writer: &mut RecordWriter, record: &LocalRecord| {
            writer
                .citation_index(
                    reference(record),
                    CitationDirection::Outgoing,
                    DistributionGate::Open,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        let second_view = incoming(&mut writer, &second).unwrap();
        assert_eq!(second_view.count, Some(2));
        let mut branches = [reference(&b1), reference(&b2)];
        branches.sort_by_key(|reference| reference.ids().2.bytes);
        assert_eq!(
            second_view
                .items
                .iter()
                .map(|row| row.reference)
                .collect::<Vec<_>>(),
            [branches[0], branches[1], reference(&c1)]
        );
        assert_eq!(incoming(&mut writer, &first).unwrap().count, Some(1));
        assert_eq!(
            outgoing(&mut writer, &second).items[0].reference,
            reference(&first)
        );
        assert_eq!(outgoing(&mut writer, &c2).count, Some(0));
        assert!(
            writer
                .citation_index(
                    wrong,
                    CitationDirection::Incoming,
                    DistributionGate::Open,
                    None
                )
                .unwrap()
                .is_none()
        );
        assert!(incoming(&mut writer, &hidden).is_none());

        writer.finish().unwrap();
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        assert_eq!(incoming(&mut writer, &second).unwrap(), second_view);
        published(&mut writer, &b1, ManualPublicationChange::Revoke);
        assert_eq!(incoming(&mut writer, &second).unwrap().count, Some(2));
        published(&mut writer, &b2, ManualPublicationChange::Revoke);
        assert_eq!(incoming(&mut writer, &second).unwrap().count, Some(1));
        published(&mut writer, &second, ManualPublicationChange::Revoke);
        assert!(incoming(&mut writer, &second).is_none());
        assert_eq!(outgoing(&mut writer, &c1).count, Some(1));
    }

    #[test]
    fn incomplete_public_index_does_not_report_a_zero_count() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let root = genesis(0x10);
        let old = revision(&root, &[], "older", &[]);
        let new = revision(&root, &[old.id()], "newer", &[]);
        for record in [&root, &old, &new] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_pin(reference(&old).ids().0, Some(root.id()), "citation test")
            .unwrap();
        for record in [&old, &new] {
            published(&mut writer, record, ManualPublicationChange::ApprovePublic);
        }

        writer.store.limits.scan_records = 1;
        assert!(matches!(
            writer.citation_index(
                reference(&old),
                CitationDirection::Incoming,
                DistributionGate::Open,
                Some(Instant::now())
            ),
            Err(StorageError::BudgetExceeded)
        ));
        assert!(
            writer
                .citation_index(
                    reference(&old),
                    CitationDirection::Incoming,
                    DistributionGate::Closed,
                    None
                )
                .unwrap()
                .is_none()
        );
        let get = |writer: &mut RecordWriter| {
            writer
                .citation_index(
                    reference(&old),
                    CitationDirection::Incoming,
                    DistributionGate::Open,
                    None,
                )
                .unwrap()
                .unwrap()
        };
        assert_eq!(
            get(&mut writer),
            CitationIndexResult {
                items: vec![],
                count: None
            }
        );
        {
            let tx = writer.store.conn.unchecked_transaction().unwrap();
            let elapsed = std::time::Duration::from_millis(5);
            let budget = SqlInspectionBudget {
                elapsed,
                ..writer.store.limits.sql_inspection
            };
            assert!(matches!(
                writer
                    .store
                    .extend_citation_index(&tx, Instant::now() - elapsed, budget),
                Err(StorageError::BudgetExceeded)
            ));
        }
        writer.store.limits.scan_records = 2;
        assert_eq!(
            get(&mut writer),
            CitationIndexResult {
                items: vec![],
                count: Some(0)
            }
        );
    }
}
