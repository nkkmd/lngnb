//! A4.5: 通常公開の署名済みRevisionから再構築する引用の内部索引。
use super::*;
use crate::{
    citation::FixedReference,
    record::{RecordKind, citation_extension::revision_citations},
};
use std::time::Instant;

mod pages;
pub(crate) use pages::CitationQuery;
pub(in crate::storage) use pages::CitationSnapshot;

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
        if self.citation_index_blocked(gate) {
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
        let Some(target) = sql_inspection::run(&tx, budget, || {
            self.store.citation_target(&tx, reference, gate)
        })?
        else {
            return Ok(None);
        };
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
    fn citation_index_blocked(&self, gate: DistributionGate) -> bool {
        gate == DistributionGate::Closed
            || !self.began_clean
            || self.failed
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
    }
}

// 一時索引の全行を署名済み通常公開Revisionから再導出する。
// 確定後の再openでは一時索引自体は存在しないため、同じ入力・容量予算を
// 元DBから再検査するだけとし、query_onlyを解除せず一時表も作らない。
// 呼出側の読取りtransactionとSQL検査予算内で実行する。
pub(in crate::storage) fn check_restored_citation_inputs(
    conn: &Connection,
    original: &Connection,
    limits: Limits,
    deadline: Instant,
    verify_cache: bool,
) -> Result<()> {
    let mut input_left = limits.scan_bytes;
    let mut cache_left = limits.scan_bytes;
    let mut sources = 0u64;
    let mut edge_count = 0u64;
    let mut candidates = conn.prepare(
        "SELECT knowledge_id,genesis,record_id FROM disclosure_records
         WHERE visible_scope=X'' AND record_id<>genesis ORDER BY record_id",
    )?;
    let mut rows = candidates.query([])?;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || sources >= limits.scan_records {
            return Err(StorageError::BudgetExceeded);
        }
        let candidate =
            fixed_ids(row.get(0)?, row.get(1)?, row.get(2)?).ok_or(StorageError::Corrupt)?;
        let (knowledge, genesis, revision) = candidate.ids();
        let record = RecordStore::read_record_with_byte_budget(original, revision, input_left)?
            .ok_or(StorageError::Corrupt)?;
        input_left -= record.bytes().len() as u64;
        if record.kind() != RecordKind::Revision
            || record.identity().knowledge != knowledge.bytes
            || record.genesis().map_err(|_| StorageError::Corrupt)? != genesis.bytes
        {
            return Err(StorageError::Corrupt);
        }
        let edges = revision_citations(&record).unwrap_or_default();
        let charge = 128 + 768 * edges.len() as u64;
        cache_left = cache_left
            .checked_sub(charge)
            .ok_or(StorageError::BudgetExceeded)?;
        sources += 1;
        edge_count += edges.len() as u64;
        if verify_cache {
            let actual: Option<u64> = conn
                .query_row(
                    "SELECT charge FROM temp.citation_sources WHERE revision=?1",
                    [revision.bytes],
                    |r| r.get(0),
                )
                .optional()?;
            if actual != Some(charge) {
                return Err(StorageError::Corrupt);
            }
            let mut stmt = conn.prepare_cached(
                "SELECT knowledge,genesis,revision,intent FROM temp.citation_edges
                 WHERE source=?1 ORDER BY knowledge,genesis,revision",
            )?;
            let mut actual = stmt.query([revision.bytes])?;
            for edge in edges {
                let (k, g, v) = edge.target.ids();
                let row = actual.next()?.ok_or(StorageError::Corrupt)?;
                if row.get::<_, [u8; 32]>(0)? != k.bytes
                    || row.get::<_, [u8; 32]>(1)? != g.bytes
                    || row.get::<_, [u8; 32]>(2)? != v.bytes
                    || row.get::<_, Option<String>>(3)? != edge.intent
                {
                    return Err(StorageError::Corrupt);
                }
            }
            if actual.next()?.is_some() {
                return Err(StorageError::Corrupt);
            }
        }
    }
    if verify_cache {
        let count: (u64, u64) = conn.query_row(
            "SELECT (SELECT count(*) FROM temp.citation_sources),
                    (SELECT count(*) FROM temp.citation_edges)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if count != (sources, edge_count) {
            return Err(StorageError::Corrupt);
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}

impl RecordStore {
    /// 復元先の索引を一時領域に組み立て、全通常公開Revisionを処理できたことを照合する。
    pub(in crate::storage) fn check_restored_citation_index(
        &self,
        tx: &Transaction<'_>,
        deadline: Instant,
    ) -> Result<()> {
        let started = Instant::now();
        let budget = self
            .limits
            .sql_inspection
            .within(started, deadline.saturating_duration_since(started));
        tx.execute_batch(TEMP_SCHEMA)?;
        self.extend_citation_index(tx, started, budget)?;
        let complete: bool = sql_inspection::run(
            tx,
            budget.within(started, budget.elapsed),
            || {
                Ok(tx.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM disclosure_records r
                 WHERE r.visible_scope=X'' AND r.record_id<>r.genesis
                 AND NOT EXISTS(SELECT 1 FROM temp.citation_sources s WHERE s.revision=r.record_id))",
                [],
                |row| row.get(0),
            )?)
            },
        )?;
        if !complete {
            return Err(StorageError::BudgetExceeded);
        }
        let inspection_deadline = started
            .checked_add(budget.elapsed)
            .ok_or(StorageError::BudgetExceeded)?;
        sql_inspection::run(tx, budget.within(started, budget.elapsed), || {
            check_restored_citation_inputs(tx, tx, self.limits, inspection_deadline, true)
        })
    }

    fn citation_target(
        &self,
        tx: &Transaction<'_>,
        reference: FixedReference,
        gate: DistributionGate,
    ) -> Result<Option<FixedRepresentation>> {
        let (knowledge, genesis, revision) = reference.ids();
        let scope = FixedRecordScope::Public {
            genesis_id: Some(genesis),
        };
        Ok(self
            .fixed_representation(tx, revision, gate, scope)?
            .filter(|view| {
                view.state.knowledge == knowledge && view.record.kind() == RecordKind::Revision
            }))
    }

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
                    intent: Some("追試 <注記>".into()),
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

    fn http(writer: &mut RecordWriter, method: &str, path: &str) -> (u16, String) {
        use crate::fixed_record_http::FixedRecordLoopbackListener;
        use std::{
            io::{Read, Write},
            net::TcpStream,
            time::Duration,
        };

        let mut listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        write!(
            client,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let timeout = Duration::from_secs(2);
        assert_eq!(
            listener
                .serve_ready(writer, DistributionGate::Open, Instant::now() + timeout)
                .unwrap(),
            Some(true)
        );
        client.set_read_timeout(Some(timeout)).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        let code = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, body.to_owned())
    }

    fn citation_url(reference: FixedReference, endpoint: &str) -> String {
        let (k, g, r) = reference.ids();
        format!("/v1/records/{r}/{endpoint}?knowledge_id={k}&genesis_id={g}&page_size=1")
    }

    #[test]
    fn restore_rebuilds_public_catalog_and_citations_without_reviving_stopped_sources() {
        let temp = Temp::new();
        let [target_genesis, citing_genesis, stopped_genesis] =
            [genesis(0x70), genesis(0x71), genesis(0x72)];
        let target = revision(&target_genesis, &[], "target", &[]);
        let citing = revision(&citing_genesis, &[], "citing", &[reference(&target)]);
        let stopped = revision(&stopped_genesis, &[], "stopped", &[reference(&target)]);
        let never_approved = revision(
            &citing_genesis,
            &[citing.id()],
            "automatic later",
            &[reference(&target)],
        );
        let (knowledge, genesis_id, _) = reference(&citing).ids();

        let mut writer = temp.store().begin().unwrap();
        for genesis in [&target_genesis, &citing_genesis, &stopped_genesis] {
            writer.insert(genesis).unwrap();
        }
        for record in [&target, &citing, &stopped] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for record in [&target, &citing, &stopped] {
            let (knowledge, genesis_id, _) = reference(record).ids();
            writer
                .save_pin(knowledge, Some(genesis_id), "fixture pin")
                .unwrap();
            published(&mut writer, record, ManualPublicationChange::ApprovePublic);
        }
        published(&mut writer, &stopped, ManualPublicationChange::Revoke);
        let expected = writer
            .citation_index(
                reference(&target),
                CitationDirection::Incoming,
                DistributionGate::Open,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(expected.count, Some(1));
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis_id,
                true,
                "future rule",
            )
            .unwrap();
        writer.insert(&never_approved).unwrap();
        writer.finish().unwrap();

        let time = std::time::Duration::from_secs(10);
        let backup = temp.root.join("backup");
        let restore = temp.root.join("restore");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &backup,
            BackupBudget {
                blobs: 0,
                bytes: 4 * 1024 * 1024,
                snapshot_time: time,
            },
        )
        .unwrap()
        .copy_all_and_complete(time)
        .unwrap();
        let report = rebuild_backup_restore_for_review(
            &backup,
            &restore,
            0,
            4 * 1024 * 1024,
            time,
            EvaluationLimits::default(),
        )
        .unwrap();
        assert!(!restore.join("lock").exists());
        assert!(RecordStore::open(&restore, Limits::default()).is_err());

        // 準備領域を読取り専用で検査する。通常起動の入口は使わない。
        let dir = directory(&restore).unwrap();
        let fd = dir.try_clone().unwrap();
        fs::flock(&fd, FlockOperation::NonBlockingLockExclusive).unwrap();
        let store = RecordStore {
            conn: connection(&dir, true).unwrap(),
            lock: Arc::new(DataLock(fd)),
            dir,
            limits: Limits::default(),
            blob_recovery: BlobRecovery::default(),
            records_checked: false,
        };
        assert_eq!(store.startup_state().unwrap(), StartupState::NeedsReview);
        assert_eq!(store.generation().unwrap(), report.generation);
        let eligible: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM record_listing_members WHERE visible_scope=X''",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(eligible, 2);
        store.conn.pragma_update(None, "query_only", true).unwrap();
        let source_bytes = std::fs::read(backup.join(DB)).unwrap();
        let original = Connection::open_with_flags(
            backup.join(DB),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tx = store.conn.unchecked_transaction().unwrap();
        check_restored_citation_inputs(
            &tx,
            &original,
            Limits::default(),
            Instant::now() + time,
            false,
        )
        .unwrap();
        assert!(
            !tx.prepare("SELECT 1 FROM temp.sqlite_schema WHERE name LIKE 'citation_%'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        tx.rollback().unwrap();
        original.close().unwrap();
        assert_eq!(std::fs::read(backup.join(DB)).unwrap(), source_bytes);
        store.conn.pragma_update(None, "query_only", false).unwrap();
        let tx = store.conn.unchecked_transaction().unwrap();
        let actual = store
            .incoming_citations(
                &tx,
                reference(&target),
                Instant::now(),
                SqlInspectionBudget::default(),
            )
            .unwrap();
        assert_eq!(actual, expected);
        tx.commit().unwrap();
        assert!(
            store
                .saved_publication_permission(stopped.id())
                .unwrap()
                .unwrap()
                .explicitly_stopped
        );
        assert_eq!(
            store
                .saved_publication_permission(never_approved.id())
                .unwrap()
                .unwrap()
                .permission,
            PublicationPermission::None
        );
    }

    #[test]
    fn restored_citation_cache_rejects_changed_sources_and_edges() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let [a, b, c] = [genesis(0x10), genesis(0x20), genesis(0x30)];
        let target = revision(&a, &[], "target", &[]);
        let absent = revision(&a, &[], "absent target", &[]);
        let citing = revision(
            &b,
            &[],
            "citing",
            &[reference(&target), reference(&absent)],
        );
        let untrusted = revision(&c, &[], "untrusted", &[reference(&target)]);
        for record in [&a, &b, &c, &target, &citing, &untrusted] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for record in [&target, &citing] {
            let (knowledge, genesis, _) = reference(record).ids();
            writer
                .save_pin(knowledge, Some(genesis), "fixture pin")
                .unwrap();
            published(&mut writer, record, ManualPublicationChange::ApprovePublic);
        }
        published(
            &mut writer,
            &untrusted,
            ManualPublicationChange::ApproveUntrusted,
        );
        let tx = writer.store.conn.unchecked_transaction().unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        writer
            .store
            .check_restored_citation_index(&tx, deadline)
            .unwrap();
        let check = || check_restored_citation_inputs(&tx, &tx, Limits::default(), deadline, true);
        let count: (u64, u64) = tx
            .query_row(
                "SELECT (SELECT count(*) FROM temp.citation_sources),
                        (SELECT count(*) FROM temp.citation_edges)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, (2, 2));
        for damage in [
            "DELETE FROM temp.citation_sources WHERE charge>128",
            "UPDATE temp.citation_sources SET charge=charge+1 WHERE charge>128",
            "DELETE FROM temp.citation_edges",
            "UPDATE temp.citation_edges SET intent='changed'",
            "UPDATE temp.citation_edges SET knowledge=zeroblob(32)",
            "INSERT INTO temp.citation_sources
             SELECT record_id,128 FROM disclosure_records WHERE length(visible_scope)=32",
            "INSERT INTO temp.citation_edges
             SELECT source,knowledge,genesis,zeroblob(32),intent FROM temp.citation_edges LIMIT 1",
        ] {
            tx.execute_batch("SAVEPOINT damaged_citation").unwrap();
            tx.execute_batch(damage).unwrap();
            assert!(tx.changes() > 0, "{damage}");
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{damage}");
            tx.execute_batch("ROLLBACK TO damaged_citation; RELEASE damaged_citation")
                .unwrap();
            check().unwrap();
        }
        let limited = Limits {
            scan_records: 1,
            ..Limits::default()
        };
        assert!(matches!(
            check_restored_citation_inputs(&tx, &tx, limited, deadline, false),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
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

        let path = citation_url(reference(&second), "cited-by");
        let outgoing_path = citation_url(reference(&second), "citations");
        let (status, initial) = http(&mut writer, "GET", &path);
        assert_eq!(status, 200);
        let first_page: serde_json::Value = serde_json::from_str(&initial).unwrap();
        assert_eq!(first_page["revision_record_id"], second.id().to_string());
        assert!(first_page.get("revision_id").is_none());
        assert_eq!(first_page["count"], "2");
        assert_eq!(first_page["complete"], true);
        assert_eq!(
            first_page["items"][0]["revision_record_id"],
            branches[0].ids().2.to_string()
        );
        assert_eq!(first_page["items"][0]["intent"], "追試 <注記>");
        let page_params = format!(
            "&snapshot_id={}&cursor={}",
            first_page["snapshot_id"].as_str().unwrap(),
            first_page["next_cursor"].as_str().unwrap()
        );
        let next = format!("{path}{page_params}");
        let (status, second_page) = http(&mut writer, "GET", &next);
        assert_eq!(status, 200);
        let second_page: serde_json::Value = serde_json::from_str(&second_page).unwrap();
        assert_eq!(second_page["count"], "2");
        assert_eq!(
            second_page["items"][0]["revision_record_id"],
            branches[1].ids().2.to_string()
        );
        assert_eq!(
            http(&mut writer, "GET", &format!("{outgoing_path}{page_params}")).0,
            409
        );
        assert_eq!(
            http(&mut writer, "GET", &format!("{path}&scope=untrusted")).0,
            400
        );
        assert_eq!(http(&mut writer, "POST", &path).0, 405);
        let (status, cited) = http(&mut writer, "GET", &outgoing_path);
        assert_eq!(status, 200);
        let cited: serde_json::Value = serde_json::from_str(&cited).unwrap();
        assert_eq!(cited["count"], "1");
        assert_eq!(
            cited["items"][0]["revision_record_id"],
            reference(&first).ids().2.to_string()
        );

        let (ka, ga, ra) = reference(&second).ids();
        let fixed = format!("/view/{ka}/{ga}/{ra}");
        let (_, fixed_html) = http(&mut writer, "GET", &fixed);
        assert!(fixed_html.contains(&format!(r#"href="{ra}/cited-by""#)));
        let (_, pasted_html) = http(
            &mut writer,
            "GET",
            &format!("/view?reference={}", reference(&second)),
        );
        assert!(pasted_html.contains(&format!(r#"href="view/{ka}/{ga}/{ra}/cited-by""#)));
        let web = format!("{fixed}/cited-by");
        let (status, web_content) = http(&mut writer, "GET", &web);
        assert_eq!(status, 200);
        assert!(web_content.contains("このリレーの通常公開範囲で 2資料"));
        assert!(web_content.contains("追試 &lt;注記&gt;"));
        assert!(!web_content.contains("追試 <注記>"));
        assert!(!web_content.contains(&hidden.id().to_string()));
        let (kb, gb, rb) = branches[0].ids();
        assert!(web_content.contains(&format!(r#"href="../../../{kb}/{gb}/{rb}""#)));
        assert_eq!(
            http(&mut writer, "GET", &format!("{web}?{}", &page_params[1..])).0,
            409
        );
        let (status, web_cited) = http(&mut writer, "GET", &format!("{fixed}/citations"));
        assert_eq!(status, 200);
        assert!(web_cited.contains("このリレーの通常公開範囲で 1版"));
        // 一覧の後方にある引用元を取り消して再公開しても、旧ページを復活させない。
        published(&mut writer, &c1, ManualPublicationChange::Revoke);
        published(&mut writer, &c1, ManualPublicationChange::ApprovePublic);
        assert_eq!(http(&mut writer, "GET", &next).0, 409);
        let (_, renewed) = http(&mut writer, "GET", &path);
        let renewed: serde_json::Value = serde_json::from_str(&renewed).unwrap();
        let renewed = format!(
            "{path}&snapshot_id={}",
            renewed["snapshot_id"].as_str().unwrap()
        );
        published(&mut writer, &second, ManualPublicationChange::Revoke);
        let hidden_response = http(&mut writer, "GET", &citation_url(wrong, "cited-by"));
        assert_eq!(hidden_response.0, 404);
        assert_eq!(http(&mut writer, "GET", &renewed), hidden_response);
        assert_eq!(http(&mut writer, "GET", &web), hidden_response);
        published(&mut writer, &second, ManualPublicationChange::ApprovePublic);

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
        let (status, body) = http(
            &mut writer,
            "GET",
            &citation_url(reference(&old), "cited-by"),
        );
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(body["count"].is_null());
        assert_eq!(body["complete"], false);
        let (k, g, r) = reference(&old).ids();
        let (status, html) = http(&mut writer, "GET", &format!("/view/{k}/{g}/{r}/cited-by"));
        assert_eq!(status, 200);
        assert!(html.contains("件数は未確定です"));
        assert!(!html.contains("0資料"));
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
