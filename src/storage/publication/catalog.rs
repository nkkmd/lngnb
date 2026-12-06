//! A4.2のCatalog行を、Knowledgeごとの現在候補から組み立てる。

use super::*;
use crate::record::{RecordKind, metadata_search::MatchedField};
use crate::storage::listing::SearchQuery;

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
        let key: &[u8] = match &scope {
            FixedRecordScope::Public { .. } => &[],
            FixedRecordScope::Untrusted { genesis_id } => &genesis_id.bytes,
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
        let state = catalog_state(key, genesis, namespace, generation);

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
            let mut row = self.project_catalog_record(
                CatalogRowId {
                    knowledge_id: knowledge,
                    genesis_record_id: genesis,
                    revision_id: id,
                },
                &mut remaining_bytes,
            )?;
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

    fn project_catalog_record(
        &self,
        id: CatalogRowId,
        remaining_bytes: &mut u64,
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let record = self.catalog_record(id, remaining_bytes)?;
        catalog_metadata_row(&record, id)
    }

    pub(in crate::storage) fn catalog_record(
        &self,
        id: CatalogRowId,
        remaining_bytes: &mut u64,
    ) -> Result<LocalRecord> {
        let record = self
            .record_with_byte_budget(id.revision_id, *remaining_bytes)?
            .ok_or(StorageError::Corrupt)?;
        *remaining_bytes -= record.bytes().len() as u64;
        if record.kind() != RecordKind::Revision
            || record.identity().knowledge != id.knowledge_id.bytes
            || record.genesis().map_err(|_| StorageError::Corrupt)? != id.genesis_record_id.bytes
        {
            return Err(StorageError::Corrupt);
        }
        Ok(record)
    }

    pub(in crate::storage) fn history_record_available(
        &self,
        tx: &Transaction<'_>,
        revision: Id,
    ) -> Result<bool> {
        Ok(tx.prepare_cached(
            "WITH RECURSIVE deps(id) AS (
                 SELECT ?1
                 UNION SELECT p.parent FROM deps d CROSS JOIN parent_edges p ON p.child=d.id
             ) SELECT NOT EXISTS(SELECT 1 FROM deps d
                 LEFT JOIN evaluations e ON e.record_id=d.id
                 LEFT JOIN blob_objects b ON b.id=e.payload_blob
                 LEFT JOIN known_invalid k ON k.record_id=d.id
                 WHERE e.validation IS NOT 'valid' OR k.record_id IS NOT NULL OR b.byte_length<>e.declared_length)",
        )?.query_row([revision.bytes], |row| row.get(0))?)
    }

    // 呼び出し側の同じtxで、固定集合の全scopeの公開可否と取消し世代を検査済み。
    pub(in crate::storage) fn catalog_page_rows(
        &self,
        tx: &Transaction<'_>,
        key: &[u8],
        scope: FixedRecordScope,
        ids: &[CatalogRowId],
        search: Option<&SearchQuery>,
    ) -> Result<String> {
        let mut items = String::new();
        let mut remaining_bytes = self.limits.scan_bytes;
        let mut scope_state = None;
        let mut statement = tx.prepare(
            "SELECT g.namespace, g.generation, r.visible_payload
             FROM disclosure_records r
             JOIN disclosure_generations g
               ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
             JOIN evaluations e ON e.record_id=r.record_id AND e.validation='valid'
             LEFT JOIN blobs b ON b.id=e.payload_blob
             LEFT JOIN blob_failures f ON f.id=e.payload_blob
             WHERE r.record_id=?1 AND r.knowledge_id=?2 AND r.genesis=?3 AND r.visible_scope=?4
               AND CASE WHEN b.id IS NULL THEN
                 (r.visible_payload='missing' AND f.reason IS NULL) OR
                 (r.visible_payload='unavailable' AND r.visible_reason IS f.reason)
               ELSE r.visible_payload='verified' OR
                 (r.visible_payload='unavailable' AND r.visible_reason='storage_corruption') END",
        )?;
        for (index, id) in ids.iter().enumerate() {
            if index as u64 >= self.limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
            let (namespace, generation, payload): ([u8; 32], i64, String) = statement
                .query_row(
                    params![
                        id.revision_id.bytes,
                        id.knowledge_id.bytes,
                        id.genesis_record_id.bytes,
                        key
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?
                .ok_or(StorageError::EvaluationInputPending)?;
            let knowledge = id.knowledge_id;
            let count = match scope_state {
                Some((previous, count)) if previous == knowledge => count,
                _ => {
                    let count = if search.is_some_and(|query| query.history)
                        && self
                            .current_disclosure(tx, knowledge, scope, key)?
                            .is_none()
                    {
                        None
                    } else {
                        Some(tx.query_row(
                            "SELECT count(*) FROM disclosure_heads WHERE knowledge_id=?1 AND scope_genesis=?2",
                            params![knowledge.bytes, key],
                            |row| row.get::<_, u64>(0),
                        )?)
                    };
                    scope_state = Some((knowledge, count));
                    count
                }
            };
            let record = self.catalog_record(*id, &mut remaining_bytes)?;
            let mut row = catalog_metadata_row(&record, *id)?;
            if let Some(search) = search {
                let matched = search
                    .terms
                    .match_revision(&record)
                    .map_err(|_| StorageError::Corrupt)?
                    .ok_or(StorageError::Corrupt)?;
                let fields: Vec<_> = matched
                    .matched_fields
                    .into_iter()
                    .map(|field| match field {
                        MatchedField::Titles => "titles",
                        MatchedField::Summaries => "summaries",
                        MatchedField::Tags => "tags",
                    })
                    .collect();
                row.insert(
                    "matched_revision_id".into(),
                    matched.matched_revision_id.to_string().into(),
                );
                row.insert("matched_fields".into(), serde_json::json!(fields));
                row.insert(
                    "matched_languages".into(),
                    serde_json::json!(matched.matched_languages),
                );
            }
            row.insert(
                "local_state".into(),
                catalog_state(key, id.genesis_record_id, namespace, generation),
            );
            row.insert("payload_status".into(), payload.into());
            row.insert(
                "candidate_count".into(),
                serde_json::json!(count.map(|count| count.to_string())),
            );
            let row = serde_json::Value::Object(row).to_string();
            if items.len() + row.len() + 1 > self.limits.listing_bytes as usize {
                return Err(StorageError::BudgetExceeded);
            }
            if !items.is_empty() {
                items.push(',');
            }
            items.push_str(&row);
        }
        Ok(items)
    }
}

fn catalog_metadata_row(
    record: &LocalRecord,
    id: CatalogRowId,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut row = record
        .catalog_metadata()
        .map_err(|_| StorageError::Corrupt)?;
    row.insert("knowledge_id".into(), id.knowledge_id.to_string().into());
    row.insert(
        "genesis_record_id".into(),
        id.genesis_record_id.to_string().into(),
    );
    row.insert("revision_id".into(), id.revision_id.to_string().into());
    Ok(row)
}

fn catalog_state(
    key: &[u8],
    genesis: Id,
    namespace: [u8; 32],
    generation: i64,
) -> serde_json::Value {
    let mut state = serde_json::json!({
        "namespace": format!("ns1_{}", data_encoding::BASE32_NOPAD.encode(&namespace).to_ascii_lowercase()),
        "generation": generation.to_string(),
        "scope": if key.is_empty() { "public" } else { "untrusted" },
    });
    if !key.is_empty() {
        state["candidate_genesis_id"] = genesis.to_string().into();
    }
    state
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

    #[test]
    fn browser_serves_escaped_search_and_exact_fixed_version_over_http() {
        use crate::fixed_record_http::FixedRecordLoopbackListener;
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::{Duration, Instant};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let published = rev(&[], 14, "分散 図書館 <script>test</script>");
        let private = rev(&[], 14, "分散 図書館 private");
        for record in [&genesis, &published, &private] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "pin")
            .unwrap();
        writer
            .save_manual_publication_change(
                published.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        let mut listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut get = |writer: &mut RecordWriter, target: &str| -> String {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            write!(client, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            assert_eq!(
                listener
                    .serve_ready(writer, DistributionGate::Open, deadline)
                    .unwrap(),
                Some(true)
            );
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };

        let catalog = get(&mut writer, "/");
        assert!(catalog.starts_with("HTTP/1.1 200 "));
        assert!(catalog.contains("Content-Security-Policy: default-src 'none'"));
        assert!(catalog.contains("Cache-Control: no-store"));
        assert!(catalog.contains("X-Content-Type-Options: nosniff"));
        assert!(catalog.contains("&lt;script&gt;test&lt;/script&gt;"));
        assert!(!catalog.contains("<script>test</script>"));
        assert!(!catalog.contains(&private.id().to_string()));
        assert!(catalog.contains("本文未取得"));
        let css = get(&mut writer, "/web.css");
        assert!(css.contains("Content-Type: text/css; charset=utf-8"));
        let search = get(
            &mut writer,
            "/?q=%E5%88%86%E6%95%A3+%E5%9B%B3%E6%9B%B8%E9%A4%A8",
        );
        assert!(search.starts_with("HTTP/1.1 200 "));
        assert!(search.contains("検索結果"));
        assert!(search.contains("value=\"分散 図書館\""));
        let fixed = format!("view/{knowledge}/{}/{}", genesis.id(), published.id());
        assert!(search.contains(&format!("href=\"{fixed}\"")));
        let view = get(&mut writer, &format!("/{fixed}"));
        assert!(view.starts_with("HTTP/1.1 200 "));
        assert!(view.contains("&lt;script&gt;test&lt;/script&gt;"));
        assert!(view.contains("署名済みRecord"));
        let wrong = Id {
            kind: Kind::Knowledge,
            bytes: [0; 32],
        };
        let hidden = get(
            &mut writer,
            &format!("/view/{knowledge}/{}/{}", genesis.id(), private.id()),
        );
        assert!(hidden.starts_with("HTTP/1.1 404 "));
        assert_eq!(
            hidden,
            get(
                &mut writer,
                &format!("/view/{wrong}/{}/{}", genesis.id(), published.id())
            )
        );
        writer
            .save_manual_publication_change(published.id(), ManualPublicationChange::Revoke, "hide")
            .unwrap();
        assert_eq!(get(&mut writer, &format!("/{fixed}")), hidden);
    }

    #[test]
    fn browser_follows_only_public_parents_and_lists_each_scoped_branch() {
        use crate::fixed_record_http::FixedRecordLoopbackListener;
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::{Duration, Instant};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let root = rev(&[], 14, "元の版");
        let left = rev(&[root.id()], 14, "公開の左分岐");
        let right = rev(&[root.id()], 14, "公開の右分岐");
        let merge = rev(&[left.id(), right.id()], 14, "統合版");
        for record in [&genesis, &root, &left, &right, &merge] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "pin")
            .unwrap();
        let publish = |writer: &mut RecordWriter, id| {
            writer
                .save_manual_publication_change(id, ManualPublicationChange::ApprovePublic, "allow")
                .unwrap();
        };
        for record in [&genesis, &root, &left, &right] {
            publish(&mut writer, record.id());
        }

        let mut listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut get = |writer: &mut RecordWriter, target: &str| -> String {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            write!(client, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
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
            response
        };
        let path = |id| format!("/view/{knowledge}/{}/{id}", genesis.id());
        let reference = |knowledge, genesis, revision| {
            format!("/view?reference=lngnb%3A1%3A{knowledge}%3A{genesis}%3A{revision}")
        };
        let left_reference = reference(knowledge, genesis.id(), left.id());
        let parent_link = |id| format!(r#"href="{id}""#);
        let branches = format!("/?knowledge_id={knowledge}&genesis_id={}", genesis.id());
        let page = get(&mut writer, &path(left.id()));
        assert!(page.starts_with("HTTP/1.1 200 "));
        assert!(page.contains(&parent_link(root.id())));
        assert!(page.contains(&branches[1..].replace('&', "&amp;")));
        assert!(!page.contains(&merge.id().to_string()));
        let citation = format!("lngnb:1:{knowledge}:{}:{}", genesis.id(), left.id());
        assert!(page.contains(&citation));
        assert!(!page.contains("閲覧URL"));
        let pasted = get(&mut writer, &left_reference);
        assert!(pasted.starts_with("HTTP/1.1 200 "));
        assert!(pasted.contains(&citation));
        assert!(pasted.contains(&format!(r#"href="{}""#, &path(root.id())[1..])));
        let wrong_knowledge = Id {
            kind: Kind::Knowledge,
            bytes: [0; 32],
        };
        let unavailable = get(&mut writer, &reference(knowledge, genesis.id(), merge.id()));
        assert!(unavailable.starts_with("HTTP/1.1 404 "));
        for invalid in [
            reference(wrong_knowledge, genesis.id(), left.id()),
            reference(knowledge, root.id(), left.id()),
            reference(knowledge, genesis.id(), genesis.id()),
            format!("{left_reference}&reference=duplicate"),
            format!("{left_reference}%20"),
            "/view?reference=invalid".into(),
        ] {
            assert_eq!(get(&mut writer, &invalid), unavailable);
        }

        let page = get(&mut writer, &branches);
        assert!(page.starts_with("HTTP/1.1 200 "));
        assert!(page.contains("このリレーの公開候補"));
        for id in [left.id(), right.id()] {
            assert!(page.contains(&format!(r#"href="{}""#, &path(id)[1..])));
        }
        for id in [root.id(), merge.id()] {
            assert!(!page.contains(&id.to_string()));
        }
        let mismatched = format!("/?knowledge_id={knowledge}&genesis_id={}", root.id());
        let page = get(&mut writer, &mismatched);
        assert!(page.starts_with("HTTP/1.1 404 "));
        assert!(!page.contains(&left.id().to_string()));
        assert!(
            get(&mut writer, &format!("/?knowledge_id={knowledge}")).starts_with("HTTP/1.1 400 ")
        );

        publish(&mut writer, merge.id());
        let page = get(&mut writer, &branches);
        assert!(page.contains(&format!(r#"href="{}""#, &path(merge.id())[1..])));
        assert!(!page.contains(&left.id().to_string()));
        let after = get(&mut writer, &left_reference);
        assert!(after.starts_with("HTTP/1.1 200 "));
        assert_eq!(
            after.split_once("\r\n\r\n").unwrap().1,
            pasted.split_once("\r\n\r\n").unwrap().1
        );
        let page = get(&mut writer, &path(merge.id()));
        assert!(page.contains(&parent_link(left.id())));
        assert!(page.contains(&parent_link(right.id())));

        let scan_records = writer.store.limits.scan_records;
        writer.store.limits.scan_records = 1;
        let page = get(&mut writer, &path(merge.id()));
        assert!(page.starts_with("HTTP/1.1 200 "));
        assert!(page.contains("親履歴を確認できませんでした。"));
        assert!(!page.contains(&parent_link(left.id())));
        assert!(!page.contains(&parent_link(right.id())));
        writer.store.limits.scan_records = scan_records;

        writer
            .save_manual_publication_change(right.id(), ManualPublicationChange::Revoke, "hide")
            .unwrap();
        let page = get(&mut writer, &path(merge.id()));
        assert!(page.starts_with("HTTP/1.1 200 "));
        assert!(page.contains(&parent_link(left.id())));
        assert!(page.contains(&format!(
            "<code>{}</code>（親Recordを公開経路から取得できません）",
            right.id()
        )));
        assert!(!page.contains(&parent_link(right.id())));
        assert!(!page.contains("公開の右分岐"));
        assert_eq!(get(&mut writer, &path(right.id())), unavailable);
        assert_eq!(
            get(&mut writer, &reference(knowledge, genesis.id(), right.id())),
            unavailable
        );

        let mut tips = Vec::new();
        for index in 0..21 {
            let tip = rev(&[merge.id()], 14, &format!("公開分岐 {index}"));
            writer.insert(&tip).unwrap();
            tips.push(tip.id());
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for &id in &tips {
            publish(&mut writer, id);
        }
        tips.sort_by_key(|id| id.bytes);
        let page = get(&mut writer, &branches);
        let link = page
            .split(r#"<nav aria-label="ページ"><a href=""#)
            .nth(1)
            .unwrap();
        let link = link.split('"').next().unwrap().replace("&amp;", "&");
        assert!(link.starts_with(&branches[1..]));
        let next = format!("/{link}");
        let page = get(&mut writer, &next);
        assert!(page.starts_with("HTTP/1.1 200 "));
        assert!(page.contains(&format!(r#"href="{}""#, &path(tips[20])[1..])));
        writer
            .save_manual_publication_change(tips[0], ManualPublicationChange::Revoke, "hide")
            .unwrap();
        assert!(get(&mut writer, &next).starts_with("HTTP/1.1 409 "));
    }

    #[test]
    fn browser_untrusted_fixed_view_requires_the_explicit_scope_for_html_and_download() {
        use crate::fixed_record_http::FixedRecordLoopbackListener;
        use std::{
            io::{Read, Write},
            net::TcpStream,
            time::{Duration, Instant},
        };

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let parent = rev(&[], 14, "未確認の親");
        let child = rev(&[parent.id()], 14, "未確認の版");
        let private = rev(&[], 14, "非公開の版");
        let payload = bytes();
        for record in [&genesis, &parent, &child, &private] {
            writer.insert(record).unwrap();
        }
        writer
            .put_blob(crate::id::blob_id(&payload), payload.as_slice())
            .unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for record in [&genesis, &parent, &child] {
            writer
                .save_manual_publication_change(
                    record.id(),
                    ManualPublicationChange::ApproveUntrusted,
                    "allow untrusted",
                )
                .unwrap();
        }

        let mut listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut get = |writer: &mut RecordWriter, target: &str| {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            write!(client, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let timeout = Duration::from_secs(2);
            assert_eq!(
                listener
                    .serve_ready(writer, DistributionGate::Open, Instant::now() + timeout)
                    .unwrap(),
                Some(true)
            );
            client.set_read_timeout(Some(timeout)).unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            let end = response
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .unwrap();
            let headers = std::str::from_utf8(&response[..end]).unwrap().to_owned();
            (headers, response.split_off(end + 4))
        };
        let path = format!("{knowledge}/{}/{}", genesis.id(), child.id());
        let unavailable = get(&mut writer, &format!("/view/{path}"));
        assert!(unavailable.0.starts_with("HTTP/1.1 404 "));
        assert_eq!(
            get(&mut writer, &format!("/view/{path}?download=1")),
            unavailable
        );
        assert_eq!(
            get(
                &mut writer,
                &format!("/untrusted/{knowledge}/{}/{}", genesis.id(), private.id())
            ),
            unavailable
        );
        assert_eq!(
            get(&mut writer, &format!("/untrusted/{path}/citations")),
            unavailable
        );
        let (_, catalog) = get(&mut writer, "/");
        assert!(!String::from_utf8(catalog).unwrap().contains("未確認の版"));
        let (_, entry) = get(&mut writer, "/untrusted");
        assert!(
            String::from_utf8(entry)
                .unwrap()
                .contains(r#"action="untrusted""#)
        );
        let (headers, body) = get(&mut writer, &format!("/untrusted/{path}"));
        assert!(headers.starts_with("HTTP/1.1 200 "));
        assert!(headers.contains("LNGNB-State-Scope: untrusted"));
        let page = String::from_utf8(body).unwrap();
        assert!(page.contains("<strong>起点未確認</strong>"));
        assert!(page.contains("未確認の版"));
        assert!(page.contains("&amp;scope=untrusted"));
        assert!(page.contains(&format!(r#"href="{}""#, parent.id())));
        let target = format!(
            "/untrusted?reference=lngnb%3A1%3A{knowledge}%3A{}%3A{}",
            genesis.id(),
            child.id()
        );
        let (headers, body) = get(&mut writer, &target);
        assert!(headers.starts_with("HTTP/1.1 200 "));
        assert!(
            String::from_utf8(body)
                .unwrap()
                .contains(&format!(r#"href="untrusted/{path}?download=1""#))
        );
        let (headers, body) = get(&mut writer, &format!("/untrusted/{path}?download=1"));
        assert!(headers.contains("Content-Disposition: attachment"));
        assert_eq!(body, payload);
        writer
            .save_manual_publication_change(child.id(), ManualPublicationChange::Revoke, "hide")
            .unwrap();
        assert_eq!(get(&mut writer, &target), unavailable);
        assert_eq!(
            get(&mut writer, &format!("/untrusted/{path}?download=1")),
            unavailable
        );
    }

    #[test]
    fn browser_does_not_accept_an_api_snapshot() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let mut get = |target: &str| {
            let mut result = None;
            assert!(
                crate::fixed_record_http::route_fixed_record_request(
                    &mut writer,
                    DistributionGate::Open,
                    "GET",
                    target,
                    |status, _, bytes| {
                        result = Some((status, String::from_utf8(bytes.to_vec()).unwrap()));
                        Ok(())
                    },
                )
                .unwrap()
            );
            result.unwrap()
        };
        let (status, body) = get("/v1/catalog?page_size=20");
        assert_eq!(status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        let snapshot = parsed["snapshot_id"].as_str().unwrap();
        assert_eq!(get(&format!("/?snapshot_id={snapshot}")).0, 409);
        assert_eq!(get("/?q=x&q=y").0, 400);
        assert_eq!(get("/?page_size=5").0, 400);
    }

    #[test]
    fn browser_displays_only_complete_utf8_plain_text_and_downloads_the_exact_public_payload() {
        use crate::cbor::Value;
        use crate::fixed_record_http::FixedRecordLoopbackListener;
        use crate::storage::evaluation::tests::{key, set};
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::{Duration, Instant};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let make = |media: &str, bytes: &[u8], title: &str| {
            let mut body = rev(&[], bytes.len() as u64, title).body().clone();
            let Value::Map(fields) = &mut body else {
                unreachable!()
            };
            let payload = &mut fields
                .iter_mut()
                .find(|(name, _)| name == "payload")
                .unwrap()
                .1;
            set(
                payload,
                "blob_id",
                Value::Bytes(crate::id::blob_id(bytes).bytes.to_vec()),
            );
            set(payload, "media_type", Value::Text(media.into()));
            LocalRecord::sign(body, &key()).unwrap()
        };
        let plain = "日本語 <script>alert(1)</script> &".as_bytes();
        let invalid = b"valid prefix\xff".as_slice();
        let executable = b"<svg onload='alert(1)'></svg>".as_slice();
        let large = vec![b'x'; 256 * 1024 + 1];
        let plain_revision = make("text/plain", plain, "plain");
        let invalid_revision = make("text/plain", invalid, "invalid");
        let svg = make("image/svg+xml", executable, "svg");
        let oversized = make("text/plain", &large, "large");
        let shared = make("text/plain", plain, "another published reference");
        let missing = make("text/plain", b"absent", "missing");
        let revisions = [
            &plain_revision,
            &invalid_revision,
            &svg,
            &oversized,
            &shared,
            &missing,
        ];
        writer.insert(&genesis).unwrap();
        for record in revisions {
            writer.insert(record).unwrap();
        }
        for data in [plain, invalid, executable, &large] {
            writer.put_blob(crate::id::blob_id(data), data).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "pin")
            .unwrap();
        for record in revisions {
            writer
                .save_manual_publication_change(
                    record.id(),
                    ManualPublicationChange::ApprovePublic,
                    "allow",
                )
                .unwrap();
        }

        let mut listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut get = |writer: &mut RecordWriter, target: &str| {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            write!(client, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            assert_eq!(
                listener
                    .serve_ready(writer, DistributionGate::Open, deadline)
                    .unwrap(),
                Some(true)
            );
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            let end = response
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap();
            (
                String::from_utf8(response[..end].to_vec()).unwrap(),
                response[end + 4..].to_vec(),
            )
        };
        let path =
            |record: &LocalRecord| format!("/view/{knowledge}/{}/{}", genesis.id(), record.id());
        let (_, html) = get(&mut writer, &path(&plain_revision));
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains(
            "<pre><code>日本語 &lt;script&gt;alert(1)&lt;/script&gt; &amp;</code></pre>"
        ));
        assert!(!html.contains("<script>"));
        for (record, data, media) in [
            (&plain_revision, plain, "text/plain"),
            (&invalid_revision, invalid, "text/plain"),
            (&svg, executable, "image/svg+xml"),
            (&oversized, &large, "text/plain"),
        ] {
            let (_, html) = get(&mut writer, &path(record));
            let html = String::from_utf8(html).unwrap();
            assert!(html.contains(&format!("宣言媒体型 <code>{media}</code>")));
            assert!(html.contains("本文をダウンロード"));
            assert_eq!(html.contains("<pre>"), record.id() == plain_revision.id());
            assert!(!html.contains("valid prefix"));
            assert!(!html.contains("<svg"));
            let (headers, body) = get(&mut writer, &format!("{}?download=1", path(record)));
            assert!(headers.starts_with("HTTP/1.1 200 "));
            assert!(headers.contains("Content-Type: application/octet-stream"));
            assert!(headers.contains("X-Content-Type-Options: nosniff"));
            assert!(headers.contains(&format!(
                "Content-Disposition: attachment; filename=\"{}\"",
                crate::id::blob_id(data)
            )));
            assert_eq!(body, data);
        }
        let plain_download = format!("{}?download=1", path(&plain_revision));
        writer
            .save_manual_publication_change(
                plain_revision.id(),
                ManualPublicationChange::Revoke,
                "hide",
            )
            .unwrap();
        let revoked = get(&mut writer, &plain_download);
        assert!(revoked.0.starts_with("HTTP/1.1 404 "));
        let wrong = Id {
            kind: Kind::Knowledge,
            bytes: [0; 32],
        };
        assert_eq!(
            revoked,
            get(
                &mut writer,
                &format!("/view/{wrong}/{}/{}?download=1", genesis.id(), shared.id())
            )
        );
        assert_eq!(
            revoked,
            get(&mut writer, &format!("{}?download=1", path(&missing)))
        );
        assert_eq!(
            get(&mut writer, &format!("{}?download=1", path(&shared))).1,
            plain
        );
    }
}
