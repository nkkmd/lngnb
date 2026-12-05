//! A4.2: Catalogの固定行IDと、配信範囲の縮小で失効するページ。
use super::*;
use std::mem::size_of;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogRowId {
    pub knowledge_id: Id,
    pub genesis_record_id: Id,
    pub revision_id: Id,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CatalogIdPage {
    pub items: Vec<CatalogRowId>,
    pub snapshot_id: String,
    pub next_cursor: Option<String>,
}

#[derive(PartialEq, Eq)]
struct CatalogScope {
    knowledge: Id,
    genesis: Id,
    namespace: Token,
    epoch: i64,
}

pub(in crate::storage) struct CatalogSnapshot {
    scope: FixedRecordScope,
    page_size: usize,
    token: Token,
    deadline: Instant,
    scopes: Vec<CatalogScope>,
    items: Vec<CatalogRowId>,
    cursors: Vec<Token>,
}

impl CatalogSnapshot {
    pub(super) fn is_live(&self, now: Instant) -> bool {
        now < self.deadline
    }

    pub(super) fn bytes(&self) -> usize {
        SNAPSHOT_OVERHEAD
            + self.scopes.capacity() * size_of::<CatalogScope>()
            + self.items.capacity() * size_of::<CatalogRowId>()
            + self.cursors.capacity() * size_of::<Token>()
    }

    fn page(&self, cursor: Option<Token>) -> Option<CatalogIdPage> {
        let page = match cursor {
            Some(cursor) => self.cursors.iter().position(|id| *id == cursor)? + 1,
            None => 0,
        };
        let start = page * self.page_size;
        let end = (start + self.page_size).min(self.items.len());
        Some(CatalogIdPage {
            items: self.items[start..end].to_vec(),
            snapshot_id: encode("st1_", &self.token),
            next_cursor: self.cursors.get(page).map(|cursor| encode("cu1_", cursor)),
        })
    }
}

impl RecordWriter {
    /// 版を固定した内部ページ。Noneは無効なカーソルまたは開示不能。
    /// HTTP応答に使うメタデータと本文状態の照合は、このIDの取得とは別に必要。
    pub fn catalog_id_page(
        &mut self,
        scope: FixedRecordScope,
        page_size: usize,
        snapshot_id: Option<&str>,
        cursor: Option<&str>,
        gate: DistributionGate,
    ) -> Result<Option<CatalogIdPage>> {
        let snapshot = snapshot_id.and_then(|value| parse_token(value, "st1_"));
        let position = cursor.and_then(|value| parse_token(value, "cu1_"));
        if snapshot_id.is_some() != snapshot.is_some() || cursor.is_some() != position.is_some() {
            return Ok(None);
        }
        self.with_catalog_page(
            scope,
            page_size,
            snapshot,
            position,
            gate,
            |_, _, _, page| Ok(page),
        )
    }

    pub(crate) fn catalog_page(
        &mut self,
        scope: FixedRecordScope,
        page_size: usize,
        snapshot_id: Option<Token>,
        cursor: Option<Token>,
        gate: DistributionGate,
    ) -> Result<Option<String>> {
        let globally_blocked = self.catalog_blocked(gate);
        let result = self.with_catalog_page(scope, page_size, snapshot_id, cursor, gate, |store, tx, key, page| {
            let items = store.catalog_page_rows(tx, key, &page.items)?;
            Ok(format!(
                r#"{{"api_version":"lngnb-http-1","snapshot_id":{},"next_cursor":{},"items":[{}]}}"#,
                serde_json::json!(page.snapshot_id),
                serde_json::json!(page.next_cursor),
                items,
            ))
        })?;
        if globally_blocked && snapshot_id.is_none() {
            return Err(StorageError::UnresolvedFailure);
        }
        Ok(result)
    }

    fn catalog_blocked(&self, gate: DistributionGate) -> bool {
        gate == DistributionGate::Closed
            || self.failed
            || !self.began_clean
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
    }

    fn with_catalog_page<T>(
        &mut self,
        scope: FixedRecordScope,
        page_size: usize,
        snapshot_id: Option<Token>,
        cursor: Option<Token>,
        gate: DistributionGate,
        render: impl FnOnce(&RecordStore, &Transaction<'_>, &[u8], CatalogIdPage) -> Result<T>,
    ) -> Result<Option<T>> {
        if self.catalog_blocked(gate) {
            self.catalog_listings.clear();
            return Ok(None);
        }
        let (key, genesis): (&[u8], Option<Id>) = match scope {
            FixedRecordScope::Public { genesis_id } => (&[], genesis_id),
            FixedRecordScope::Untrusted { ref genesis_id } => {
                (&genesis_id.bytes, Some(*genesis_id))
            }
        };
        if !(1..=MAX_PAGE_SIZE).contains(&page_size)
            || genesis.is_some_and(|id| id.kind != Kind::Record)
            || (cursor.is_some() && snapshot_id.is_none())
        {
            return Ok(None);
        }
        self.expire_listings();
        let existing = if let Some(token) = snapshot_id {
            let Some(index) = self.catalog_listings.iter().position(|saved| {
                saved.token == token && saved.scope == scope && saved.page_size == page_size
            }) else {
                return Ok(None);
            };
            if cursor.is_some_and(|id| !self.catalog_listings[index].cursors.contains(&id)) {
                return Ok(None);
            }
            Some(index)
        } else {
            None
        };
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let (page, new) = sql_inspection::run(&tx, self.store.limits.sql_inspection, || {
                if let Some(index) = existing {
                    let saved = &self.catalog_listings[index];
                    for expected in &saved.scopes {
                        let current =
                            self.store
                                .catalog_scope(&tx, expected.knowledge, scope, key)?;
                        if current.is_none() {
                            let unchanged: bool = tx.query_row(
                                "SELECT EXISTS(SELECT 1 FROM record_listing_members
                                 WHERE knowledge_id=?1 AND genesis=?2 AND visible_scope=?3
                                   AND namespace=?4 AND disclosure_epoch=?5)",
                                params![
                                    expected.knowledge.bytes,
                                    expected.genesis.bytes,
                                    key,
                                    expected.namespace,
                                    expected.epoch
                                ],
                                |row| row.get(0),
                            )?;
                            if unchanged {
                                return Err(StorageError::EvaluationInputPending);
                            }
                        }
                        if current.as_ref() != Some(expected) {
                            return Ok((None, None));
                        }
                    }
                    let page = saved.page(cursor).ok_or(StorageError::Corrupt)?;
                    return Ok((Some(render(&self.store, &tx, key, page)?), None));
                }
                let Some(new) = self.store.collect_catalog_ids(
                    &tx,
                    scope,
                    page_size,
                    key,
                    genesis,
                    self.remaining_listing_budget()?,
                )?
                else {
                    return Ok((None, None));
                };
                let page = new.page(None).ok_or(StorageError::Corrupt)?;
                Ok((Some(render(&self.store, &tx, key, page)?), Some(new)))
            })?;
            tx.commit()?;
            Ok((page, new))
        })();
        if result.is_err()
            && !matches!(
                result,
                Err(StorageError::BudgetExceeded
                    | StorageError::RandomUnavailable
                    | StorageError::EvaluationInputPending)
            )
        {
            self.failed = true;
        }
        let (page, new) = result?;
        if let Some(index) = existing {
            if page.is_none() || !self.catalog_listings[index].is_live(Instant::now()) {
                self.catalog_listings.swap_remove(index);
                return Ok(None);
            }
        }
        if let Some(new) = new {
            self.catalog_listings.push(new);
        }
        Ok(page)
    }
}

impl RecordStore {
    fn catalog_scope(
        &self,
        tx: &Transaction<'_>,
        knowledge: Id,
        scope: FixedRecordScope,
        key: &[u8],
    ) -> Result<Option<CatalogScope>> {
        let Some((genesis, namespace, _)) = self.current_disclosure(tx, knowledge, scope, key)?
        else {
            return Ok(None);
        };
        let epoch = tx.query_row(
            "SELECT COALESCE(max(generation), 0) FROM disclosure_history
             WHERE namespace=?1 AND genesis=?2 AND visible=0",
            params![namespace, genesis.bytes],
            |row| row.get(0),
        )?;
        Ok(Some(CatalogScope {
            knowledge,
            genesis,
            namespace,
            epoch,
        }))
    }

    fn collect_catalog_ids(
        &self,
        tx: &Transaction<'_>,
        scope: FixedRecordScope,
        page_size: usize,
        key: &[u8],
        requested_genesis: Option<Id>,
        available: usize,
    ) -> Result<Option<CatalogSnapshot>> {
        let mut snapshot = CatalogSnapshot {
            scope,
            page_size,
            token: [0; 32],
            deadline: Instant::now(),
            scopes: Vec::new(),
            items: Vec::new(),
            cursors: Vec::new(),
        };
        if snapshot.bytes() > available {
            return Err(StorageError::BudgetExceeded);
        }
        let max_ids = self.limits.listing_ids as usize;
        let mut visible = tx.prepare(
            "SELECT DISTINCT knowledge_id, genesis
             FROM disclosure_records INDEXED BY disclosure_catalog_scopes
             WHERE visible_scope=?1 AND (?2 IS NULL OR genesis=?2)
             ORDER BY knowledge_id, genesis",
        )?;
        let mut scopes = visible.query(params![key, requested_genesis.map(|id| id.bytes)])?;
        let mut heads = tx.prepare(
            "SELECT h.record_id, r.record_id IS NOT NULL FROM disclosure_heads h
             LEFT JOIN disclosure_records r ON r.record_id=h.record_id AND r.knowledge_id=h.knowledge_id
                AND r.visible_scope=h.scope_genesis AND r.genesis=?3
             WHERE h.knowledge_id=?1 AND h.scope_genesis=?2 ORDER BY h.record_id",
        )?;
        while let Some(row) = scopes.next()? {
            if snapshot.scopes.len() >= max_ids {
                return Err(StorageError::BudgetExceeded);
            }
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: row.get(0)?,
            };
            let Some(current) = self.catalog_scope(tx, knowledge, scope, key)? else {
                return Err(StorageError::EvaluationInputPending);
            };
            if current.genesis.bytes != row.get::<_, Token>(1)? {
                return Err(StorageError::EvaluationInputPending);
            }
            let mut candidates =
                heads.query(params![knowledge.bytes, key, current.genesis.bytes])?;
            while let Some(candidate) = candidates.next()? {
                if snapshot.items.len() >= max_ids {
                    return Err(StorageError::BudgetExceeded);
                }
                if !candidate.get::<_, bool>(1)? {
                    return Err(StorageError::EvaluationInputPending);
                }
                snapshot.items.push(CatalogRowId {
                    knowledge_id: knowledge,
                    genesis_record_id: current.genesis,
                    revision_id: Id {
                        kind: Kind::Record,
                        bytes: candidate.get(0)?,
                    },
                });
                if snapshot.bytes() > available {
                    return Err(StorageError::BudgetExceeded);
                }
            }
            snapshot.scopes.push(current);
            if snapshot.bytes() > available {
                return Err(StorageError::BudgetExceeded);
            }
        }
        if snapshot.scopes.is_empty() && requested_genesis.is_some() {
            return Ok(None);
        }
        let cursor_count = snapshot.items.len().saturating_sub(1) / page_size;
        if snapshot.bytes() + cursor_count * size_of::<Token>() > available {
            return Err(StorageError::BudgetExceeded);
        }
        snapshot.cursors = vec![[0; 32]; cursor_count];
        getrandom::getrandom(snapshot.cursors.as_flattened_mut())
            .map_err(|_| StorageError::RandomUnavailable)?;
        snapshot.token = random()?;
        snapshot.deadline = Instant::now() + TTL;
        Ok(Some(snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::Value;
    use crate::storage::evaluation::tests::{key, rev, set};
    use crate::storage::tests::{Temp, fixture};

    fn other_knowledge(genesis: &LocalRecord, bytes: Token) -> LocalRecord {
        let mut body = genesis.body().clone();
        set(&mut body, "knowledge_id", Value::Bytes(bytes.to_vec()));
        LocalRecord::sign(body, &key()).unwrap()
    }

    fn revision_of(genesis: &LocalRecord, title: &str) -> LocalRecord {
        let mut body = rev(&[], 14, title).body().clone();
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
        LocalRecord::sign(body, &key()).unwrap()
    }

    fn allow(writer: &mut RecordWriter, genesis: &LocalRecord, revision: &LocalRecord) {
        writer
            .save_pin(
                Id {
                    kind: Kind::Knowledge,
                    bytes: genesis.identity().knowledge,
                },
                Some(genesis.id()),
                "pin",
            )
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
    }

    #[test]
    fn catalog_pages_are_ordered_and_fixed_until_any_saved_scope_shrinks() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let other = other_knowledge(&genesis, [0; 32]);
        let first = revision_of(&other, "first");
        let second = revision_of(&genesis, "second");
        for record in [&second, &genesis, &first, &other] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        allow(&mut writer, &genesis, &second);
        allow(&mut writer, &other, &first);
        let scope = FixedRecordScope::Public { genesis_id: None };
        let gate = DistributionGate::Open;
        let page = writer
            .catalog_id_page(scope, 1, None, None, gate)
            .unwrap()
            .unwrap();
        assert_eq!(page.items[0].revision_id, first.id());
        let token = Some(page.snapshot_id.as_str());
        let next = page.next_cursor.as_deref();

        let wrong_scope = FixedRecordScope::Public {
            genesis_id: Some(genesis.id()),
        };
        assert!(
            writer
                .catalog_id_page(wrong_scope, 1, token, next, gate)
                .unwrap()
                .is_none()
        );
        assert!(
            writer
                .catalog_id_page(scope, 2, token, next, gate)
                .unwrap()
                .is_none()
        );
        let unrelated_cursor = encode("cu1_", &[0; 32]);
        assert!(
            writer
                .catalog_id_page(scope, 1, token, Some(&unrelated_cursor), gate)
                .unwrap()
                .is_none()
        );

        let child = rev(&[second.id()], 14, "new head");
        writer.insert(&child).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_manual_publication_change(
                child.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        let continuation = writer
            .catalog_id_page(scope, 1, token, next, gate)
            .unwrap()
            .unwrap();
        assert_eq!(continuation.items[0].revision_id, second.id());
        assert!(continuation.next_cursor.is_none());
        assert_eq!(
            writer
                .catalog_id_page(scope, 1, token, None, gate)
                .unwrap()
                .as_ref(),
            Some(&page)
        );

        writer
            .save_manual_publication_change(
                first.id(),
                ManualPublicationChange::Revoke,
                "hide previous page",
            )
            .unwrap();
        assert!(
            writer
                .catalog_id_page(scope, 1, token, next, gate)
                .unwrap()
                .is_none()
        );
        writer
            .save_manual_publication_change(
                first.id(),
                ManualPublicationChange::ApprovePublic,
                "allow again",
            )
            .unwrap();
        assert!(
            writer
                .catalog_id_page(scope, 1, token, next, gate)
                .unwrap()
                .is_none()
        );
        let fresh = writer
            .catalog_id_page(scope, 10, None, None, gate)
            .unwrap()
            .unwrap();
        assert_eq!(
            fresh
                .items
                .iter()
                .map(|item| item.revision_id)
                .collect::<Vec<_>>(),
            [first.id(), child.id()]
        );
    }

    #[test]
    fn catalog_snapshot_respects_scope_gate_and_shared_limits() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let revision = revision_of(&genesis, "untrusted");
        for record in [&genesis, &revision] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApproveUntrusted,
                "allow",
            )
            .unwrap();
        let public = FixedRecordScope::Public { genesis_id: None };
        let untrusted = FixedRecordScope::Untrusted {
            genesis_id: genesis.id(),
        };
        let gate = DistributionGate::Open;
        assert!(
            writer
                .catalog_id_page(public, 1, None, None, gate)
                .unwrap()
                .unwrap()
                .items
                .is_empty()
        );
        writer.catalog_listings.clear();
        writer.store.limits.listing_snapshots = 1;
        let page = writer
            .catalog_id_page(untrusted, 1, None, None, gate)
            .unwrap()
            .unwrap();
        assert_eq!(page.items[0].revision_id, revision.id());
        let existing = Listing {
            knowledge: page.items[0].knowledge_id,
            genesis: genesis.id(),
            untrusted: true,
            with_payloads: false,
            page_size: 1,
        };
        assert!(matches!(
            writer.record_page(existing, None, None, gate),
            Err(StorageError::BudgetExceeded)
        ));
        writer.catalog_listings[0].deadline = Instant::now();
        assert!(
            writer
                .catalog_id_page(untrusted, 1, Some(&page.snapshot_id), None, gate)
                .unwrap()
                .is_none()
        );
        let page = writer
            .catalog_id_page(untrusted, 1, None, None, gate)
            .unwrap()
            .unwrap();
        assert!(
            writer
                .catalog_id_page(
                    untrusted,
                    1,
                    Some(&page.snapshot_id),
                    None,
                    DistributionGate::Closed
                )
                .unwrap()
                .is_none()
        );
        assert!(
            writer
                .catalog_id_page(untrusted, 1, Some(&page.snapshot_id), None, gate)
                .unwrap()
                .is_none()
        );
    }

    fn get_catalog(
        writer: &mut RecordWriter,
        gate: DistributionGate,
        method: &str,
        target: &str,
    ) -> (u16, serde_json::Value) {
        let mut response = None;
        let handled = crate::fixed_record_http::route_fixed_record_request(
            writer,
            gate,
            method,
            target,
            |status, mime, body| {
                assert_eq!(mime, "application/json");
                response = Some((status, serde_json::from_slice(body).unwrap()));
                Ok(())
            },
        )
        .unwrap();
        assert!(handled);
        response.unwrap()
    }

    #[test]
    fn catalog_http_rechecks_rows_and_returns_no_partial_page() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let payload = crate::storage::evaluation::tests::bytes();
        let first = rev(&[], payload.len() as u64, "日本語 \"quoted\"");
        let second = rev(&[], payload.len() as u64, "second");
        for record in [&genesis, &first, &second] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        allow(&mut writer, &genesis, &first);
        writer
            .save_manual_publication_change(
                second.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        let open = DistributionGate::Open;
        let (status, page) = get_catalog(&mut writer, open, "GET", "/v1/catalog?page_size=1");
        assert_eq!(status, 200);
        let token = page["snapshot_id"].as_str().unwrap();
        let cursor = page["next_cursor"].as_str().unwrap();
        let start = format!("/v1/catalog?page_size=1&snapshot_id={token}");
        let next = format!("{start}&cursor={cursor}");
        let (status, subsequent) = get_catalog(&mut writer, open, "GET", &next);
        assert_eq!(status, 200);
        assert!(subsequent["next_cursor"].is_null());
        let mut expected = [(&first, "日本語 \"quoted\""), (&second, "second")];
        expected.sort_by_key(|(record, _)| record.id().bytes);
        for (response, (record, title)) in [&page, &subsequent].into_iter().zip(expected) {
            let row = &response["items"][0];
            assert_eq!(row["revision_id"], record.id().to_string());
            assert_eq!(row["titles"]["en"], title);
            assert_eq!(row["candidate_count"], "2");
            assert_eq!(row["payload_status"], "missing");
            assert_eq!(row["local_state"]["scope"], "public");
        }
        writer
            .put_blob(crate::id::blob_id(&payload), payload.as_slice())
            .unwrap();
        let (status, pending) = get_catalog(&mut writer, open, "GET", &next);
        assert_eq!(status, 503);
        assert_eq!(pending["error"]["code"], "index_unavailable");
        assert!(pending.get("items").is_none());
        writer.revalidate(EvaluationLimits::default()).unwrap();
        let (status, refreshed) = get_catalog(&mut writer, open, "GET", &next);
        assert_eq!(status, 200);
        assert_eq!(refreshed["items"][0]["payload_status"], "verified");
        assert_ne!(
            refreshed["items"][0]["local_state"],
            subsequent["items"][0]["local_state"]
        );
        writer
            .save_manual_publication_change(
                expected[0].0.id(),
                ManualPublicationChange::Revoke,
                "hide first page",
            )
            .unwrap();
        let (status, invalid) = get_catalog(&mut writer, open, "GET", &next);
        assert_eq!(status, 409);
        assert_eq!(invalid["error"]["code"], "snapshot_invalid");
        assert!(invalid.get("items").is_none());
    }

    #[test]
    fn catalog_http_applies_scope_and_query_rules() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let revision = revision_of(&genesis, "untrusted");
        for record in [&genesis, &revision] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        let target = format!("/v1/catalog?scope=untrusted&genesis_id={}", genesis.id());
        let open = DistributionGate::Open;
        let hidden = get_catalog(&mut writer, open, "GET", &target);
        let absent = Id {
            kind: Kind::Record,
            bytes: [0; 32],
        };
        assert_eq!(hidden.0, 404);
        assert_eq!(
            hidden,
            get_catalog(
                &mut writer,
                open,
                "GET",
                &format!("/v1/catalog?scope=untrusted&genesis_id={absent}")
            )
        );
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApproveUntrusted,
                "allow",
            )
            .unwrap();
        let (_, public) = get_catalog(&mut writer, open, "GET", "/v1/catalog");
        assert_eq!(public["items"], serde_json::json!([]));
        let (status, untrusted) = get_catalog(&mut writer, open, "GET", &target);
        assert_eq!(status, 200);
        assert_eq!(
            untrusted["items"][0]["local_state"]["candidate_genesis_id"],
            genesis.id().to_string()
        );
        for query in [
            "scope=untrusted",
            "page_size=0",
            "page_size=501",
            "page_size=1&page_size=1",
            "history=true",
            "cursor=invalid",
        ] {
            assert_eq!(
                get_catalog(&mut writer, open, "GET", &format!("/v1/catalog?{query}")).0,
                400
            );
        }
        assert_eq!(get_catalog(&mut writer, open, "POST", "/v1/catalog").0, 405);
        assert_eq!(
            get_catalog(&mut writer, DistributionGate::Closed, "GET", "/v1/catalog").0,
            503
        );
    }
}
