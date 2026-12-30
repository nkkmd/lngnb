//! §8・A5: 開示済みRevisionの署名済みメタデータから再構築できる検索索引。
use super::*;
use crate::record::metadata_search::{MetadataQuery, SEARCH_RULES, normalized_revision_values};
use sha2::{Digest, Sha256};
use std::time::Instant;

pub(super) fn digest(id: Id, values: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"lngnb:metadata-search-index:1\0");
    hash.update(id.bytes);
    hash.update(values);
    hash.finalize().into()
}

impl RecordStore {
    /// 公開集合を確定するトランザクションで呼ぶ。非開示化は索引からも削除する。
    pub(super) fn sync_search_index(
        &self,
        tx: &Transaction<'_>,
        id: Id,
        visible: bool,
        remaining: &mut u64,
        started: Instant,
    ) -> Result<()> {
        tx.execute(
            "DELETE FROM metadata_search_index WHERE record_id=?1",
            [id.bytes],
        )?;
        if visible {
            match self.index_search_record(tx, id, remaining, started) {
                // 残り予算がない版は署名済みメタデータから検索できる。
                Ok(()) | Err(StorageError::BudgetExceeded | StorageError::Capacity) => (),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn index_search_record(
        &self,
        tx: &Transaction<'_>,
        id: Id,
        remaining: &mut u64,
        started: Instant,
    ) -> Result<()> {
        if started.elapsed() >= self.limits.sql_inspection.elapsed {
            return Err(StorageError::BudgetExceeded);
        }
        let record = self
            .record_with_byte_budget(id, *remaining)?
            .ok_or(StorageError::Corrupt)?;
        *remaining -= record.bytes().len() as u64;
        let values = normalized_revision_values(&record).map_err(|_| StorageError::Corrupt)?;
        let values = serde_json::to_string(&values).map_err(|_| StorageError::Corrupt)?;
        *remaining = remaining
            .checked_sub(values.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        if started.elapsed() >= self.limits.sql_inspection.elapsed {
            return Err(StorageError::BudgetExceeded);
        }
        let capacity = self.capacity()?;
        let reserve = (values.len() as u64)
            .saturating_mul(4)
            .saturating_add(65_536);
        if capacity.available <= capacity.reserved_floor.saturating_add(reserve) {
            return Err(StorageError::Capacity);
        }
        let digest = digest(id, &values);
        if tx.execute(
            "INSERT INTO metadata_search_index(record_id,visible_scope,namespace,generation,rules,values_json,digest)
             SELECT r.record_id,r.visible_scope,g.namespace,g.generation,?2,?3,?4
             FROM disclosure_records r JOIN disclosure_generations g
               ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
             WHERE r.record_id=?1 AND r.record_id<>r.genesis",
            params![id.bytes, SEARCH_RULES, values, digest],
        )? != 1 {
            return Err(StorageError::Corrupt);
        }
        Ok(())
    }

    /// 同じ公開範囲・開示用世代の正常な索引行で、検索語の不一致を確定する。
    /// 呼び出し側は先に現在の公開集合を検査し、一致候補を署名済みRecordで再照合する。
    pub(super) fn indexed_search_miss(
        &self,
        tx: &Transaction<'_>,
        id: Id,
        scope_key: &[u8],
        query: &MetadataQuery,
        remaining: &mut u64,
    ) -> Result<bool> {
        if !query.has_indexable_terms() {
            return Ok(false);
        }
        let mut statement = tx.prepare_cached(
            "SELECT i.values_json,i.digest
             FROM metadata_search_index i
             JOIN disclosure_records r ON r.record_id=i.record_id AND r.visible_scope=i.visible_scope
             JOIN disclosure_generations g ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
                  AND g.namespace=i.namespace AND g.generation=i.generation
             WHERE i.record_id=?1 AND i.visible_scope=?2 AND i.rules=?3
               AND length(CAST(i.values_json AS BLOB))<=?4",
        )?;
        let Some((values, stored_digest)): Option<(String, [u8; 32])> = statement
            .query_row(
                params![
                    id.bytes,
                    scope_key,
                    SEARCH_RULES,
                    i64::try_from(*remaining).unwrap_or(i64::MAX)
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        else {
            return Ok(false);
        };
        *remaining -= values.len() as u64;
        if digest(id, &values) != stored_digest {
            return Ok(false);
        }
        let Ok(normalized) = serde_json::from_str::<Vec<String>>(&values) else {
            return Ok(false);
        };
        Ok(!query.indexed_terms_match(&normalized))
    }
}

impl RecordWriter {
    /// 現在の開示台帳を基に派生索引を置き換える。上限超過では元の索引を保持する。
    pub fn rebuild_metadata_search_index(&mut self) -> Result<u64> {
        if self.failed
            || !self.began_clean
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
        {
            return Err(StorageError::UnresolvedFailure);
        }
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let started = Instant::now();
            // SQLの進捗handlerは読取りだけに限定する。書込みとrollbackはhandlerの外。
            let ids = sql_inspection::run(&tx, self.store.limits.sql_inspection, || {
                let mut statement = tx.prepare(
                    "SELECT record_id FROM disclosure_records
                     WHERE visible_scope IS NOT NULL AND record_id<>genesis ORDER BY record_id",
                )?;
                let mut rows = statement.query([])?;
                let mut ids = Vec::new();
                while let Some(row) = rows.next()? {
                    if ids.len() as u64 >= self.store.limits.scan_records {
                        return Err(StorageError::BudgetExceeded);
                    }
                    ids.push(Id {
                        kind: Kind::Record,
                        bytes: row.get(0)?,
                    });
                }
                Ok(ids)
            })?;
            tx.execute("DELETE FROM metadata_search_index", [])?;
            let mut remaining = self.store.limits.scan_bytes;
            for &id in &ids {
                self.store
                    .index_search_record(&tx, id, &mut remaining, started)?;
            }
            tx.commit()?;
            Ok(ids.len() as u64)
        })();
        if result.is_err()
            && !matches!(
                result,
                Err(StorageError::BudgetExceeded | StorageError::Capacity)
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
    use crate::storage::{
        evaluation::tests::rev,
        tests::{Temp, fixture},
    };

    fn index_rows(writer: &RecordWriter) -> Vec<([u8; 32], Vec<u8>, i64, String)> {
        writer
            .store
            .conn
            .prepare(
                "SELECT record_id, visible_scope, generation, values_json
             FROM metadata_search_index ORDER BY record_id",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn search(writer: &mut RecordWriter, target: &str) -> Vec<serde_json::Value> {
        let mut result = Vec::new();
        assert!(
            crate::fixed_record_http::route_fixed_record_request(
                writer,
                DistributionGate::Open,
                "GET",
                target,
                |status, _, bytes| {
                    assert_eq!(status, 200);
                    let body: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                    result = body["items"].as_array().unwrap().clone();
                    Ok(())
                },
            )
            .unwrap()
        );
        result
    }

    #[test]
    fn index_follows_publication_and_falls_back_on_stale_or_damaged_projection() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let revision = rev(&[], 14, "Ｓtraße 資料");
        let sibling = rev(&[], 14, "other");
        let private = rev(&[], 14, "private");
        for record in [&genesis, &revision, &sibling, &private] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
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
        assert_eq!(index_rows(&writer).len(), 1);
        let (_, _, generation, values) = index_rows(&writer).pop().unwrap();
        let values: Vec<String> = serde_json::from_str(&values).unwrap();
        assert!(values.iter().any(|value| value == "strasse 資料"));
        let miss = MetadataQuery::parse(Some("absent"), None, None, None, None).unwrap();
        {
            let tx = writer.store.conn.unchecked_transaction().unwrap();
            assert!(
                writer
                    .store
                    .indexed_search_miss(&tx, revision.id(), &[], &miss, &mut 4096)
                    .unwrap()
            );
        }
        let expected = search(&mut writer, "/v1/search?q=strasse");
        assert_eq!(expected.len(), 1);
        writer
            .save_manual_publication_change(
                sibling.id(),
                ManualPublicationChange::ApprovePublic,
                "allow sibling",
            )
            .unwrap();
        let prior = index_rows(&writer)
            .into_iter()
            .find(|(id, _, _, _)| *id == revision.id().bytes)
            .unwrap();
        assert_eq!(prior.2, generation);
        {
            let tx = writer.store.conn.unchecked_transaction().unwrap();
            assert!(
                !writer
                    .store
                    .indexed_search_miss(&tx, revision.id(), &[], &miss, &mut 4096)
                    .unwrap()
            );
        }
        assert_eq!(
            search(&mut writer, "/v1/search?q=strasse")[0]["revision_id"],
            expected[0]["revision_id"]
        );
        assert_eq!(writer.rebuild_metadata_search_index().unwrap(), 2);
        writer
            .store
            .conn
            .execute(
                "UPDATE metadata_search_index SET values_json='[]' WHERE record_id=?1",
                [revision.id().bytes],
            )
            .unwrap();
        assert_eq!(
            search(&mut writer, "/v1/search?q=strasse")[0]["revision_id"],
            expected[0]["revision_id"]
        );
        writer
            .save_manual_publication_change(revision.id(), ManualPublicationChange::Revoke, "hide")
            .unwrap();
        assert_eq!(index_rows(&writer).len(), 1);
        assert!(search(&mut writer, "/v1/search?q=strasse&history=true").is_empty());
        assert!(search(&mut writer, "/v1/search?q=private").is_empty());
    }

    #[test]
    fn rebuild_is_atomic_and_derived_rows_survive_reopen() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = fixture();
        let revision = rev(&[], 14, "indexed");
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
        let prior = index_rows(&writer);
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0].1, genesis.id().bytes);
        let budget = writer.store.limits.scan_bytes;
        writer.store.limits.scan_bytes = 1;
        assert!(matches!(
            writer.rebuild_metadata_search_index(),
            Err(StorageError::BudgetExceeded)
        ));
        assert_eq!(index_rows(&writer), prior);
        writer.store.limits.scan_bytes = budget;
        writer
            .store
            .conn
            .execute("DELETE FROM metadata_search_index", [])
            .unwrap();
        assert_eq!(writer.rebuild_metadata_search_index().unwrap(), 1);
        assert_eq!(index_rows(&writer), prior);
        writer.finish().unwrap();
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        assert_eq!(index_rows(&writer), prior);
        let query = format!(
            "/v1/search?scope=untrusted&genesis_id={}&q=indexed",
            genesis.id()
        );
        assert_eq!(search(&mut writer, &query).len(), 1);
    }
}
