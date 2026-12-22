//! 明示許可した同期範囲の完全性と鮮度を、対応する開示用世代で案内する。

use super::*;

mod large_payload;
mod large_record;

#[cfg(test)]
pub(super) use large_payload::LARGE_PUBLIC_PAYLOAD_SCHEMA;
pub use large_record::PublicRecordProgress;

pub(super) const MAX_DISCLOSED_PER_SCOPE: usize = 32;
const MAX_COVERAGE_RECORDS: usize = listing::MAX_IDS;
const COVERAGE_BATCH_SIZE: usize = 128;
pub(in crate::storage) const PUBLIC_OBSERVATION_SCHEMA: &str = "
CREATE TABLE replication_public_sources (
 source_generation INTEGER PRIMARY KEY REFERENCES replication_sources(generation),
 source_ref BLOB NOT NULL UNIQUE CHECK(length(source_ref)=32)
) STRICT;
CREATE TABLE replication_public_scopes (
 source_generation INTEGER NOT NULL REFERENCES replication_public_sources(source_generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
 mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
 PRIMARY KEY(knowledge,genesis,scope,profile,source_generation,mode)
) STRICT;";

pub(super) fn history_reason(key: &ScopeKey, source_ref: &[u8; 32], allowed: bool) -> String {
    let action = if allowed { "disclosed" } else { "withdrawn" };
    format!(
        "source_freshness_{action}:v1:{}:{PROFILE}:{}:{}:{}:{}",
        key.source_generation,
        key.selection.genesis,
        key.scope,
        key.mode,
        data_encoding::BASE32_NOPAD.encode(source_ref)
    )
}

impl ScopeKey {
    fn disclosure_scope(&self) -> &[u8] {
        match self.selection.scope {
            listing::Scope::Public => &[],
            listing::Scope::Untrusted => &self.selection.genesis.bytes,
        }
    }

    fn visibly_published(&self, conn: &Connection) -> Result<bool> {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM disclosure_records
             WHERE knowledge_id=?1 AND visible_scope=?2 AND genesis=?3)",
            params![
                self.selection.knowledge.bytes,
                self.disclosure_scope(),
                self.selection.genesis.bytes
            ],
            |row| row.get(0),
        )?)
    }
}

/// 時刻によって変化する鮮度評価と、公開しない失敗理由を世代の比較から外す。
#[derive(PartialEq, Eq)]
pub(super) struct Facts {
    last_success: Option<String>,
    last_attempt: Option<String>,
    result: Option<String>,
    coverage: Coverage,
}

#[derive(Default, PartialEq, Eq)]
struct Coverage {
    records_complete: Option<bool>,
    payloads_complete: Option<bool>,
    missing_payloads: Option<usize>,
}

fn coverage_query(conn: &Connection) -> Result<rusqlite::CachedStatement<'_>> {
    // 同一の開示区分で確定したRecordだけを使い、その親だけを探索する。
    conn.prepare_cached(
        "WITH RECURSIVE offsets(i) AS (
             SELECT 1 WHERE length(?1)>=32
             UNION ALL SELECT i+32 FROM offsets WHERE i+32<=length(?1)
         ), requested(id) AS (SELECT substr(?1,i,32) FROM offsets)
         SELECT e.record_id,d.visible_payload,e.payload_blob,p.parent
         FROM requested r
         LEFT JOIN disclosure_records d ON d.record_id=r.id
             AND d.knowledge_id=?2 AND d.genesis=?3 AND d.visible_scope=?4
         LEFT JOIN evaluations e ON e.record_id=d.record_id AND e.validation='valid'
         LEFT JOIN parent_edges p ON ?5 AND p.child=e.record_id",
    )
    .map_err(StorageError::from)
}

fn payload_batch(
    query: &mut rusqlite::CachedStatement<'_>,
    key: &ScopeKey,
    batch: &[[u8; 32]],
    mut missing: impl FnMut([u8; 32]) -> Result<()>,
) -> Result<bool> {
    let genesis = key.selection.genesis.bytes;
    let mut rows = query.query(params![
        batch.as_flattened(),
        key.selection.knowledge.bytes,
        genesis,
        key.disclosure_scope(),
        false
    ])?;
    let mut checked = usize::from(batch.binary_search(&genesis).is_ok());
    while let Some(row) = rows.next()? {
        let Some(record) = row.get::<_, Option<[u8; 32]>>(0)? else {
            continue;
        };
        if record == genesis {
            continue;
        }
        match (
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<[u8; 32]>>(2)?,
        ) {
            (None, None) => (),
            (Some(state), Some(_)) if state == "verified" => (),
            (Some(state), Some(blob)) if state == "missing" => {
                missing(blob)?;
            }
            _ => continue,
        }
        checked += 1;
    }
    Ok(checked == batch.len())
}

fn disclosed_coverage(
    conn: &Connection,
    key: &ScopeKey,
    listed_count: Option<usize>,
) -> Result<Coverage> {
    let Some(count) = listed_count else {
        return Ok(Coverage::default());
    };
    let saved_complete = large_record::is_complete(conn, key, count)?;
    if count > MAX_COVERAGE_RECORDS {
        let mut coverage = large_payload::read(conn, key, count)?;
        coverage.records_complete = saved_complete.then_some(true);
        return Ok(coverage);
    }
    let listed = complete_listing_ids(conn, key)?.ok_or(StorageError::Corrupt)?;
    if listed.len() != count {
        return Err(StorageError::Corrupt);
    }
    let mut pending = listed.clone();
    let mut seen: HashSet<_> = listed.iter().copied().collect();
    // 空一覧には依存がない。Revisionの起点は一覧に載らない場合も照合する。
    if !listed.is_empty() && seen.insert(key.selection.genesis.bytes) {
        pending.push(key.selection.genesis.bytes);
    }
    let mut public_records = coverage_query(conn)?;
    let knowledge = key.selection.knowledge.bytes;
    let genesis = key.selection.genesis.bytes;
    let scope = key.disclosure_scope();

    // 本文は掲載Revisionだけを対象とし、必要親の本文は対象を広げない。
    let mut coverage = Coverage::default();
    if key.selection.mode == listing::Mode::WithPayloads {
        let mut missing = HashSet::new();
        let mut unknown = false;
        for batch in listed.chunks(COVERAGE_BATCH_SIZE) {
            unknown |= !payload_batch(&mut public_records, key, batch, |blob| {
                missing.insert(blob);
                Ok(())
            })?;
        }
        coverage.payloads_complete = match (missing.is_empty(), unknown) {
            (false, _) => Some(false),
            (true, false) => Some(true),
            (true, true) => None,
        };
        coverage.missing_payloads = (!unknown).then_some(missing.len());
    }

    if saved_complete {
        coverage.records_complete = Some(true);
        return Ok(coverage);
    }
    while !pending.is_empty() {
        if seen.len() > MAX_COVERAGE_RECORDS {
            return Ok(coverage);
        }
        let batch = pending.split_off(pending.len().saturating_sub(COVERAGE_BATCH_SIZE));
        let mut rows = public_records.query(params![
            batch.as_flattened(),
            knowledge,
            genesis,
            scope,
            true
        ])?;
        while let Some(row) = rows.next()? {
            if row.get::<_, Option<[u8; 32]>>(0)?.is_none() {
                // 不在と非開示を区別せず、どちらの親も調べない。
                return Ok(coverage);
            }
            let Some(parent) = row.get::<_, Option<[u8; 32]>>(3)? else {
                continue;
            };
            if seen.insert(parent) {
                if seen.len() > MAX_COVERAGE_RECORDS {
                    return Ok(coverage);
                }
                pending.push(parent);
            }
        }
    }
    coverage.records_complete = Some(true);
    Ok(coverage)
}

pub(super) fn facts(conn: &Connection, key: &ScopeKey) -> Result<Option<Facts>> {
    if source_registry::schema_version(conn)? < SCHEMA_VERSION {
        return Ok(None);
    }
    let Some((last_success, last_attempt, result, listed_count)) = conn.query_row(
        "SELECT l.observed_at,o.last_attempt_at,o.result,length(l.record_ids)/32
         FROM replication_public_scopes a
         LEFT JOIN replication_listings l USING(source_generation,profile,knowledge,genesis,scope,mode)
         LEFT JOIN replication_listing_observations o USING(source_generation,profile,knowledge,genesis,scope,mode)
         WHERE a.source_generation=?1 AND a.profile=?2 AND a.knowledge=?3
           AND a.genesis=?4 AND a.scope=?5 AND a.mode=?6",
        key.params(),
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get::<_, Option<usize>>(3)?)),
    ).optional()? else {
        return Ok(None);
    };
    // 許可行の存在は維持し、候補の観測・件数・派生集計を公開の根拠にしない。
    if relist_pending(conn, key)? {
        return Ok(Some(Facts {
            last_success: None,
            last_attempt: None,
            result: None,
            coverage: Coverage::default(),
        }));
    }
    Ok(Some(Facts {
        last_success,
        last_attempt,
        result,
        coverage: disclosed_coverage(conn, key, listed_count)?,
    }))
}

pub(super) fn refresh_generation(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    before: Option<Facts>,
) -> Result<()> {
    if before.is_some() && before != facts(tx, key)? && key.visibly_published(tx)? {
        publication::advance_disclosure(
            tx,
            &key.selection.knowledge.bytes,
            key.disclosure_scope(),
        )?;
    }
    Ok(())
}

pub(super) fn prepare_record_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < SCHEMA_VERSION {
        validation_coverage::prepare_schema(tx, version)?;
        tx.execute_batch(PUBLIC_OBSERVATION_SCHEMA)?;
    }
    if version < PUBLIC_PAYLOAD_SCHEMA_VERSION {
        tx.execute_batch(large_payload::LARGE_PUBLIC_PAYLOAD_SCHEMA)?;
    }
    if version < PUBLIC_RECORD_SCHEMA_VERSION {
        tx.execute_batch(large_record::LARGE_PUBLIC_RECORD_SCHEMA)?;
        tx.pragma_update(None, "user_version", PUBLIC_RECORD_SCHEMA_VERSION)?;
    }
    Ok(())
}

impl RecordStore {
    /// 運用停止中の管理操作。登録単体では開示許可を作らない。
    pub fn set_source_freshness_disclosure(
        path: &Path,
        name: &SourceName,
        selection: Selection,
        allowed: bool,
    ) -> Result<Option<bool>> {
        let limits = Limits::default();
        let mut store = Self::open_locked(path, limits)?;
        if state(&store.conn)? != StartupState::Clean {
            return Err(StorageError::NeedsReview);
        }
        if inspection::checkpoint(&store.conn, limits.sql_inspection)?.pending() {
            return Err(StorageError::InspectionPending);
        }
        if cleanup::pending(&store.conn, limits.sql_inspection)? {
            return Err(StorageError::CleanupPending);
        }
        let version = source_registry::schema_version(&store.conn)?;
        if version < REGISTRY_SCHEMA_VERSION || source_registry::load(&store.conn, name)?.is_none()
        {
            return Ok(None);
        }
        let key = ScopeKey::load(&store.conn, name, selection)?;
        let existing = facts(&store.conn, &key)?.is_some();
        if existing == allowed {
            return Ok(Some(false));
        }
        let capacity = store.capacity()?;
        if capacity.available <= capacity.reserved_floor.saturating_add(65_536) {
            return Err(StorageError::Capacity);
        }
        let tx = store.conn.transaction()?;
        if version < SCHEMA_VERSION {
            validation_coverage::prepare_schema(&tx, version)?;
            tx.execute_batch(PUBLIC_OBSERVATION_SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        let changed = if allowed {
            let total: usize = tx.query_row(
                "SELECT count(*) FROM replication_public_scopes",
                [],
                |row| row.get(0),
            )?;
            let scoped: usize = tx.query_row(
                "SELECT count(*) FROM replication_public_scopes
                 WHERE knowledge=?1 AND genesis=?2 AND scope=?3 AND profile=?4",
                params![
                    selection.knowledge.bytes,
                    selection.genesis.bytes,
                    key.scope,
                    PROFILE
                ],
                |row| row.get(0),
            )?;
            if total >= MAX_LISTINGS as usize || scoped >= MAX_DISCLOSED_PER_SCOPE {
                return Err(StorageError::BudgetExceeded);
            }
            let assigned: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM replication_public_sources WHERE source_generation=?1)",
                [key.source_generation],
                |row| row.get(0),
            )?;
            if !assigned {
                let mut source_ref = [0u8; 32];
                getrandom::getrandom(&mut source_ref)
                    .map_err(|_| StorageError::RandomUnavailable)?;
                tx.execute(
                    "INSERT INTO replication_public_sources VALUES(?1,?2)",
                    params![key.source_generation, source_ref],
                )?;
            }
            tx.execute(
                "INSERT INTO replication_public_scopes
                     (source_generation,profile,knowledge,genesis,scope,mode) VALUES(?1,?2,?3,?4,?5,?6)",
                key.params(),
            )?
        } else {
            tx.execute(
                "DELETE FROM replication_public_scopes WHERE source_generation=?1 AND profile=?2
                 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
            )?
        };
        if changed != 1 {
            return Err(StorageError::Corrupt);
        }
        if key.visibly_published(&tx)? {
            publication::advance_disclosure(
                &tx,
                &selection.knowledge.bytes,
                key.disclosure_scope(),
            )?;
        }
        advance(&tx)?;
        let source_ref: [u8; 32] = tx.query_row(
            "SELECT source_ref FROM replication_public_sources WHERE source_generation=?1",
            [key.source_generation],
            |row| row.get(0),
        )?;
        let reason = history_reason(&key, &source_ref, allowed);
        audit(
            &tx,
            Some(&selection.knowledge.bytes),
            "clean",
            "clean",
            &reason,
        )?;
        tx.commit()?;
        Ok(Some(true))
    }
}

#[derive(Default)]
pub(in crate::storage) struct DisclosedObservations {
    pub scopes: Vec<serde_json::Value>,
    pub sources: Vec<serde_json::Value>,
}

impl RecordWriter {
    /// 呼出し側が確定した同じKnowledge・Genesis・公開区分のsnapshotから読み取る。
    pub(in crate::storage) fn disclosed_source_observations(
        &self,
        tx: &Transaction<'_>,
        knowledge: Id,
        genesis: Id,
        scope: &str,
    ) -> Result<DisclosedObservations> {
        let version = source_registry::schema_version(tx)?;
        if version < SCHEMA_VERSION {
            return Ok(DisclosedObservations::default());
        }
        let scope = listing::Scope::parse(scope).ok_or(StorageError::Corrupt)?;
        let mut statement = tx.prepare_cached(
            "SELECT a.source_generation,a.mode,s.source_ref FROM replication_public_scopes a
             JOIN replication_public_sources s USING(source_generation)
             WHERE a.knowledge=?1 AND a.genesis=?2 AND a.scope=?3 AND a.profile=?4
             ORDER BY s.source_ref,a.mode LIMIT ?5",
        )?;
        let mut rows = statement.query(params![
            knowledge.bytes,
            genesis.bytes,
            scope.as_str(),
            PROFILE,
            MAX_DISCLOSED_PER_SCOPE + 1,
        ])?;
        let mut results = DisclosedObservations::default();
        let mut seen = 0;
        while let Some(row) = rows.next()? {
            if seen >= MAX_DISCLOSED_PER_SCOPE {
                return Err(StorageError::Corrupt);
            }
            seen += 1;
            let mode =
                listing::Mode::parse(&row.get::<_, String>(1)?).ok_or(StorageError::Corrupt)?;
            let source_ref: [u8; 32] = row.get(2)?;
            let key = ScopeKey {
                source_generation: row.get(0)?,
                selection: Selection {
                    knowledge,
                    genesis,
                    scope,
                    mode,
                },
                scope: scope.as_str(),
                mode: mode.as_str(),
            };
            if relist_pending(tx, &key)? {
                continue;
            }
            let observed = observation::read_listing(
                tx,
                &key,
                version,
                DEFAULT_FRESHNESS_SECONDS,
                Some(&self.freshness_clock),
            )?;
            let encoded = data_encoding::BASE32_NOPAD
                .encode(&source_ref)
                .to_ascii_lowercase();
            let mut freshness = serde_json::json!({
                "source_ref":format!("sr1_{encoded}"),
                "record_profile":PROFILE,
                "knowledge_id":knowledge.to_string(),
                "genesis_record_id":genesis.to_string(),
                "scope":scope.as_str(),
                "mode":mode.as_str(),
            });
            let mut completeness = freshness.clone();
            freshness["last_success_at"] = observed.last_success_at.into();
            freshness["last_attempt_at"] = observed.last_attempt_at.into();
            freshness["last_attempt_result"] = observed.last_attempt_result.into();
            freshness["assessment"] = observed.assessment.into();
            completeness["listing_complete"] = observed.listed_count.is_some().into();
            let coverage = disclosed_coverage(tx, &key, observed.listed_count)?;
            completeness["records_complete"] = coverage.records_complete.into();
            // 開示済みで評価validのRecordと必要親だけを完了の根拠にする。
            completeness["validation_complete"] = coverage.records_complete.into();
            completeness["missing_records"] = coverage.records_complete.map(|_| "0").into();
            if mode == listing::Mode::Metadata {
                completeness["payloads_complete"] = "not_requested".into();
                completeness["missing_payloads"] = serde_json::Value::Null;
            } else {
                completeness["payloads_complete"] = coverage.payloads_complete.into();
                completeness["missing_payloads"] = coverage
                    .missing_payloads
                    .map(|count| count.to_string())
                    .into();
            }
            results.sources.push(freshness);
            results.scopes.push(completeness);
        }
        Ok(results)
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
    fn relist_pending_suppresses_only_affected_public_observation() {
        let temp = Temp::new();
        drop(temp.store());
        let path = temp.data();
        let name = SourceName::parse("pending-source").unwrap();
        SourceRegistration::check(name.clone(), "https://example.org", &[], &[])
            .unwrap()
            .register_stopped(&path)
            .unwrap();
        let genesis = fixture();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: genesis.identity().knowledge,
            },
            genesis: genesis.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        let other = Selection {
            mode: listing::Mode::WithPayloads,
            ..selection
        };
        for item in [selection, other] {
            assert!(
                RecordStore::set_source_freshness_disclosure(&path, &name, item, true)
                    .unwrap()
                    .unwrap()
            );
        }
        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let key = ScopeKey::load(&writer.store.conn, &name, selection).unwrap();
        let tx = writer.store.conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,mode,
                    ?1,'2000-01-01T00:10:00.000Z','2000-01-01T00:01:00.000Z',zeroblob(0)
             FROM replication_public_scopes",
            [format!("st1_{}", "a".repeat(52))],
        )
        .unwrap();
        stage_restore_relist_candidates(
            &tx,
            &restore::CheckedRestoreListings {
                unconfirmed: vec![restore::UnconfirmedListing {
                    source_generation: key.source_generation,
                    selection,
                }],
                discard_progress: Vec::new(),
                progress_checked_at: None,
            },
            std::time::Instant::now() + std::time::Duration::from_secs(10),
            |_| Ok(()),
        )
        .unwrap();
        tx.commit().unwrap();
        let tx = writer.store.conn.unchecked_transaction().unwrap();
        let saved = facts(&tx, &key).unwrap().unwrap();
        assert!(saved.last_success.is_none());
        assert!(saved.coverage.records_complete.is_none());
        let public = writer
            .disclosed_source_observations(&tx, selection.knowledge, selection.genesis, "public")
            .unwrap();
        assert_eq!(public.sources.len(), 1);
        assert_eq!(public.sources[0]["mode"], "with_payloads");
        assert_eq!(public.scopes.len(), 1);
        assert_eq!(public.scopes[0]["listing_complete"], true);
        let count: u32 = tx
            .query_row(
                "SELECT count(*) FROM replication_public_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);
        tx.rollback().unwrap();
        // 起動禁止のmarkerを持つテスト領域は正常終了・再開せず破棄する。
    }

    #[test]
    fn only_authorized_source_scopes_change_public_freshness_and_generation() {
        let temp = Temp::new();
        let path = temp.data();
        let store = temp.store();
        // 形式48の領域は明示許可を保存するまで移行しない。
        store
            .conn
            .execute_batch(
                "DROP TABLE replication_public_scopes; DROP TABLE replication_public_sources;
                 PRAGMA user_version=48;",
            )
            .unwrap();
        let genesis = fixture();
        let body = bytes();
        let parent = rev(&[], body.len() as u64, "necessary parent");
        let revision = rev(&[parent.id()], body.len() as u64, "public source freshness");
        let selection = Selection {
            knowledge: revision.revision_references().unwrap().knowledge_id,
            genesis: genesis.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        let payloads = Selection {
            mode: listing::Mode::WithPayloads,
            ..selection
        };
        let mut writer = store.begin().unwrap();
        for record in [&genesis, &parent, &revision] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(Default::default()).unwrap();
        writer
            .save_pin(selection.knowledge, Some(genesis.id()), "pin")
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApprovePublic,
                "allow",
            )
            .unwrap();
        writer.finish().unwrap();

        let name = SourceName::parse("private-name").unwrap();
        let url = "https://example.org";
        SourceRegistration::check(name.clone(), url, &[], &[])
            .unwrap()
            .register_stopped(&path)
            .unwrap();

        let read = || {
            let store = RecordStore::open(&path, Limits::default()).unwrap();
            let mut writer = store.begin().unwrap();
            let body = writer
                .knowledge_response(
                    selection.knowledge,
                    FixedRecordScope::Public { genesis_id: None },
                    DistributionGate::Open,
                    true,
                )
                .unwrap()
                .unwrap();
            writer.finish().unwrap();
            assert!(!body.contains(name.as_str()) && !body.contains(url));
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        };
        let grant = |scope, allow| {
            RecordStore::set_source_freshness_disclosure(&path, &name, scope, allow)
                .unwrap()
                .unwrap()
        };
        let attempt = |scope, status, reason, new| {
            let mut store = RecordStore::open_locked(&path, Limits::default()).unwrap();
            let key = ScopeKey::load(&store.conn, &name, scope).unwrap();
            if new {
                let version = source_registry::schema_version(&store.conn).unwrap();
                observation::start(&mut store.conn, &key, version).unwrap();
            }
            let tx = store.conn.transaction().unwrap();
            let previous = facts(&tx, &key).unwrap();
            observation::finish(&tx, &key, status, Some(reason), previous).unwrap();
            tx.commit().unwrap();
        };

        let baseline = read();
        assert_eq!(baseline["freshness"]["sources"], serde_json::json!([]));
        assert!(grant(selection, true));
        let approved = read();
        assert_ne!(approved["local_state"], baseline["local_state"]);
        assert_eq!(approved["freshness"]["sources"][0]["mode"], "metadata");
        assert_eq!(
            approved["completeness"]["scopes"][0]["listing_complete"],
            false
        );
        assert_eq!(
            approved["completeness"]["scopes"][0]["payloads_complete"],
            "not_requested"
        );
        assert!(approved["completeness"]["scopes"][0]["records_complete"].is_null());
        assert_eq!(
            approved["freshness"]["sources"][0]["assessment"],
            "unobserved"
        );
        let source_ref = approved["freshness"]["sources"][0]["source_ref"]
            .as_str()
            .unwrap();
        assert!(source_ref.starts_with("sr1_"));
        assert_eq!(source_ref.len(), 56);

        assert!(!grant(selection, true));
        let wrong_genesis = Selection {
            genesis: Id {
                kind: Kind::Record,
                bytes: [0; 32],
            },
            ..selection
        };
        assert!(grant(wrong_genesis, true));
        let isolated = read();
        assert_eq!(isolated["local_state"], approved["local_state"]);
        assert_eq!(isolated["freshness"], approved["freshness"]);
        assert_eq!(isolated["completeness"], approved["completeness"]);
        attempt(payloads, "failure", "transport", true);
        assert_eq!(read()["local_state"], approved["local_state"]);
        attempt(selection, "failure", "transport", true);
        let observed = read();
        assert_ne!(observed["local_state"], approved["local_state"]);
        let source = &observed["freshness"]["sources"][0];
        assert_eq!(source["last_attempt_result"], "failure");
        assert!(source["last_attempt_at"].is_string());
        assert!(source.get("reason").is_none());
        attempt(selection, "failure", "incompatible", false);
        assert_eq!(read()["local_state"], observed["local_state"]);

        assert!(grant(payloads, true));
        let both = read();
        assert_eq!(both["freshness"]["sources"].as_array().unwrap().len(), 2);
        assert_eq!(both["freshness"]["sources"][1]["source_ref"], source_ref);
        assert_eq!(both["freshness"]["sources"][1]["mode"], "with_payloads");
        assert!(grant(selection, false));
        let revoked = read();
        assert_ne!(revoked["local_state"], both["local_state"]);
        let sources = revoked["freshness"]["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0]["mode"], "with_payloads");

        let save_listing = |ids: &[Id]| {
            let mut ids: Vec<_> = ids.iter().map(|id| id.bytes).collect();
            ids.sort_unstable();
            let mut store = RecordStore::open_locked(&path, Limits::default()).unwrap();
            let key = ScopeKey::load(&store.conn, &name, payloads).unwrap();
            let tx = store.conn.transaction().unwrap();
            let before = facts(&tx, &key).unwrap();
            let [source, profile, knowledge, genesis, scope, mode] = key.params();
            tx.execute(
                "INSERT INTO replication_listings
                 VALUES(?1,?2,?3,?4,?5,?6,?7,'2099-12-11T00:00:00.000Z',
                    '2026-12-11T00:00:00.000Z',?8)
                 ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode)
                 DO UPDATE SET record_ids=excluded.record_ids",
                params![
                    source,
                    profile,
                    knowledge,
                    genesis,
                    scope,
                    mode,
                    format!("st1_{}", "a".repeat(52)),
                    ids.as_flattened(),
                ],
            )
            .unwrap();
            observation::finish(&tx, &key, "success", None, before).unwrap();
            tx.commit().unwrap();
        };
        save_listing(&[revision.id()]);
        let private_genesis = read();
        let scope = &private_genesis["completeness"]["scopes"][0];
        assert_eq!(scope["listing_complete"], true);
        assert!(scope["records_complete"].is_null());
        assert!(scope["validation_complete"].is_null());
        assert_eq!(scope["payloads_complete"], false);
        assert_eq!(scope["missing_payloads"], "1");

        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer
            .save_manual_publication_change(
                genesis.id(),
                ManualPublicationChange::ApprovePublic,
                "allow genesis",
            )
            .unwrap();
        writer.finish().unwrap();
        let private_parent = read();
        let scope = &private_parent["completeness"]["scopes"][0];
        assert!(scope["records_complete"].is_null());
        assert!(scope["validation_complete"].is_null());
        assert_eq!(scope["missing_payloads"], "1");

        let mut large_ids: Vec<_> = (0..MAX_COVERAGE_RECORDS)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Id {
                    kind: Kind::Record,
                    bytes,
                }
            })
            .collect();
        large_ids.push(revision.id());
        let advance_public = |limit| {
            RecordStore::run_source_public_payload_step(&path, &name, payloads, limit)
                .unwrap_or_else(|_| panic!("public payload step failed"))
                .unwrap()
        };
        save_listing(&large_ids);
        let large_count = large_ids.len();
        assert_eq!(advance_public(1), (Some(1), large_count));
        assert!(read()["completeness"]["scopes"][0]["payloads_complete"].is_null());
        assert_eq!(
            advance_public(MAX_COVERAGE_RECORDS),
            (Some(large_count), large_count)
        );
        let large = read();
        assert_eq!(
            large["completeness"]["scopes"][0]["payloads_complete"],
            false
        );
        assert!(large["completeness"]["scopes"][0]["missing_payloads"].is_null());
        assert_ne!(large["local_state"], private_parent["local_state"]);

        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer
            .save_manual_publication_change(
                parent.id(),
                ManualPublicationChange::ApprovePublic,
                "allow parent",
            )
            .unwrap();
        writer
            .put_blob(crate::id::blob_id(&body), &body[..])
            .unwrap();
        writer.revalidate(Default::default()).unwrap();
        writer.finish().unwrap();
        assert!(read()["completeness"]["scopes"][0]["payloads_complete"].is_null());
        assert_eq!(advance_public(1), (Some(1), large_count));
        large_ids[0].bytes[31] = 1;
        save_listing(&large_ids);
        assert_eq!(advance_public(1), (Some(1), large_count));
        save_listing(&[revision.id()]);

        let record_step = |limit| {
            RecordStore::run_source_public_record_step(&path, &name, payloads, limit)
                .unwrap_or_else(|_| panic!("public record step failed"))
                .unwrap()
        };
        let partial_record = record_step(1);
        assert_eq!(partial_record.listed_processed, 1);
        assert_eq!(partial_record.outcome, "pending");
        assert_eq!(record_step(10).outcome, "complete");

        let complete = read();
        let scope = &complete["completeness"]["scopes"][0];
        assert_eq!(scope["records_complete"], true);
        assert_eq!(scope["validation_complete"], true);
        assert_eq!(scope["payloads_complete"], true);
        assert_eq!(scope["missing_records"], "0");
        assert_eq!(scope["missing_payloads"], "0");

        // 同じ観測時刻でも公開結果が変わる一覧差替えは開示用世代を進める。
        let private = rev(&[], body.len() as u64, "undisclosed entry");
        save_listing(&[private.id()]);
        let absent = read();
        assert_ne!(absent["local_state"], complete["local_state"]);
        assert_eq!(absent["freshness"], complete["freshness"]);
        let scope = &absent["completeness"]["scopes"][0];
        assert!(scope["records_complete"].is_null());
        assert!(scope["missing_records"].is_null());
        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer.insert(&private).unwrap();
        writer.revalidate(Default::default()).unwrap();
        writer.finish().unwrap();
        let undisclosed = read();
        assert_eq!(undisclosed["completeness"], absent["completeness"]);
        assert_eq!(undisclosed["local_state"], absent["local_state"]);

        let over_limit: Vec<_> = (0..=MAX_COVERAGE_RECORDS)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Id {
                    kind: Kind::Record,
                    bytes,
                }
            })
            .collect();
        save_listing(&over_limit);
        let limited = read();
        assert_eq!(limited["completeness"], absent["completeness"]);
        assert_eq!(limited["local_state"], absent["local_state"]);

        // 掲載数が旧上限を超え、掲載外の親とGenesisを共有する公開範囲。
        let many: Vec<_> = (0..=COVERAGE_BATCH_SIZE)
            .map(|i| rev(&[parent.id()], body.len() as u64, &format!("public {i}")))
            .collect();
        let mut writer = RecordStore::open(&path, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        for record in &many {
            writer.insert(record).unwrap();
        }
        writer.revalidate(Default::default()).unwrap();
        for record in &many {
            writer
                .save_manual_publication_change(
                    record.id(),
                    ManualPublicationChange::ApprovePublic,
                    "allow batched records",
                )
                .unwrap();
        }
        writer.finish().unwrap();

        let mut ids: Vec<_> = many.iter().map(|record| record.id()).collect();
        save_listing(&ids);
        let large = read();
        let scope = &large["completeness"]["scopes"][0];
        assert_eq!(scope["listing_complete"], true);
        assert_eq!(scope["records_complete"], true);
        assert_eq!(scope["validation_complete"], true);
        assert_eq!(scope["payloads_complete"], true);
        assert_eq!(scope["missing_payloads"], "0");

        ids.push(private.id());
        save_listing(&ids);
        assert_eq!(record_step(200).outcome, "unknown");
        let hidden_in_large = read();
        let scope = &hidden_in_large["completeness"]["scopes"][0];
        assert!(scope["records_complete"].is_null());
        assert!(scope["validation_complete"].is_null());
        assert!(scope["payloads_complete"].is_null());
        assert!(scope["missing_payloads"].is_null());
        let absent_id = rev(&[], body.len() as u64, "absent from downstream").id();
        *ids.last_mut().unwrap() = absent_id;
        save_listing(&ids);
        assert_eq!(record_step(200).outcome, "unknown");
        let absent_in_large = read();
        assert_eq!(
            hidden_in_large["completeness"],
            absent_in_large["completeness"]
        );
        assert_eq!(
            hidden_in_large["local_state"],
            absent_in_large["local_state"]
        );

        // 照合位置と必要親のキューを、1万件超の公開判定を直接固定して試験する。
        large_ids.sort_unstable_by_key(|id| id.bytes);
        save_listing(&large_ids);
        let mut store = RecordStore::open_locked(&path, Limits::default()).unwrap();
        let key = ScopeKey::load(&store.conn, &name, payloads).unwrap();
        let tx = store.conn.transaction().unwrap();
        for id in &large_ids {
            if id == &revision.id() {
                continue;
            }
            tx.execute(
                "INSERT INTO records(id,bytes) VALUES(?1,x'01')",
                [&id.bytes],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO evaluations(record_id,validation) VALUES(?1,'valid')",
                [&id.bytes],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO disclosure_records(record_id,knowledge_id,genesis,visible_scope)
                 VALUES(?1,?2,?3,x'')",
                params![id.bytes, payloads.knowledge.bytes, payloads.genesis.bytes],
            )
            .unwrap();
        }
        let ids = complete_listing_ids(&tx, &key).unwrap().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let partial =
            large_record::step(&tx, &key, &ids, MAX_COVERAGE_RECORDS, 1_024, deadline).unwrap();
        assert_eq!(partial.listed_processed, MAX_COVERAGE_RECORDS);
        assert_eq!(partial.outcome, "pending");
        assert!(!large_record::is_complete(&tx, &key, ids.len()).unwrap());
        let finished = large_record::step(&tx, &key, &ids, 10, 1_024, deadline).unwrap();
        assert_eq!(finished.listed_processed, large_count);
        assert_eq!(finished.outcome, "complete");
        assert_eq!(
            disclosed_coverage(&tx, &key, Some(ids.len()))
                .unwrap()
                .records_complete,
            Some(true)
        );
        let enough = [revision.id().bytes];
        let check_parent = |parent_id: Id| {
            tx.execute("DELETE FROM replication_public_record_steps", [])
                .unwrap();
            tx.execute(
                "INSERT INTO parent_edges(child,parent) VALUES(?1,?2)",
                params![revision.id().bytes, parent_id.bytes],
            )
            .unwrap();
            let result = large_record::step(&tx, &key, &enough, 10, 1_024, deadline).unwrap();
            tx.execute(
                "DELETE FROM parent_edges WHERE child=?1 AND parent=?2",
                params![revision.id().bytes, parent_id.bytes],
            )
            .unwrap();
            result.outcome
        };
        assert_eq!(check_parent(private.id()), "unknown");
        assert_eq!(check_parent(absent_id), "unknown");
        tx.rollback().unwrap();
    }
}
