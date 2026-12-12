//! 明示許可した同期範囲の完全性と鮮度を、対応する開示用世代で案内する。

use super::*;

const MAX_DISCLOSED_PER_SCOPE: usize = 32;
const LEGACY_COVERAGE_RECORDS: usize = 128;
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

pub(in crate::storage) const BATCHED_COVERAGE_SCHEMA: &str = "
CREATE TABLE replication_batched_coverage_listings (
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL,
 genesis BLOB NOT NULL,
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
   REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
   ON DELETE CASCADE
) STRICT;";

pub(super) fn mark_batched_listing(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    version: i64,
) -> Result<()> {
    if version < PUBLIC_OBSERVATION_SCHEMA_VERSION {
        return Ok(());
    }
    if version < SCHEMA_VERSION {
        tx.execute_batch(BATCHED_COVERAGE_SCHEMA)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    tx.execute(
        "INSERT INTO replication_batched_coverage_listings VALUES(?1,?2,?3,?4,?5,?6)
         ON CONFLICT DO NOTHING",
        key.params(),
    )?;
    Ok(())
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

fn disclosed_coverage(
    conn: &Connection,
    key: &ScopeKey,
    listed_count: Option<usize>,
    version: i64,
) -> Result<Coverage> {
    let Some(count) = listed_count.filter(|&count| count <= listing::MAX_IDS) else {
        return Ok(Coverage::default());
    };
    let batched = version >= SCHEMA_VERSION
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM replication_batched_coverage_listings
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
               AND genesis=?4 AND scope=?5 AND mode=?6)",
            key.params(),
            |row| row.get::<_, bool>(0),
        )?;
    // 既存観測は再照合を確定するまで同じ開示結果・世代を保つ。
    let limit = if batched {
        listing::MAX_IDS
    } else {
        LEGACY_COVERAGE_RECORDS
    };
    if count > limit {
        return Ok(Coverage::default());
    }
    let listed = complete_listing_ids(conn, key)?.ok_or(StorageError::Corrupt)?;
    if listed.len() != count {
        return Err(StorageError::Corrupt);
    }
    let payload_mode = key.selection.mode == listing::Mode::WithPayloads;
    // 見えるRecordの親だけをたどる。上限+1を確保し、打切りを完了にしない。
    let (complete, missing, unknown): (bool, usize, bool) = conn
        .prepare_cached(
            "WITH RECURSIVE
         slots(offset) AS (
           SELECT 1 WHERE length(?1)>0
           UNION ALL SELECT offset+32 FROM slots WHERE offset+32<=length(?1)
         ),
         listed(id) AS MATERIALIZED (SELECT substr(?1,offset,32) FROM slots),
         visible(id) AS NOT MATERIALIZED (
           SELECT d.record_id
           FROM disclosure_records d JOIN evaluations e ON e.record_id=d.record_id
           WHERE d.knowledge_id=?2 AND d.genesis=?3 AND d.visible_scope=?4
             AND e.validation='valid'
         ),
         reached(id) AS (
           SELECT id FROM listed
           UNION SELECT ?3 WHERE EXISTS(SELECT 1 FROM listed)
           UNION
           SELECT p.parent FROM reached r
             CROSS JOIN visible v ON v.id=r.id
             CROSS JOIN parent_edges p ON p.child=v.id
           LIMIT ?6+1
         ),
         payloads(known,missing_blob) AS (
           SELECT CASE WHEN e.record_id IS NULL THEN 0
                       WHEN d.visible_payload IS NULL AND e.payload_blob IS NULL THEN 1
                       WHEN d.visible_payload IN ('verified','missing') AND e.payload_blob IS NOT NULL THEN 1
                       ELSE 0 END,
                  CASE WHEN d.visible_payload='missing' THEN e.payload_blob END
           FROM listed l
             LEFT JOIN disclosure_records d ON d.record_id=l.id
               AND d.knowledge_id=?2 AND d.genesis=?3 AND d.visible_scope=?4
             LEFT JOIN evaluations e ON e.record_id=d.record_id AND e.validation='valid'
           WHERE ?5 AND l.id<>?3
         )
         SELECT (SELECT count(*) FROM reached)<=?6 AND NOT EXISTS(
                  SELECT 1 FROM reached r WHERE NOT EXISTS(SELECT 1 FROM visible v WHERE v.id=r.id)
                ),
                count(DISTINCT missing_blob),
                coalesce(min(known),1)=0
         FROM payloads",
        )?
        .query_row(
            params![
                listed.as_flattened(),
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.disclosure_scope(),
                payload_mode,
                limit,
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let payloads_complete = match (missing == 0, unknown) {
        (false, _) => Some(false),
        (true, false) => Some(true),
        (true, true) => None,
    };
    Ok(Coverage {
        records_complete: complete.then_some(true),
        payloads_complete: payload_mode.then_some(payloads_complete).flatten(),
        missing_payloads: (payload_mode && !unknown).then_some(missing),
    })
}

pub(super) fn facts(conn: &Connection, key: &ScopeKey) -> Result<Option<Facts>> {
    let version = source_registry::schema_version(conn)?;
    if version < PUBLIC_OBSERVATION_SCHEMA_VERSION {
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
    Ok(Some(Facts {
        last_success,
        last_attempt,
        result,
        coverage: disclosed_coverage(conn, key, listed_count, version)?,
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
        if version < PUBLIC_OBSERVATION_SCHEMA_VERSION {
            validation_coverage::prepare_schema(&tx, version)?;
            tx.execute_batch(PUBLIC_OBSERVATION_SCHEMA)?;
            tx.pragma_update(None, "user_version", PUBLIC_OBSERVATION_SCHEMA_VERSION)?;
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
        let reason = if allowed {
            "source_freshness_disclosed"
        } else {
            "source_freshness_withdrawn"
        };
        audit(
            &tx,
            Some(&selection.knowledge.bytes),
            "clean",
            "clean",
            reason,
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
        if version < PUBLIC_OBSERVATION_SCHEMA_VERSION {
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
        while let Some(row) = rows.next()? {
            if results.sources.len() >= MAX_DISCLOSED_PER_SCOPE {
                return Err(StorageError::Corrupt);
            }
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
            let coverage = disclosed_coverage(tx, &key, observed.listed_count, version)?;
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
    fn refreshed_listing_uses_one_job_budget_and_rejects_unproved_closure() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE replication_sources(generation INTEGER PRIMARY KEY);
             INSERT INTO replication_sources VALUES(1);
             CREATE TABLE disclosure_records (
                record_id BLOB PRIMARY KEY, knowledge_id BLOB, genesis BLOB,
                visible_scope BLOB, visible_payload TEXT
             );
             CREATE TABLE evaluations (
                record_id BLOB PRIMARY KEY, validation TEXT, payload_blob BLOB
             );
             CREATE TABLE parent_edges (
                child BLOB, parent BLOB, PRIMARY KEY(child,parent)
             );
             PRAGMA user_version=49;",
        )
        .unwrap();
        conn.execute_batch(super::super::SCHEMA).unwrap();
        let make_id = |index: usize| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            id
        };
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: [b'k'; 32],
        };
        let genesis = Id {
            kind: Kind::Record,
            bytes: make_id(0),
        };
        let key = ScopeKey {
            source_generation: 1,
            selection: Selection {
                knowledge,
                genesis,
                scope: listing::Scope::Public,
                mode: listing::Mode::WithPayloads,
            },
            scope: "public",
            mode: "with_payloads",
        };
        let ids: Vec<_> = (0..listing::MAX_IDS).map(make_id).collect();
        {
            let tx = conn.transaction().unwrap();
            let mut row = tx
                .prepare("INSERT INTO disclosure_records VALUES(?1,?2,?3,x'',?4)")
                .unwrap();
            let mut valid = tx
                .prepare("INSERT INTO evaluations VALUES(?1,'valid',?2)")
                .unwrap();
            for (index, id) in ids.iter().enumerate() {
                let missing = (index == 1 || index == ids.len() - 1).then_some("missing");
                row.execute(params![id, knowledge.bytes, genesis.bytes, missing])
                    .unwrap();
                valid
                    .execute(params![id, missing.map(|_| [b'b'; 32])])
                    .unwrap();
            }
            drop((row, valid));
            let [source, profile, knowledge, genesis, scope, mode] = key.params();
            tx.execute(
                "INSERT INTO replication_listings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    source,
                    profile,
                    knowledge,
                    genesis,
                    scope,
                    mode,
                    format!("st1_{}", "a".repeat(52)),
                    "2099-12-11T00:00:00.000Z",
                    "2026-12-11T00:00:00.000Z",
                    ids.as_flattened()
                ],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let read = |conn: &Connection| {
            let version = source_registry::schema_version(conn).unwrap();
            sql_inspection::run(conn, SqlInspectionBudget::default(), || {
                disclosed_coverage(conn, &key, Some(ids.len()), version)
            })
            .unwrap()
        };
        assert!(read(&conn).records_complete.is_none());
        let tx = conn.transaction().unwrap();
        mark_batched_listing(&tx, &key, PUBLIC_OBSERVATION_SCHEMA_VERSION).unwrap();
        tx.commit().unwrap();
        let complete = read(&conn);
        assert_eq!(complete.records_complete, Some(true));
        assert_eq!(complete.payloads_complete, Some(false));
        assert_eq!(complete.missing_payloads, Some(1));

        conn.execute(
            "INSERT INTO parent_edges VALUES(?1,?2)",
            params![ids[1], make_id(listing::MAX_IDS)],
        )
        .unwrap();
        let bounded = read(&conn);
        assert!(bounded.records_complete.is_none());
        assert_eq!(bounded.missing_payloads, Some(1));
        conn.execute(
            "UPDATE disclosure_records SET visible_scope=NULL WHERE record_id=?1",
            [ids[1]],
        )
        .unwrap();
        let hidden = read(&conn);
        assert!(hidden.records_complete.is_none());
        assert_eq!(hidden.payloads_complete, Some(false));
        assert!(hidden.missing_payloads.is_none());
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
                "DROP TABLE replication_batched_coverage_listings;
                 DROP TABLE replication_public_scopes; DROP TABLE replication_public_sources;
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

        let over_limit: Vec<_> = (0..=LEGACY_COVERAGE_RECORDS)
            .map(|i| Id {
                kind: Kind::Record,
                bytes: [i as u8; 32],
            })
            .collect();
        save_listing(&over_limit);
        let limited = read();
        assert_eq!(limited["completeness"], absent["completeness"]);
        assert_eq!(limited["local_state"], absent["local_state"]);
    }
}
