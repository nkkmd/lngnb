//! 復元元の公開管理履歴を照合し、再構築時に使用する開示namespaceを予約する。
use super::*;
use crate::storage::{pin::load_pin, publication::load_permission};
use crate::{record::RecordKind, replication::info::VALIDATION_RULES};

const TABLE: &str = "
CREATE TABLE restore_disclosure_namespaces (
 knowledge_id BLOB NOT NULL CHECK(length(knowledge_id)=32),
 scope_genesis BLOB NOT NULL CHECK(length(scope_genesis) IN (0,32)),
 source_namespace BLOB NOT NULL UNIQUE CHECK(length(source_namespace)=32),
 namespace BLOB NOT NULL UNIQUE CHECK(length(namespace)=32 AND namespace<>source_namespace),
 PRIMARY KEY(knowledge_id,scope_genesis),
 FOREIGN KEY(knowledge_id,scope_genesis) REFERENCES disclosure_generations(knowledge_id,scope_genesis)
) STRICT;";

pub(super) fn prepare(tx: &Transaction<'_>, deadline: Instant) -> Result<(usize, Vec<i64>)> {
    let limits = Limits::default();
    let now = Instant::now();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let (scopes, policies) = sql_inspection::run(tx, budget, || {
        check_archive_layout(tx, false)?;
        let (mut remaining_bytes, policies) = check_saved_restrictions(tx, limits, deadline)?;
        let mut statement = tx.prepare(
            "SELECT knowledge_id,scope_genesis,namespace FROM disclosure_generations
             ORDER BY knowledge_id,scope_genesis",
        )?;
        let mut rows = statement.query([])?;
        let mut scopes = Vec::new();
        while let Some(row) = rows.next()? {
            check_time(deadline)?;
            if scopes.len() as u64 >= limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
            let knowledge: [u8; 32] = row.get(0)?;
            let scope: Vec<u8> = row.get(1)?;
            let namespace: [u8; 32] = row.get(2)?;
            if !scope.is_empty() {
                let genesis = Id {
                    kind: Kind::Record,
                    bytes: scope
                        .as_slice()
                        .try_into()
                        .map_err(|_| StorageError::Corrupt)?,
                };
                check_genesis(tx, genesis, knowledge, &mut remaining_bytes)?;
            }
            scopes.push((knowledge, scope, namespace));
        }
        Ok((scopes, policies))
    })?;
    tx.execute_batch(TABLE)?;
    tx.execute_batch(ARCHIVE_SCHEMA)?;
    sql_inspection::run(tx, budget, || check_archive_layout(tx, true))?;
    for (knowledge, scope, source_namespace) in &scopes {
        check_time(deadline)?;
        let mut namespace = [0u8; 32];
        getrandom::getrandom(&mut namespace).map_err(|_| StorageError::RandomUnavailable)?;
        if tx.execute(
            "INSERT INTO restore_disclosure_namespaces
             SELECT ?1,?2,?3,?4 WHERE NOT EXISTS
                 (SELECT 1 FROM disclosure_generations WHERE namespace=?4)
             AND NOT EXISTS (SELECT 1 FROM retired_disclosure_generations WHERE namespace=?4)
             ON CONFLICT(namespace) DO NOTHING",
            params![knowledge, scope, source_namespace, namespace],
        )? != 1
        {
            return Err(StorageError::RandomUnavailable);
        }
    }
    Ok((scopes.len(), policies))
}

// 復元時に再作成する既存の保存定義。通常初期化DDLとは空白が異なるため、
// 初回58の比較用DBにもこの定義を適用する。保存済みの旧定義は変更しない。
pub(super) const RESTORED_HISTORY_DELETE_TRIGGER: &str =
    "CREATE TRIGGER disclosure_history_no_delete BEFORE DELETE ON disclosure_history
        BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;";

pub(super) const ARCHIVE_SCHEMA: &str = "
        CREATE TABLE IF NOT EXISTS retired_disclosure_generations (
            namespace BLOB PRIMARY KEY NOT NULL CHECK(length(namespace)=32),
            knowledge_id BLOB NOT NULL CHECK(length(knowledge_id)=32),
            scope_genesis BLOB NOT NULL CHECK(length(scope_genesis) IN (0,32)),
            generation INTEGER NOT NULL CHECK(generation>=1)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS retired_disclosure_history (
            namespace BLOB NOT NULL REFERENCES retired_disclosure_generations(namespace),
            generation INTEGER NOT NULL CHECK(generation>=1),
            record_id BLOB NOT NULL REFERENCES records(id),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            visible INTEGER NOT NULL CHECK(visible IN (0,1)),
            payload TEXT CHECK(payload IS NULL OR (visible=1 AND payload IN ('missing','unavailable','verified'))),
            reason TEXT CHECK(reason IS NULL OR (payload IS 'unavailable' AND
                reason IN ('transfer_hash_mismatch','transfer_failed','storage_corruption'))),
            rules TEXT NOT NULL,
            PRIMARY KEY(namespace, record_id, generation)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS retired_disclosure_history_no_update
        BEFORE UPDATE ON retired_disclosure_history BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
        CREATE TRIGGER IF NOT EXISTS retired_disclosure_history_no_delete
        BEFORE DELETE ON retired_disclosure_history BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
        CREATE TRIGGER IF NOT EXISTS retired_disclosure_generations_no_update
        BEFORE UPDATE ON retired_disclosure_generations BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
        CREATE TRIGGER IF NOT EXISTS retired_disclosure_generations_no_delete
        BEFORE DELETE ON retired_disclosure_generations BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
    ";

// IF NOT EXISTSで旧形式の欠損を暗黙に補修しない。SQLiteが保存する
// DDL（IF NOT EXISTSと文末のセミコロンを除く）を共通の作成DDLから得る。
pub(super) fn check_archive_layout(conn: &Connection, required: bool) -> Result<()> {
    let count: usize = conn.query_row(
        "SELECT count(*) FROM main.sqlite_schema WHERE lower(name) GLOB 'retired_disclosure_*'",
        [],
        |row| row.get(0),
    )?;
    if count != 6 && (required || count != 0) {
        return Err(StorageError::UnsupportedFormat);
    }
    if count != 0 {
        let entries = ARCHIVE_SCHEMA.split("\n        CREATE ").skip(1);
        if entries.clone().count() != count {
            return Err(StorageError::Corrupt);
        }
        for entry in entries {
            let definition = format!(
                "CREATE {}",
                entry
                    .trim()
                    .trim_end_matches(';')
                    .replacen(" IF NOT EXISTS", "", 1)
            );
            let mut words = definition.split_whitespace().skip(1);
            let kind = words
                .next()
                .ok_or(StorageError::Corrupt)?
                .to_ascii_lowercase();
            let name = words.next().ok_or(StorageError::Corrupt)?;
            let saved: Option<String> = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE type=?1 AND name=?2",
                    params![kind, name],
                    |row| row.get(0),
                )
                .optional()?;
            if saved.as_deref() != Some(definition.as_str()) {
                return Err(StorageError::UnsupportedFormat);
            }
        }
    }
    let dependent: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
             WHERE type IN ('index','trigger','view') AND sql IS NOT NULL
               AND (lower(tbl_name) GLOB 'retired_disclosure_*'
                    OR instr(lower(sql),'retired_disclosure_')>0)
               AND name NOT IN ('retired_disclosure_history_no_update',
                                'retired_disclosure_history_no_delete',
                                'retired_disclosure_generations_no_update',
                                'retired_disclosure_generations_no_delete'))
         OR EXISTS(SELECT 1 FROM main.sqlite_schema s
             JOIN pragma_foreign_key_list(s.name, 'main') f
             WHERE s.type='table' AND lower(f.[table]) GLOB 'retired_disclosure_*'
               AND NOT (s.name='retired_disclosure_history'
                        AND lower(f.[table])='retired_disclosure_generations'))",
        [],
        |row| row.get(0),
    )?;
    if dependent {
        return Err(StorageError::UnsupportedFormat);
    }
    Ok(())
}

/// namespace更新前・候補保存時は、旧系列と既退役履歴を別々に保全する。
/// dirtyな旧開示行や未確定の派生索引を新しい評価結果と見なさず、
/// 元DBの全保存行を比較する。元から欠けている検索索引を補完しない。
pub(super) fn check_saved_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let archive = |db: &Connection| -> Result<bool> {
                check_archive_layout(db, false)?;
                if db
                    .prepare(
                        "SELECT 1 FROM main.sqlite_schema
                         WHERE lower(name)='restore_disclosure_namespaces'",
                    )?
                    .exists([])?
                {
                    return Err(StorageError::UnsupportedFormat);
                }
                Ok(db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
                     WHERE type='table' AND name='retired_disclosure_generations')",
                    [],
                    |row| row.get(0),
                )?)
            };
            let retired = archive(original)?;
            if archive(conn)? != retired {
                return Err(StorageError::UnsupportedFormat);
            }
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for (table, order, optional) in [
                ("disclosure_records", "record_id", false),
                (
                    "disclosure_generations",
                    "knowledge_id,scope_genesis",
                    false,
                ),
                (
                    "disclosure_history",
                    "namespace,record_id,generation",
                    false,
                ),
                (
                    "disclosure_heads",
                    "knowledge_id,scope_genesis,record_id",
                    false,
                ),
                ("metadata_search_index", "record_id", false),
                ("retired_disclosure_generations", "namespace", true),
                (
                    "retired_disclosure_history",
                    "namespace,record_id,generation",
                    true,
                ),
            ] {
                if optional && !retired {
                    continue;
                }
                let sql = format!("SELECT * FROM main.{table} ORDER BY {order}");
                compare_relist_rows(
                    &mut original.prepare(&sql)?,
                    &mut conn.prepare(&sql)?,
                    &mut records,
                    &mut bytes,
                    deadline,
                )?;
            }
            check_time(deadline)
        })
    })
}

/// 旧系列の履歴を保存し、新系列を未評価・非開示で開始する。
pub(super) fn apply(tx: &Transaction<'_>, scopes: usize, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let now = Instant::now();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let history_rows = sql_inspection::run(tx, budget, || {
        for table in [
            "disclosure_records",
            "metadata_search_index",
            "disclosure_heads",
        ] {
            let count: u64 = tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })?;
            if count > limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
        }
        let count: usize = tx.query_row("SELECT count(*) FROM disclosure_history", [], |row| {
            row.get(0)
        })?;
        let matched: usize = tx.query_row(
            "SELECT count(*) FROM disclosure_generations g JOIN restore_disclosure_namespaces n
             USING(knowledge_id,scope_genesis) WHERE g.namespace=n.source_namespace",
            [],
            |row| row.get(0),
        )?;
        if matched != scopes {
            return Err(StorageError::Corrupt);
        }
        Ok(count)
    })?;
    check_time(deadline)?;
    if tx.execute(
        "INSERT INTO retired_disclosure_generations(namespace,knowledge_id,scope_genesis,generation)
         SELECT namespace,knowledge_id,scope_genesis,generation FROM disclosure_generations",
        [],
    )? != scopes {
        return Err(StorageError::Corrupt);
    }
    if tx.execute(
        "INSERT INTO retired_disclosure_history(namespace,generation,record_id,genesis,visible,payload,reason,rules)
         SELECT namespace,generation,record_id,genesis,visible,payload,reason,rules FROM disclosure_history",
        [],
    )? != history_rows {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)?;

    // 履歴は同一トランザクション内で保全済み。元の不変制約は再設定する。
    tx.execute_batch("DROP TRIGGER disclosure_history_no_delete;")?;
    if tx.execute("DELETE FROM disclosure_history", [])? != history_rows {
        return Err(StorageError::Corrupt);
    }
    tx.execute_batch(RESTORED_HISTORY_DELETE_TRIGGER)?;
    tx.execute_batch(
        "
        DELETE FROM metadata_search_index;
        DELETE FROM disclosure_heads;
        UPDATE disclosure_records SET visible_scope=NULL,visible_payload=NULL,visible_reason=NULL
          WHERE visible_scope IS NOT NULL;
    ",
    )?;
    check_time(deadline)?;
    if tx.execute(
        "UPDATE disclosure_generations AS g SET generation=1,namespace=(
            SELECT namespace FROM restore_disclosure_namespaces n
            WHERE n.knowledge_id=g.knowledge_id AND n.scope_genesis=g.scope_genesis)",
        [],
    )? != scopes
        || tx.execute("UPDATE evaluation_state SET dirty=1 WHERE singleton=1", [])? != 1
    {
        return Err(StorageError::Corrupt);
    }
    tx.execute_batch("DROP TABLE restore_disclosure_namespaces;")?;
    check_time(deadline)
}

// 初回の開示系列と退役台帳の局所関係。元DBとの全行比較とは区別する。
// 呼出側の読取りtransactionとSQL検査予算内で実行する。
pub(super) fn check_initial_reviewed(conn: &Connection, deadline: Instant) -> Result<()> {
    check_reviewed_local(conn, false, deadline)
}

fn check_reviewed_local(conn: &Connection, rebuilt: bool, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    check_archive_layout(conn, true)?;
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    for table in [
        "disclosure_generations",
        "retired_disclosure_generations",
        "retired_disclosure_history",
        "disclosure_history",
    ] {
        let mut statement = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_time(deadline)?;
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            for index in 0..columns {
                use rusqlite::types::ValueRef;
                let length = match row.get_ref(index)? {
                    ValueRef::Null => 0,
                    ValueRef::Integer(_) | ValueRef::Real(_) => 8,
                    ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
                };
                bytes = bytes
                    .checked_sub(length)
                    .ok_or(StorageError::BudgetExceeded)?;
            }
        }
    }

    // 復元は現系列を範囲ごと保全して同じ範囲の新系列を作る。
    // 通常操作も系列を削除しないため、既退役行を含む範囲集合と一致する。
    // ただし集合の両側の同時欠損や、退役世代の真正性は元DBとの比較が必要。
    let invalid: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM disclosure_generations g
                  WHERE generation<1 OR typeof(namespace)<>'blob' OR length(namespace)<>32
                     OR EXISTS(SELECT 1 FROM retired_disclosure_generations r
                               WHERE r.namespace=g.namespace))
             OR EXISTS(SELECT namespace FROM disclosure_generations
                       GROUP BY namespace HAVING count(*)<>1)
             OR EXISTS(SELECT knowledge_id,scope_genesis FROM disclosure_generations
                       GROUP BY knowledge_id,scope_genesis HAVING count(*)<>1)
             OR EXISTS(SELECT knowledge_id,scope_genesis FROM retired_disclosure_generations
                       EXCEPT SELECT knowledge_id,scope_genesis FROM disclosure_generations)
             OR EXISTS(SELECT 1 FROM retired_disclosure_history h
                       LEFT JOIN retired_disclosure_generations r ON h.namespace=r.namespace
                       WHERE r.namespace IS NULL OR h.generation>r.generation
                          OR (length(r.scope_genesis)=32 AND h.genesis<>r.scope_genesis))
             OR (SELECT count(*) FROM evaluation_state WHERE singleton=1 AND dirty=(NOT ?1))<>1
             OR EXISTS(SELECT 1 FROM main.sqlite_schema
                       WHERE name='restore_disclosure_namespaces')",
        [rebuilt],
        |row| row.get(0),
    )?;
    if invalid {
        return Err(StorageError::Corrupt);
    }
    if rebuilt {
        check_rebuilt_series(conn, deadline)?;
        check_rebuilt_heads(conn, deadline)?;
    } else if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM disclosure_generations WHERE generation<>1)
             OR EXISTS(SELECT knowledge_id,scope_genesis FROM disclosure_generations
                       EXCEPT SELECT knowledge_id,scope_genesis FROM retired_disclosure_generations)
             OR EXISTS(SELECT 1 FROM disclosure_history)
             OR EXISTS(SELECT 1 FROM metadata_search_index)
             OR EXISTS(SELECT 1 FROM disclosure_heads)
             OR EXISTS(SELECT 1 FROM disclosure_records
                       WHERE visible_scope IS NOT NULL OR visible_payload IS NOT NULL
                          OR visible_reason IS NOT NULL)",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 一覧の保存行はない。照合済み開示候補と現系列・現履歴から別の集約で
// 一覧全行を導出する。退役履歴や別Genesisの公開停止はepochに含めない。
pub(super) fn check_listing_members(conn: &Connection, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let now = Instant::now();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        let mut expected = conn.prepare(
            "SELECT r.knowledge_id,r.genesis,r.visible_scope,r.record_id,g.namespace,
                    COALESCE(h.epoch,0)
             FROM main.disclosure_records r
             JOIN main.disclosure_generations g
               ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
             LEFT JOIN (
                 SELECT namespace,genesis,max(generation) AS epoch
                 FROM main.disclosure_history WHERE visible=0 GROUP BY namespace,genesis
             ) h ON h.namespace=g.namespace AND h.genesis=r.genesis
             WHERE r.visible_scope IS NOT NULL ORDER BY 1,2,3,4,5,6",
        )?;
        let mut actual = conn.prepare(
            "SELECT knowledge_id,genesis,visible_scope,record_id,namespace,disclosure_epoch
             FROM main.record_listing_members ORDER BY 1,2,3,4,5,6",
        )?;
        let mut records = limits.scan_records;
        let mut bytes = limits.scan_bytes;
        compare_relist_rows(
            &mut expected,
            &mut actual,
            &mut records,
            &mut bytes,
            deadline,
        )
    })
}

// 旧範囲は世代1で予約し、再評価で開示があれば一度だけ進める。
// 新範囲は開示がある場合だけ世代1で作られる。候補台帳の照合後に呼ぶ。
fn check_rebuilt_series(conn: &Connection, deadline: Instant) -> Result<()> {
    if conn.query_row(
        "WITH scopes AS (
             SELECT DISTINCT knowledge_id,visible_scope AS scope_genesis
             FROM disclosure_records WHERE visible_scope IS NOT NULL
         ), expected AS (
             SELECT knowledge_id,scope_genesis,
                    CASE WHEN EXISTS(SELECT 1 FROM scopes s
                         WHERE s.knowledge_id=r.knowledge_id AND s.scope_genesis=r.scope_genesis)
                         THEN 2 ELSE 1 END AS generation
             FROM retired_disclosure_generations r
             UNION
             SELECT knowledge_id,scope_genesis,1 FROM scopes s
             WHERE NOT EXISTS(SELECT 1 FROM retired_disclosure_generations r
                  WHERE r.knowledge_id=s.knowledge_id AND r.scope_genesis=s.scope_genesis)
         ), actual AS (
             SELECT knowledge_id,scope_genesis,generation FROM disclosure_generations
         )
         SELECT EXISTS(SELECT * FROM expected EXCEPT SELECT * FROM actual)
             OR EXISTS(SELECT * FROM actual EXCEPT SELECT * FROM expected)",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StorageError::Corrupt);
    }
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut expected = conn.prepare(
        "SELECT g.namespace,g.generation,r.record_id,r.genesis,1,r.visible_payload,
                r.visible_reason,'lngnb-validation-1'
         FROM disclosure_records r JOIN disclosure_generations g
           ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
         WHERE r.visible_scope IS NOT NULL ORDER BY 1,2,3",
    )?;
    let mut actual = conn.prepare(
        "SELECT namespace,generation,record_id,genesis,visible,payload,reason,rules
         FROM disclosure_history ORDER BY 1,2,3",
    )?;
    compare_relist_rows(
        &mut expected,
        &mut actual,
        &mut records,
        &mut bytes,
        deadline,
    )
}

// 照合済みの開示候補と署名済み親参照から、範囲ごとの極大Revisionを導出する。
// 非開示の中間版も辿り、Genesis自体はheadsに含めない。
fn check_rebuilt_heads(conn: &Connection, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let limit = limits.scan_records.saturating_add(1);
    let cte = format!(
        "WITH RECURSIVE members(knowledge_id,scope_genesis,id) AS MATERIALIZED (
             SELECT knowledge_id,visible_scope,record_id FROM disclosure_records
             WHERE visible_scope IS NOT NULL AND record_id<>genesis LIMIT {limit}
         ), ancestors(knowledge_id,scope_genesis,id) AS (
             SELECT m.knowledge_id,m.scope_genesis,p.parent
             FROM members m JOIN parent_edges p ON p.child=m.id
             UNION
             SELECT a.knowledge_id,a.scope_genesis,p.parent
             FROM ancestors a JOIN parent_edges p ON p.child=a.id LIMIT {limit}
         )"
    );
    if conn.query_row(
        &format!(
            "{cte} SELECT (SELECT count(*) FROM members)>={limit}
                     OR (SELECT count(*) FROM ancestors)>={limit}"
        ),
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StorageError::BudgetExceeded);
    }
    let mut expected = conn.prepare(&format!(
        "{cte} SELECT knowledge_id,scope_genesis,id FROM members
         EXCEPT SELECT knowledge_id,scope_genesis,id FROM ancestors ORDER BY 1,2,3"
    ))?;
    let mut actual = conn.prepare(
        "SELECT knowledge_id,scope_genesis,record_id FROM disclosure_heads ORDER BY 1,2,3",
    )?;
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    compare_relist_rows(
        &mut expected,
        &mut actual,
        &mut records,
        &mut bytes,
        deadline,
    )
}

// 検索索引は容量・予算により省略可能。欠損は署名済みRecordへの
// fallbackを妨げないが、確定済みの行に誤った不一致判定を許さない。
fn check_rebuilt_search_index(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    use crate::record::metadata_search::{SEARCH_RULES, normalized_revision_values};
    use crate::storage::search_index::digest;
    use rusqlite::types::ValueRef;

    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT i.record_id,i.values_json,i.digest,
                COALESCE(r.record_id<>r.genesis AND i.visible_scope=r.visible_scope
                 AND i.namespace=g.namespace AND i.generation=g.generation AND i.rules=?1,0)
         FROM metadata_search_index i
         LEFT JOIN disclosure_records r ON r.record_id=i.record_id
         LEFT JOIN disclosure_generations g
           ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
         ORDER BY i.record_id",
    )?;
    let mut rows = statement.query([SEARCH_RULES])?;
    let mut previous = None;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        if !row.get::<_, bool>(3)? {
            return Err(StorageError::Corrupt);
        }
        let id = Id {
            kind: Kind::Record,
            bytes: row.get(0)?,
        };
        if previous.is_some_and(|prior| prior >= id.bytes) {
            return Err(StorageError::Corrupt);
        }
        previous = Some(id.bytes);
        let ValueRef::Text(saved) = row.get_ref(1)? else {
            return Err(StorageError::Corrupt);
        };
        bytes = bytes
            .checked_sub(saved.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        let record = checked_record(original, id, &mut bytes)?;
        if record.identity().kind != RecordKind::Revision {
            return Err(StorageError::Corrupt);
        }
        let values = normalized_revision_values(&record).map_err(|_| StorageError::Corrupt)?;
        let values = serde_json::to_string(&values).map_err(|_| StorageError::Corrupt)?;
        if saved != values.as_bytes() || row.get_ref(2)? != ValueRef::Blob(&digest(id, &values)) {
            return Err(StorageError::Corrupt);
        }
    }
    check_time(deadline)
}

// 元バックアップの現系列と退役系列を合算し、更新後の退役台帳と
// 全行・全列で独立に照合する。新系列は元の範囲だけを非開示で開始する。
pub(super) fn check_reviewed(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_ordinary_reviewed(conn, original, false, deadline)
}

// 通常経路も旧退役台帳を照合する。再評価後にだけ新開示系列・履歴を認める。
pub(super) fn check_ordinary_reviewed(
    conn: &Connection,
    original: &Connection,
    rebuilt: bool,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            check_archive_layout(original, false)?;
            check_reviewed_local(conn, rebuilt, deadline)?;
            if rebuilt {
                check_rebuilt_search_index(conn, original, deadline)?;
                crate::storage::publication::check_restored_citation_inputs(
                    conn, original, limits, deadline, false,
                )?;
            }
            let definition = |db: &Connection, table: &str| -> Result<Option<String>> {
                Ok(db
                    .query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                        [table],
                        |row| row.get(0),
                    )
                    .optional()?)
            };
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            let mut compare = |left: &str, right: &str| -> Result<()> {
                compare_relist_rows(
                    &mut original.prepare(left)?,
                    &mut conn.prepare(right)?,
                    &mut records,
                    &mut bytes,
                    deadline,
                )
            };
            let mut old_archive = None;
            for (table, archive, columns, order) in [
                (
                    "disclosure_generations",
                    "retired_disclosure_generations",
                    "namespace,knowledge_id,scope_genesis,generation",
                    "1,2,3,4",
                ),
                (
                    "disclosure_history",
                    "retired_disclosure_history",
                    "namespace,generation,record_id,genesis,visible,payload,reason,rules",
                    "1,2,3,4,5,6,7,8",
                ),
            ] {
                check_time(deadline)?;
                let current = definition(original, table)?;
                let retired = definition(original, archive)?;
                let new_retired = definition(conn, archive)?;
                if current.is_none()
                    || definition(conn, table)? != current
                    || new_retired.is_none()
                    || (retired.is_some() && retired != new_retired)
                    || old_archive.is_some_and(|present| present != retired.is_some())
                {
                    return Err(StorageError::UnsupportedFormat);
                }
                old_archive = Some(retired.is_some());
                let mut expected = format!("SELECT {columns} FROM main.{table}");
                if retired.is_some() {
                    expected.push_str(&format!(" UNION ALL SELECT {columns} FROM main.{archive}"));
                }
                compare(
                    &format!("{expected} ORDER BY {order}"),
                    &format!("SELECT {columns} FROM main.{archive} ORDER BY {order}"),
                )?;
            }
            compare(
                "SELECT knowledge_id,scope_genesis FROM disclosure_generations ORDER BY 1,2",
                if rebuilt {
                    "SELECT g.knowledge_id,g.scope_genesis FROM disclosure_generations g
                     WHERE EXISTS(SELECT 1 FROM retired_disclosure_generations r
                         WHERE r.knowledge_id=g.knowledge_id AND r.scope_genesis=g.scope_genesis)
                     ORDER BY 1,2"
                } else {
                    "SELECT knowledge_id,scope_genesis FROM disclosure_generations ORDER BY 1,2"
                },
            )?;
            check_time(deadline)
        })
    })
}

// 再評価の入力・全判定値を独立照合した後に実行する。
// 元の許可とpinから候補全件を導出し、現在の開示行を期待値に使わない。
pub(super) fn check_rebuilt_projection(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    use rusqlite::types::ValueRef;

    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            let mut source = original.prepare("SELECT id FROM records ORDER BY id")?;
            let mut inputs = source.query([])?;
            let mut projection = conn.prepare(
                "SELECT record_id,knowledge_id,genesis,visible_scope,visible_payload,visible_reason
                 FROM disclosure_records ORDER BY record_id",
            )?;
            let mut actual = projection.query([])?;
            let mut evaluated = conn.prepare(
                "SELECT validation='valid' AND NOT EXISTS(
                     SELECT 1 FROM known_invalid k WHERE k.record_id=e.record_id),
                     payload,CASE WHEN payload='unavailable' AND payload_reason IN
                     ('transfer_hash_mismatch','transfer_failed','storage_corruption')
                     THEN payload_reason END FROM evaluations e WHERE record_id=?1",
            )?;
            let mut pins = std::collections::BTreeMap::<[u8; 32], Option<Id>>::new();
            while let Some(input) = inputs.next()? {
                check_time(deadline)?;
                records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
                let id = Id {
                    kind: Kind::Record,
                    bytes: input.get(0)?,
                };
                let permission = load_permission(original, id)?.ok_or(StorageError::Corrupt)?;
                if load_permission(conn, id)? != Some(permission) {
                    return Err(StorageError::Corrupt);
                }
                if permission.explicitly_stopped
                    || permission.permission == PublicationPermission::None
                {
                    continue;
                }
                let record = checked_record(original, id, &mut bytes)?;
                let knowledge = Id {
                    kind: Kind::Knowledge,
                    bytes: record.identity().knowledge,
                };
                let genesis = record.genesis().map_err(|_| StorageError::Corrupt)?;
                let pin = match pins.get(&knowledge.bytes) {
                    Some(pin) => *pin,
                    None => {
                        let pin = load_pin(original, knowledge)?;
                        if load_pin(conn, knowledge)? != pin {
                            return Err(StorageError::Corrupt);
                        }
                        if let Some(pin) = pin {
                            check_genesis(original, pin, knowledge.bytes, &mut bytes)?;
                        }
                        pins.insert(knowledge.bytes, pin);
                        pin
                    }
                };
                let anchor = if pin.is_some_and(|p| p.bytes == genesis) {
                    PublicationAnchor::Pinned
                } else {
                    PublicationAnchor::Untrusted
                };
                let (valid, payload, reason): (bool, Option<String>, Option<String>) =
                    evaluated.query_row([id.bytes], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                let class = RecordPublication::assess(
                    permission.permission,
                    valid.then_some(Validation::Valid),
                    anchor,
                    permission.explicitly_stopped,
                    DistributionGate::Open,
                );
                let scope = match class {
                    RecordPublication::Public => Some(Vec::new()),
                    RecordPublication::UntrustedPublic => Some(genesis.to_vec()),
                    RecordPublication::Private => None,
                };
                let (payload, reason) = if scope.is_some() {
                    (payload, reason)
                } else {
                    (None, None)
                };
                let saved = actual.next()?.ok_or(StorageError::Corrupt)?;
                let scope = scope.as_deref().map_or(ValueRef::Null, ValueRef::Blob);
                let payload = payload
                    .as_deref()
                    .map_or(ValueRef::Null, |s| ValueRef::Text(s.as_bytes()));
                let reason = reason
                    .as_deref()
                    .map_or(ValueRef::Null, |s| ValueRef::Text(s.as_bytes()));
                if saved.get::<_, [u8; 32]>(0)? != id.bytes
                    || saved.get::<_, [u8; 32]>(1)? != knowledge.bytes
                    || saved.get::<_, [u8; 32]>(2)? != genesis
                    || saved.get_ref(3)? != scope
                    || saved.get_ref(4)? != payload
                    || saved.get_ref(5)? != reason
                {
                    return Err(StorageError::Corrupt);
                }
            }
            if actual.next()?.is_some() {
                return Err(StorageError::Corrupt);
            }
            check_time(deadline)
        })
    })
}

pub(super) fn check_saved_restrictions(
    conn: &Connection,
    limits: Limits,
    deadline: Instant,
) -> Result<(u64, Vec<i64>)> {
    let mut remaining_bytes = limits.scan_bytes;
    let mut remaining = limits.scan_records;
    let mut policies = Vec::new();
    let mut statement = conn.prepare(
        "SELECT h.target,h.new_state,h.rules,h.generation FROM history h
         JOIN (SELECT max(generation) AS generation FROM history
               WHERE new_state IN ('pin_saved_local_only','publication_saved_local_only')
               GROUP BY target,new_state) latest ON latest.generation=h.generation",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        remaining = remaining
            .checked_sub(1)
            .ok_or(StorageError::BudgetExceeded)?;
        let target: [u8; 32] = row.get(0)?;
        let action: String = row.get(1)?;
        if row.get::<_, String>(2)? != VALIDATION_RULES {
            return Err(StorageError::UnsupportedFormat);
        }
        if action == "pin_saved_local_only" {
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: target,
            };
            if let Some(genesis) = load_pin(conn, knowledge)? {
                check_genesis(conn, genesis, target, &mut remaining_bytes)?;
            }
        } else {
            let id = Id {
                kind: Kind::Record,
                bytes: target,
            };
            if load_permission(conn, id)?
                .and_then(|p| p.change_generation)
                .is_none()
            {
                return Err(StorageError::Corrupt);
            }
            checked_record(conn, id, &mut remaining_bytes)?;
        }
        policies.push(row.get(3)?);
    }
    Ok((remaining_bytes, policies))
}

pub(super) fn check_genesis(
    conn: &Connection,
    genesis: Id,
    knowledge: [u8; 32],
    remaining_bytes: &mut u64,
) -> Result<()> {
    let identity = checked_record(conn, genesis, remaining_bytes)?.identity();
    if identity.kind != RecordKind::Genesis || identity.knowledge != knowledge {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

fn checked_record(conn: &Connection, id: Id, remaining_bytes: &mut u64) -> Result<LocalRecord> {
    let record = RecordStore::read_record_with_byte_budget(conn, id, *remaining_bytes)?
        .ok_or(StorageError::Corrupt)?;
    *remaining_bytes -= record.bytes().len() as u64;
    Ok(record)
}
