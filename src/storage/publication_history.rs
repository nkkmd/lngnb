//! 復元時に確認した管理設定と保持の履歴を、新しい内部namespaceへ引き継ぐ。
//! 既存の公開管理履歴用テーブル名は保存互換性のため維持する。
//! 呼出側は操作種別・値・根拠を照合した必要な世代だけを登録する。
use super::*;

// 作成DDLと照合DDLを共用する。既存のSQLite保存定義から表記を変えない。
pub(super) const INHERITANCE_SCHEMA: [&str; 3] = [
    "CREATE TABLE restored_publication_history (
            policy_generation INTEGER NOT NULL REFERENCES history(generation),
            restore_generation INTEGER NOT NULL REFERENCES history(generation),
            CHECK(policy_generation<restore_generation),
            PRIMARY KEY(policy_generation,restore_generation)
        ) STRICT, WITHOUT ROWID",
    "CREATE TRIGGER restored_publication_history_no_update
        BEFORE UPDATE ON restored_publication_history
        BEGIN SELECT RAISE(ABORT,'immutable_restored_publication_history'); END",
    "CREATE TRIGGER restored_publication_history_no_delete
        BEFORE DELETE ON restored_publication_history
        BEGIN SELECT RAISE(ABORT,'immutable_restored_publication_history'); END",
];

// 表がないことと、表・不変triggerの一部が欠けることを区別する。
// 呼出側のSQL検査予算内で実行する。未知の依存は空の表でも拒否する。
pub(super) fn check_layout(conn: &Connection) -> Result<bool> {
    let count: usize = conn.query_row(
        "SELECT count(*) FROM main.sqlite_schema
         WHERE lower(name) GLOB 'restored_publication_history*'",
        [],
        |row| row.get(0),
    )?;
    if count != 0 && count != INHERITANCE_SCHEMA.len() {
        return Err(StorageError::UnsupportedFormat);
    }
    if count != 0 {
        for definition in INHERITANCE_SCHEMA {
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
            if saved.as_deref() != Some(definition) {
                return Err(StorageError::UnsupportedFormat);
            }
        }
    }
    let dependent: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
             WHERE type IN ('index','trigger','view') AND sql IS NOT NULL
               AND (lower(tbl_name)='restored_publication_history'
                    OR instr(lower(sql),'restored_publication_history')>0)
               AND name NOT IN ('restored_publication_history_no_update',
                                'restored_publication_history_no_delete'))
         OR EXISTS(SELECT 1 FROM main.sqlite_schema s
             JOIN pragma_foreign_key_list(s.name, 'main') f
             WHERE s.type='table' AND lower(f.[table])='restored_publication_history')",
        [],
        |row| row.get(0),
    )?;
    if dependent {
        return Err(StorageError::UnsupportedFormat);
    }
    Ok(count != 0)
}

/// `h` は設定の監査行、`s` は現在のstorage_stateを指す。
pub(super) fn namespace_condition(conn: &Connection) -> Result<&'static str> {
    let inherited: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
         WHERE type='table' AND name='restored_publication_history')",
        [],
        |row| row.get(0),
    )?;
    if !inherited {
        return Ok("h.namespace=s.namespace AND h.generation<=s.generation");
    }
    Ok("(h.namespace=s.namespace OR EXISTS(
          SELECT 1 FROM restored_publication_history p
          JOIN history restore ON restore.generation=p.restore_generation
          WHERE p.policy_generation=h.generation
            AND restore.namespace=s.namespace
            AND h.generation<restore.generation AND restore.generation<=s.generation
            AND restore.target IS NULL AND restore.new_state='running'
            AND restore.reason='restore_pending_review' AND restore.rules='lngnb-validation-1'
            AND h.rules='lngnb-validation-1'
        )) AND h.generation<=s.generation")
}

pub(super) fn inherit(
    tx: &Transaction<'_>,
    policies: &[i64],
    restore_generation: i64,
    deadline: std::time::Instant,
) -> Result<()> {
    let now = std::time::Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let present = sql_inspection::run(tx, budget, || check_layout(tx))?;
    if policies.is_empty() {
        return Ok(());
    }
    if !present {
        for definition in INHERITANCE_SCHEMA {
            tx.execute_batch(definition)?;
        }
        let now = std::time::Instant::now();
        let budget =
            SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
        if !sql_inspection::run(tx, budget, || check_layout(tx))? {
            return Err(StorageError::Corrupt);
        }
    }
    let mut insert = tx.prepare(
        "INSERT INTO restored_publication_history(policy_generation,restore_generation)
         VALUES(?1,?2)",
    )?;
    for generation in policies {
        if std::time::Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        insert.execute(params![generation, restore_generation])?;
    }
    Ok(())
}
