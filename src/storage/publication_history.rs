//! 復元時に確認した管理設定と保持の履歴を、新しい内部namespaceへ引き継ぐ。
//! 既存の公開管理履歴用テーブル名は保存互換性のため維持する。
//! 呼出側は操作種別・値・根拠を照合した必要な世代だけを登録する。
use super::*;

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
    if policies.is_empty() {
        return Ok(());
    }
    tx.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS restored_publication_history (
            policy_generation INTEGER NOT NULL REFERENCES history(generation),
            restore_generation INTEGER NOT NULL REFERENCES history(generation),
            CHECK(policy_generation<restore_generation),
            PRIMARY KEY(policy_generation,restore_generation)
        ) STRICT, WITHOUT ROWID;
        CREATE TRIGGER IF NOT EXISTS restored_publication_history_no_update
        BEFORE UPDATE ON restored_publication_history
        BEGIN SELECT RAISE(ABORT,'immutable_restored_publication_history'); END;
        CREATE TRIGGER IF NOT EXISTS restored_publication_history_no_delete
        BEFORE DELETE ON restored_publication_history
        BEGIN SELECT RAISE(ABORT,'immutable_restored_publication_history'); END;
    ",
    )?;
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
