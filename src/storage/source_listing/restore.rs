//! 復元先の一覧の形式・範囲と未完了ページの再利用条件を検査する。
use super::*;
use std::time::Instant;

fn scope_key(row: &rusqlite::Row<'_>, sources: &[i64]) -> Result<ScopeKey> {
    let source_generation = row.get(0)?;
    let profile: String = row.get(1)?;
    let scope: String = row.get(4)?;
    let mode: String = row.get(5)?;
    if !sources.contains(&source_generation) || profile != PROFILE {
        return Err(StorageError::Corrupt);
    }
    let selection = Selection {
        knowledge: Id {
            kind: Kind::Knowledge,
            bytes: row.get(2)?,
        },
        genesis: Id {
            kind: Kind::Record,
            bytes: row.get(3)?,
        },
        scope: listing::Scope::parse(&scope).ok_or(StorageError::Corrupt)?,
        mode: listing::Mode::parse(&mode).ok_or(StorageError::Corrupt)?,
    };
    Ok(ScopeKey {
        source_generation,
        selection,
        scope: selection.scope.as_str(),
        mode: selection.mode.as_str(),
    })
}

/// 確定一覧は期限に関係なく検査し、未完了一覧の再利用不能な行だけを返す。
/// 取得台帳と観測の全体照合は別段階で行う。確定一覧の破損は現段階では拒否する。
pub(in crate::storage) fn checked_restore_listings(
    conn: &Connection,
    sources: &[i64],
    backup_created_at: &str,
    deadline: Instant,
) -> Result<Vec<i64>> {
    let version = source_registry::schema_version(conn)?;
    if version < COMPLETE_LISTING_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT source_generation,profile,knowledge,genesis,scope,mode,
                snapshot,expires_at,observed_at FROM replication_listings",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || count >= MAX_LISTINGS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        let key = scope_key(row, sources)?;
        let snapshot: String = row.get(6)?;
        let expiry: String = row.get(7)?;
        let observed: String = row.get(8)?;
        if super::super::listing::parse_token(&snapshot, "st1_").is_none()
            || !listing::valid_expiry(&expiry)
            || !listing::valid_expiry(&observed)
            || complete_listing_ids(conn, &key)?.is_none()
        {
            return Err(StorageError::Corrupt);
        }
    }
    if version < LISTING_PROGRESS_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let now = clock(conn)?;
    let mut stmt = conn.prepare(
        "SELECT source_generation,profile,knowledge,genesis,scope,mode,id
         FROM replication_listing_progress",
    )?;
    let mut rows = stmt.query([])?;
    let mut discard = Vec::new();
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || count >= MAX_LISTINGS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        let id: i64 = row.get(6)?;
        let key = match scope_key(row, sources) {
            Ok(key) => key,
            Err(StorageError::Corrupt) => {
                discard.push(id);
                continue;
            }
            Err(error) => return Err(error),
        };
        let saved = match load_progress(conn, id) {
            Ok(saved) => saved,
            Err(StorageError::Corrupt) => {
                discard.push(id);
                continue;
            }
            Err(error) => return Err(error),
        };
        let floor: Option<String> = if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
            conn.query_row(
                "SELECT clock_floor FROM replication_listing_observations
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
                   AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
                |row| row.get(0),
            )
            .optional()?
        } else {
            None
        };
        let clock_uncertain = floor.is_some_and(|t| !listing::valid_expiry(&t) || now < t);
        if !listing::valid_expiry(&now)
            || !listing::valid_expiry(backup_created_at)
            || now.as_str() < backup_created_at
            || now < saved.started_at
            || now >= saved.position.expiry
            || clock_uncertain
            || saved.ids.len() >= MAX_RETAINED_IDS
        {
            discard.push(id);
        }
    }
    Ok(discard)
}

/// 復元用トランザクションの中だけで未完了ページを除く。
/// 確定一覧・観測・取得済みRecord/Blobは変更しない。
pub(in crate::storage) fn discard_restored_progress(
    tx: &Transaction<'_>,
    ids: &[i64],
    deadline: Instant,
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let trigger: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
         AND lower(tbl_name) IN ('replication_listing_progress','replication_listing_pages'))",
        [],
        |row| row.get(0),
    )?;
    if trigger {
        return Err(StorageError::UnsupportedFormat);
    }
    for id in ids {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        tx.execute(
            "DELETE FROM replication_listing_pages WHERE progress=?1",
            [id],
        )?;
        if tx.execute("DELETE FROM replication_listing_progress WHERE id=?1", [id])? != 1 {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}
