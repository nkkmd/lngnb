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

pub(super) fn prepare(tx: &Transaction<'_>, deadline: Instant) -> Result<usize> {
    let limits = Limits::default();
    let now = Instant::now();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let scopes = sql_inspection::run(tx, budget, || {
        let mut remaining_bytes = check_saved_restrictions(tx, limits, deadline)?;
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
        Ok(scopes)
    })?;
    tx.execute_batch(TABLE)?;
    for (knowledge, scope, source_namespace) in &scopes {
        check_time(deadline)?;
        let mut namespace = [0u8; 32];
        getrandom::getrandom(&mut namespace).map_err(|_| StorageError::RandomUnavailable)?;
        if tx.execute(
            "INSERT INTO restore_disclosure_namespaces
             SELECT ?1,?2,?3,?4 WHERE NOT EXISTS
                 (SELECT 1 FROM disclosure_generations WHERE namespace=?4)
             ON CONFLICT(namespace) DO NOTHING",
            params![knowledge, scope, source_namespace, namespace],
        )? != 1
        {
            return Err(StorageError::RandomUnavailable);
        }
    }
    Ok(scopes.len())
}

fn check_saved_restrictions(conn: &Connection, limits: Limits, deadline: Instant) -> Result<u64> {
    let mut remaining_bytes = limits.scan_bytes;
    let mut remaining = limits.scan_records;
    let mut statement = conn.prepare(
        "SELECT h.target,h.new_state,h.rules FROM history h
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
    }
    Ok(remaining_bytes)
}

fn check_genesis(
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
