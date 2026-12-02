//! R23/R26/R28: 現在の評価集合・明示保持・既知不正からBlobの保護根拠を集める。
//! 管理用の読取り診断。削除可否・仮保存受付・保持移行・本文hash検査は行わない。
use super::*;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub struct ProtectionBudget {
    pub sql_inspection: SqlInspectionBudget,
    pub records: u64,
    pub record_bytes: u64,
    pub retained_blobs: u64,
    pub evidence: u64,
    pub temporary_holds: u64,
    pub targets: u64,
    pub elapsed: Duration,
}
impl Default for ProtectionBudget {
    fn default() -> Self {
        Self {
            sql_inspection: SqlInspectionBudget::default(),
            records: 10_000,
            record_bytes: 64 * 1024 * 1024,
            retained_blobs: 10_000,
            evidence: 10_000,
            temporary_holds: 100_000,
            targets: 20_000,
            elapsed: Duration::from_secs(60),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobProtection {
    pub blob_id: Id,
    /// 明示保持の台帳。現在の実体の存在や正常性とは別。
    pub manual_retention_recorded: bool,
    pub recorded_length: Option<u64>,
    /// 期限切れも未整理の間は保守的に保護する。HTTP受付票ではない。
    pub temporary_holds: Vec<[u8; 32]>,
    pub referencing_records: Vec<Id>,
    pub known_invalid_records: Vec<Id>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionVersion {
    pub namespace: [u8; 32],
    pub generation: i64,
    pub record_epoch: i64,
    pub payload_epoch: i64,
    pub inspection_epoch: i64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobProtectionSnapshot {
    pub version: ProtectionVersion,
    /// 生Blob ID順。未掲載は「削除してよい」の意味ではない。
    pub blobs: Vec<BlobProtection>,
}
pub(super) fn version(conn: &Connection) -> Result<ProtectionVersion> {
    let (ns,g,r,p,i):(Vec<u8>,i64,i64,i64,i64)=conn.query_row("SELECT storage_state.namespace,storage_state.generation,evaluation_state.record_epoch,evaluation_state.payload_epoch,record_inspection.source_epoch FROM storage_state,evaluation_state,record_inspection WHERE storage_state.singleton=1 AND evaluation_state.singleton=1 AND record_inspection.singleton=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))?;
    if [g, r, p, i].iter().any(|n| *n < 0) {
        return Err(StorageError::Corrupt);
    }
    Ok(ProtectionVersion {
        namespace: ns.try_into().map_err(|_| StorageError::Corrupt)?,
        generation: g,
        record_epoch: r,
        payload_epoch: p,
        inspection_epoch: i,
    })
}
fn key(raw: Vec<u8>) -> Result<[u8; 32]> {
    raw.try_into().map_err(|_| StorageError::Corrupt)
}
fn record_id(bytes: [u8; 32]) -> Id {
    Id {
        kind: Kind::Record,
        bytes,
    }
}
fn entry(
    rows: &mut BTreeMap<[u8; 32], BlobProtection>,
    id: [u8; 32],
    limit: u64,
) -> Result<&mut BlobProtection> {
    if !rows.contains_key(&id) && rows.len() as u64 >= limit {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(rows.entry(id).or_insert_with(|| BlobProtection {
        blob_id: Id {
            kind: Kind::Blob,
            bytes: id,
        },
        manual_retention_recorded: false,
        recorded_length: None,
        temporary_holds: Vec::new(),
        referencing_records: Vec::new(),
        known_invalid_records: Vec::new(),
    }))
}
impl RecordStore {
    /// 同じDBスナップショットで保護根拠を照合する。一次RecordのID/署名は毎回検査。
    /// 派生評価/索引がdirtyや途中でも、保存した評価集合の本文参照を見落とさない。
    /// 本文の存在/hash、起動検査終了、pin/公開、手動解除、削除資格は示さない。
    pub fn blob_protection(&self, budget: ProtectionBudget) -> Result<BlobProtectionSnapshot> {
        self.protection_inner(budget, || Ok(()))
    }
    fn protection_inner(
        &self,
        budget: ProtectionBudget,
        before_commit: impl FnOnce() -> Result<()>,
    ) -> Result<BlobProtectionSnapshot> {
        let start = Instant::now();
        let check = || {
            if start.elapsed() >= budget.elapsed {
                Err(StorageError::BudgetExceeded)
            } else {
                Ok(())
            }
        };
        check()?;
        let tx = self.conn.unchecked_transaction()?;
        let snapshot = collect(&tx, budget, start, None)?;
        let source = snapshot.version.clone();
        before_commit()?;
        check()?;
        tx.commit()?;
        // 排他を無視した入力変更も、既に古い集合として成功返却しない。
        if version(&self.conn)? != source {
            return Err(StorageError::ProtectionChanged);
        }
        check()?;
        Ok(snapshot)
    }
}
/// 呼出し側が所有する同じtransactionから全根拠を検証する。
/// 整理時は対象の過去の約束を1件だけ収集し、存続する約束は呼出し側で全件を照合する。
pub(super) fn collect(
    conn: &Connection,
    budget: ProtectionBudget,
    start: Instant,
    cleanup_target: Option<Id>,
) -> Result<BlobProtectionSnapshot> {
    let check = || {
        if start.elapsed() >= budget.elapsed {
            Err(StorageError::BudgetExceeded)
        } else {
            Ok(())
        }
    };
    check()?;
    let source = version(conn)?;
    blobs::validate_holds(conn, budget.sql_inspection.within(start, budget.elapsed))?;
    let mut rows = BTreeMap::new();
    let mut inputs = BTreeMap::new();
    // 派生要約を使わず、一次Recordから全参照を再構成する。
    let mut stmt =
        conn.prepare("SELECT scan_key,size FROM stored_record_sizes ORDER BY scan_key")?;
    let mut query = stmt.query([])?;
    let mut bytes = 0u64;
    let mut copies = 0u64;
    while let Some(row) = query.next()? {
        check()?;
        if copies >= budget.records {
            return Err(StorageError::BudgetExceeded);
        }
        copies += 1;
        let scan_key: Vec<u8> = row.get(0)?;
        let n: i64 = row.get(1)?;
        if !(1..=MAX_RECORD as i64).contains(&n) {
            return Err(StorageError::Corrupt);
        }
        bytes = bytes
            .checked_add(n as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        if bytes > budget.record_bytes {
            return Err(StorageError::BudgetExceeded);
        }
        let record = RecordStore::checked_stored_record(conn, &scan_key)?;
        let payload = record.payload().map_err(|_| StorageError::Corrupt)?;
        if let Some((blob, _)) = payload {
            let refs = &mut entry(&mut rows, blob, budget.targets)?.referencing_records;
            // scan_key順では、同じIDの通常コピーと隔離コピーは隣接する。
            if refs.last() != Some(&record.id()) {
                refs.push(record.id());
            }
        }
        if scan_key.len() == 32 {
            inputs.insert(record.id().bytes, payload);
        }
    }
    drop(query);
    drop(stmt);
    let mut stmt = conn.prepare("SELECT b.id,b.byte_length,EXISTS(SELECT 1 FROM manual_blob_holds m WHERE m.blob_id=b.id) FROM blobs b ORDER BY b.id")?;
    let mut query = stmt.query([])?;
    let mut retained = 0u64;
    while let Some(row) = query.next()? {
        check()?;
        if retained >= budget.retained_blobs {
            return Err(StorageError::BudgetExceeded);
        }
        retained += 1;
        let id = key(row.get(0)?)?;
        let length: i64 = row.get(1)?;
        if length < 0 {
            return Err(StorageError::Corrupt);
        }
        let query_manual: bool = row.get(2)?;
        let row = entry(&mut rows, id, budget.targets)?;
        row.manual_retention_recorded = query_manual;
        row.recorded_length = Some(length as u64);
    }
    drop(query);
    drop(stmt);
    let mut stmt = conn.prepare(match cleanup_target {
        Some(_) => "SELECT hold_id,blob_id,created_at,expires_at FROM temporary_blob_holds
                    WHERE blob_id=?1 LIMIT 1",
        None => "SELECT hold_id,blob_id,created_at,expires_at FROM temporary_blob_holds ORDER BY hold_id",
    })?;
    let mut query = match cleanup_target {
        Some(id) => stmt.query([id.bytes])?,
        None => stmt.query([])?,
    };
    let mut holds = 0u64;
    while let Some(row) = query.next()? {
        check()?;
        if holds >= budget.temporary_holds {
            return Err(StorageError::BudgetExceeded);
        }
        holds += 1;
        let hold = key(row.get(0)?)?;
        let blob = key(row.get(1)?)?;
        let created: i64 = row.get(2)?;
        let expires: i64 = row.get(3)?;
        if created < 0 || expires <= created || expires > 253402300799 {
            return Err(StorageError::Corrupt);
        }
        // 整理済み実体の過去の約束も保持する。現在の実体保持とは別。
        entry(&mut rows, blob, budget.targets)?
            .temporary_holds
            .push(hold);
    }
    drop(query);
    drop(stmt);
    let mut stmt=conn.prepare("SELECT record_id,blob_id,actual_length,reason,rules,generation,length(at) FROM known_invalid ORDER BY record_id")?;
    let mut query = stmt.query([])?;
    let mut roots = 0u64;
    while let Some(row) = query.next()? {
        check()?;
        if roots >= budget.evidence {
            return Err(StorageError::BudgetExceeded);
        }
        roots += 1;
        let record = key(row.get(0)?)?;
        let blob = key(row.get(1)?)?;
        let actual: i64 = row.get(2)?;
        let reason: String = row.get(3)?;
        let rules: String = row.get(4)?;
        let generation: i64 = row.get(5)?;
        let at: i64 = row.get(6)?;
        let payload = inputs.get(&record).ok_or(StorageError::Corrupt)?;
        let target = rows.get_mut(&blob).ok_or(StorageError::Corrupt)?;
        if actual < 0
            || reason != "declared_length_mismatch"
            || rules != "lngnb-validation-1"
            || generation < 0
            || generation > source.generation
            || !(1..=64).contains(&at)
            || !payload.is_some_and(|(id, n)| id == blob && n != actual as u64)
            || target.recorded_length != Some(actual as u64)
        {
            return Err(StorageError::Corrupt);
        }
        target.known_invalid_records.push(record_id(record));
    }
    drop(query);
    drop(stmt);
    check()?;
    Ok(BlobProtectionSnapshot {
        version: source,
        blobs: rows.into_values().collect(),
    })
}
impl RecordWriter {
    pub fn blob_protection(&mut self, budget: ProtectionBudget) -> Result<BlobProtectionSnapshot> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        let result = self.store.blob_protection(budget);
        if result
            .as_ref()
            .is_err_and(|e| !matches!(e, StorageError::BudgetExceeded | StorageError::Capacity))
        {
            self.failed = true;
        }
        result
    }
}
#[cfg(test)]
#[path = "blob_protection_tests.rs"]
mod tests;
