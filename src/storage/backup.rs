//! §13.3・A9.4: SQLiteのコピー時点と、それが保持するBlobの転送中保護。
use super::*;
use crate::{cbor, id::BlobHasher};
use rusqlite::backup::{Backup, StepResult};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufWriter, Read, Write},
    time::{Duration, Instant},
};

mod restore;
pub use restore::{
    LegacyRelistStagingFormat, PreparedRestoreReview, persist_detached_relist_normal_layout,
    persist_relist_staging_detachment, prepare_backup_restore, prepare_backup_restore_for_review,
    rebuild_backup_restore_for_review, upgrade_legacy_relist_staging,
    verify_detached_relist_normal_layout, verify_detached_relist_review_transition,
    verify_detached_relist_staging, verify_initial_relist_local_contents,
    verify_initial_relist_local_layout, verify_relist_staging_detachment,
    verify_reviewed_relist_normal_layout,
};
mod verify;
pub use verify::{BackupVerification, verify_backup};

#[derive(Debug, Clone, Copy)]
pub struct BackupBudget {
    pub blobs: usize,
    /// SQLiteとBlobの合計論理bytes。
    pub bytes: u64,
    /// SQLiteコピーと対象確定に使える時間。
    pub snapshot_time: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupBlob {
    pub id: Id,
    pub byte_length: u64,
}

const MANIFEST: &str = "manifest.cbor";
const COMPLETE: &str = "COMPLETE";
const COMPLETE_TEMP: &str = ".complete.tmp";

struct BackupMetadata {
    created_at: String,
    namespace: [u8; 32],
    schema_version: i64,
    rules_version: String,
}

impl BackupMetadata {
    fn read(conn: &Connection) -> Result<Self> {
        let schema_version = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let (created_at, namespace, implementation, rules_version): (String, _, String, String) =
            conn.query_row(
                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now'), s.namespace,
                        s.implementation, h.rules
                 FROM storage_state s JOIN history h ON h.generation=s.generation
                 WHERE s.singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
        if implementation != IMPLEMENTATION || !(0..=i64::from(i32::MAX)).contains(&schema_version)
        {
            return Err(StorageError::UnsupportedFormat);
        }
        Ok(Self {
            created_at,
            namespace,
            schema_version,
            rules_version,
        })
    }
}

/// 完成するときまで整理保護を保持する。途中で終了した出力は保全する。
pub struct BackupSnapshot {
    inventory: Arc<Vec<BackupBlob>>,
    source_blobs: OwnedFd,
    target_blobs: OwnedFd,
    target: OwnedFd,
    database_bytes: u64,
    database_sha256: [u8; 32],
    metadata: BackupMetadata,
    limits: Limits,
    // writer終了後も、この転送が終わるまで別のStoreを開かせない。
    _lock: Arc<DataLock>,
}

impl BackupSnapshot {
    pub fn blobs(&self) -> &[BackupBlob] {
        &self.inventory
    }

    /// 対象をID・実長で検査しながら一件転送する。失敗時は未完成の出力を残す。
    pub fn copy_blob(&self, id: Id) -> Result<()> {
        self.copy_blob_until(id, None)
    }

    fn copy_blob_until(&self, id: Id, deadline: Option<Instant>) -> Result<()> {
        let blob = find_blob(&self.inventory, id).ok_or(StorageError::InvalidBlobId)?;
        check_capacity(&self.target_blobs, self.limits, blob.byte_length)?;
        copy_blob_file(&self.source_blobs, &self.target_blobs, blob, deadline)?;
        fs::fsync(&self.target_blobs)?;
        Ok(())
    }

    /// 転送先を照合し、manifestと完了印を永続化する。
    pub fn complete(self, timeout: Duration) -> Result<()> {
        self.complete_until(deadline_after(timeout)?)
    }

    /// Blobの転送と完成処理に一つの処理期限を適用する。
    pub fn copy_all_and_complete(self, timeout: Duration) -> Result<()> {
        let deadline = deadline_after(timeout)?;
        for blob in self.blobs() {
            check_time(deadline)?;
            self.copy_blob_until(blob.id, Some(deadline))?;
        }
        self.complete_until(deadline)
    }

    fn complete_until(self, deadline: Instant) -> Result<()> {
        check_time(deadline)?;
        if blobs::entries(&self.target, &mut 2)? != ["blobs", DB] {
            return Err(StorageError::Corrupt);
        }
        let target_blobs = blobs::blob_directory(&self.target, "blobs")?;
        let held = fs::fstat(&self.target_blobs)?;
        let current = fs::fstat(&target_blobs)?;
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino) {
            return Err(StorageError::UnsafePath);
        }
        check_blob_inventory(&target_blobs, self.blobs(), deadline, true)?;
        if database_hash(&self.target, self.database_bytes, deadline)? != self.database_sha256 {
            return Err(StorageError::Corrupt);
        }
        check_capacity(
            &self.target,
            self.limits,
            manifest_space(self.inventory.len()),
        )?;
        let mut manifest = BufWriter::new(create_file(&self.target, MANIFEST)?);
        let manifest_hash = self.write_manifest(&mut manifest, deadline)?;
        manifest.flush()?;
        manifest.get_ref().sync_all()?;

        let mut marker = create_file(&self.target, COMPLETE_TEMP)?;
        writeln!(marker, "{}", blobs::hex(&manifest_hash))?;
        marker.sync_all()?;
        fs::fsync(&target_blobs)?;
        fs::fsync(&self.target)?;
        check_time(deadline)?;
        fs::renameat_with(
            &self.target,
            COMPLETE_TEMP,
            &self.target,
            COMPLETE,
            fs::RenameFlags::NOREPLACE,
        )?;
        if let Err(error) = fs::fsync(&self.target) {
            // 完了印の永続化が確認できなければ、可能な限り一時名へ戻す。
            if fs::renameat_with(
                &self.target,
                COMPLETE,
                &self.target,
                COMPLETE_TEMP,
                fs::RenameFlags::NOREPLACE,
            )
            .is_ok()
            {
                let _ = fs::fsync(&self.target);
            }
            return Err(error.into());
        }
        Ok(())
    }

    fn write_manifest(&self, output: &mut impl Write, deadline: Instant) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        let mut write = |bytes: &[u8]| -> Result<()> {
            check_time(deadline)?;
            output.write_all(bytes)?;
            hash.update(bytes);
            Ok(())
        };
        manifest_inventory(self.blobs(), &mut write)?;
        let fields = manifest_fields(&self.metadata, self.database_sha256)?;
        // 固定マップの先頭1 byteを除き、既に出力したマップの続きとして書く。
        write(&fields[1..])?;
        Ok(hash.finalize().into())
    }
}

fn manifest_inventory(
    inventory: &[BackupBlob],
    mut write: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    use cbor::Value::{Bytes, Int, Map, Text};
    // A1のキー順で固定ヘッダーとBlob配列を逐次出力する。
    let mut header = vec![0xa9];
    header.extend(cbor::encode(&Text("blobs".into())).map_err(|_| StorageError::Corrupt)?);
    cbor::head(4, inventory.len() as u64, &mut header);
    write(&header)?;
    for blob in inventory {
        let entry = cbor::encode(&Map(vec![
            ("blob_id".into(), Bytes(blob.id.bytes.to_vec())),
            ("byte_length".into(), Int(blob.byte_length as i64)),
        ]))
        .map_err(|_| StorageError::Corrupt)?;
        write(&entry)?;
    }
    Ok(())
}

fn manifest_fields(metadata: &BackupMetadata, database_sha256: [u8; 32]) -> Result<Vec<u8>> {
    use cbor::Value::{Bytes, Int, Map, Text};
    cbor::encode(&Map(vec![
        ("format".into(), Text("lngnb-backup-1".into())),
        ("created_at".into(), Text(metadata.created_at.clone())),
        ("database_sha256".into(), Bytes(database_sha256.to_vec())),
        ("rules_version".into(), Text(metadata.rules_version.clone())),
        ("record_profile".into(), Text(crate::record::PROFILE.into())),
        (
            "source_state_namespace".into(),
            Bytes(metadata.namespace.to_vec()),
        ),
        (
            "storage_implementation_id".into(),
            Text(IMPLEMENTATION.into()),
        ),
        (
            "storage_schema_version".into(),
            Int(metadata.schema_version),
        ),
    ]))
    .map_err(|_| StorageError::Corrupt)
}

fn check_blob_inventory(
    dir: &OwnedFd,
    inventory: &[BackupBlob],
    deadline: Instant,
    sync: bool,
) -> Result<()> {
    // 各期待名を開いて照合し、件数も合わせて余分なファイルを拒否する。
    let mut remaining = inventory.len();
    for entry in std::fs::read_dir(anchored(dir, "."))? {
        check_time(deadline)?;
        entry?;
        remaining = remaining.checked_sub(1).ok_or(StorageError::Corrupt)?;
    }
    if remaining != 0 {
        return Err(StorageError::Corrupt);
    }
    for blob in inventory {
        let (file, _) = blobs::verify_file_until(
            dir,
            blob.id,
            Some(blob.byte_length),
            blob.byte_length,
            Some(deadline),
        )?;
        if sync {
            file.sync_all()?;
        }
    }
    Ok(())
}

fn copy_blob_file(
    source_dir: &OwnedFd,
    target_dir: &OwnedFd,
    blob: &BackupBlob,
    deadline: Option<Instant>,
) -> Result<()> {
    let name = blobs::hex(&blob.id.bytes);
    let source = blobs::checked_file(source_dir, &name)?;
    if source.metadata()?.len() != blob.byte_length {
        return Err(StorageError::Corrupt);
    }
    let mut input = source.take(blob.byte_length + 1);
    let mut output = create_file(target_dir, &name)?;
    let mut hash = BlobHasher::default();
    let mut remaining = blob.byte_length;
    let mut buffer = [0; 65536];
    loop {
        if let Some(deadline) = deadline {
            check_time(deadline)?;
        }
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or(StorageError::Corrupt)?;
        hash.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
    }
    if remaining != 0 || hash.finish() != blob.id {
        return Err(StorageError::Corrupt);
    }
    output.sync_all()?;
    Ok(())
}

fn database_hash(dir: &OwnedFd, expected_bytes: u64, deadline: Instant) -> Result<[u8; 32]> {
    let file = blobs::checked_file(dir, DB)?;
    let hash = file_hash(&file, expected_bytes, deadline)?;
    file.sync_all()?;
    Ok(hash)
}

fn file_hash(file: &File, expected_bytes: u64, deadline: Instant) -> Result<[u8; 32]> {
    copy_and_hash(file, std::io::sink(), expected_bytes, deadline)
}

fn copy_and_hash(
    file: &File,
    mut output: impl Write,
    expected_bytes: u64,
    deadline: Instant,
) -> Result<[u8; 32]> {
    if file.metadata()?.len() != expected_bytes {
        return Err(StorageError::Corrupt);
    }
    let mut input = file.take(expected_bytes.saturating_add(1));
    let mut hash = Sha256::new();
    let mut total = 0;
    let mut buffer = [0; 65536];
    loop {
        check_time(deadline)?;
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > expected_bytes {
            return Err(StorageError::Corrupt);
        }
        output.write_all(&buffer[..n])?;
        hash.update(&buffer[..n]);
    }
    if total != expected_bytes {
        return Err(StorageError::Corrupt);
    }
    Ok(hash.finalize().into())
}

fn manifest_space(blobs: usize) -> u64 {
    // 一件はキー・生ID・最大のu63を含めて64 bytes以下。固定フィールドと完了印も見込む。
    (blobs as u64).saturating_mul(64).saturating_add(1024)
}

fn find_blob(inventory: &[BackupBlob], id: Id) -> Option<&BackupBlob> {
    if id.kind != Kind::Blob {
        return None;
    }
    let index = inventory
        .binary_search_by_key(&id.bytes, |b| b.id.bytes)
        .ok()?;
    inventory.get(index)
}

fn create_file(dir: &OwnedFd, name: &str) -> Result<File> {
    Ok(fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?
    .into())
}

fn deadline_after(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or(StorageError::BudgetExceeded)
}

fn check_time(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}

fn check_separate_destination(source: &OwnedFd, parent: &OwnedFd) -> Result<()> {
    let source_path = std::fs::canonicalize(anchored(source, "."))?;
    if std::fs::canonicalize(anchored(parent, "."))?.starts_with(source_path) {
        return Err(StorageError::UnsafePath);
    }
    Ok(())
}

fn check_capacity(dir: &OwnedFd, limits: Limits, extra: u64) -> Result<()> {
    let capacity = area_capacity(dir, limits)?;
    if capacity.available
        <= capacity
            .reserved_floor
            .saturating_add(extra)
            .saturating_add(65536)
    {
        return Err(StorageError::Capacity);
    }
    Ok(())
}

fn inventory(
    conn: &Connection,
    budget: BackupBudget,
    db_bytes: u64,
    deadline: Instant,
) -> Result<(Vec<BackupBlob>, u64)> {
    let mut remaining = budget
        .bytes
        .checked_sub(db_bytes)
        .ok_or(StorageError::BudgetExceeded)?;
    let mut stmt = conn.prepare("SELECT id,byte_length FROM blobs ORDER BY id")?;
    let mut rows = stmt.query([])?;
    let mut inventory = Vec::new();
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        if inventory.len() == budget.blobs {
            return Err(StorageError::BudgetExceeded);
        }
        let byte_length =
            u64::try_from(row.get::<_, i64>(1)?).map_err(|_| StorageError::Corrupt)?;
        remaining = remaining
            .checked_sub(byte_length)
            .ok_or(StorageError::BudgetExceeded)?;
        inventory.push(BackupBlob {
            id: Id {
                kind: Kind::Blob,
                bytes: row.get(0)?,
            },
            byte_length,
        });
    }
    Ok((inventory, budget.bytes - remaining))
}

fn check_evidence_inventory(conn: &Connection) -> Result<()> {
    let missing: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM known_invalid k LEFT JOIN blobs b ON b.id=k.blob_id
         WHERE b.id IS NULL OR b.byte_length!=k.actual_length)",
        [],
        |r| r.get(0),
    )?;
    if missing {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

impl RecordWriter {
    pub(super) fn backup_protects(&self, id: Id) -> bool {
        self.backup_blobs
            .upgrade()
            .is_some_and(|held| find_blob(&held, id).is_some())
    }

    /// 短時間writerを止め、DBコピーの保持台帳を保護した状態でwriterを返す。
    pub fn begin_backup(
        &mut self,
        destination: &Path,
        budget: BackupBudget,
    ) -> Result<BackupSnapshot> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        if self.backup_blobs.upgrade().is_some() {
            return Err(StorageError::Busy);
        }
        let snapshot = self.store.capture_backup(destination, budget)?;
        // コピーとhold設定の間にwriterを他の操作へ渡さない。
        self.backup_blobs = Arc::downgrade(&snapshot.inventory);
        Ok(snapshot)
    }
}

impl RecordStore {
    /// 元領域を正常停止のまま排他し、コピー点を確定する。
    pub fn begin_stopped_backup(
        path: &Path,
        limits: Limits,
        destination: &Path,
        budget: BackupBudget,
    ) -> Result<BackupSnapshot> {
        let mut store = Self::open_locked(path, limits)?;
        if state(&store.conn)? == StartupState::NeedsReview {
            return Err(StorageError::NeedsReview);
        }
        if inspection::checkpoint(&store.conn, store.limits.sql_inspection)?.pending() {
            return Err(StorageError::InspectionPending);
        }
        inspection::validate_aux(&store)?;
        store.check_records()?;
        // Blob実体は転送時に期待する長さとIDで検査する。
        store.capture_backup(destination, budget)
    }

    fn capture_backup(
        &mut self,
        destination: &Path,
        budget: BackupBudget,
    ) -> Result<BackupSnapshot> {
        let start = Instant::now();
        let deadline = start
            .checked_add(budget.snapshot_time)
            .ok_or(StorageError::BudgetExceeded)?;
        check_time(deadline)?;
        let limits = self.limits;
        let (parent, name) = area_parent(destination)?;
        check_separate_destination(&self.dir, &parent)?;

        let source = self.conn.transaction()?;
        let sql_budget = limits.sql_inspection.within(start, budget.snapshot_time);
        if cleanup::pending(&source, sql_budget)? {
            return Err(StorageError::CleanupPending);
        }
        sql_inspection::run(&source, sql_budget, || check_evidence_inventory(&source))?;
        let pages: u64 = source.pragma_query_value(None, "page_count", |r| r.get(0))?;
        let page_size: u64 = source.pragma_query_value(None, "page_size", |r| r.get(0))?;
        let db_bytes = pages
            .checked_mul(page_size)
            .ok_or(StorageError::BudgetExceeded)?;
        let (expected, total_bytes) = inventory(&source, budget, db_bytes, deadline)?;
        // 全体見積りには小ファイルごとのブロック丸めも見込む。
        let block_size = fs::fstatvfs(&parent)?.f_frsize;
        let overhead = (expected.len() as u64)
            .saturating_add(1)
            .saturating_mul(block_size);
        check_capacity(
            &parent,
            limits,
            total_bytes
                .saturating_add(overhead)
                .saturating_add(manifest_space(expected.len())),
        )?;
        check_time(deadline)?;

        let source_blobs = blobs::blob_directory(&self.dir, "blobs")?;
        let target = create_area(&parent, name)?;
        // staging等はバックアップの対象外。
        fs::mkdirat(&target, "blobs", Mode::RWXU)?;
        let target_blobs = blobs::blob_directory(&target, "blobs")?;
        let db_file = create_file(&target, DB)?;
        let mut copy = connection(&target, false)?;
        copy.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-4096; PRAGMA mmap_size=0;")?;
        {
            let backup = Backup::new(&source, &mut copy)?;
            loop {
                check_time(deadline)?;
                match backup.step(128)? {
                    StepResult::Done => break,
                    StepResult::More => (),
                    _ => return Err(StorageError::Busy),
                }
            }
        }
        let journal: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        if journal != "delete" {
            return Err(StorageError::UnsupportedFormat);
        }
        let (copied, _) = inventory(&copy, budget, db_bytes, deadline)?;
        let metadata = BackupMetadata::read(&copy)?;
        if copied != expected || db_file.metadata()?.len() != db_bytes {
            return Err(StorageError::Corrupt);
        }
        copy.close()
            .map_err(|(_, error)| StorageError::Sql(error))?;
        for name in [
            "database.sqlite-wal",
            "database.sqlite-shm",
            "database.sqlite-journal",
        ] {
            match fs::statat(&target, name, fs::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => (),
                Err(error) => return Err(error.into()),
                Ok(_) => return Err(StorageError::Corrupt),
            }
        }
        let database_sha256 = database_hash(&target, db_bytes, deadline)?;
        fs::fsync(&target_blobs)?;
        fs::fsync(&target)?;
        check_time(deadline)?;
        source.commit()?;

        Ok(BackupSnapshot {
            inventory: Arc::new(copied),
            source_blobs,
            target_blobs,
            target,
            database_bytes: db_bytes,
            database_sha256,
            metadata,
            limits,
            _lock: Arc::clone(&self.lock),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        evaluation::tests::{bytes, rev},
        tests::{Temp, fixture},
    };
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };

    const BUDGET: BackupBudget = BackupBudget {
        blobs: 10,
        bytes: 4 * 1024 * 1024,
        snapshot_time: Duration::from_secs(10),
    };

    #[test]
    fn missing_catalog_payload_and_known_evidence_are_distinct() {
        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        writer.insert(&fixture()).unwrap();
        let revision = rev(&[], 1, "length mismatch");
        writer.insert(&revision).unwrap();
        let catalog = writer
            .begin_backup(&t.root.join("catalog"), BUDGET)
            .unwrap();
        assert!(catalog.blobs().is_empty());
        drop(catalog);

        let evidence = crate::id::blob_id(&bytes());
        writer.put_blob(evidence, bytes().as_slice()).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        let destination = t.root.join("evidence");
        let snapshot = writer.begin_backup(&destination, BUDGET).unwrap();
        assert_eq!(
            snapshot.blobs(),
            &[BackupBlob {
                id: evidence,
                byte_length: bytes().len() as u64
            }]
        );
        // コピー先の名前衝突は既存ファイルを上書きせず、保護も外さない。
        let name = blobs::hex(&evidence.bytes);
        let target = destination.join("blobs").join(&name);
        std::fs::write(&target, b"existing").unwrap();
        assert!(snapshot.copy_blob(evidence).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"existing");
        assert!(writer.backup_protects(evidence));
        assert!(matches!(
            writer.begin_backup(&t.root.join("overlap"), BUDGET),
            Err(StorageError::Busy)
        ));
        std::fs::remove_file(target).unwrap();
        snapshot.copy_blob(evidence).unwrap();

        // 必要な実体が転送中に読めなくなれば成功を返さない。
        let source = t.data().join("blobs").join(&name);
        std::fs::remove_file(source).unwrap();
        assert!(snapshot.copy_blob(evidence).is_err());
        assert!(!destination.join("COMPLETE").exists());
        assert!(writer.backup_protects(evidence));
        drop(snapshot);
        assert!(!writer.backup_protects(evidence));
    }

    #[test]
    fn completion_matches_the_copy_point_and_the_canonical_manifest() {
        use cbor::Value::{Array, Bytes, Int, Map, Text};

        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        let data = [b"first".as_slice(), b"second"];
        for bytes in data {
            writer.put_blob(crate::id::blob_id(bytes), bytes).unwrap();
        }
        let destination = t.root.join("backup");
        let snapshot = writer.begin_backup(&destination, BUDGET).unwrap();
        let expected_blobs = snapshot.blobs().to_vec();
        let namespace = snapshot.metadata.namespace;
        let created_at = snapshot.metadata.created_at.clone();
        // 新しい書込みはコピー点にもmanifestにも入らない。
        writer
            .put_blob(crate::id::blob_id(b"later"), &b"later"[..])
            .unwrap();
        for blob in expected_blobs.iter().rev() {
            snapshot.copy_blob(blob.id).unwrap();
        }
        snapshot.complete(Duration::from_secs(10)).unwrap();

        let db = std::fs::read(destination.join(DB)).unwrap();
        let schema = i32::from_be_bytes(db[60..64].try_into().unwrap());
        let hash = Sha256::digest(&db);
        let expected = cbor::encode(&Map(vec![
            ("format".into(), Text("lngnb-backup-1".into())),
            ("created_at".into(), Text(created_at)),
            ("database_sha256".into(), Bytes(hash.to_vec())),
            (
                "blobs".into(),
                Array(
                    expected_blobs
                        .iter()
                        .map(|blob| {
                            Map(vec![
                                ("blob_id".into(), Bytes(blob.id.bytes.to_vec())),
                                ("byte_length".into(), Int(blob.byte_length as i64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("rules_version".into(), Text("lngnb-validation-1".into())),
            ("record_profile".into(), Text(crate::record::PROFILE.into())),
            ("source_state_namespace".into(), Bytes(namespace.to_vec())),
            (
                "storage_implementation_id".into(),
                Text(IMPLEMENTATION.into()),
            ),
            ("storage_schema_version".into(), Int(i64::from(schema))),
        ]))
        .unwrap();
        assert_eq!(std::fs::read(destination.join(MANIFEST)).unwrap(), expected);
        let manifest_hash: [u8; 32] = Sha256::digest(&expected).into();
        assert_eq!(
            std::fs::read_to_string(destination.join(COMPLETE)).unwrap(),
            format!("{}\n", blobs::hex(&manifest_hash)),
        );
        assert!(!destination.join(COMPLETE_TEMP).exists());
        assert!(
            expected_blobs
                .iter()
                .all(|blob| !writer.backup_protects(blob.id))
        );
        writer.finish().unwrap();
    }

    #[test]
    fn manifest_supports_more_than_the_record_array_limit() {
        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        let mut snapshot = writer.begin_backup(&t.root.join("backup"), BUDGET).unwrap();
        snapshot.inventory = Arc::new(
            (0..4097_u32)
                .map(|number| {
                    let mut bytes = [0; 32];
                    bytes[..4].copy_from_slice(&number.to_be_bytes());
                    BackupBlob {
                        id: Id {
                            kind: Kind::Blob,
                            bytes,
                        },
                        byte_length: 0,
                    }
                })
                .collect(),
        );
        let mut manifest = Vec::new();
        let hash = snapshot
            .write_manifest(&mut manifest, Instant::now() + Duration::from_secs(10))
            .unwrap();
        // 9キーのmapに続く "blobs" と、4097要素の最短形式の配列ヘッダー。
        assert_eq!(&manifest[..10], b"\xa9\x65blobs\x99\x10\x01");
        assert_eq!(hash.as_slice(), &Sha256::digest(manifest)[..]);
    }

    #[test]
    fn completion_refuses_missing_changed_and_unexpected_files() {
        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        let data = b"blob";
        let id = crate::id::blob_id(data);
        writer.put_blob(id, &data[..]).unwrap();
        for case in ["missing", "blob", "database", "extra", "marker", "timeout"] {
            let destination = t.root.join(case);
            let snapshot = writer.begin_backup(&destination, BUDGET).unwrap();
            if case != "missing" {
                snapshot.copy_blob(id).unwrap();
            }
            let marker = destination.join(COMPLETE);
            match case {
                "blob" => std::fs::write(
                    destination.join("blobs").join(blobs::hex(&id.bytes)),
                    b"bad!",
                )
                .unwrap(),
                "database" => {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .open(destination.join(DB))
                        .unwrap();
                    use std::os::unix::fs::FileExt;
                    file.write_all_at(b"broken", 100).unwrap();
                }
                "extra" => std::fs::write(destination.join("blobs").join("extra"), b"").unwrap(),
                "marker" => std::fs::write(&marker, b"existing").unwrap(),
                _ => (),
            }
            let timeout = if case == "timeout" {
                Duration::ZERO
            } else {
                Duration::from_secs(10)
            };
            assert!(snapshot.complete(timeout).is_err(), "{case}");
            assert!(!destination.join(MANIFEST).exists(), "{case}");
            if case == "marker" {
                assert_eq!(std::fs::read(marker).unwrap(), b"existing");
            } else {
                assert!(!marker.exists(), "{case}");
            }
            assert!(!writer.backup_protects(id));
        }
        writer.finish().unwrap();
    }

    #[test]
    fn backup_guard_owns_exclusion_after_writer_finishes() {
        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        let destination = t.root.join("backup");
        let snapshot = writer.begin_backup(&destination, BUDGET).unwrap();
        writer.finish().unwrap();
        let reopen = || RecordStore::open(&t.data(), Limits::default());
        assert!(matches!(reopen(), Err(StorageError::Busy)));
        drop(snapshot);
        assert_eq!(
            reopen().unwrap().startup_state().unwrap(),
            StartupState::Clean
        );
    }

    #[test]
    fn failed_snapshot_preflight_leaves_live_state_and_destination_unchanged() {
        let t = Temp::new();
        let mut writer = t.store().begin().unwrap();
        let generation = writer.store.generation().unwrap();
        let destination = t.root.join("backup");
        for budget in [
            BackupBudget { bytes: 0, ..BUDGET },
            BackupBudget {
                snapshot_time: Duration::ZERO,
                ..BUDGET
            },
        ] {
            assert!(matches!(
                writer.begin_backup(&destination, budget),
                Err(StorageError::BudgetExceeded)
            ));
        }
        let limits = writer.store.limits;
        writer.store.limits.reserve_min_bytes = u64::MAX;
        assert!(matches!(
            writer.begin_backup(&destination, BUDGET),
            Err(StorageError::Capacity)
        ));
        writer.store.limits = limits;
        assert!(!destination.exists());
        assert!(matches!(
            writer.begin_backup(&t.data().join("inside"), BUDGET),
            Err(StorageError::UnsafePath)
        ));
        assert_eq!(writer.store.generation().unwrap(), generation);
        let snapshot = writer.begin_backup(&destination, BUDGET).unwrap();
        drop(snapshot);
        let db = std::fs::read(destination.join(DB)).unwrap();
        assert!(writer.begin_backup(&destination, BUDGET).is_err());
        assert_eq!(std::fs::read(destination.join(DB)).unwrap(), db);
        writer.finish().unwrap();
    }

    #[test]
    fn process_kill_releases_backup_exclusion_without_completing_copy() {
        const TEST: &str = "storage::backup::tests::process_kill_releases_backup_exclusion_without_completing_copy";
        if let Some(root) = std::env::var_os("LNGNB_BACKUP_KILL_ROOT") {
            let root = Path::new(&root);
            let mut writer = RecordStore::open(&root.join("data"), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            let data = b"temporary backup input";
            let id = crate::id::blob_id(data);
            writer
                .stage_blob(id, &data[..], 60, TemporaryLimits::default())
                .unwrap();
            let snapshot = writer.begin_backup(&root.join("backup"), BUDGET).unwrap();
            assert_eq!(snapshot.blobs()[0].id, id);
            println!("LNGNB_BACKUP_READY");
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_line(&mut String::new()).unwrap();
            panic!("backup worker should have been killed");
        }

        let t = Temp::new();
        drop(t.store());
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("LNGNB_BACKUP_KILL_ROOT", &t.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(output.read_line(&mut line).unwrap(), 0);
            if line.trim() == "LNGNB_BACKUP_READY" {
                break;
            }
        }
        let reopen = || RecordStore::open(&t.data(), Limits::default());
        let held = matches!(reopen(), Err(StorageError::Busy));
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(held);
        let destination = t.root.join("backup");
        assert!(destination.join(DB).is_file());
        assert_eq!(
            std::fs::read_dir(destination.join("blobs"))
                .unwrap()
                .count(),
            0
        );
        assert!(!destination.join("COMPLETE").exists());
        let store = reopen().unwrap();
        assert_eq!(store.startup_state().unwrap(), StartupState::NeedsReview);
        assert!(
            store
                .blob(crate::id::blob_id(b"temporary backup input"))
                .unwrap()
                .is_some()
        );
    }
}
