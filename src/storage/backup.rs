//! §13.3・A9.4: SQLiteのコピー時点と、それが保持するBlobの転送中保護。
use super::*;
use crate::id::BlobHasher;
use rusqlite::backup::{Backup, StepResult};
use std::{
    fs::File,
    io::{Read, Write},
    time::{Duration, Instant},
};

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

/// コピー先はこの段階では未完成。dropで整理保護を終え、残存出力は保全する。
pub struct BackupSnapshot {
    inventory: Arc<Vec<BackupBlob>>,
    source_blobs: OwnedFd,
    target_blobs: OwnedFd,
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
        let blob = find_blob(&self.inventory, id).ok_or(StorageError::InvalidBlobId)?;
        check_capacity(&self.target_blobs, self.limits, blob.byte_length)?;
        let name = blobs::hex(&id.bytes);
        let source = blobs::checked_file(&self.source_blobs, &name)?;
        if source.metadata()?.len() != blob.byte_length {
            return Err(StorageError::Corrupt);
        }
        let mut input = source.take(blob.byte_length + 1);
        let mut output = create_file(&self.target_blobs, &name)?;
        let mut hash = BlobHasher::default();
        let mut remaining = blob.byte_length;
        let mut buffer = [0; 65536];
        loop {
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
        if remaining != 0 || hash.finish() != id {
            return Err(StorageError::Corrupt);
        }
        output.sync_all()?;
        fs::fsync(&self.target_blobs)?;
        Ok(())
    }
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

fn check_time(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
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
        let start = Instant::now();
        let deadline = start
            .checked_add(budget.snapshot_time)
            .ok_or(StorageError::BudgetExceeded)?;
        check_time(deadline)?;
        let limits = self.store.limits;
        let (parent, name) = area_parent(destination)?;
        let source_path = std::fs::canonicalize(anchored(&self.store.dir, "."))?;
        if std::fs::canonicalize(anchored(&parent, "."))?.starts_with(source_path) {
            return Err(StorageError::UnsafePath);
        }

        let source = self.store.conn.transaction()?;
        let sql_budget = limits.sql_inspection.within(start, budget.snapshot_time);
        if cleanup::pending(&source, sql_budget)? {
            return Err(StorageError::CleanupPending);
        }
        let missing_evidence: bool = sql_inspection::run(&source, sql_budget, || {
            Ok(source.query_row(
                "SELECT EXISTS(SELECT 1 FROM known_invalid k LEFT JOIN blobs b ON b.id=k.blob_id
                 WHERE b.id IS NULL OR b.byte_length!=k.actual_length)",
                [],
                |r| r.get(0),
            )?)
        })?;
        if missing_evidence {
            return Err(StorageError::Corrupt);
        }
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
        check_capacity(&parent, limits, total_bytes.saturating_add(overhead))?;
        check_time(deadline)?;

        let source_blobs = blobs::blob_directory(&self.store.dir, "blobs")?;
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
        db_file.sync_all()?;
        fs::fsync(&target_blobs)?;
        fs::fsync(&target)?;
        check_time(deadline)?;
        source.commit()?;

        let inventory = Arc::new(copied);
        // コピーとhold設定の間にwriterを他の操作へ渡さない。
        self.backup_blobs = Arc::downgrade(&inventory);
        Ok(BackupSnapshot {
            inventory,
            source_blobs,
            target_blobs,
            limits,
            _lock: Arc::clone(&self.store.lock),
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
