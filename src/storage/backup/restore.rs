//! A9.4: 検査済みのバックアップを起動できない新規領域へ転送する。
use super::{verify::CheckedBackup, *};

/// 復元準備用のDBとBlobを新規領域へコピーし、転送先を再照合する。
/// lockを作成せず、起動状態やnamespaceの更新は後続の復元処理に委ねる。
pub fn prepare_backup_restore(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<BackupVerification> {
    let backup = verify::check_backup(source, max_blobs, max_bytes, timeout)?;
    transfer(backup, destination)
}

fn transfer(backup: CheckedBackup, destination: &Path) -> Result<BackupVerification> {
    let (parent, name) = area_parent(destination)?;
    check_separate_destination(&backup.root, &parent)?;
    let limits = Limits::default();
    let block_size = fs::fstatvfs(&parent)?.f_frsize;
    let overhead = (backup.inventory.len() as u64)
        .saturating_add(2)
        .saturating_mul(block_size);
    check_capacity(&parent, limits, backup.total_bytes.saturating_add(overhead))?;
    check_time(backup.deadline)?;

    let target = create_area(&parent, name)?;
    fs::mkdirat(&target, "blobs", Mode::RWXU)?;
    let target_blobs = blobs::blob_directory(&target, "blobs")?;
    {
        let output = create_file(&target, DB)?;
        let actual = copy_and_hash(
            &backup.database,
            &output,
            backup.database_size,
            backup.deadline,
        )?;
        if actual != backup.database_sha256 {
            return Err(StorageError::Corrupt);
        }
        output.sync_all()?;
    }
    for blob in &backup.inventory {
        check_time(backup.deadline)?;
        check_capacity(&target_blobs, limits, blob.byte_length)?;
        copy_blob_file(&backup.blob_dir, &target_blobs, blob, Some(backup.deadline))?;
    }
    check_blob_inventory(&target_blobs, &backup.inventory, backup.deadline, false)?;
    if database_hash(&target, backup.database_size, backup.deadline)? != backup.database_sha256
        || blobs::entries(&target, &mut 2)? != ["blobs", DB]
    {
        return Err(StorageError::Corrupt);
    }
    fs::fsync(&target_blobs)?;
    fs::fsync(&target)?;
    let present = fs::statat(&parent, name, fs::AtFlags::SYMLINK_NOFOLLOW)?;
    let held = fs::fstat(&target)?;
    let present_blobs = fs::fstat(&blobs::blob_directory(&target, "blobs")?)?;
    let held_blobs = fs::fstat(&target_blobs)?;
    if (present.st_dev, present.st_ino) != (held.st_dev, held.st_ino)
        || (present_blobs.st_dev, present_blobs.st_ino) != (held_blobs.st_dev, held_blobs.st_ino)
    {
        return Err(StorageError::UnsafePath);
    }
    fs::fsync(&parent)?;
    check_time(backup.deadline)?;
    Ok(backup.verification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::backup::verify::tests::completed_backup;
    use crate::storage::tests::Temp;
    use std::fs as stdfs;

    const TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_BYTES: u64 = 4 * 1024 * 1024;

    #[test]
    fn restore_preparation_copies_exact_bytes_into_a_non_startable_area() {
        let temp = Temp::new();
        let (source, id) = completed_backup(&temp);
        let destination = temp.root.join("restore");
        let read_backup =
            || [DB, MANIFEST, COMPLETE].map(|name| stdfs::read(source.join(name)).unwrap());
        let before = read_backup();
        let report = prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let name = blobs::hex(&id.bytes);
        assert_eq!(report.blob_count, 1);
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before[0]);
        assert_eq!(
            stdfs::read(destination.join("blobs").join(&name)).unwrap(),
            stdfs::read(source.join("blobs").join(name)).unwrap(),
        );
        assert_eq!(read_backup(), before);
        assert!(!destination.join("lock").exists());
        assert!(RecordStore::open(&destination, Limits::default()).is_err());
        assert!(RecordStore::initialize(&destination, Limits::default()).is_err());
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before[0]);
    }

    #[test]
    fn restore_preparation_rejects_existing_nested_or_unverified_sources_before_creation() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let existing = temp.root.join("existing");
        stdfs::create_dir(&existing).unwrap();
        let nested = source.join("nested");
        let linked = temp.root.join("linked");
        std::os::unix::fs::symlink(&existing, &linked).unwrap();
        for target in [&existing, &nested, &linked] {
            assert!(prepare_backup_restore(&source, target, 1, MAX_BYTES, TIMEOUT).is_err());
        }
        assert_eq!(stdfs::read_dir(existing).unwrap().count(), 0);
        assert!(!nested.exists());
        let destination = temp.root.join("restore");
        assert!(prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).is_err());
        stdfs::remove_file(source.join(COMPLETE)).unwrap();
        assert!(prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn changed_database_after_verification_never_reaches_blob_transfer() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let backup = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
        let conn = Connection::open(source.join(DB)).unwrap();
        conn.pragma_update(None, "application_id", 1).unwrap();
        drop(conn);

        let destination = temp.root.join("restore");
        assert!(matches!(
            transfer(backup, &destination),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(
            stdfs::read_dir(destination.join("blobs")).unwrap().count(),
            0
        );
        assert!(RecordStore::open(&destination, Limits::default()).is_err());
    }

    #[test]
    fn changed_source_after_verification_leaves_only_an_unusable_partial_transfer() {
        let temp = Temp::new();
        let (source, id) = completed_backup(&temp);
        let backup = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
        let file = source.join("blobs").join(blobs::hex(&id.bytes));
        let size = stdfs::metadata(&file).unwrap().len() as usize;
        stdfs::write(&file, vec![0; size]).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            transfer(backup, &destination),
            Err(StorageError::Corrupt)
        ));
        assert!(destination.join(DB).is_file());
        assert!(!destination.join("lock").exists());
        assert!(RecordStore::open(&destination, Limits::default()).is_err());
        assert_eq!(stdfs::read(file).unwrap(), vec![0; size]);
    }
}
