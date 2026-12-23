//! A9.4: 完成したバックアップを読み取り専用で照合する。
use super::*;
use std::io::{BufReader, Seek};
use std::os::unix::fs::FileExt;

#[derive(Debug, PartialEq, Eq)]
pub struct BackupVerification {
    pub blob_count: usize,
    pub schema_version: i64,
    pub created_at: String,
}

/// 保存済みバックアップの形式・台帳・実体を照合する。復元時の転送は別途照合する。
pub fn verify_backup(
    path: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<BackupVerification> {
    Ok(check_backup(path, max_blobs, max_bytes, timeout)?.verification)
}

pub(super) struct CheckedBackup {
    pub(super) root: OwnedFd,
    pub(super) database: File,
    pub(super) blob_dir: OwnedFd,
    pub(super) inventory: Vec<BackupBlob>,
    pub(super) database_size: u64,
    pub(super) database_sha256: [u8; 32],
    pub(super) total_bytes: u64,
    pub(super) deadline: Instant,
    pub(super) verification: BackupVerification,
}

pub(super) fn check_backup(
    path: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<CheckedBackup> {
    let start = Instant::now();
    let deadline = start
        .checked_add(timeout)
        .ok_or(StorageError::BudgetExceeded)?;
    check_time(deadline)?;

    let root = directory(path)?;
    check_area(&root)?;
    check_root(&root)?;
    let mut marker = [0; 65];
    let mut marker_file = blobs::checked_file(&root, COMPLETE)?;
    if marker_file.metadata()?.len() != marker.len() as u64 {
        return Err(StorageError::Corrupt);
    }
    let marker_before = fingerprint(&marker_file.metadata()?);
    marker_file.read_exact(&mut marker)?;
    let mut manifest = blobs::checked_file(&root, MANIFEST)?;
    let manifest_before = fingerprint(&manifest.metadata()?);
    let manifest_size = manifest.metadata()?.len();
    if manifest_size > manifest_space(max_blobs) {
        return Err(StorageError::BudgetExceeded);
    }
    let manifest_hash = file_hash(&manifest, manifest_size, deadline)?;
    if marker != format!("{}\n", blobs::hex(&manifest_hash)).as_bytes() {
        return Err(StorageError::Corrupt);
    }
    manifest.rewind()?;

    let mut database = blobs::checked_file(&root, DB)?;
    let database_size = database.metadata()?.len();
    if database_size > max_bytes {
        return Err(StorageError::BudgetExceeded);
    }
    let database_before = fingerprint(&database.metadata()?);
    let database_sha256 = file_hash(&database, database_size, deadline)?;
    let conn = open_database(&database)?;
    let budget = BackupBudget {
        blobs: max_blobs,
        bytes: max_bytes,
        snapshot_time: timeout,
    };
    check_format(&conn, SqlInspectionBudget::default().within(start, timeout))?;
    let (mut metadata, inventory, total_bytes) = sql_inspection::run(
        &conn,
        SqlInspectionBudget::default().within(start, timeout),
        || {
            check_database_integrity(&conn)?;
            check_evidence_inventory(&conn)?;
            let (inventory, total_bytes) = inventory(&conn, budget, database_size, deadline)?;
            Ok((BackupMetadata::read(&conn)?, inventory, total_bytes))
        },
    )?;

    // 台帳から生成した正規bytesと比較し、入力の配列長やIDをパス生成に使用しない。
    let mut reader = BufReader::new(&mut manifest);
    manifest_inventory(&inventory, |expected| {
        check_time(deadline)?;
        let mut actual = [0; 64];
        let actual = actual
            .get_mut(..expected.len())
            .ok_or(StorageError::Corrupt)?;
        reader.read_exact(actual)?;
        if actual != expected {
            return Err(StorageError::Corrupt);
        }
        Ok(())
    })?;
    let mut fields = vec![0xa8]; // Blob配列を読み終えた後の固定8キー。
    reader.take(1024).read_to_end(&mut fields)?;
    let cbor::Value::Map(decoded) = cbor::decode(&fields).map_err(|_| StorageError::Corrupt)?
    else {
        return Err(StorageError::Corrupt);
    };
    metadata.created_at = decoded
        .into_iter()
        .find_map(|(name, value)| match (name.as_str(), value) {
            ("created_at", cbor::Value::Text(text)) => Some(text),
            _ => None,
        })
        .ok_or(StorageError::Corrupt)?;
    let canonical_time: Option<String> = conn.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?1, '+0 seconds')",
        [&metadata.created_at],
        |r| r.get(0),
    )?;
    if canonical_time.as_deref() != Some(metadata.created_at.as_str())
        || manifest_fields(&metadata, database_sha256)? != fields
    {
        return Err(StorageError::Corrupt);
    }

    let blob_dir = blobs::blob_directory(&root, "blobs")?;
    let blobs_before = fingerprint(&std::fs::metadata(anchored(&blob_dir, "."))?);
    check_blob_inventory(&blob_dir, &inventory, deadline, false)?;
    check_root(&root)?;
    let reopened_blobs = blobs::blob_directory(&root, "blobs")?;
    if fingerprint(&std::fs::metadata(anchored(&reopened_blobs, "."))?) != blobs_before {
        return Err(StorageError::Corrupt);
    }
    for (name, before) in [
        (DB, database_before),
        (MANIFEST, manifest_before),
        (COMPLETE, marker_before),
    ] {
        if fingerprint(&blobs::checked_file(&root, name)?.metadata()?) != before {
            return Err(StorageError::Corrupt);
        }
    }
    check_time(deadline)?;
    database.rewind()?;
    Ok(CheckedBackup {
        verification: BackupVerification {
            blob_count: inventory.len(),
            schema_version: metadata.schema_version,
            created_at: metadata.created_at,
        },
        root,
        database,
        blob_dir,
        inventory,
        database_size,
        database_sha256,
        total_bytes,
        deadline,
    })
}

// 読取り照合のSQL予算内で呼び出す。破損や外部キー違反は補修しない。
pub(super) fn check_database_integrity(conn: &Connection) -> Result<()> {
    let mut check = conn.prepare("PRAGMA integrity_check(1)")?;
    let mut rows = check.query([])?;
    if rows
        .next()?
        .map(|r| r.get::<_, String>(0))
        .transpose()?
        .as_deref()
        != Some("ok")
        || rows.next()?.is_some()
        || conn.prepare("PRAGMA foreign_key_check")?.exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

fn check_root(root: &OwnedFd) -> Result<()> {
    if blobs::entries(root, &mut 4)? != [COMPLETE, "blobs", DB, MANIFEST] {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

pub(super) fn open_database(database: &File) -> Result<Connection> {
    let mut header = [0; 20];
    database.read_exact_at(&mut header, 0)?;
    if &header[..16] != b"SQLite format 3\0" || header[18..20] != [1, 1] {
        return Err(StorageError::Corrupt);
    }
    // 事前にNOFOLLOWで開いたファイルだけを参照し、journal/WALを作成しない。
    let uri = format!("file:/proc/self/fd/{}?immutable=1", database.as_raw_fd());
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA mmap_size=0;")?;
    Ok(conn)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::storage::tests::Temp;
    use cbor::Value;
    use std::path::PathBuf;

    const TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_BYTES: u64 = 4 * 1024 * 1024;

    pub(in crate::storage::backup) fn completed_backup(temp: &Temp) -> (PathBuf, Id) {
        let mut writer = temp.store().begin().unwrap();
        let body = b"retained test data";
        let id = crate::id::blob_id(body);
        writer.put_blob(id, &body[..]).unwrap();
        writer.finish().unwrap();
        let destination = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &destination,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (destination, id)
    }

    fn replace_manifest(path: &Path, change: impl FnOnce(&mut Vec<(String, Value)>)) {
        let manifest = path.join(MANIFEST);
        let Value::Map(mut entries) = cbor::decode(&std::fs::read(&manifest).unwrap()).unwrap()
        else {
            panic!("expected a manifest map");
        };
        change(&mut entries);
        let bytes = cbor::encode(&Value::Map(entries)).unwrap();
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        std::fs::write(manifest, bytes).unwrap();
        std::fs::write(path.join(COMPLETE), format!("{}\n", blobs::hex(&hash))).unwrap();
    }

    #[test]
    fn completed_backup_is_verified_without_changes_and_within_budget() {
        let temp = Temp::new();
        let (path, _) = completed_backup(&temp);
        let read = || [DB, MANIFEST, COMPLETE].map(|name| std::fs::read(path.join(name)).unwrap());
        let before = read();
        let verification = verify_backup(&path, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(verification.blob_count, 1);
        assert_eq!(verification.schema_version, SCHEMA_VERSION);
        assert!(verification.created_at.ends_with('Z'));
        assert_eq!(read(), before);
        check_root(&directory(&path).unwrap()).unwrap();
        for (blobs, bytes, time) in [
            (0, MAX_BYTES, TIMEOUT),
            (1, 1, TIMEOUT),
            (1, MAX_BYTES, Duration::ZERO),
        ] {
            assert!(matches!(
                verify_backup(&path, blobs, bytes, time),
                Err(StorageError::BudgetExceeded)
            ));
        }
    }

    #[test]
    fn missing_modified_and_unexpected_files_and_symlinks_are_rejected() {
        let temp = Temp::new();
        let (path, blob) = completed_backup(&temp);
        let candidate = path.join("blobs").join(blobs::hex(&blob.bytes));
        let saved = path.with_file_name("saved");
        let verify = || verify_backup(&path, 1, MAX_BYTES, TIMEOUT);
        for file in [
            path.join(COMPLETE),
            path.join(MANIFEST),
            path.join(DB),
            candidate.clone(),
        ] {
            std::fs::rename(&file, &saved).unwrap();
            assert!(verify().is_err(), "missing {file:?}");
            std::os::unix::fs::symlink(&saved, &file).unwrap();
            assert!(verify().is_err(), "linked {file:?}");
            std::fs::remove_file(&file).unwrap();
            std::fs::rename(&saved, &file).unwrap();
        }
        for extra in [path.join("database.sqlite-wal"), path.join("blobs/extra")] {
            std::fs::write(&extra, []).unwrap();
            assert!(verify().is_err(), "extra {extra:?}");
            std::fs::remove_file(extra).unwrap();
        }
        let original = std::fs::read(&candidate).unwrap();
        std::fs::write(candidate, vec![0; original.len()]).unwrap();
        assert!(matches!(verify(), Err(StorageError::Corrupt)));
    }

    #[test]
    fn changed_database_and_resealed_unknown_schema_are_rejected() {
        let temp = Temp::new();
        let (path, _) = completed_backup(&temp);
        let database = path.join(DB);
        let conn = Connection::open(&database).unwrap();
        conn.pragma_update(None, "application_id", 1).unwrap();
        drop(conn);
        assert!(matches!(
            verify_backup(&path, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));

        let conn = Connection::open(&database).unwrap();
        conn.pragma_update(None, "user_version", i32::MAX).unwrap();
        drop(conn);
        let hash = Sha256::digest(std::fs::read(&database).unwrap());
        replace_manifest(&path, |entries| {
            for (name, value) in entries {
                match name.as_str() {
                    "database_sha256" => *value = Value::Bytes(hash.to_vec()),
                    "storage_schema_version" => *value = Value::Int(i64::from(i32::MAX)),
                    _ => (),
                }
            }
        });
        assert!(matches!(
            verify_backup(&path, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
    }

    #[test]
    fn a_new_complete_hash_does_not_validate_false_manifest_claims() {
        let temp = Temp::new();
        let (path, _) = completed_backup(&temp);
        let original = std::fs::read(path.join(MANIFEST)).unwrap();
        for key in [
            "format",
            "created_at",
            "database_sha256",
            "storage_schema_version",
            "blobs",
        ] {
            std::fs::write(path.join(MANIFEST), &original).unwrap();
            replace_manifest(&path, |entries| {
                let (_, value) = entries.iter_mut().find(|(name, _)| name == key).unwrap();
                match value {
                    Value::Array(list) => list.push(list[0].clone()),
                    Value::Bytes(bytes) => bytes[0] ^= 1,
                    Value::Int(number) => *number += 1,
                    Value::Text(text) => *text = "2026-02-30T00:00:00.000Z".into(),
                    _ => panic!("unexpected field type"),
                }
            });
            assert!(
                matches!(
                    verify_backup(&path, 10, MAX_BYTES, TIMEOUT),
                    Err(StorageError::Corrupt)
                ),
                "{key}"
            );
        }
    }
}
