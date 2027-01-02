//! A9.4: 検査済みバックアップの転送と復元先の手動確認待ちの記録。
use super::{verify::CheckedBackup, *};
use std::io::Seek;

mod disclosures;

// 通常schemaの連番ではない。旧版を含む通常起動・バックアップ照合は拒否する。
const RELIST_STAGING_VERSION: i64 = -1;
// 分離済みでもnamespace更新・通常schemaへの接続が未完了の専用形式。
const RELIST_DETACHED_VERSION: i64 = -2;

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
    let _target = transfer(&backup, destination)?;
    Ok(backup.verification)
}

#[derive(Debug, PartialEq, Eq)]
pub struct PreparedRestoreReview {
    pub backup: BackupVerification,
    pub namespace: [u8; 32],
    pub generation: i64,
    pub disclosure_scopes: usize,
    /// 同じ復元処理内の失効判定時点。保存済み観測時刻や同期成功時刻ではない。
    pub progress_checked_at: Option<String>,
    /// 個別の裏付けがない現行許可。空であっても復元再開の許可ではない。
    pub legacy_public_observations: Vec<LegacyPublicObservationReview>,
}

/// 検査・転送後に復元先の内部namespaceを更新し、手動確認待ちを記録する。
/// 後続の公開側の再構築までlockを作らず、通常起動と明示再開を許さない。
pub fn prepare_backup_restore_for_review(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<PreparedRestoreReview> {
    prepare_review(source, destination, max_blobs, max_bytes, timeout, None)
}

/// 手動確認待ちを記録した復元先で、通常保存Recordの評価と公開用索引を作り直す。
/// 起動用lockを作らず、評価の途中・完了後とも外部から利用可能にしない。
pub fn rebuild_backup_restore_for_review(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
    limits: EvaluationLimits,
) -> Result<PreparedRestoreReview> {
    prepare_review(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        Some(limits),
    )
}

fn prepare_review(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
    evaluation: Option<EvaluationLimits>,
) -> Result<PreparedRestoreReview> {
    let backup = verify::check_backup(source, max_blobs, max_bytes, timeout)?;
    let deadline = backup.deadline;
    let target = transfer(&backup, destination)?;
    // 再評価用Storeも同じguardを共有し、確定後再検査まで解除しない。
    let guard = Arc::new(DataLock(target.try_clone()?));
    fs::flock(&guard.0, FlockOperation::NonBlockingLockExclusive)?;
    let database = blobs::checked_file(&target, DB)?;
    check_relist_database_inode(&target, destination, &database)?;
    let original = verify::open_database(&backup.database)?;
    check_time(deadline)?;
    let mut conn = connection(&target, false)?;
    configure(&conn)?;
    let review = mark_restore_for_review_with_clock(
        &mut conn,
        deadline,
        &backup.verification.created_at,
        |bytes| check_capacity(&target, Limits::default(), bytes),
        |tx| {
            check_restore_submission_token_layout(tx, deadline)?;
            check_ordinary_saved_settings(tx, &original, deadline)?;
            disclosures::check_saved_copy(tx, &original, deadline)?;
            check_ordinary_inheritance_copy(tx, &original, deadline)?;
            check_ordinary_source_layout(tx, &original, false, deadline)?;
            check_ordinary_storage_layout(tx, &original, false, false, deadline)?;
            check_ordinary_identity_copy(tx, &original, deadline)?;
            check_inspection_copy(tx, &original, deadline)?;
            check_evaluation_copy(tx, &original, deadline)?;
            check_ordinary_evaluation_rows(tx, &original, deadline)?;
            check_ordinary_record_copy(tx, &original, deadline)?;
            check_ordinary_blob_ledger_copy(tx, &original, deadline)?;
            check_blob_hold_rows(tx, &original, deadline)?;
            check_ordinary_source_copy(tx, &original, deadline)?;
            check_submission_token_copy(tx, &original, deadline, false)?;
            check_submission_rows(tx, &original, deadline)
        },
        |tx, review, progress_checked_at| {
            let prepared = review.is_some();
            check_restore_submission_token_layout(tx, deadline)?;
            check_submission_token_copy(tx, &original, deadline, false)?;
            check_ordinary_source_layout(tx, &original, !prepared, deadline)?;
            check_ordinary_storage_layout(tx, &original, !prepared, prepared, deadline)?;
            if prepared {
                check_ordinary_source_rows(tx, &original, deadline)?;
                check_ordinary_progress_result(
                    tx,
                    &original,
                    &backup.verification,
                    progress_checked_at,
                    deadline,
                )?;
                check_ordinary_coverage_empty(tx, deadline)?;
                discard_restored_inspection(tx, deadline)?;
                check_restored_inspection_reset(tx, &original, deadline)?;
                discard_restored_evaluation_progress(tx, deadline)?;
                check_restored_evaluation_reset(tx, &original, None, deadline)?;
                revoke_restored_submission_tokens(tx, deadline)?;
                check_reviewed_submission_rows(tx, &original, deadline)?;
                check_ordinary_saved_settings(tx, &original, deadline)?;
                check_reviewed_blob_ledger_rows(tx, &original, deadline)?;
                check_blob_hold_rows(tx, &original, deadline)?;
                check_reviewed_record_evidence_rows(tx, &original, deadline)?;
                check_reviewed_relist_inheritance(tx, &original, deadline)?;
            } else {
                check_ordinary_source_copy(tx, &original, deadline)?;
                check_candidate_coverage_copy(tx, &original, deadline)?;
                check_inspection_copy(tx, &original, deadline)?;
                check_evaluation_copy(tx, &original, deadline)?;
                check_ordinary_record_copy(tx, &original, deadline)?;
                check_ordinary_blob_ledger_copy(tx, &original, deadline)?;
                check_blob_hold_rows(tx, &original, deadline)?;
                check_submission_rows(tx, &original, deadline)?;
                check_ordinary_saved_settings(tx, &original, deadline)?;
                disclosures::check_saved_copy(tx, &original, deadline)?;
                check_ordinary_inheritance_copy(tx, &original, deadline)?;
            }
            check_ordinary_evaluation_rows(tx, &original, deadline)?;
            disclosures::check_listing_members(tx, deadline)?;
            if let Some(review) = review {
                check_ordinary_review_identity(
                    tx,
                    &original,
                    false,
                    (review.0, review.1),
                    deadline,
                )?;
            } else {
                check_ordinary_identity_copy(tx, &original, deadline)?;
            }
            // 分離前の準備形式では元資格の状態を変えない。
            recheck_original_database(&backup)?;
            check_relist_database_inode(&target, destination, &database)
        },
    );
    let (review, progress_checked_at) = match review {
        Ok(review) => review,
        Err(StorageError::RestoreRelistPending) => {
            // 確定した準備領域を、元バックアップの照合結果から独立に再検査する。
            (|| {
                original
                    .close()
                    .map_err(|(_, error)| StorageError::Sql(error))?;
                recheck_relist_staging(&mut conn, &backup.verification, deadline)?;
                conn.close()
                    .map_err(|(_, error)| StorageError::Sql(error))?;
                sync_restore_target(&target, destination, deadline)
            })()
            .map_err(|error| StorageError::RestoreReviewCommittedUnverified(Box::new(error)))?;
            return Err(StorageError::RestoreRelistPending);
        }
        Err(error) => return Err(error),
    };
    let (namespace, generation, disclosure_scopes, legacy_public_observations) = review;
    let generation = (|| {
        original
            .close()
            .map_err(|(_, error)| StorageError::Sql(error))?;
        let rebuilt = evaluation.is_some();
        let generation = match evaluation {
            Some(limits) => rebuild_evaluation(conn, &target, guard.clone(), limits, deadline)?,
            None => {
                conn.close()
                    .map_err(|(_, error)| StorageError::Sql(error))?;
                generation
            }
        };
        check_relist_database_inode(&target, destination, &database)?;
        database.sync_all()?;
        fs::fsync(&target)?;
        let before = fingerprint(&database.metadata()?);
        check_reopened_relist_identity(&target, destination, &database, &before)?;
        check_reopened_ordinary_review(
            &target,
            destination,
            &backup,
            rebuilt,
            (namespace, generation),
            progress_checked_at.as_deref(),
        )?;
        check_reopened_relist_identity(&target, destination, &database, &before)?;
        check_time(deadline)?;
        Ok(generation)
    })()
    .map_err(|error| StorageError::RestoreReviewCommittedUnverified(Box::new(error)))?;
    Ok(PreparedRestoreReview {
        backup: backup.verification,
        namespace,
        generation,
        disclosure_scopes,
        progress_checked_at,
        legacy_public_observations,
    })
}

/// 元の作成版を管理者が確認して指定する。表の欠損から自動判定しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyRelistStagingFormat {
    CandidatesOnly,
    ListingEvidence,
    ObservationEvidence,
    ProgressEvidence,
    FetchEvidence,
}

impl LegacyRelistStagingFormat {
    fn tables(self) -> usize {
        match self {
            Self::CandidatesOnly => 1,
            Self::ListingEvidence => 2,
            Self::ObservationEvidence => 3,
            Self::ProgressEvidence => 5,
            Self::FetchEvidence => 7,
        }
    }
}

/// 旧準備領域へ不足する保全表だけを追加する。成功後も専用形式であり、
/// 通常起動・公開・同期・復元完了を許可しない。元バックアップは読取り専用。
pub fn upgrade_legacy_relist_staging(
    source: &Path,
    destination: &Path,
    format: LegacyRelistStagingFormat,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    with_checked_relist_staging(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        RELIST_STAGING_VERSION,
        |conn, backup, target| {
            let original = verify::open_database(&backup.database)?;
            inspect_relist_staging(
                conn,
                &backup.verification,
                backup.deadline,
                Some((format, &original)),
                |bytes| {
                    recheck_original_database(backup)?;
                    check_capacity(target, Limits::default(), bytes)
                },
            )
        },
    )
}

/// 現専用形式で、旧履歴を残して運用台帳から分離できるかを試行する。
/// 成否によらず巻き戻す。復元の確定や通常起動の許可ではない。
pub fn verify_relist_staging_detachment(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    with_checked_relist_staging(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        RELIST_STAGING_VERSION,
        |conn, backup, target| {
            let original = verify::open_database(&backup.database)?;
            trial_relist_detachment(
                conn,
                &backup.verification,
                &original,
                backup.deadline,
                || {
                    recheck_original_database(backup)?;
                    let size = blobs::checked_file(target, DB)?.metadata()?.len();
                    check_capacity(target, Limits::default(), size.saturating_mul(2))
                },
            )
        },
    )
}

/// 元バックアップと再照合し、分離済み専用形式を永続化する。
/// 通常schema・復元完了・起動許可ではない。元バックアップは変更しない。
pub fn persist_relist_staging_detachment(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    with_checked_relist_staging(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        RELIST_STAGING_VERSION,
        |conn, backup, target| {
            let original = verify::open_database(&backup.database)?;
            relist_detachment(
                conn,
                &backup.verification,
                &original,
                backup.deadline,
                true,
                || {
                    recheck_original_database(backup)?;
                    let size = blobs::checked_file(target, DB)?.metadata()?.len();
                    check_capacity(target, Limits::default(), size.saturating_mul(2))
                },
                || recheck_original_database(backup),
            )
        },
    )
}

/// 分離済み専用形式を再度開き、元バックアップを基準に独立再検査する。
/// 元schema番号を確定せず、旧台帳を復元先の運用台帳へ書き戻さない。
pub fn verify_detached_relist_staging(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    with_checked_relist_staging(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        RELIST_DETACHED_VERSION,
        |conn, backup, _| {
            let original = verify::open_database(&backup.database)?;
            recheck_detached_relist(conn, &backup.verification, &original, backup.deadline)?;
            recheck_original_database(backup)
        },
    )
}

/// 分離済み領域で通常復元と同じ内部・開示namespaceの更新を試行する。
/// 成否によらず巻き戻す。通常schemaへの接続・起動許可ではない。
pub fn verify_detached_relist_review_transition(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    trial_detached_relist_review_transition(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        false,
        check_restore_target_identity,
    )
}

/// 元schema 41〜57に限り、新形式の保全範囲と再照合待ちの分離を試行する。
/// 成否によらず巻き戻し、通常起動・復元完了は許可しない。
pub fn verify_detached_relist_normal_layout(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    trial_detached_relist_review_transition(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        true,
        check_restore_target_identity,
    )
}

/// 分離済み形式-2だけを新形式58へ永続化し、同じ領域排他の下で独立再検査する。
/// 成功しても通常起動・配信・同期・復元完了の許可ではない。
/// commit以降の失敗は旧形式への復帰を意味しない。再移行せず保全・再検査する。
pub fn persist_detached_relist_normal_layout(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    persist_relist_layout(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        |_| Ok(()),
        || Ok(()),
    )
}

fn persist_relist_layout(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
    before_commit: impl FnOnce(&Transaction<'_>) -> Result<()>,
    after_close: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let (backup, target) =
        checked_relist_staging_target(source, destination, max_blobs, max_bytes, timeout)?;
    // 正当な更新で変化するmtime・サイズではなく、保持したDBのinodeを束縛する。
    let database = blobs::checked_file(&target, DB)?;
    let mut conn = connection(&target, false)?;
    if source_registry::schema_version(&conn)? != RELIST_DETACHED_VERSION {
        return Err(StorageError::UnsupportedFormat);
    }
    configure(&conn)?;
    check_relist_database_inode(&target, destination, &database)?;
    let original = verify::open_database(&backup.database)?;
    let report = checked_detached_relist_transition(&mut conn, &backup, &target, &original, true)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let result =
        prepare_checked_relist_review_transition(&tx, &backup, &original, &report, true, || {
            before_commit(&tx)?;
            check_relist_database_inode(&target, destination, &database)
        });
    if let Err(error) = result {
        tx.rollback()?;
        return Err(error);
    }
    // SQLiteがcommit失敗を返した場合も、旧状態の永続性をここでは断定しない。
    tx.commit().map_err(|error| {
        StorageError::RestoreRelistCommitUnconfirmed(Box::new(StorageError::Sql(error)))
    })?;

    // commit成功後は自動巻戻し・再移行を行わない。close、fsync、再openの
    // いずれかに失敗しても、独立検査未完了として区別する。
    (|| {
        conn.close()
            .map_err(|(_, error)| StorageError::Sql(error))?;
        after_close()?;
        check_relist_database_inode(&target, destination, &database)?;
        database.sync_all()?;
        fs::fsync(&target)?;
        let before = fingerprint(&database.metadata()?);
        check_reopened_relist_identity(&target, destination, &database, &before)?;
        check_reopened_relist_review(&target, destination, &backup)?;
        check_reopened_relist_identity(&target, destination, &database, &before)?;
        check_time(backup.deadline)
    })()
    .map_err(|error| StorageError::RestoreRelistCommittedUnverified(Box::new(error)))
}

fn check_relist_database_inode(
    target: &OwnedFd,
    destination: &Path,
    database: &File,
) -> Result<()> {
    check_restore_target_identity(target, destination)?;
    let held = database.metadata()?;
    check_files(target)?;
    let present = std::fs::symlink_metadata(anchored(target, DB))?;
    if (held.dev(), held.ino()) != (present.dev(), present.ino()) {
        return Err(StorageError::UnsafePath);
    }
    Ok(())
}

/// 新形式58として保存済みの領域を再openし、元バックアップと独立再照合する。
/// 通常利用・復元完了の許可ではない。未確定形式や中断残存物を補修しない。
pub fn verify_reviewed_relist_normal_layout(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    let backup = verify::check_backup(source, max_blobs, max_bytes, timeout)?;
    let target = directory(destination)?;
    check_separate_destination(&backup.root, &target)?;
    check_area(&target)?;
    fs::flock(&target, FlockOperation::NonBlockingLockExclusive)?;
    check_reopened_relist_review(&target, destination, &backup)
}

fn check_reopened_relist_review(
    target: &OwnedFd,
    destination: &Path,
    backup: &CheckedBackup,
) -> Result<()> {
    with_reopened_relist_database(
        target,
        destination,
        backup.deadline,
        RELIST_HISTORY_SCHEMA_VERSION,
        |blobs, _| check_blob_inventory(blobs, &backup.inventory, backup.deadline, false),
        |conn, _, _| {
            let original = verify::open_database(&backup.database)?;
            check_independent_relist_review_transition(conn, backup, &original)?;
            Ok(())
        },
    )
}

// 通常復元は元のschemaを維持する。初回58専用の候補・保全表は要求しない。
fn check_reopened_ordinary_review(
    target: &OwnedFd,
    destination: &Path,
    backup: &CheckedBackup,
    rebuilt: bool,
    expected: ([u8; 32], i64),
    progress_checked_at: Option<&str>,
) -> Result<()> {
    with_reopened_relist_database(
        target,
        destination,
        backup.deadline,
        backup.verification.schema_version,
        |blobs, _| check_blob_inventory(blobs, &backup.inventory, backup.deadline, false),
        |conn, _, _| {
            let original = verify::open_database(&backup.database)?;
            let result = (|| {
                recheck_original_database(backup)?;
                check_restore_submission_token_layout(conn, backup.deadline)?;
                check_ordinary_storage_layout(conn, &original, false, true, backup.deadline)?;
                check_reviewed_submission_rows(conn, &original, backup.deadline)?;
                check_ordinary_saved_settings(conn, &original, backup.deadline)?;
                check_ordinary_source_layout(conn, &original, false, backup.deadline)?;
                check_ordinary_source_rows(conn, &original, backup.deadline)?;
                check_ordinary_progress_result(
                    conn,
                    &original,
                    &backup.verification,
                    progress_checked_at,
                    backup.deadline,
                )?;
                check_ordinary_coverage_empty(conn, backup.deadline)?;
                check_restored_inspection_reset(conn, &original, backup.deadline)?;
                check_restored_evaluation_reset(
                    conn,
                    &original,
                    rebuilt.then_some(expected.1),
                    backup.deadline,
                )?;
                // 再評価で生成される根拠や派生台帳と、変更しないBlob台帳を区別する。
                check_reviewed_blob_ledger_rows(conn, &original, backup.deadline)?;
                check_blob_hold_rows(conn, &original, backup.deadline)?;
                checked_hold_generations(conn, backup.deadline)?;
                check_initial_relist_records(conn, Limits::default(), backup.deadline)?;
                check_reviewed_record_rows(conn, &original, rebuilt, backup.deadline)?;
                if rebuilt {
                    check_rebuilt_record_inputs(
                        conn,
                        &original,
                        &backup.inventory,
                        backup.deadline,
                    )?;
                    evaluation::check_restored_evaluation(
                        conn,
                        &original,
                        &backup.inventory,
                        backup.deadline,
                    )?;
                    disclosures::check_rebuilt_projection(conn, &original, backup.deadline)?;
                } else {
                    check_ordinary_evaluation_rows(conn, &original, backup.deadline)?;
                }
                disclosures::check_ordinary_reviewed(conn, &original, rebuilt, backup.deadline)?;
                disclosures::check_listing_members(conn, backup.deadline)?;
                check_ordinary_review_identity(
                    conn,
                    &original,
                    rebuilt,
                    expected,
                    backup.deadline,
                )?;
                check_reviewed_ordinary_inheritance(conn, &original, backup.deadline)?;
                recheck_original_database(backup)
            })();
            original
                .close()
                .map_err(|(_, error)| StorageError::Sql(error))?;
            result
        },
    )
}

// 更新前・候補保存時は起動印も全監査行も元のまま保持する。
// 旧形式の現世代が復元監査であることは要求せず、全旧履歴の局所条件を共用する。
fn check_ordinary_identity_copy(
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
            let (namespace, generation, state, implementation): ([u8; 32], i64, String, String) =
                original.query_row(
                    "SELECT namespace,generation,state,implementation FROM storage_state
                     WHERE singleton=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?;
            let last: Option<String> = original
                .query_row(
                    "SELECT new_state FROM history WHERE generation=?1 AND namespace=?2",
                    params![generation, namespace],
                    |row| row.get(0),
                )
                .optional()?;
            if generation < 0
                || implementation != IMPLEMENTATION
                || !["clean", "running"].contains(&state.as_str())
                || last.as_deref().map(audit_storage_state) != Some(state.as_str())
                || original.query_row("SELECT count(*) FROM storage_state", [], |row| {
                    row.get::<_, u64>(0)
                })? != 1
            {
                return Err(StorageError::Corrupt);
            }
            check_initial_history_rows(original, generation, deadline)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for query in [
                "SELECT * FROM storage_state ORDER BY singleton",
                "SELECT * FROM history ORDER BY generation",
            ] {
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            Ok(())
        })
    })
}

// 旧管理履歴は全行維持する。再評価で増える世代を復元世代と混同しない。
fn check_ordinary_review_identity(
    conn: &Connection,
    original: &Connection,
    rebuilt: bool,
    expected: ([u8; 32], i64),
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let (old_namespace, old_generation, old_state): ([u8; 32], i64, String) = original
                .query_row(
                    "SELECT namespace,generation,state FROM storage_state WHERE singleton=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
            let restore_generation = old_generation.checked_add(1).ok_or(StorageError::Corrupt)?;
            let (namespace, generation, state, implementation): ([u8; 32], i64, String, String) =
                conn.query_row(
                    "SELECT namespace,generation,state,implementation FROM storage_state WHERE singleton=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?;
            if (namespace, generation) != expected
                || namespace == old_namespace
                || state != "running"
                || implementation != IMPLEMENTATION
                || (!rebuilt && generation != restore_generation)
                || (rebuilt && generation <= restore_generation)
                || original
                    .prepare("SELECT 1 FROM history WHERE namespace=?1 OR generation>=?2")?
                    .exists(params![namespace, restore_generation])?
            {
                return Err(StorageError::Corrupt);
            }
            let entry: (String, String) = conn.query_row(
                "SELECT actor,at FROM history WHERE generation=?1 AND namespace=?2
                 AND target IS NULL AND old_state=?3 AND new_state='running'
                 AND reason='restore_pending_review' AND rules='lngnb-validation-1'",
                params![restore_generation, namespace, old_state],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if !valid_audit_actor(&entry.0) || !crate::replication::listing::valid_expiry(&entry.1)
            {
                return Err(StorageError::Corrupt);
            }
            let mut left = original.prepare("SELECT * FROM history ORDER BY generation")?;
            let mut right = conn.prepare(&format!(
                "SELECT * FROM history WHERE generation<{restore_generation} ORDER BY generation"
            ))?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            check_initial_history_rows(conn, generation, deadline)?;
            if rebuilt {
                check_rebuilt_evaluation_audit(
                    conn,
                    original,
                    restore_generation,
                    generation,
                    &entry.0,
                    deadline,
                )?;
            }
            Ok(())
        })
    })
}

// 新規監査は元DBと再評価後の保存評価行の差分から期待値を導出する。
// 評価結果の正しさ自体を証明する検査ではない。呼出側のSQL予算内で実行する。
fn check_rebuilt_evaluation_audit(
    conn: &Connection,
    original: &Connection,
    restore_generation: i64,
    generation: i64,
    actor: &str,
    deadline: Instant,
) -> Result<()> {
    if !conn
        .prepare(
            "SELECT 1 FROM evaluation_state
             WHERE singleton=1 AND dirty=0 AND generation=?1",
        )?
        .exists([generation])?
        || conn
            .prepare(
                "SELECT 1 FROM records r LEFT JOIN evaluations e ON e.record_id=r.id
                 WHERE e.record_id IS NULL
                 UNION ALL
                 SELECT 1 FROM evaluations e LEFT JOIN records r ON r.id=e.record_id
                 WHERE r.id IS NULL
                 UNION ALL
                 SELECT 1 FROM evaluations GROUP BY record_id HAVING count(*)<>1",
            )?
            .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut before = original.prepare(
        "SELECT record_id,validation,payload,reason,related,payload_reason
         FROM evaluations WHERE record_id=?1",
    )?;
    let mut after = conn.prepare(
        "SELECT record_id,validation,payload,reason,related,payload_reason
         FROM evaluations ORDER BY record_id",
    )?;
    let mut inputs = after.query([])?;
    let mut history = conn.prepare(
        "SELECT target,old_state,new_state,reason,actor FROM history
         WHERE generation>?1 ORDER BY generation",
    )?;
    let mut audits = history.query([restore_generation])?;
    while let Some(row) = inputs.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        let id: [u8; 32] = row.get(0)?;
        let new = restored_evaluation_audit_value(row, &mut bytes)?;
        let mut old_rows = before.query([id])?;
        let old = if let Some(row) = old_rows.next()? {
            restored_evaluation_audit_value(row, &mut bytes)?
        } else {
            "unevaluated".to_owned()
        };
        if old == new {
            continue;
        }
        let audit = audits.next()?.ok_or(StorageError::Corrupt)?;
        check_rebuilt_audit_entry(
            audit,
            Some(id),
            &old,
            &new,
            "record_dependency_evaluation",
            actor,
        )?;
    }
    let audit = audits.next()?.ok_or(StorageError::Corrupt)?;
    check_rebuilt_audit_entry(
        audit,
        None,
        "evaluation_pending",
        "evaluated_local_only",
        "revalidate_dependencies_and_payloads",
        actor,
    )?;
    if audits.next()?.is_some() {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// publishの監査文字列はrelatedのOption<Vec<u8>>のDebug表現を含む。
// 元・新評価行の保存値を比較し、未評価行をNULLの評価値と混同しない。
fn restored_evaluation_audit_value(row: &rusqlite::Row<'_>, bytes: &mut u64) -> Result<String> {
    use rusqlite::types::ValueRef;

    for index in 0..6 {
        let length = match row.get_ref(index)? {
            ValueRef::Null => 0,
            ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
            _ => return Err(StorageError::Corrupt),
        };
        *bytes = bytes
            .checked_sub(length)
            .ok_or(StorageError::BudgetExceeded)?;
    }
    let validation: String = row.get(1)?;
    let payload: Option<String> = row.get(2)?;
    let reason: Option<String> = row.get(3)?;
    let related: Option<Vec<u8>> = row.get(4)?;
    let payload_reason: Option<String> = row.get(5)?;
    Ok(format!(
        "{}:{}:{}:{:?}:{}",
        validation,
        payload.as_deref().unwrap_or("none"),
        reason.as_deref().unwrap_or("none"),
        related,
        payload_reason.as_deref().unwrap_or("none")
    ))
}

fn check_rebuilt_audit_entry(
    row: &rusqlite::Row<'_>,
    target: Option<[u8; 32]>,
    old: &str,
    new: &str,
    reason: &str,
    actor: &str,
) -> Result<()> {
    if row.get::<_, Option<[u8; 32]>>(0)? != target
        || row.get::<_, String>(1)? != old
        || row.get::<_, String>(2)? != new
        || row.get::<_, String>(3)? != reason
        || row.get::<_, String>(4)? != actor
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

/// 新形式58の初回手動確認待ちDBを局所検査する。元バックアップとの全件比較、
/// Blob実体照合や通常利用の許可ではない。検査結果を保存しない。
pub fn verify_initial_relist_local_layout(destination: &Path, timeout: Duration) -> Result<()> {
    let deadline = deadline_after(timeout)?;
    let target = directory(destination)?;
    check_area(&target)?;
    fs::flock(&target, FlockOperation::NonBlockingLockExclusive)?;
    with_reopened_relist_database(
        &target,
        destination,
        deadline,
        RELIST_HISTORY_SCHEMA_VERSION,
        |_, _| Ok(()),
        |conn, _, _| check_initial_relist_review(conn, deadline),
    )
}

/// 初回手動確認待ちの局所DB・全保存Record・現在のBlob台帳に対する実体照合。
/// 元バックアップとの全件比較や通常利用の許可ではない。
pub fn verify_initial_relist_local_contents(
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<()> {
    let deadline = deadline_after(timeout)?;
    let target = directory(destination)?;
    check_area(&target)?;
    fs::flock(&target, FlockOperation::NonBlockingLockExclusive)?;
    let budget = BackupBudget {
        blobs: max_blobs,
        bytes: max_bytes,
        snapshot_time: timeout,
    };
    with_reopened_relist_database(
        &target,
        destination,
        deadline,
        RELIST_HISTORY_SCHEMA_VERSION,
        |_, db_bytes| {
            if db_bytes > max_bytes {
                return Err(StorageError::BudgetExceeded);
            }
            Ok(())
        },
        |conn, blobs, db_bytes| {
            check_initial_relist_review(conn, deadline)?;
            check_initial_relist_records(conn, Limits::default(), deadline)?;
            let now = Instant::now();
            let (expected, _) = sql_inspection::run(
                conn,
                SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now)),
                || {
                    check_evidence_inventory(conn)?;
                    inventory(conn, budget, db_bytes, deadline)
                },
            )?;
            check_blob_inventory(blobs, &expected, deadline, false)
        },
    )
}

// Recordの署名・形式・期待IDと隔離コピーの本文参照を通常起動検査と共用する。
// 依存関係の再評価、全件保全の証明、公開許可ではない。
fn check_initial_relist_records(
    conn: &Connection,
    limits: Limits,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        // 派生viewの置換で検査対象を減らさず、通常と隔離の各コピーを列挙する。
        RecordStore::check_stored_records(
            conn,
            limits,
            "SELECT id AS scan_key,length(bytes) AS size FROM records
             UNION ALL SELECT CAST(id || x'01' AS BLOB),length(bytes) FROM quarantine_records
             ORDER BY scan_key",
            || check_time(deadline),
        )
    })
}

// 既存の作成DDLから比較基準を得る。他のschema群の互換性判定には使わない。
fn check_initial_relist_storage_layout(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    prepare_initial_schema(&tx)?;
    source_listing::prepare_relist_reference_schema(&tx)?;
    tx.execute_batch(disclosures::ARCHIVE_SCHEMA)?;
    // 通常初期化時ではなく、復元で再設定した不変triggerの保存定義を比較する。
    tx.execute_batch("DROP TRIGGER disclosure_history_no_delete;")?;
    tx.execute_batch(disclosures::RESTORED_HISTORY_DELETE_TRIGGER)?;
    // 監査継承表は存在する場合だけ正当なDDLを比較基準に加える。
    // 欠損した一部のobjectを「表なし」とみなさない。
    if publication_history::check_layout(conn)? {
        for definition in publication_history::INHERITANCE_SCHEMA {
            tx.execute_batch(definition)?;
        }
    }
    tx.commit()?;
    // 一次表・根拠・起動状態・管理監査・保持整理・投稿受付・公開来歴・
    // 同期設定・評価作業・開示関連の保存構造を共用する。
    const TARGETS: &str = "VALUES ('records'),('quarantine_records'),('quarantine_admissions'),
        ('stored_record_sizes'),('blob_objects'),('blobs'),('blob_failures'),('known_invalid'),
        ('record_inspection'),('blob_inspection_inventory'),('blob_inspection_files'),
        ('manual_blob_holds'),('temporary_blob_holds'),('open_blob_charges'),
        ('blob_cleanup_plans'),('blob_cleanup_runs'),('blob_receipt_facts'),
        ('quarantine_blob_usage'),('submission_tokens'),('submission_token_scope'),
        ('submission_receipts'),('submission_rate_events'),('auto_publication_changes'),
        ('revision_first_receipts'),('publication_changes'),('pin_changes'),
        ('history_pin_by_knowledge'),('admin_config'),('history_admin_config'),
        ('history_blob_retention'),('replication_sources'),('replication_schedules'),
        ('replication_public_sources'),('replication_public_scopes'),
        ('storage_state'),('history'),
        ('evaluation_state'),('evaluation_blob_input'),('evaluation_blob_facts'),
        ('evaluation_input'),('evaluation_nodes'),('evaluation_job'),('evaluation_work'),
        ('parent_edges'),('evaluations'),('disclosure_records'),('disclosure_generations'),
        ('disclosure_history'),('disclosure_heads'),('metadata_search_index'),
        ('record_listing_members')";
    check_restore_storage_objects(conn, &reference, TARGETS, deadline)
}

// 通常復元の旧schemaでも投稿資格二表のDDLは共通である。
// 初回58固有の保全表・退役表を旧schemaに要求しない。
fn check_restore_submission_token_layout(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    prepare_initial_schema(&tx)?;
    tx.commit()?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        check_restore_storage_objects(
            conn,
            &reference,
            "VALUES ('submission_tokens'),('submission_token_scope')",
            deadline,
        )
    })
}

// 候補保存は転送点を維持するだけで、旧領域の検査結果を採用しない。
fn check_inspection_copy(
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
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for query in [
                "SELECT * FROM record_inspection ORDER BY singleton",
                "SELECT * FROM blob_inspection_inventory ORDER BY singleton",
                "SELECT * FROM blob_inspection_files ORDER BY area,name",
            ] {
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            check_time(deadline)
        })
    })
}

// 旧領域のファイル指紋・検査済み位置は新領域の検査を証明しない。
// 一次データの変更epochと旧検査の監査履歴は維持し、完了印を含む
// 全検査進捗を無効化する。候補保存や単なる転送では呼ばない。
fn discard_restored_inspection(tx: &Transaction<'_>, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    if tx.execute(
        "UPDATE record_inspection SET phase='idle',cursor=NULL,
         checked_records=0,checked_bytes=0,checkpoint_generation=NULL,
         checked_blob_files=0,checked_blob_bytes=0 WHERE singleton=1",
        [],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    tx.execute_batch("DELETE FROM blob_inspection_files; DELETE FROM blob_inspection_inventory;")?;
    check_time(deadline)
}

// 初回58の局所条件と元DB付き照合で共用する。元なしではepochの元値を証明しない。
// 呼出側のSQL予算内で実行し、読取りで再消去・再検査済み扱いはしない。
fn check_inspection_reset_local(
    conn: &Connection,
    expected_epoch: Option<i64>,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let valid: bool = conn.query_row(
        "SELECT (SELECT count(*) FROM record_inspection)=1
             AND EXISTS(SELECT 1 FROM record_inspection WHERE singleton=1
               AND (?1 IS NULL OR source_epoch=?1) AND source_epoch>=0 AND phase='idle'
               AND cursor IS NULL AND checked_records=0 AND checked_bytes=0
               AND checkpoint_generation IS NULL AND checked_blob_files=0 AND checked_blob_bytes=0)
             AND NOT EXISTS(SELECT 1 FROM blob_inspection_inventory)
             AND NOT EXISTS(SELECT 1 FROM blob_inspection_files)",
        [expected_epoch],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 確定前と確定後の同じ期待値。元の変更epochも保全する。
fn check_restored_inspection_reset(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let epoch: i64 = sql_inspection::run(original, budget, || {
        Ok(original.query_row(
            "SELECT source_epoch FROM record_inspection WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)
    })?;
    sql_inspection::run(conn, budget, || {
        check_inspection_reset_local(conn, Some(epoch), deadline)
    })
}

// 初回58に更新する前の作業台帳は元の通常版DDLのまま。
// 形式-2の独立保全表はこれら7表を参照しない。双方の構造を先に検査し、
// 追加列等を保存行の相違と混同せず、未知triggerの実行前にも拒否する。
fn check_relist_evaluation_work_layout(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let version = source_registry::schema_version(original)?;
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    source_listing::prepare_ordinary_reference_schema(&tx, version)?;
    tx.commit()?;
    const TARGETS: &str = "VALUES ('evaluation_state'),('evaluation_input'),('evaluation_nodes'),
        ('evaluation_blob_input'),('evaluation_blob_facts'),('evaluation_job'),('evaluation_work')";
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(original, budget, || {
        check_restore_storage_objects(original, &reference, TARGETS, deadline)
    })?;
    sql_inspection::run(conn, budget, || {
        check_restore_storage_objects(conn, &reference, TARGETS, deadline)
    })
}

// 転送時の状態・作業行を保存し、候補保存時も旧領域の進捗を変更しない。
fn check_evaluation_copy(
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
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for query in [
                "SELECT * FROM evaluation_state ORDER BY singleton",
                "SELECT * FROM evaluation_input ORDER BY singleton",
                "SELECT * FROM evaluation_nodes ORDER BY record_id",
                "SELECT * FROM evaluation_blob_input ORDER BY singleton",
                "SELECT * FROM evaluation_blob_facts ORDER BY blob_id",
                "SELECT * FROM evaluation_job ORDER BY singleton",
                "SELECT * FROM evaluation_work ORDER BY record_id",
            ] {
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            check_time(deadline)
        })
    })
}

// 旧評価は最新の一次集合と一致しない場合も、変更監査の比較元として保全する。
// 再評価後の署名済み入力・評価値の独立導出とは分ける。
fn check_ordinary_evaluation_rows(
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
            let mut bytes = limits.scan_bytes;
            for (query, mut rows) in [
                (
                    "SELECT * FROM evaluations ORDER BY record_id",
                    limits.scan_records,
                ),
                (
                    "SELECT * FROM parent_edges ORDER BY child,parent",
                    EvaluationLimits::default().edges,
                ),
            ] {
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut rows, &mut bytes, deadline)?;
            }
            check_time(deadline)
        })
    })
}

// 旧領域の分割作業を新領域の確認済み入力として再利用しない。
// 評価表と親参照、旧評価世代は残し、新旧評価の差分監査の入力とする。
fn discard_restored_evaluation_progress(tx: &Transaction<'_>, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    if tx.execute(
        "UPDATE evaluation_state SET dirty=1,job_started=0,input_started=0,blob_input_started=0
         WHERE singleton=1",
        [],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    tx.execute_batch(
        "DELETE FROM evaluation_nodes; DELETE FROM evaluation_input;
         DELETE FROM evaluation_blob_facts; DELETE FROM evaluation_blob_input;
         DELETE FROM evaluation_work; DELETE FROM evaluation_job;",
    )?;
    check_time(deadline)
}

// 初回58の局所検査も元DB付き検査と同じ空集合・開始印の条件を使う。
// 元なしでは元のepoch・評価世代を証明しない。呼出側のSQL予算内で検査する。
fn check_evaluation_reset_local(
    conn: &Connection,
    expected: Option<(i64, i64, Option<i64>)>,
    dirty: bool,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let (record_epoch, payload_epoch, generation) = expected.unwrap_or((0, 0, None));
    let valid: bool = conn.query_row(
        "SELECT (SELECT count(*) FROM evaluation_state)=1
            AND EXISTS(SELECT 1 FROM evaluation_state WHERE singleton=1
              AND record_epoch>=0 AND payload_epoch>=0
              AND (NOT ?1 OR (record_epoch=?2 AND payload_epoch=?3 AND generation IS ?4))
              AND dirty=?5 AND job_started=0 AND input_started=0 AND blob_input_started=0)
            AND NOT EXISTS(SELECT 1 FROM evaluation_input)
            AND NOT EXISTS(SELECT 1 FROM evaluation_nodes)
            AND NOT EXISTS(SELECT 1 FROM evaluation_blob_input)
            AND NOT EXISTS(SELECT 1 FROM evaluation_blob_facts)
            AND NOT EXISTS(SELECT 1 FROM evaluation_job)
            AND NOT EXISTS(SELECT 1 FROM evaluation_work)",
        params![
            expected.is_some(),
            record_epoch,
            payload_epoch,
            generation,
            dirty
        ],
        |row| row.get(0),
    )?;
    if !valid {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 再評価なしでは旧評価世代を保全し、再評価後は独立照合する新世代を要求する。
// 両経路でepochと空の作業台帳を確認する。読取りによる補修は禁止。
fn check_restored_evaluation_reset(
    conn: &Connection,
    original: &Connection,
    rebuilt_generation: Option<i64>,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let (record_epoch, payload_epoch, previous): (i64, i64, Option<i64>) = sql_inspection::run(
        original,
        budget,
        || {
            Ok(original.query_row(
                "SELECT record_epoch,payload_epoch,generation FROM evaluation_state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?)
        },
    )?;
    let generation = rebuilt_generation.or(previous);
    sql_inspection::run(conn, budget, || {
        check_evaluation_reset_local(
            conn,
            Some((record_epoch, payload_epoch, generation)),
            rebuilt_generation.is_none(),
            deadline,
        )
    })
}

// 元の通常版の構造を基準にする。候補保存直後のみ、正当な保全表からの
// 追加参照も基準へ加える。元DB自身の未知依存も拒否する。
fn check_ordinary_source_layout(
    conn: &Connection,
    original: &Connection,
    staged: bool,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let version = source_registry::schema_version(original)?;
    let expected = if staged {
        RELIST_STAGING_VERSION
    } else {
        version
    };
    if source_registry::schema_version(conn)? != expected {
        return Err(StorageError::UnsupportedFormat);
    }
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    source_listing::prepare_ordinary_reference_schema(&tx, version)?;
    tx.commit()?;
    const TARGETS: &str = "VALUES ('replication_sources'),('replication_schedules'),
        ('replication_public_sources'),('replication_public_scopes'),('replication_listings'),
        ('replication_listing_progress'),('replication_listing_pages'),
        ('replication_listing_observations'),('replication_parent_frontier'),
        ('replication_record_attempts'),('replication_schedule_attempts'),
        ('replication_record_coverage'),('replication_record_coverage_queue'),
        ('replication_payload_coverage'),('replication_payload_coverage_facts'),
        ('replication_validation_coverage'),('replication_validation_coverage_queue'),
        ('replication_validation_coverage_evidence'),('replication_public_payload_steps'),
        ('replication_public_payload_missing'),('replication_public_record_steps'),
        ('replication_public_record_queue'),('record_listing_members')";
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(original, budget, || {
        check_restore_storage_objects(original, &reference, TARGETS, deadline)
    })?;
    if staged {
        let tx = reference.transaction()?;
        source_listing::prepare_staging_reference_schema(&tx)?;
        tx.commit()?;
    }
    sql_inspection::run(conn, budget, || {
        check_restore_storage_objects(conn, &reference, TARGETS, deadline)
    })
}

// 一次台帳・検査用構造・保持整理・受付台帳・重要管理履歴・開示関連台帳を
// 元の通常版DDLで照合する。正常経路の退役開示履歴、開示履歴の再設定trigger、
// 監査継承の追加を区別する。公開一覧viewは同期関連の構造照合にも含まれる。
fn check_ordinary_storage_layout(
    conn: &Connection,
    original: &Connection,
    staged: bool,
    reviewed: bool,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let version = source_registry::schema_version(original)?;
    let expected = if staged {
        RELIST_STAGING_VERSION
    } else {
        version
    };
    if (staged && reviewed) || source_registry::schema_version(conn)? != expected {
        return Err(StorageError::UnsupportedFormat);
    }
    const TARGETS: &str = "VALUES ('records'),('quarantine_records'),('quarantine_admissions'),
        ('stored_record_sizes'),('blob_objects'),('blobs'),('blob_failures'),('known_invalid'),
        ('record_inspection'),('blob_inspection_inventory'),('blob_inspection_files'),
        ('manual_blob_holds'),('temporary_blob_holds'),('open_blob_charges'),
        ('blob_cleanup_plans'),('blob_cleanup_runs'),('blob_receipt_facts'),
        ('quarantine_blob_usage'),('history_blob_retention'),
        ('submission_receipts'),('submission_rate_events'),('storage_state'),('history'),
        ('evaluation_state'),('evaluation_blob_input'),('evaluation_blob_facts'),
        ('evaluation_input'),('evaluation_nodes'),('evaluation_job'),('evaluation_work'),
        ('parent_edges'),('evaluations'),('disclosure_records'),('disclosure_generations'),
        ('disclosure_history'),('disclosure_heads'),('metadata_search_index')";
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let (old_archive, old_restored_trigger, old_inheritance) =
        sql_inspection::run(original, budget, || {
            disclosures::check_archive_layout(original, false)?;
            let archive = original
                .prepare(
                    "SELECT 1 FROM main.sqlite_schema WHERE name='retired_disclosure_history'",
                )?
                .exists([])?;
            let restored_definition =
                disclosures::RESTORED_HISTORY_DELETE_TRIGGER.trim_end_matches(';');
            let restored_trigger = archive
                && original
                    .prepare(
                        "SELECT 1 FROM main.sqlite_schema
                         WHERE name='disclosure_history_no_delete' AND sql=?1",
                    )?
                    .exists([restored_definition])?;
            Ok((
                archive,
                restored_trigger,
                publication_history::check_layout(original)?,
            ))
        })?;
    // 存在の正当性・追加世代とリンクの全行は既存の継承照合で別に検査する。
    let inheritance =
        sql_inspection::run(conn, budget, || publication_history::check_layout(conn))?;
    if (old_inheritance || !reviewed) && inheritance != old_inheritance {
        return Err(StorageError::UnsupportedFormat);
    }
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    source_listing::prepare_ordinary_reference_schema(&tx, version)?;
    if old_archive {
        tx.execute_batch(disclosures::ARCHIVE_SCHEMA)?;
    }
    if old_restored_trigger {
        tx.execute_batch("DROP TRIGGER disclosure_history_no_delete;")?;
        tx.execute_batch(disclosures::RESTORED_HISTORY_DELETE_TRIGGER)?;
    }
    if old_inheritance {
        for definition in publication_history::INHERITANCE_SCHEMA {
            tx.execute_batch(definition)?;
        }
    }
    tx.commit()?;
    sql_inspection::run(original, budget, || {
        check_restore_storage_objects(original, &reference, TARGETS, deadline)
    })?;
    if staged || reviewed {
        let tx = reference.transaction()?;
        if staged {
            source_listing::prepare_staging_reference_schema(&tx)?;
        } else {
            if !old_archive {
                tx.execute_batch(disclosures::ARCHIVE_SCHEMA)?;
            }
            if !old_restored_trigger {
                tx.execute_batch("DROP TRIGGER disclosure_history_no_delete;")?;
                tx.execute_batch(disclosures::RESTORED_HISTORY_DELETE_TRIGGER)?;
            }
            if inheritance && !old_inheritance {
                for definition in publication_history::INHERITANCE_SCHEMA {
                    tx.execute_batch(definition)?;
                }
            }
        }
        tx.commit()?;
    }
    sql_inspection::run(conn, budget, || {
        check_restore_storage_objects(conn, &reference, TARGETS, deadline)
    })
}

fn check_restore_storage_objects(
    conn: &Connection,
    reference: &Connection,
    targets: &str,
    deadline: Instant,
) -> Result<()> {
    // 表と所属objectに加え、外部から対象名を参照する明示objectも照合する。
    // 名前の文字列検査は保守的な拒否であり、全schemaの依存解析ではない。
    const OBJECTS: &str = "SELECT s.type,s.name,s.tbl_name,s.sql FROM main.sqlite_schema s
        WHERE lower(s.tbl_name) IN (SELECT name FROM inspected)
           OR lower(s.name) IN (SELECT name FROM inspected)
           OR (s.type IN ('index','trigger','view') AND s.sql IS NOT NULL
               AND EXISTS(SELECT 1 FROM inspected i WHERE instr(lower(s.sql),i.name)>0))
        ORDER BY s.type,s.name";
    // 外部キーは表名の文字列検索ではなくSQLiteの解釈した参照を照合する。
    // pragmaの返さない遅延制約等や子表の全定義までは検査しない。
    const FOREIGN_KEYS: &str = "SELECT s.name,f.id,f.seq,f.[table],f.[from],f.[to],
                                      f.on_update,f.on_delete,f.[match]
        FROM main.sqlite_schema s JOIN pragma_foreign_key_list(s.name, 'main') f
        WHERE s.type='table' AND lower(f.[table]) IN (SELECT name FROM inspected)
        ORDER BY s.name,f.id,f.seq";
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    for query in [OBJECTS, FOREIGN_KEYS] {
        let query = format!("WITH inspected(name) AS ({targets}) {query}");
        let mut expected = reference.prepare(&query)?;
        let mut actual = conn.prepare(&query)?;
        match compare_relist_rows(
            &mut expected,
            &mut actual,
            &mut records,
            &mut bytes,
            deadline,
        ) {
            Err(StorageError::Corrupt) => return Err(StorageError::UnsupportedFormat),
            result => result?,
        }
    }
    Ok(())
}

// 構造照合後の局所行検査。期限はu64のbig endianであり、期限なし・
// 空の許可集合・失効済みの行も正当な保存状態。現在の認証可否とは区別する。
fn check_initial_submission_tokens(conn: &Connection) -> Result<()> {
    if conn
        .prepare(
            "SELECT 1 FROM submission_tokens
             WHERE typeof(verifier)!='blob' OR length(verifier)!=32
                OR (expires_at IS NOT NULL
                    AND (typeof(expires_at)!='blob' OR length(expires_at)!=8))
                OR typeof(scoped)!='integer' OR scoped NOT IN (0,1)
                OR typeof(revoked)!='integer' OR revoked NOT IN (0,1)
             UNION ALL
             SELECT 1 FROM submission_token_scope s
             LEFT JOIN submission_tokens t ON t.verifier=s.verifier
             WHERE typeof(s.knowledge)!='blob' OR length(s.knowledge)!=32
                OR t.verifier IS NULL OR t.scoped!=1
             LIMIT 1",
        )?
        .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

// 復元元との時計連続性を証明できない初回58では、期限の有無にかかわらず
// 投稿資格の再利用を許さない。形や範囲の検査と、全件失効の検査を分ける。
fn check_revoked_submission_tokens(conn: &Connection) -> Result<()> {
    check_initial_submission_tokens(conn)?;
    if conn
        .prepare("SELECT 1 FROM submission_tokens WHERE revoked!=1 LIMIT 1")?
        .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

// 仮保存約束の期限や受付の照会期間を変更せず、保存時の関係だけを調べる。
fn check_initial_submission_receipts(conn: &Connection) -> Result<()> {
    if conn
        .prepare(
            "SELECT 1 FROM submission_receipts r
             LEFT JOIN temporary_blob_holds h ON h.hold_id=r.hold_id
             LEFT JOIN quarantine_records q ON q.id=r.record_id
             LEFT JOIN temporary_blob_holds t ON t.hold_id=r.linked_blob_hold_id
             WHERE r.received_at<0
                OR (r.hold_id IS NOT NULL AND r.received_at IS NOT h.created_at)
                OR (r.linked_blob_hold_id IS NOT NULL AND (
                    t.hold_id IS NULL OR q.payload_id IS NOT t.blob_id
                    OR (r.linked_blob_retention IS NULL AND NOT EXISTS(
                        SELECT 1 FROM blob_cleanup_plans p WHERE p.blob_id=t.blob_id
                        AND p.completed_generation>t.generation))))
             LIMIT 1",
        )?
        .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

// 頻度台帳のtickはwriter内の単調時計、課金tickは旧最大値からの経過。
// 異なる時計を比較せず、現在時刻を使って消去・期限延長を行わない。
fn check_initial_submission_budgets(conn: &Connection, deadline: Instant) -> Result<()> {
    if conn
        .prepare(
            "WITH charges AS (
                 SELECT c.tick,lag(c.tick) OVER (ORDER BY h.generation,h.hold_id) AS previous_tick
                 FROM open_blob_charges c JOIN temporary_blob_holds h ON h.hold_id=c.hold_id
             )
             SELECT 1 FROM submission_rate_events
             WHERE tick<0 OR (mode=0 AND length(source)=16
                 AND substr(source,1,12)=x'00000000000000000000ffff')
             UNION ALL
             SELECT 1 WHERE (SELECT max(tick)-min(tick) FROM submission_rate_events)>=?1
             UNION ALL
             SELECT 1 FROM open_blob_charges c
             LEFT JOIN temporary_blob_holds h ON h.hold_id=c.hold_id
             LEFT JOIN blob_objects b ON b.id=h.blob_id
             WHERE b.id IS NULL OR c.bytes IS NOT b.byte_length OR c.tick<0
                OR length(CAST(c.source AS BLOB)) NOT BETWEEN 1 AND 39
             UNION ALL
             SELECT 1 FROM charges WHERE tick<previous_tick
             LIMIT 1",
        )?
        .exists([submission_rate::SUBMISSION_WINDOW_NANOS])?
    {
        return Err(StorageError::Corrupt);
    }
    let mut remaining = Limits::default().scan_records;
    let mut statement = conn.prepare("SELECT source FROM open_blob_charges")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        remaining = remaining
            .checked_sub(1)
            .ok_or(StorageError::BudgetExceeded)?;
        let source: String = row.get(0)?;
        if !source
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().to_string() == source)
        {
            return Err(StorageError::Corrupt);
        }
    }
    check_time(deadline)
}

// 失効前は元のフラグも含めて照合し、失効後は元DBから全件失効の状態を
// 独立に導く。他の全列・全行は同一でなければならない。
fn check_submission_token_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
    revoked: bool,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            check_initial_submission_tokens(original)?;
            check_initial_submission_tokens(conn)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            const TOKENS: &str = "SELECT verifier,expires_at,scoped,revoked FROM submission_tokens ORDER BY verifier";
            const SCOPE: &str =
                "SELECT verifier,knowledge FROM submission_token_scope ORDER BY verifier,knowledge";
            let expected = if revoked {
                "SELECT verifier,expires_at,scoped,1 FROM submission_tokens ORDER BY verifier"
            } else {
                TOKENS
            };
            for (left_query, right_query) in [(expected, TOKENS), (SCOPE, SCOPE)] {
                let mut left = original.prepare(left_query)?;
                let mut right = conn.prepare(right_query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            Ok(())
        })
    })
}

// 呼出側が構造・元資格を照合した同じ更新transaction内でのみ実行する。
fn revoke_restored_submission_tokens(tx: &Transaction<'_>, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    tx.execute("UPDATE submission_tokens SET revoked=1 WHERE revoked=0", [])?;
    check_time(deadline)
}

fn check_reviewed_submission_rows(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_submission_token_copy(conn, original, deadline, true)?;
    check_submission_rows(conn, original, deadline)
}

// 投稿資格の失効とは独立に、旧世代・復元世代の受付義務と予算を照合する。
// 元DB比較は退役済み関連受付の内訳、時刻の真正性や時計連続性を証明しない。
fn check_submission_rows(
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
            check_initial_submission_receipts(conn)?;
            check_initial_submission_budgets(conn, deadline)?;
            // 受付約束群・予算群にそれぞれ既定の件数・bytes予算を適用する。
            for queries in [
                [
                    "SELECT * FROM submission_receipts ORDER BY id",
                    "SELECT * FROM temporary_blob_holds ORDER BY hold_id",
                ],
                [
                    "SELECT mode,source,tick FROM submission_rate_events ORDER BY mode,source,tick",
                    "SELECT * FROM open_blob_charges ORDER BY hold_id",
                ],
            ] {
                let mut records = limits.scan_records;
                let mut bytes = limits.scan_bytes;
                for query in queries {
                    let mut left = original.prepare(query)?;
                    let mut right = conn.prepare(query)?;
                    compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
                }
            }
            Ok(())
        })
    })
}

// 明示保持は現行実装で解除されない。期限付き約束との重複は許容するが、
// 保持行と明示保持監査のどちらかだけを失った状態は拒否する。
fn check_initial_manual_blob_holds(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    let limits = Limits::default();
    let count: u64 = conn.query_row("SELECT count(*) FROM manual_blob_holds", [], |r| r.get(0))?;
    if count > limits.scan_records || count.saturating_mul(32) > limits.scan_bytes {
        return Err(StorageError::BudgetExceeded);
    }
    if conn
        .prepare(
            "WITH retained AS (
                 SELECT target,count(*) AS total FROM history
                 WHERE new_state='blob_retained_local_only' GROUP BY target
             )
             SELECT 1 FROM manual_blob_holds m
             LEFT JOIN retained r ON r.target=m.blob_id
             LEFT JOIN blobs b ON b.id=m.blob_id
             WHERE r.total IS NOT 1 OR b.id IS NULL
             UNION ALL
             SELECT 1 FROM history h LEFT JOIN manual_blob_holds m ON m.blob_id=h.target
             WHERE h.new_state='blob_retained_local_only'
               AND (m.blob_id IS NULL OR h.generation<=0
                 OR h.generation>(SELECT generation FROM storage_state WHERE singleton=1)
                 OR h.rules IS NOT 'lngnb-validation-1'
                 OR h.old_state NOT IN ('absent','blob_recorded')
                 OR h.reason IS NOT 'explicit_local_blob_retention')
             LIMIT 1",
        )?
        .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 期限付き約束・課金・受付票は別の受理台帳照合で扱う。
// 明示保持の局所条件は旧管理世代でも成立する。整理履歴の局所監査照合は
// checked_hold_generationsと共用し、ここでは元DB全行を比較する。
fn check_blob_hold_rows(conn: &Connection, original: &Connection, deadline: Instant) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        check_initial_manual_blob_holds(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for query in [
                "SELECT * FROM manual_blob_holds ORDER BY blob_id",
                "SELECT * FROM blob_cleanup_plans ORDER BY plan_id",
                "SELECT * FROM blob_cleanup_runs ORDER BY run_id",
            ] {
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            Ok(())
        })
    })
}

// 不正の起点は保存済み署名Recordの宣言と真正Blobの実長の矛盾に限る。
// 評価全体の確定だけでなく、部分評価・本文入力検査でも根拠は保存される。
fn check_initial_known_invalid(conn: &Connection, deadline: Instant) -> Result<()> {
    check_known_invalid(conn, false, deadline)
}

fn check_known_invalid(conn: &Connection, rebuilt: bool, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT k.record_id,k.blob_id,k.actual_length,length(r.bytes),k.at,h.at
         FROM known_invalid k
         JOIN records r ON r.id=k.record_id
         JOIN blobs b ON b.id=k.blob_id AND b.byte_length=k.actual_length
         JOIN blob_objects o ON o.id=k.blob_id AND o.byte_length=k.actual_length
         JOIN history h ON h.generation=k.generation
         WHERE k.reason='declared_length_mismatch' AND k.rules='lngnb-validation-1'
           AND k.generation>0
           AND k.generation<=(SELECT generation FROM storage_state WHERE singleton=1)
           AND (?1 OR k.generation<(SELECT generation FROM storage_state WHERE singleton=1))
           AND length(CAST(k.at AS BLOB))=24 AND length(CAST(h.at AS BLOB))=24
           AND h.target IS NULL AND h.rules=k.rules
           AND ((h.new_state='evaluated_local_only' AND h.old_state='evaluation_pending'
                 AND h.reason='revalidate_dependencies_and_payloads')
             OR (h.new_state IN ('evaluation_job_pending','evaluation_job_complete')
                 AND instr(h.reason,'evaluation_queue_checkpoint:')=1)
             OR (h.new_state IN ('evaluation_blob_pending','evaluation_blob_complete')
                 AND instr(h.reason,'evaluation_blob_checkpoint:')=1))
         ORDER BY k.record_id",
    )?;
    let mut rows = statement.query([rebuilt])?;
    let mut checked = 0u64;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        let id: [u8; 32] = row.get(0)?;
        let blob: [u8; 32] = row.get(1)?;
        let actual: i64 = row.get(2)?;
        let size: i64 = row.get(3)?;
        if actual < 0 || size <= 0 || size > crate::cbor::MAX_RECORD as i64 {
            return Err(StorageError::Corrupt);
        }
        bytes = bytes
            .checked_sub(size as u64 + 64 + 16 + 48)
            .ok_or(StorageError::BudgetExceeded)?;
        let record = RecordStore::checked_stored_record(conn, &id)?;
        if !record
            .payload()
            .map_err(|_| StorageError::Corrupt)?
            .is_some_and(|(target, declared)| target == blob && declared != actual as u64)
        {
            return Err(StorageError::Corrupt);
        }
        // 根拠行と監査は別SQL文で保存される。時刻の一致は要求しない。
        for index in [4, 5] {
            let at: String = row.get(index)?;
            if !crate::replication::listing::valid_expiry(&at) {
                return Err(StorageError::Corrupt);
            }
        }
        checked += 1;
    }
    let count: u64 = conn.query_row("SELECT count(*) FROM known_invalid", [], |row| row.get(0))?;
    if checked != count {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 隔離受入と本文管理は別の操作。未着本文の予約や後日のpin解除も正当。
// 受入世代を対応監査から確認し、現在ではなく当時のpinを選ぶ。
fn check_initial_quarantine_admissions(conn: &Connection, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "WITH admissions AS (
             SELECT target,count(*) AS total,min(generation) AS generation FROM history
             WHERE old_state='admission_unrecorded'
                OR (new_state='stored_local_only' AND reason='register_quarantine_admission')
             GROUP BY target
         ), stores AS (
             SELECT target,count(*) AS total,min(generation) AS generation FROM history
             WHERE old_state='absent' AND new_state='stored_local_only' GROUP BY target
         )
         SELECT a.record_id,a.genesis_id,length(r.bytes),length(q.bytes),length(g.bytes),
                h.generation,h.at
         FROM quarantine_admissions a
         JOIN records r ON r.id=a.record_id
         JOIN quarantine_records q ON q.id=a.record_id
         JOIN records g ON g.id=a.genesis_id
         JOIN admissions ah ON ah.target=a.record_id AND ah.total=1
         JOIN history h ON h.generation=ah.generation
         JOIN stores ss ON ss.target=a.record_id AND ss.total=1
         JOIN history sh ON sh.generation=ss.generation
         WHERE h.old_state='admission_unrecorded' AND h.new_state='stored_local_only'
           AND h.reason='register_quarantine_admission' AND h.rules='lngnb-validation-1'
           AND h.generation>0 AND sh.generation>0 AND sh.rules=h.rules
           AND h.generation<(SELECT generation FROM storage_state WHERE singleton=1)
           AND sh.generation<(SELECT generation FROM storage_state WHERE singleton=1)
           AND (sh.generation>h.generation)=(sh.reason='admit_quarantined_revision')
           AND (q.managed_genesis IS NULL OR q.managed_genesis=a.genesis_id)
           AND length(CAST(h.at AS BLOB))=24
         ORDER BY a.record_id",
    )?;
    let mut rows = statement.query([])?;
    let mut checked = 0u64;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        let id: [u8; 32] = row.get(0)?;
        let genesis: [u8; 32] = row.get(1)?;
        for index in [2, 3, 4] {
            let size: i64 = row.get(index)?;
            if size <= 0 || size > crate::cbor::MAX_RECORD as i64 {
                return Err(StorageError::Corrupt);
            }
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            bytes = bytes
                .checked_sub(size as u64)
                .ok_or(StorageError::BudgetExceeded)?;
        }
        let generation: i64 = row.get(5)?;
        let at: String = row.get(6)?;
        bytes = bytes
            .checked_sub(64 + 8 + 24)
            .ok_or(StorageError::BudgetExceeded)?;
        let normal = RecordStore::checked_stored_record(conn, &id)?;
        let mut key = id.to_vec();
        key.push(1);
        let isolated = RecordStore::checked_stored_record(conn, &key)?;
        let anchor = RecordStore::checked_stored_record(conn, &genesis)?;
        if normal.bytes() != isolated.bytes()
            || isolated.kind() != crate::record::RecordKind::Revision
            || isolated.genesis().map_err(|_| StorageError::Corrupt)? != genesis
            || isolated.check_genesis(&anchor).is_err()
            || !crate::replication::listing::valid_expiry(&at)
        {
            return Err(StorageError::Corrupt);
        }
        let pin: Option<Option<[u8; 32]>> = conn
            .query_row(
                "SELECT p.new_genesis FROM pin_changes p
                 JOIN history h ON h.generation=p.generation
                 WHERE h.target=?1 AND h.new_state='pin_saved_local_only'
                   AND p.generation<?2
                 ORDER BY p.generation DESC LIMIT 1",
                params![isolated.identity().knowledge, generation],
                |row| row.get(0),
            )
            .optional()?;
        if pin.flatten() != Some(genesis) {
            return Err(StorageError::Corrupt);
        }
        checked += 1;
    }
    let count: u64 = conn.query_row("SELECT count(*) FROM quarantine_admissions", [], |row| {
        row.get(0)
    })?;
    if checked != count
        || conn
            .prepare(
                "SELECT 1 FROM history h LEFT JOIN quarantine_admissions a ON a.record_id=h.target
                 WHERE a.record_id IS NULL AND (h.old_state='admission_unrecorded'
                   OR (h.new_state='stored_local_only'
                       AND h.reason IN ('register_quarantine_admission','admit_quarantined_revision')))
                 LIMIT 1",
            )?
            .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 本文管理監査はpin解除後にも残る。現在の管理印は最後の管理監査と
// その後のpin解放から照合し、過去の管理本文が今も現存するとは仮定しない。
fn check_initial_quarantine_management(conn: &Connection, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "WITH events AS (
             SELECT *,lead(generation) OVER (PARTITION BY target ORDER BY generation) AS next
             FROM history
             WHERE old_state='quarantined_payload' OR new_state='payload_managed_local_only'
         )
         SELECT q.id,p.new_genesis,ph.target,length(q.bytes),length(g.bytes),h.at,
                q.payload_id,q.declared_length,h.generation
         FROM events h JOIN quarantine_records q ON q.id=h.target
         JOIN blob_objects o ON o.id=q.payload_id AND o.byte_length=q.declared_length
         JOIN pin_changes p ON p.new_genesis IS NOT NULL AND p.generation<h.generation
         JOIN history ph ON ph.generation=p.generation
         JOIN records g ON g.id=p.new_genesis
         WHERE h.old_state='quarantined_payload' AND h.new_state='payload_managed_local_only'
           AND h.rules='lngnb-validation-1' AND h.generation>0
           AND h.generation<(SELECT generation FROM storage_state WHERE singleton=1)
           AND length(CAST(h.at AS BLOB))=24 AND q.adopted=1
           AND h.reason='manage_payload:'||lower(hex(p.new_genesis))||':'||lower(hex(q.payload_id))
           AND ph.new_state='pin_saved_local_only'
           AND NOT EXISTS(SELECT 1 FROM history newer WHERE newer.target=ph.target
               AND newer.new_state='pin_saved_local_only'
               AND newer.generation>p.generation AND newer.generation<h.generation)
           AND (
               (h.next IS NOT NULL AND EXISTS(
                   SELECT 1 FROM pin_changes rel WHERE rel.old_genesis=p.new_genesis
                   AND rel.generation>h.generation AND rel.generation<h.next))
               OR (h.next IS NULL AND (
                   (EXISTS(SELECT 1 FROM pin_changes rel WHERE rel.old_genesis=p.new_genesis
                           AND rel.generation>h.generation)
                       AND q.managed_generation IS NULL AND q.managed_genesis IS NULL)
                   OR (NOT EXISTS(SELECT 1 FROM pin_changes rel WHERE rel.old_genesis=p.new_genesis
                           AND rel.generation>h.generation)
                       AND q.managed_generation=h.generation AND q.managed_genesis=p.new_genesis)
               ))
           )
         ORDER BY h.generation",
    )?;
    let mut rows = statement.query([])?;
    let mut checked = 0u64;
    let mut previous = 0i64;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        let id: [u8; 32] = row.get(0)?;
        let genesis: [u8; 32] = row.get(1)?;
        let knowledge: [u8; 32] = row.get(2)?;
        for index in [3, 4] {
            let size: i64 = row.get(index)?;
            if size <= 0 || size > crate::cbor::MAX_RECORD as i64 {
                return Err(StorageError::Corrupt);
            }
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            bytes = bytes
                .checked_sub(size as u64)
                .ok_or(StorageError::BudgetExceeded)?;
        }
        bytes = bytes
            .checked_sub(128 + 24 + 16)
            .ok_or(StorageError::BudgetExceeded)?;
        let at: String = row.get(5)?;
        let payload: [u8; 32] = row.get(6)?;
        let declared: u64 = row.get(7)?;
        let generation: i64 = row.get(8)?;
        if generation <= previous {
            return Err(StorageError::Corrupt);
        }
        previous = generation;
        let mut key = id.to_vec();
        key.push(1);
        let isolated = RecordStore::checked_stored_record(conn, &key)?;
        let anchor = RecordStore::checked_stored_record(conn, &genesis)?;
        if isolated.kind() != crate::record::RecordKind::Revision
            || isolated.identity().knowledge != knowledge
            || isolated.genesis().map_err(|_| StorageError::Corrupt)? != genesis
            || isolated.check_genesis(&anchor).is_err()
            || !isolated
                .payload()
                .map_err(|_| StorageError::Corrupt)?
                .is_some_and(|(target, length)| target == payload && length == declared)
            || !crate::replication::listing::valid_expiry(&at)
        {
            return Err(StorageError::Corrupt);
        }
        checked += 1;
    }
    let count: u64 = conn.query_row(
        "SELECT count(*) FROM history
         WHERE old_state='quarantined_payload' OR new_state='payload_managed_local_only'",
        [],
        |row| row.get(0),
    )?;
    if checked != count
        || conn
            .prepare(
                "SELECT 1 FROM quarantine_records q LEFT JOIN history h
                 ON h.generation=q.managed_generation
                 WHERE q.managed_generation IS NOT NULL AND (
                     h.target IS NOT q.id OR h.old_state IS NOT 'quarantined_payload'
                     OR h.new_state IS NOT 'payload_managed_local_only')
                 LIMIT 1",
            )?
            .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 署名・保持・不正根拠の局所検査だけでは、一貫した欠損や改変を区別できない。
// 復元で変更しない一次Record、隔離管理、既知不正根拠を元DBから全行照合する。
fn check_reviewed_record_evidence_rows(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_reviewed_record_rows(conn, original, false, deadline)
}

// 候補保存はnamespaceを更新しないため、復元後専用の世代条件を要求しない。
// 旧一次行を照合するだけで、個別の根拠が確認済みであるとは扱わない。
fn check_ordinary_record_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_record_rows(conn, original, RestoreRecordRows::Copy, deadline)
}

#[derive(Clone, Copy)]
enum RestoreRecordRows {
    Copy,
    Reviewed,
    Rebuilt,
}

// 再評価は新しい不正根拠を保存できるが、旧根拠を置換してはならない。
// 新規行は元世代より後の全体評価で確定した行だけを許す。
fn check_reviewed_record_rows(
    conn: &Connection,
    original: &Connection,
    rebuilt: bool,
    deadline: Instant,
) -> Result<()> {
    let mode = if rebuilt {
        RestoreRecordRows::Rebuilt
    } else {
        RestoreRecordRows::Reviewed
    };
    check_record_rows(conn, original, mode, deadline)
}

fn check_record_rows(
    conn: &Connection,
    original: &Connection,
    mode: RestoreRecordRows,
    deadline: Instant,
) -> Result<()> {
    let rebuilt = matches!(mode, RestoreRecordRows::Rebuilt);
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        if !matches!(mode, RestoreRecordRows::Copy) {
            check_known_invalid(conn, rebuilt, deadline)?;
            check_initial_quarantine_admissions(conn, deadline)?;
            check_initial_quarantine_management(conn, deadline)?;
        }
        sql_inspection::run(original, budget, || {
            let evidence = "SELECT * FROM known_invalid ORDER BY record_id";
            let reviewed_evidence = if rebuilt {
                let old_generation: i64 = original.query_row(
                    "SELECT generation FROM storage_state WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )?;
                let restore_generation =
                    old_generation.checked_add(1).ok_or(StorageError::Corrupt)?;
                if conn
                    .prepare(
                        "SELECT 1 FROM known_invalid k
                         WHERE k.generation>?1 AND (k.generation<=?2 OR NOT EXISTS(
                           SELECT 1 FROM history h JOIN evaluation_state e
                             ON e.singleton=1 AND e.dirty=0 AND e.generation=h.generation
                           WHERE h.generation=k.generation AND h.target IS NULL
                             AND h.old_state='evaluation_pending'
                             AND h.new_state='evaluated_local_only'
                             AND h.reason='revalidate_dependencies_and_payloads'
                             AND h.namespace=(SELECT namespace FROM storage_state WHERE singleton=1)
                         ))",
                    )?
                    .exists(params![old_generation, restore_generation])?
                {
                    return Err(StorageError::Corrupt);
                }
                format!(
                    "SELECT * FROM known_invalid WHERE generation<={old_generation} ORDER BY record_id"
                )
            } else {
                evidence.to_owned()
            };
            for queries in [
                [
                    "SELECT * FROM records ORDER BY id",
                    "SELECT * FROM quarantine_records ORDER BY id",
                ],
                [
                    "SELECT * FROM quarantine_admissions ORDER BY record_id",
                    evidence,
                ],
            ] {
                let mut records = limits.scan_records;
                let mut bytes = limits.scan_bytes;
                for query in queries {
                    let mut left = original.prepare(query)?;
                    let mut right = conn.prepare(if query == evidence {
                        &reviewed_evidence
                    } else {
                        query
                    })?;
                    compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
                }
            }
            Ok(())
        })
    })
}

// 元の署名済み通常Recordから親参照・本文宣言を再導出する。
// 真正な現存Blobとの長さ矛盾も同じ走査で照合する。旧根拠の全列照合とは別で、
// 評価表・親依存台帳・保存済み根拠を期待値に使わない。
fn check_rebuilt_record_inputs(
    conn: &Connection,
    original: &Connection,
    inventory: &[BackupBlob],
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            let mut edges = EvaluationLimits::default().edges;
            let mut inputs =
                original.prepare("SELECT id,length(bytes) FROM records ORDER BY id")?;
            let mut rows = inputs.query([])?;
            let mut evidence = conn.prepare(
                "SELECT record_id,blob_id,actual_length FROM known_invalid ORDER BY record_id",
            )?;
            let mut actual = evidence.query([])?;
            let mut parent_edges =
                conn.prepare("SELECT child,parent FROM parent_edges ORDER BY child,parent")?;
            let mut parents = parent_edges.query([])?;
            let mut projections = conn.prepare(
                "SELECT record_id,payload_blob,declared_length FROM evaluations ORDER BY record_id",
            )?;
            let mut payloads = projections.query([])?;
            while let Some(row) = rows.next()? {
                check_time(deadline)?;
                records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
                let id: [u8; 32] = row.get(0)?;
                let size: i64 = row.get(1)?;
                if size <= 0 || size > crate::cbor::MAX_RECORD as i64 {
                    return Err(StorageError::Corrupt);
                }
                bytes = bytes
                    .checked_sub(size as u64)
                    .ok_or(StorageError::BudgetExceeded)?;
                let record = RecordStore::checked_stored_record(original, &id)?;
                for parent in record.parents().map_err(|_| StorageError::Corrupt)? {
                    check_time(deadline)?;
                    edges = edges.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
                    let saved = parents.next()?.ok_or(StorageError::Corrupt)?;
                    let saved_child: [u8; 32] = saved.get(0)?;
                    let saved_parent: [u8; 32] = saved.get(1)?;
                    if (saved_child, saved_parent) != (id, parent) {
                        return Err(StorageError::Corrupt);
                    }
                }
                let payload = record.payload().map_err(|_| StorageError::Corrupt)?;
                let saved = payloads.next()?.ok_or(StorageError::Corrupt)?;
                if saved.get::<_, [u8; 32]>(0)? != id
                    || saved.get::<_, Option<[u8; 32]>>(1)? != payload.map(|(blob, _)| blob)
                    || saved.get::<_, Option<u64>>(2)? != payload.map(|(_, length)| length)
                {
                    return Err(StorageError::Corrupt);
                }
                let Some((blob, declared)) = payload else {
                    continue;
                };
                let blob_id = Id {
                    kind: Kind::Blob,
                    bytes: blob,
                };
                let Some(present) = find_blob(inventory, blob_id) else {
                    continue;
                };
                if present.byte_length == declared {
                    continue;
                }
                let saved = actual.next()?.ok_or(StorageError::Corrupt)?;
                if saved.get::<_, [u8; 32]>(0)? != id
                    || saved.get::<_, [u8; 32]>(1)? != blob
                    || saved.get::<_, u64>(2)? != present.byte_length
                {
                    return Err(StorageError::Corrupt);
                }
            }
            let extra_evidence = actual.next()?.is_some();
            let extra_parent = parents.next()?.is_some();
            let extra_payload = payloads.next()?.is_some();
            if extra_evidence || extra_parent || extra_payload {
                return Err(StorageError::Corrupt);
            }
            check_time(deadline)
        })
    })
}

// 転送失敗はBlobの存在や不正判定を示さない。最後の失敗観測だけを
// 台帳に保持する通常処理に合わせ、過去の成功・失敗順を時刻から推測しない。
fn check_initial_blob_failures(conn: &Connection, deadline: Instant) -> Result<()> {
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT f.at,h.at FROM blob_failures f
         LEFT JOIN history h ON h.generation=f.generation
         WHERE h.target IS f.id AND h.old_state='transfer_attempt'
           AND h.new_state='blob_failure_observed' AND h.reason=f.reason
           AND h.rules='lngnb-validation-1' AND f.generation>0
           AND length(CAST(f.at AS BLOB))=24 AND length(CAST(h.at AS BLOB))=24
           AND f.generation<(SELECT generation FROM storage_state WHERE singleton=1)
         ORDER BY f.id",
    )?;
    let mut rows = statement.query([])?;
    let mut checked = 0u64;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        for index in [0, 1] {
            let at: String = row.get(index)?;
            bytes = bytes
                .checked_sub(at.len() as u64)
                .ok_or(StorageError::BudgetExceeded)?;
            if !crate::replication::listing::valid_expiry(&at) {
                return Err(StorageError::Corrupt);
            }
        }
        checked += 1;
    }
    let count: u64 = conn.query_row("SELECT count(*) FROM blob_failures", [], |row| row.get(0))?;
    if count != checked
        || conn
            .prepare(
                "WITH latest AS (
                     SELECT target,max(generation) AS generation FROM history
                     WHERE new_state='blob_failure_observed' GROUP BY target
                 )
                 SELECT 1 FROM latest l LEFT JOIN blob_failures f ON f.id=l.target
                 WHERE f.generation IS NOT l.generation LIMIT 1",
            )?
            .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 転送点・候補保存では元の世代を維持する。復元後専用の世代条件は別に検査する。
fn check_ordinary_blob_ledger_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_blob_ledger_rows(conn, original, false, deadline)
}

// 現存実体の検査だけでは整理済みの一次台帳や失敗観測の完全性を示せない。
// 復元で変更しない三表を元DBと比較し、再取得・失敗観測の更新は行わない。
fn check_reviewed_blob_ledger_rows(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_blob_ledger_rows(conn, original, true, deadline)
}

fn check_blob_ledger_rows(
    conn: &Connection,
    original: &Connection,
    reviewed: bool,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        if reviewed {
            check_initial_blob_failures(conn, deadline)?;
        }
        sql_inspection::run(original, budget, || {
            for query in [
                "SELECT * FROM blob_objects ORDER BY id",
                "SELECT * FROM blobs ORDER BY id",
                "SELECT * FROM blob_failures ORDER BY id",
            ] {
                let mut records = limits.scan_records;
                let mut bytes = limits.scan_bytes;
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            Ok(())
        })
    })
}

// 現行設定は通常の設定読取りと共用する。全監査の連続性は別に確認し、
// 復元先で既定値を保存したり過去設定を再適用したりしない。
fn check_initial_admin_config(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    let count: i64 = conn.query_row("SELECT count(*) FROM admin_config", [], |r| r.get(0))?;
    if count != 1 {
        return Err(StorageError::Corrupt);
    }
    let current = admin_config::load_with_generation(conn)?;
    let generation: i64 = conn.query_row(
        "SELECT generation FROM storage_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut previous = "unsaved".to_owned();
    let mut last = None;
    let mut statement = conn.prepare(
        "SELECT generation,target IS NULL AND rules='lngnb-validation-1',
            CASE WHEN length(CAST(old_state AS BLOB))<=64 THEN old_state END,
            CASE WHEN length(CAST(reason AS BLOB))<=64 THEN reason END
         FROM history WHERE new_state='admin_config_saved_local_only' ORDER BY generation",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        let saved: i64 = row.get(0)?;
        let old: Option<String> = row.get(2)?;
        let reason: Option<String> = row.get(3)?;
        let (Some(old), Some(reason)) = (old, reason) else {
            return Err(StorageError::Corrupt);
        };
        bytes = bytes
            .checked_sub(8 + old.len() as u64 + reason.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        if saved <= 0
            || saved > generation
            || !row.get::<_, bool>(1)?
            || old != previous
            || !admin_config::is_config_description(&reason)
        {
            return Err(StorageError::Corrupt);
        }
        previous = reason;
        last = Some(saved);
    }
    if last != current.map(|(_, generation)| generation) {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

fn check_reviewed_admin_config(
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
        check_initial_admin_config(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let query = "SELECT * FROM admin_config ORDER BY singleton";
            let mut left = original.prepare(query)?;
            let mut right = conn.prepare(query)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 通常復元では旧schemaにも共通の管理受理設定・pin変更DDLを要求する。
// 初回58の保全専用表は比較基準に含めない。
fn check_ordinary_saved_settings(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let mut reference = Connection::open_in_memory()?;
    let tx = reference.transaction()?;
    prepare_initial_schema(&tx)?;
    tx.commit()?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        check_restore_storage_objects(
            conn,
            &reference,
            "VALUES ('admin_config'),('history_admin_config'),
                    ('pin_changes'),('history_pin_by_knowledge'),('auto_publication_changes'),
                    ('revision_first_receipts'),('publication_changes'),
                    ('history_publication_by_record')",
            deadline,
        )
    })?;
    check_reviewed_admin_config(conn, original, deadline)?;
    check_reviewed_pin_changes(conn, original, deadline)?;
    check_reviewed_auto_publication_rules(conn, original, deadline)?;
    check_reviewed_revision_receipts(conn, original, deadline)?;
    check_reviewed_publication_decisions(conn, original, deadline)
}

// 現行pinだけでなく、採用・変更・解除の連続性を検査する。
// NULLは解除状態を表す。欠けた履歴から以前のpinを推測しない。
fn check_initial_pin_changes(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    if conn
        .prepare(
            "WITH changes AS (
                 SELECT p.*,h.target,h.old_state,h.new_state,h.rules,
                     lag(p.new_genesis) OVER (
                         PARTITION BY h.target ORDER BY p.generation
                     ) AS previous
                 FROM pin_changes p LEFT JOIN history h ON h.generation=p.generation
             ), stores AS (
                 SELECT target,min(generation) AS generation FROM history
                 WHERE new_state='stored_local_only' AND old_state='absent'
                 GROUP BY target
             )
             SELECT 1 FROM changes p LEFT JOIN stores s ON s.target=p.new_genesis
             WHERE p.generation<=0
                OR p.generation>(SELECT generation FROM storage_state WHERE singleton=1)
                OR typeof(p.target)<>'blob' OR length(p.target)<>32
                OR p.new_state IS NOT 'pin_saved_local_only'
                OR p.rules IS NOT 'lngnb-validation-1'
                OR p.old_genesis IS NOT p.previous
                OR p.old_genesis IS p.new_genesis
                OR p.old_state IS NOT CASE WHEN p.previous IS NULL
                    THEN 'unpinned' ELSE 'pinned' END
                OR (p.new_genesis IS NOT NULL AND (
                    s.generation IS NULL OR s.generation>=p.generation))
             UNION ALL
             SELECT 1 FROM history h LEFT JOIN pin_changes p ON p.generation=h.generation
             WHERE h.new_state='pin_saved_local_only' AND p.generation IS NULL
             LIMIT 1",
        )?
        .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT h.target,p.new_genesis FROM pin_changes p
         JOIN history h ON h.generation=p.generation ORDER BY p.generation",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        bytes = bytes.checked_sub(104).ok_or(StorageError::BudgetExceeded)?;
        let knowledge: [u8; 32] = row.get(0)?;
        let genesis: Option<[u8; 32]> = row.get(1)?;
        // 旧Genesisは直前のnew_genesisと一致するため、採用時の対象を全て検査する。
        if let Some(genesis) = genesis {
            disclosures::check_genesis(
                conn,
                Id {
                    kind: Kind::Record,
                    bytes: genesis,
                },
                knowledge,
                &mut bytes,
            )?;
        }
    }
    check_time(deadline)
}

fn check_reviewed_pin_changes(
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
        check_initial_pin_changes(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let query = "SELECT * FROM pin_changes ORDER BY generation";
            let mut left = original.prepare(query)?;
            let mut right = conn.prepare(query)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 初回受信の確定順とは別に、規則自身の管理世代・pinとの関係を検査する。
// 明示設定の監査と、pin解放と同時に保存した無効化を区別する。
fn check_initial_auto_publication_rules(conn: &Connection, deadline: Instant) -> Result<()> {
    if conn
        .prepare(
            "WITH changes AS (
                 SELECT *,lag(enabled,1,0) OVER (
                     PARTITION BY profile_id,knowledge_id,genesis_id ORDER BY generation
                 ) AS previous_enabled FROM auto_publication_changes
             )
             SELECT 1 FROM changes c
             LEFT JOIN history h ON h.generation=c.generation
             LEFT JOIN pin_changes p ON p.generation=c.generation
             WHERE c.profile_id IS NOT ?1 OR c.enabled NOT IN (0,1)
                OR c.enabled IS c.previous_enabled
                OR c.generation<=0
                OR c.generation>(SELECT generation FROM storage_state WHERE singleton=1)
                OR h.target IS NOT c.knowledge_id
                OR h.rules IS NOT 'lngnb-validation-1'
                OR NOT (
                    (h.new_state IS 'auto_publication_rule_saved_local_only'
                     AND h.old_state IS CASE c.enabled WHEN 1 THEN 'disabled' ELSE 'enabled' END
                     AND p.generation IS NULL
                     AND c.genesis_id IS (
                         SELECT previous.new_genesis FROM history ph
                         JOIN pin_changes previous ON previous.generation=ph.generation
                         WHERE ph.target=c.knowledge_id AND ph.new_state='pin_saved_local_only'
                           AND ph.generation<c.generation
                         ORDER BY ph.generation DESC LIMIT 1
                     ))
                    OR (h.new_state IS 'pin_saved_local_only' AND h.old_state IS 'pinned'
                        AND c.enabled=0 AND p.old_genesis IS c.genesis_id)
                )
             UNION ALL
             SELECT 1 FROM history h LEFT JOIN auto_publication_changes c
                ON c.generation=h.generation
             WHERE h.new_state='auto_publication_rule_saved_local_only' AND c.generation IS NULL
             UNION ALL
             SELECT 1 FROM pin_changes p JOIN history h ON h.generation=p.generation
             WHERE p.old_genesis IS NOT NULL AND 1=(
                 SELECT c.enabled FROM auto_publication_changes c
                 WHERE c.profile_id=?1 AND c.knowledge_id=h.target
                   AND c.genesis_id=p.old_genesis AND c.generation<p.generation
                 ORDER BY c.generation DESC LIMIT 1
             ) AND NOT EXISTS(
                 SELECT 1 FROM auto_publication_changes c
                 WHERE c.generation=p.generation AND c.enabled=0
                   AND c.knowledge_id=h.target AND c.genesis_id=p.old_genesis AND c.profile_id=?1
             )
             LIMIT 1",
        )?
        .exists([crate::record::PROFILE])?
    {
        return Err(StorageError::Corrupt);
    }
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT knowledge_id,genesis_id FROM auto_publication_changes ORDER BY generation",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        // 規則行の固定長とprofile文字列も計上し、対象Recordの読取り上限を維持する。
        bytes = bytes
            .checked_sub(80 + crate::record::PROFILE.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        let knowledge: [u8; 32] = row.get(0)?;
        let genesis = Id {
            kind: Kind::Record,
            bytes: row.get(1)?,
        };
        let record = RecordStore::read_record_with_byte_budget(conn, genesis, bytes)?
            .ok_or(StorageError::Corrupt)?;
        bytes -= record.bytes().len() as u64;
        let identity = record.identity();
        if identity.kind != crate::record::RecordKind::Genesis || identity.knowledge != knowledge {
            return Err(StorageError::Corrupt);
        }
    }
    check_time(deadline)
}

// 規則は復元で変更しない。局所検査だけでは過去の全行保全を保証しない。
fn check_reviewed_auto_publication_rules(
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
        check_initial_auto_publication_rules(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let query = "SELECT * FROM auto_publication_changes ORDER BY generation";
            let mut left = original.prepare(query)?;
            let mut right = conn.prepare(query)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 初回受信行の不存在とNULLは区別する。旧来歴を推測で補完しない。
// 隔離受信には初回の管理世代が保存されないため、通常保存の監査は上限に限る。
fn check_initial_revision_receipts(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "WITH stores AS (
             SELECT target,min(generation) AS generation,count(*) AS total
             FROM history WHERE new_state='stored_local_only' AND old_state='absent'
               AND rules='lngnb-validation-1' GROUP BY target
         )
         SELECT f.record_id,f.rule_generation,length(r.bytes),length(q.bytes),
                s.generation,s.total
         FROM revision_first_receipts f
         LEFT JOIN records r ON r.id=f.record_id
         LEFT JOIN quarantine_records q ON q.id=f.record_id
         LEFT JOIN stores s ON s.target=f.record_id
         ORDER BY f.record_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        bytes = bytes.checked_sub(40).ok_or(StorageError::BudgetExceeded)?;
        let id: [u8; 32] = row.get(0)?;
        let received: Option<i64> = row.get(1)?;
        let normal: Option<i64> = row.get(2)?;
        let quarantine: Option<i64> = row.get(3)?;
        let stored: Option<i64> = row.get(4)?;
        let total: Option<i64> = row.get(5)?;
        if normal.is_none() && quarantine.is_none() {
            return Err(StorageError::Corrupt);
        }
        if normal.is_some()
            && (total != Some(1)
                || stored.is_none_or(|generation| generation <= 0)
                || received
                    .zip(stored)
                    .is_some_and(|(rule, saved)| rule >= saved))
        {
            return Err(StorageError::Corrupt);
        }
        for (size, isolated) in [(normal, false), (quarantine, true)] {
            let Some(size) = size else {
                continue;
            };
            check_time(deadline)?;
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            if size <= 0 || size > crate::cbor::MAX_RECORD as i64 {
                return Err(StorageError::Corrupt);
            }
            bytes = bytes
                .checked_sub(size as u64)
                .ok_or(StorageError::BudgetExceeded)?;
            let mut key = id.to_vec();
            if isolated {
                key.push(1);
            }
            let record = RecordStore::checked_stored_record(conn, &key)?;
            let identity = record.identity();
            if identity.kind != crate::record::RecordKind::Revision {
                return Err(StorageError::Corrupt);
            }
            let genesis = record.genesis().map_err(|_| StorageError::Corrupt)?;
            if let Some(generation) = received {
                if !conn
                    .prepare(
                        "SELECT 1 FROM auto_publication_changes
                         WHERE generation=?1 AND enabled=1 AND profile_id=?2
                           AND knowledge_id=?3 AND genesis_id=?4",
                    )?
                    .exists(params![
                        generation,
                        crate::record::PROFILE,
                        identity.knowledge,
                        genesis
                    ])?
                {
                    return Err(StorageError::Corrupt);
                }
            }
            // 通常保存だけが残る版は、その保存直前の規則を照合する。
            // 両経路にある版は先に隔離受信した可能性があるため、この等値を要求しない。
            if normal.is_some() && quarantine.is_none() {
                let expected: Option<i64> = conn
                    .query_row(
                        "SELECT CASE WHEN enabled=1 THEN generation END
                         FROM auto_publication_changes
                         WHERE profile_id=?1 AND knowledge_id=?2 AND genesis_id=?3
                           AND generation<?4 ORDER BY generation DESC LIMIT 1",
                        params![crate::record::PROFILE, identity.knowledge, genesis, stored],
                        |row| row.get::<_, Option<i64>>(0),
                    )
                    .optional()?
                    .flatten();
                if expected != received {
                    return Err(StorageError::Corrupt);
                }
            }
        }
    }
    check_time(deadline)
}

fn check_reviewed_revision_receipts(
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
        check_initial_revision_receipts(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let query = "SELECT * FROM revision_first_receipts ORDER BY record_id";
            let mut left = original.prepare(query)?;
            let mut right = conn.prepare(query)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 決定当時の規則とpinを照合する。後日の無効化・停止で旧決定を消さない。
fn check_initial_publication_decisions(conn: &Connection, deadline: Instant) -> Result<()> {
    check_time(deadline)?;
    if conn
        .prepare(
            "WITH changes AS (
                 SELECT *,lag(decision,1,'unset') OVER (
                     PARTITION BY record_id ORDER BY generation
                 ) AS previous FROM publication_changes
             ), stores AS (
                 SELECT target,min(generation) AS generation FROM history
                 WHERE old_state='absent' AND new_state='stored_local_only'
                 GROUP BY target
             )
             SELECT 1 FROM changes p
             LEFT JOIN history h ON h.generation=p.generation
             LEFT JOIN stores sh ON sh.target=p.record_id
             LEFT JOIN revision_first_receipts f ON f.record_id=p.record_id
             LEFT JOIN auto_publication_changes c ON c.generation=p.rule_generation
             WHERE p.generation<=0
                OR p.generation>(SELECT generation FROM storage_state WHERE singleton=1)
                OR h.target IS NOT p.record_id
                OR h.new_state IS NOT 'publication_saved_local_only'
                OR h.rules IS NOT 'lngnb-validation-1'
                OR h.old_state IS NOT CASE p.previous
                    WHEN 'auto_public' THEN 'approve_public' ELSE p.previous END
                OR sh.generation IS NULL OR sh.generation>=p.generation
                OR (p.decision='auto_public' AND (
                    p.previous IS NOT 'unset'
                    OR h.reason IS NOT 'auto_publication_rule'
                    OR f.rule_generation IS NOT p.rule_generation
                    OR c.enabled IS NOT 1 OR c.profile_id IS NOT ?1
                    OR p.rule_generation IS NOT (
                        SELECT generation FROM auto_publication_changes a
                        WHERE a.profile_id=c.profile_id AND a.knowledge_id=c.knowledge_id
                          AND a.genesis_id=c.genesis_id AND a.generation<p.generation
                        ORDER BY generation DESC LIMIT 1
                    )
                    OR c.genesis_id IS NOT (
                        SELECT pin.new_genesis FROM history ph
                        JOIN pin_changes pin ON pin.generation=ph.generation
                        WHERE ph.target=c.knowledge_id AND ph.new_state='pin_saved_local_only'
                          AND ph.generation<p.generation
                        ORDER BY ph.generation DESC LIMIT 1
                    )
                ))
             UNION ALL
             SELECT 1 FROM history h LEFT JOIN publication_changes p
                ON p.generation=h.generation
             WHERE h.new_state='publication_saved_local_only' AND p.generation IS NULL
             LIMIT 1",
        )?
        .exists([crate::record::PROFILE])?
    {
        return Err(StorageError::Corrupt);
    }
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut statement = conn.prepare(
        "SELECT p.record_id,p.decision,c.knowledge_id,c.genesis_id
         FROM publication_changes p
         LEFT JOIN auto_publication_changes c ON c.generation=p.rule_generation
         ORDER BY p.generation",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        let id = Id {
            kind: Kind::Record,
            bytes: row.get(0)?,
        };
        let decision: String = row.get(1)?;
        bytes = bytes
            .checked_sub(48 + decision.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        let record = RecordStore::read_record_with_byte_budget(conn, id, bytes)?
            .ok_or(StorageError::Corrupt)?;
        bytes -= record.bytes().len() as u64;
        if decision == "auto_public" {
            let knowledge: [u8; 32] = row.get(2)?;
            let genesis: [u8; 32] = row.get(3)?;
            let identity = record.identity();
            if identity.kind != crate::record::RecordKind::Revision
                || identity.knowledge != knowledge
                || record.genesis().map_err(|_| StorageError::Corrupt)? != genesis
            {
                return Err(StorageError::Corrupt);
            }
        }
    }
    check_time(deadline)
}

fn check_reviewed_publication_decisions(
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
        check_initial_publication_decisions(conn, deadline)?;
        sql_inspection::run(original, budget, || {
            let query = "SELECT * FROM publication_changes ORDER BY generation";
            let mut left = original.prepare(query)?;
            let mut right = conn.prepare(query)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 同一の読取りtransaction内で初回の局所条件を確認する。
// 元DBの照合を省略してよいことや、復元完了を示す結果ではない。
fn check_initial_relist_review(conn: &Connection, deadline: Instant) -> Result<()> {
    let budget = || {
        let now = Instant::now();
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now))
    };
    sql_inspection::run(conn, budget(), || {
        source_listing::check_initial_relist_layout(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_relist_storage_layout(conn, deadline)?;
        check_inspection_reset_local(conn, None, deadline)?;
        check_evaluation_reset_local(conn, None, true, deadline)?;
        check_revoked_submission_tokens(conn)?;
        check_initial_submission_receipts(conn)?;
        check_initial_submission_budgets(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_admin_config(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_manual_blob_holds(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_blob_failures(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_known_invalid(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_quarantine_admissions(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_quarantine_management(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || check_initial_pin_changes(conn, deadline))?;
    sql_inspection::run(conn, budget(), || {
        check_initial_auto_publication_rules(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_revision_receipts(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_publication_decisions(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        check_initial_review_identity(conn, deadline)
    })?;
    sql_inspection::run(conn, budget(), || {
        disclosures::check_initial_reviewed(conn, deadline)
    })?;
    // 継承の対象選択には保持検査等の専用SQL予算があるため、handlerを重ねない。
    check_initial_relist_inheritance(conn, deadline)?;
    check_time(deadline)
}

// 呼出側が同じdirectory fdの排他保持を継続する。SQLiteのWAL読取りに
// 必要な補助ファイルを扱うためRW接続とするが、論理書込みは禁止する。
// 既存のWAL/SHM等は受け入れず、明示close後にも残存物を検査する。
// Blob実体照合の有無は呼出側が区別する。
fn with_reopened_relist_database(
    target: &OwnedFd,
    destination: &Path,
    deadline: Instant,
    expected_version: i64,
    inspect_blobs: impl FnOnce(&OwnedFd, u64) -> Result<()>,
    inspect: impl FnOnce(&Connection, &OwnedFd, u64) -> Result<()>,
) -> Result<()> {
    check_time(deadline)?;
    check_restore_target_identity(target, destination)?;
    check_files(target)?;
    if blobs::entries(target, &mut 2)? != ["blobs", DB] {
        return Err(StorageError::UnsafePath);
    }
    let database = blobs::checked_file(target, DB)?;
    let metadata = database.metadata()?;
    let before = fingerprint(&metadata);
    let db_bytes = metadata.len();
    let target_blobs = blobs::blob_directory(target, "blobs")?;
    let blobs_before = fingerprint(&std::fs::metadata(anchored(&target_blobs, "."))?);
    inspect_blobs(&target_blobs, db_bytes)?;
    let mut conn = connection(target, false)?;
    conn.pragma_update(None, "query_only", true)?;
    configure_local(&conn)?;
    if conn.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))? != 1 {
        return Err(StorageError::Corrupt);
    }
    check_reopened_relist_identity(target, destination, &database, &before)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
    let result = (|| {
        if source_registry::schema_version(&tx)? != expected_version {
            return Err(StorageError::UnsupportedFormat);
        }
        let now = Instant::now();
        let budget =
            SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
        sql_inspection::run(&tx, budget, || verify::check_database_integrity(&tx))?;
        inspect(&tx, &target_blobs, db_bytes)
    })();
    tx.rollback()?;
    conn.close()
        .map_err(|(_, error)| StorageError::Sql(error))?;
    check_reopened_relist_identity(target, destination, &database, &before)?;
    check_files(target)?;
    if blobs::entries(target, &mut 2)? != ["blobs", DB] {
        return Err(StorageError::UnsafePath);
    }
    let present_blobs = blobs::blob_directory(target, "blobs")?;
    if fingerprint(&std::fs::metadata(anchored(&present_blobs, "."))?) != blobs_before {
        return Err(StorageError::UnsafePath);
    }
    result?;
    check_time(deadline)
}

// DBの検査対象を保持し、再open前後でパスや保存状態の変化を拒否する。
// 非協調的な外部書込みや一時的に差し替えて戻す操作の完全な証明ではない。
fn check_reopened_relist_identity(
    target: &OwnedFd,
    destination: &Path,
    database: &File,
    before: &str,
) -> Result<()> {
    check_restore_target_identity(target, destination)?;
    if fingerprint(&database.metadata()?) != before
        || fingerprint(&std::fs::symlink_metadata(anchored(target, DB))?) != before
    {
        return Err(StorageError::UnsafePath);
    }
    Ok(())
}

fn trial_detached_relist_review_transition(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
    normal_layout: bool,
    final_check: impl FnOnce(&OwnedFd, &Path) -> Result<()>,
) -> Result<()> {
    with_checked_relist_staging(
        source,
        destination,
        max_blobs,
        max_bytes,
        timeout,
        RELIST_DETACHED_VERSION,
        |conn, backup, target| {
            let original = verify::open_database(&backup.database)?;
            let report =
                checked_detached_relist_transition(conn, backup, target, &original, normal_layout)?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let result = prepare_checked_relist_review_transition(
                &tx,
                backup,
                &original,
                &report,
                normal_layout,
                || final_check(target, destination),
            );
            tx.rollback()?;
            recheck_detached_relist(conn, &backup.verification, &original, backup.deadline)?;
            recheck_original_database(backup)?;
            result
        },
    )
}

// 巻戻し試行と永続化で同じ元形式・保全・容量の事前検査を使う。
fn checked_detached_relist_transition(
    conn: &mut Connection,
    backup: &CheckedBackup,
    target: &OwnedFd,
    original: &Connection,
    normal_layout: bool,
) -> Result<source_listing::CheckedRestoreListings> {
    if normal_layout
        && !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
            .contains(&backup.verification.schema_version)
    {
        return Err(StorageError::UnsupportedFormat);
    }
    let report = recheck_detached_relist(conn, &backup.verification, original, backup.deadline)?;
    let size = blobs::checked_file(target, DB)?.metadata()?.len();
    let additional = if normal_layout {
        // 待機行とは別に、失効判定時点の単一行を保存する表の分も加える。
        (report.unconfirmed.len() as u64)
            .saturating_add(1)
            .saturating_mul(4096)
    } else {
        0
    };
    // 41の一覧表再作成分は通常移行の見積り（旧一覧bytesの3倍）を
    // DB全体のサイズで上から見積もり、従来の確保量へ加える。
    let rewrite =
        if normal_layout && backup.verification.schema_version == COMPLETE_LISTING_SCHEMA_VERSION {
            size.saturating_mul(3)
        } else {
            0
        };
    check_capacity(
        target,
        Limits::default(),
        size.saturating_mul(2)
            .saturating_add(additional)
            .saturating_add(rewrite),
    )?;
    Ok(report)
}

// 永続化の判断より前に、同一transaction内で更新・全検査を終える。
// 呼出側だけがtransactionの終端を扱う。失敗も通常利用の許可にはならない。
fn prepare_checked_relist_review_transition(
    tx: &Transaction<'_>,
    backup: &CheckedBackup,
    original: &Connection,
    report: &source_listing::CheckedRestoreListings,
    normal_layout: bool,
    final_check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    check_time(backup.deadline)?;
    if source_registry::schema_version(tx)? != RELIST_DETACHED_VERSION {
        return Err(StorageError::UnsupportedFormat);
    }
    if normal_layout {
        // 後段で失効状態を変更しても、変更前の不整合を覆い隠さないための境界。
        check_submission_token_copy(tx, original, backup.deadline, false)?;
        check_inspection_copy(tx, original, backup.deadline)?;
        check_relist_evaluation_work_layout(tx, original, backup.deadline)?;
        check_evaluation_copy(tx, original, backup.deadline)?;
    }
    tx.pragma_update(None, "user_version", backup.verification.schema_version)?;
    let before: ([u8; 32], i64) = tx.query_row(
        "SELECT namespace,generation FROM storage_state WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let review = prepare_restore_review_in_transaction(
        tx,
        backup.deadline,
        &backup.verification.created_at,
        report.progress_checked_at.as_deref(),
        None::<fn(u64) -> Result<()>>,
    )?
    .ok_or(StorageError::Corrupt)?;
    if state(tx)? != StartupState::NeedsReview
        || !matches!(
            check_format(tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        )
    {
        return Err(StorageError::Corrupt);
    }
    let identity: ([u8; 32], i64) = tx.query_row(
        "SELECT namespace,generation FROM storage_state WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, backup.deadline.saturating_duration_since(now));
    let foreign_key_error = sql_inspection::run(tx, budget, || {
        Ok(tx.prepare("PRAGMA foreign_key_check")?.exists([])?)
    })?;
    if identity != (review.0, review.1)
        || identity.0 == before.0
        || before.1.checked_add(1) != Some(identity.1)
        || foreign_key_error
    {
        return Err(StorageError::Corrupt);
    }
    sql_inspection::run(tx, budget, || {
        sql_inspection::run(original, budget, || {
            source_listing::check_reviewed_relist_evidence(
                tx,
                original,
                backup.verification.schema_version,
                report,
                backup.deadline,
            )
        })
    })?;
    if normal_layout {
        source_listing::prepare_relist_normal_layout(tx, report, backup.deadline)?;
        // 転送元の時計連続性は証明できない。未知trigger等を拒否してから、
        // 予算付き全行照合済みの資格だけを同じ確定境界で失効させる。
        let now = Instant::now();
        let budget = SqlInspectionBudget::default()
            .within(now, backup.deadline.saturating_duration_since(now));
        sql_inspection::run(tx, budget, || {
            check_initial_relist_storage_layout(tx, backup.deadline)
        })?;
        revoke_restored_submission_tokens(tx, backup.deadline)?;
        // 旧領域の検査完了印・ファイル指紋は新領域の検査結果ではない。
        discard_restored_inspection(tx, backup.deadline)?;
        discard_restored_evaluation_progress(tx, backup.deadline)?;
        let independent = check_independent_relist_review_transition(tx, backup, original)?;
        // 確定前は初回判定結果とも一致させる。確定後の独立検査には依存させない。
        if &independent != report {
            return Err(StorageError::Corrupt);
        }
    } else {
        check_ready_relist_review_transition(tx, backup, original)?;
    }
    final_check()?;
    check_time(backup.deadline)
}

// 新形式の保存時点を検査し、更新処理の戻り値も保存済み候補も使わず
// 元バックアップから再分類する。呼出側は同じ検査対象を保持する。
// この処理は書込み・確定・通常利用の許可を行わない。
fn check_independent_relist_review_transition(
    conn: &Connection,
    backup: &CheckedBackup,
    original: &Connection,
) -> Result<source_listing::CheckedRestoreListings> {
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, backup.deadline.saturating_duration_since(now));
    let saved = sql_inspection::run(conn, budget, || {
        source_listing::checked_relist_review_clock(conn, backup.verification.schema_version)
    })?;
    let report = checked_original_relist_report(
        original,
        &backup.verification,
        backup.deadline,
        saved.as_deref(),
    )?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, backup.deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            source_listing::check_relist_normal_layout(conn, original, &report, backup.deadline)
        })
    })?;
    sql_inspection::run(conn, budget, || {
        check_initial_relist_storage_layout(conn, backup.deadline)
    })?;
    check_reviewed_source_settings(conn, original, backup.deadline)?;
    check_restored_inspection_reset(conn, original, backup.deadline)?;
    check_restored_evaluation_reset(conn, original, None, backup.deadline)?;
    check_reviewed_submission_rows(conn, original, backup.deadline)?;
    check_reviewed_admin_config(conn, original, backup.deadline)?;
    check_blob_hold_rows(conn, original, backup.deadline)?;
    check_reviewed_record_evidence_rows(conn, original, backup.deadline)?;
    check_reviewed_blob_ledger_rows(conn, original, backup.deadline)?;
    check_reviewed_pin_changes(conn, original, backup.deadline)?;
    check_reviewed_auto_publication_rules(conn, original, backup.deadline)?;
    check_reviewed_revision_receipts(conn, original, backup.deadline)?;
    check_reviewed_publication_decisions(conn, original, backup.deadline)?;
    check_ready_relist_review_transition(conn, backup, original)?;
    Ok(report)
}

fn check_ready_relist_review_transition(
    conn: &Connection,
    backup: &CheckedBackup,
    original: &Connection,
) -> Result<()> {
    if !matches!(
        check_format(conn, SqlInspectionBudget::default()),
        Err(StorageError::UnsupportedFormat)
    ) {
        return Err(StorageError::Corrupt);
    }
    check_reviewed_relist_identity(conn, original, backup.deadline)?;
    disclosures::check_reviewed(conn, original, backup.deadline)?;
    check_reviewed_relist_inheritance(conn, original, backup.deadline)?;
    recheck_original_database(backup)?;
    check_time(backup.deadline)
}

fn recheck_original_database(backup: &CheckedBackup) -> Result<()> {
    (&backup.database).rewind()?;
    if file_hash(&backup.database, backup.database_size, backup.deadline)? != backup.database_sha256
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

fn with_checked_relist_staging(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
    expected_version: i64,
    work: impl FnOnce(&mut Connection, &CheckedBackup, &OwnedFd) -> Result<()>,
) -> Result<()> {
    let (backup, target) =
        checked_relist_staging_target(source, destination, max_blobs, max_bytes, timeout)?;
    let mut conn = connection(&target, false)?;
    if source_registry::schema_version(&conn)? != expected_version {
        return Err(StorageError::UnsupportedFormat);
    }
    configure(&conn)?;
    work(&mut conn, &backup, &target)?;
    conn.close()
        .map_err(|(_, error)| StorageError::Sql(error))?;
    sync_restore_target(&target, destination, backup.deadline)
}

fn checked_relist_staging_target(
    source: &Path,
    destination: &Path,
    max_blobs: usize,
    max_bytes: u64,
    timeout: Duration,
) -> Result<(CheckedBackup, OwnedFd)> {
    let backup = verify::check_backup(source, max_blobs, max_bytes, timeout)?;
    let target = directory(destination)?;
    check_separate_destination(&backup.root, &target)?;
    check_area(&target)?;
    check_files(&target)?;
    fs::flock(&target, FlockOperation::NonBlockingLockExclusive)?;
    // 中断残存物や通常起動用lockを自動整理しない。
    if blobs::entries(&target, &mut 2)? != ["blobs", DB] {
        return Err(StorageError::UnsafePath);
    }
    let target_blobs = blobs::blob_directory(&target, "blobs")?;
    check_blob_inventory(&target_blobs, &backup.inventory, backup.deadline, false)?;
    check_restore_target_identity(&target, destination)?;
    Ok((backup, target))
}

// 専用形式の保存内容から元schemaや候補を信頼しない。元バックアップの
// 照合結果を必要とし、通常の形式印を確定する経路を持たない。
fn recheck_relist_staging(
    conn: &mut Connection,
    backup: &BackupVerification,
    deadline: Instant,
) -> Result<()> {
    inspect_relist_staging(conn, backup, deadline, None, |_| Ok(()))
}

fn inspect_relist_staging(
    conn: &mut Connection,
    backup: &BackupVerification,
    deadline: Instant,
    legacy: Option<(LegacyRelistStagingFormat, &Connection)>,
    check_capacity: impl FnOnce(u64) -> Result<()>,
) -> Result<()> {
    check_time(deadline)?;
    let version = backup.schema_version;
    if !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
        .contains(&version)
        || !crate::replication::listing::valid_expiry(&backup.created_at)
    {
        return Err(StorageError::UnsupportedFormat);
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if source_registry::schema_version(&tx)? != RELIST_STAGING_VERSION {
        return Err(StorageError::UnsupportedFormat);
    }
    // 従来の検査を共用するため、transaction内だけ元形式番号を参照する。
    // 専用表は残し、通常起動の検査はこの状態でも拒否する。
    tx.pragma_update(None, "user_version", version)?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let result = checked_relist_staging_report(
        &tx,
        backup,
        deadline,
        legacy.map_or(8, |(format, _)| format.tables()),
        legacy.map(|(_, original)| original),
    );
    // 旧形式の照合成功後だけ不足表を追加する。通常形式印を確定しない。
    let result = match (legacy, result) {
        (Some((format, _)), Ok(report)) => (|| {
            sql_inspection::run(&tx, budget, || {
                source_listing::extend_restore_relist_evidence(
                    &tx,
                    &report,
                    deadline,
                    check_capacity,
                    format.tables(),
                )
            })?;
            sql_inspection::run(&tx, budget, || {
                source_listing::check_relist_staging_evidence(&tx, version, &report, deadline)
            })?;
            tx.pragma_update(None, "user_version", RELIST_STAGING_VERSION)?;
            check_time(deadline)
        })(),
        (_, result) => result.map(|_| ()),
    };
    if legacy.is_some() && result.is_ok() {
        tx.commit()?;
    } else {
        // 再検査のみの場合と失敗時は形式印も含めて巻き戻す。
        tx.rollback()?;
    }
    if source_registry::schema_version(conn)? != RELIST_STAGING_VERSION {
        return Err(StorageError::Corrupt);
    }
    result?;
    check_time(deadline)
}

fn checked_relist_staging_report(
    tx: &Transaction<'_>,
    backup: &BackupVerification,
    deadline: Instant,
    tables: usize,
    original: Option<&Connection>,
) -> Result<source_listing::CheckedRestoreListings> {
    let version = backup.schema_version;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(tx, budget, || {
        source_registry::check_schema(tx, version)?;
        source_listing::check_operational_schema(tx, version)?;
        let sources = source_registry::checked_generations(tx, deadline)?;
        source_listing::checked_schedule_generations(tx, &sources, deadline)?;
        source_listing::checked_public_observations(tx, &sources, deadline)?;
        let report =
            source_listing::checked_restore_listings(tx, &sources, &backup.created_at, deadline)?;
        source_listing::checked_record_attempts(tx, &sources, deadline)?;
        source_listing::checked_schedule_attempts(tx, &sources, &report.unconfirmed, deadline)?;
        source_listing::check_relist_staging_evidence_prefix(
            tx, version, &report, deadline, tables,
        )?;
        if let Some(original) = original {
            sql_inspection::run(original, budget, || {
                compare_original_relist_ledgers(original, tx, deadline, false)
            })?;
        }
        Ok(report)
    })
}

fn trial_relist_detachment(
    conn: &mut Connection,
    backup: &BackupVerification,
    original: &Connection,
    deadline: Instant,
    check_capacity: impl FnOnce() -> Result<()>,
) -> Result<()> {
    relist_detachment(
        conn,
        backup,
        original,
        deadline,
        false,
        check_capacity,
        || Ok(()),
    )
}

fn relist_detachment(
    conn: &mut Connection,
    backup: &BackupVerification,
    original: &Connection,
    deadline: Instant,
    persist: bool,
    check_capacity: impl FnOnce() -> Result<()>,
    final_check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    check_time(deadline)?;
    let version = backup.schema_version;
    if !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
        .contains(&version)
        || !crate::replication::listing::valid_expiry(&backup.created_at)
        || source_registry::schema_version(original)? != version
    {
        return Err(StorageError::UnsupportedFormat);
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if source_registry::schema_version(&tx)? != RELIST_STAGING_VERSION {
        return Err(StorageError::UnsupportedFormat);
    }
    tx.pragma_update(None, "user_version", version)?;
    let result = (|| {
        checked_relist_staging_report(&tx, backup, deadline, 8, Some(original))?;
        check_capacity()?;
        // 旧namespaceの派生集計は通常の復元でも再生成する。
        source_listing::discard_restored_coverage(&tx, deadline)?;
        let report = checked_relist_staging_report(&tx, backup, deadline, 8, Some(original))?;
        source_listing::detach_relist_ledgers(&tx, version, &report, deadline)?;
        audit_detached_relist(&tx, backup, original, &report, deadline)?;
        if persist {
            final_check()?;
            tx.pragma_update(None, "user_version", RELIST_DETACHED_VERSION)?;
        }
        check_time(deadline)
    })();
    let expected = if persist && result.is_ok() {
        // 分離と専用形式印を同じtransactionで確定する。通常形式印は設定しない。
        tx.commit()?;
        RELIST_DETACHED_VERSION
    } else {
        tx.rollback()?;
        RELIST_STAGING_VERSION
    };
    if source_registry::schema_version(conn)? != expected {
        return Err(StorageError::Corrupt);
    }
    result?;
    if persist {
        recheck_detached_relist(conn, backup, original, deadline).map(|_| ())
    } else {
        recheck_relist_staging(conn, backup, deadline)
    }
}

fn audit_detached_relist(
    conn: &Connection,
    backup: &BackupVerification,
    original: &Connection,
    report: &source_listing::CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        let version = backup.schema_version;
        source_registry::check_schema(conn, version)?;
        source_listing::check_operational_schema(conn, version)?;
        let sources = source_registry::checked_generations(conn, deadline)?;
        source_listing::checked_schedule_generations(conn, &sources, deadline)?;
        source_listing::checked_public_observations(conn, &sources, deadline)?;
        let remaining =
            source_listing::checked_restore_listings(conn, &sources, &backup.created_at, deadline)?;
        if !remaining.unconfirmed.is_empty()
            || conn.prepare("PRAGMA foreign_key_check")?.exists([])?
        {
            return Err(StorageError::Corrupt);
        }
        source_listing::checked_record_attempts(conn, &sources, deadline)?;
        source_listing::checked_schedule_attempts(conn, &sources, &[], deadline)?;
        source_listing::check_detached_relist_evidence(conn, version, report, deadline)?;
        source_listing::check_detached_coverage_empty(conn, version, deadline)?;
        sql_inspection::run(original, budget, || {
            compare_original_relist_ledgers(original, conn, deadline, true)
        })
    })
}

fn recheck_detached_relist(
    conn: &mut Connection,
    backup: &BackupVerification,
    original: &Connection,
    deadline: Instant,
) -> Result<source_listing::CheckedRestoreListings> {
    check_time(deadline)?;
    let version = backup.schema_version;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if source_registry::schema_version(&tx)? != RELIST_DETACHED_VERSION {
        return Err(StorageError::UnsupportedFormat);
    }
    let report = checked_original_relist_report(original, backup, deadline, None)?;
    tx.pragma_update(None, "user_version", version)?;
    let result = audit_detached_relist(&tx, backup, original, &report, deadline);
    tx.rollback()?;
    if source_registry::schema_version(conn)? != RELIST_DETACHED_VERSION {
        return Err(StorageError::Corrupt);
    }
    result?;
    Ok(report)
}

// 初回の分類と新形式からの独立再検査で同じ元DB検査を使う。
// 保存時点の有無は新形式側で確認し、初回だけ現在時刻を取得する。
fn checked_original_relist_report(
    original: &Connection,
    backup: &BackupVerification,
    deadline: Instant,
    progress_checked_at: Option<&str>,
) -> Result<source_listing::CheckedRestoreListings> {
    check_time(deadline)?;
    let version = backup.schema_version;
    if !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
        .contains(&version)
        || !crate::replication::listing::valid_expiry(&backup.created_at)
        || source_registry::schema_version(original)? != version
    {
        return Err(StorageError::UnsupportedFormat);
    }
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    // 候補表から候補分類を推測せず、元バックアップの旧一覧から再分類する。
    sql_inspection::run(original, budget, || {
        source_registry::check_schema(original, version)?;
        source_listing::check_operational_schema(original, version)?;
        let sources = source_registry::checked_generations(original, deadline)?;
        source_listing::checked_schedule_generations(original, &sources, deadline)?;
        source_listing::checked_public_observations(original, &sources, deadline)?;
        let report = source_listing::checked_restore_listings_at(
            original,
            &sources,
            &backup.created_at,
            deadline,
            progress_checked_at,
        )?;
        source_listing::checked_record_attempts(original, &sources, deadline)?;
        source_listing::checked_schedule_attempts(
            original,
            &sources,
            &report.unconfirmed,
            deadline,
        )?;
        Ok(report)
    })
}

// 監査で直接束縛しない設定時刻や旧公開許可の個別範囲も、元DBの
// 保存値と照合する。未導入表は空を要求し、過去の設定を補完しない。
fn check_reviewed_source_settings(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_source_rows(conn, original, true, false, deadline)
}

// 通常復元・候補保存では元schemaの導入範囲と旧確定一覧の全行を維持する。
fn check_ordinary_source_rows(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_source_rows(conn, original, false, false, deadline)
}

// 未完了一覧は正常経路の失効判定前と、候補保存のみの場合に全行を維持する。
// 正常経路の除去後に元の全行一致を要求してはいけない。
fn check_ordinary_source_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    check_source_rows(conn, original, false, true, deadline)
}

fn check_source_rows(
    conn: &Connection,
    original: &Connection,
    initial_layout: bool,
    preserve_progress: bool,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let version = source_registry::schema_version(original)?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for (table, since, order) in [
                ("replication_sources", REGISTRY_SCHEMA_VERSION, "1,2,3,4"),
                (
                    "replication_schedules",
                    SOURCE_SCHEDULE_SCHEMA_VERSION,
                    "1,2,3,4,5,6,7,8",
                ),
                ("replication_public_sources", SCHEMA_VERSION, "1,2"),
                ("replication_public_scopes", SCHEMA_VERSION, "1,2,3,4,5,6"),
                (
                    "replication_listings",
                    COMPLETE_LISTING_SCHEMA_VERSION,
                    "1,2,3,4,5,6",
                ),
                (
                    "replication_listing_observations",
                    LISTING_OBSERVATION_SCHEMA_VERSION,
                    "1,2,3,4,5,6",
                ),
                (
                    "replication_parent_frontier",
                    PARENT_FRONTIER_SCHEMA_VERSION,
                    "1,2,3,4,5,6,7,8",
                ),
                (
                    "replication_record_attempts",
                    RECORD_RETRY_SCHEMA_VERSION,
                    "1,2,3,4,5,6,7",
                ),
                (
                    "replication_schedule_attempts",
                    SOURCE_ATTEMPT_SCHEMA_VERSION,
                    "1,2,3,4,5,6",
                ),
                (
                    "replication_listing_progress",
                    LISTING_PROGRESS_SCHEMA_VERSION,
                    "1",
                ),
                (
                    "replication_listing_pages",
                    LISTING_PROGRESS_SCHEMA_VERSION,
                    "1,2",
                ),
            ] {
                if !preserve_progress
                    && matches!(
                        table,
                        "replication_listing_progress" | "replication_listing_pages"
                    )
                {
                    continue;
                }
                // 初回58では不整合な確定一覧と関連台帳を独立保全表に分離済み。
                // 通常経路だけで元の運用台帳そのものの全行一致を要求する。
                if initial_layout
                    && matches!(
                        table,
                        "replication_listings"
                            | "replication_listing_observations"
                            | "replication_parent_frontier"
                            | "replication_record_attempts"
                            | "replication_schedule_attempts"
                    )
                {
                    continue;
                }
                check_time(deadline)?;
                let query = format!("SELECT * FROM main.{table} ORDER BY {order}");
                if version < since {
                    let has_object = |db: &Connection| -> Result<bool> {
                        Ok(db
                            .prepare("SELECT 1 FROM main.sqlite_schema WHERE lower(name)=?1")?
                            .exists([table])?)
                    };
                    let unexpected_target = if initial_layout {
                        conn.prepare(&query)?.exists([])?
                    } else {
                        has_object(conn)?
                    };
                    if has_object(original)? || unexpected_target {
                        return Err(StorageError::Corrupt);
                    }
                } else {
                    let mut left = original.prepare(&query)?;
                    let mut right = conn.prepare(&query)?;
                    compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
                }
            }
            check_time(deadline)
        })
    })
}

// 旧内部・開示namespaceに依存する派生集計は通常復元で全件無効化する。
// 版別構造照合の後、分離済み経路と共通の読取り検査を用いる。
fn check_ordinary_coverage_empty(conn: &Connection, deadline: Instant) -> Result<()> {
    let version = source_registry::schema_version(conn)?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        source_listing::check_detached_coverage_empty(conn, version, deadline)
    })
}

// 形式-1の候補保存だけでは旧namespaceを変更せず、集計を消去しない。
// 大きな派生台帳の照合は候補経路に限り、通常復元での全件無効化とは分ける。
fn check_candidate_coverage_copy(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    let version = source_registry::schema_version(original)?;
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let mut bytes = limits.scan_bytes;
            for (table, since, max) in source_listing::RESTORE_COVERAGE_TABLES {
                let mut records = max as u64;
                check_time(deadline)?;
                // 未導入表の不存在は版別構造照合で確認済み。
                if version < since {
                    continue;
                }
                let query = format!("SELECT * FROM main.{table}");
                let columns = original.prepare(&query)?.column_count();
                let order = (1..=columns)
                    .map(|index| index.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let query = format!("{query} ORDER BY {order}");
                let mut left = original.prepare(&query)?;
                let mut right = conn.prepare(&query)?;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            check_time(deadline)
        })
    })
}

// 通常復元では元DBから独立に判定したIDだけを除き、親行と部分ページを
// 同じ集合で全列全行比較する。確定後は読取りのみで、再失効しない。
fn check_ordinary_progress_result(
    conn: &Connection,
    original: &Connection,
    backup: &BackupVerification,
    progress_checked_at: Option<&str>,
    deadline: Instant,
) -> Result<()> {
    check_time(deadline)?;
    let version = backup.schema_version;
    if source_registry::schema_version(original)? != version
        || source_registry::schema_version(conn)? != version
        || (version >= LISTING_PROGRESS_SCHEMA_VERSION) != progress_checked_at.is_some()
        || progress_checked_at.is_some_and(|at| !crate::replication::listing::valid_expiry(at))
    {
        return Err(StorageError::Corrupt);
    }
    // 未導入表の不存在は版別構造照合で確認済み。
    if version < LISTING_PROGRESS_SCHEMA_VERSION {
        return Ok(());
    }
    let report = checked_original_relist_report(original, backup, deadline, progress_checked_at)?;
    if !report.unconfirmed.is_empty()
        || report.progress_checked_at.as_deref() != progress_checked_at
    {
        return Err(StorageError::Corrupt);
    }
    let discarded = vec!["?"; report.discard_progress.len()].join(",");
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        sql_inspection::run(original, budget, || {
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            for (table, key, order) in [
                ("replication_listing_progress", "id", "1"),
                ("replication_listing_pages", "progress", "1,2"),
            ] {
                let mut left = original.prepare(&format!(
                    "SELECT * FROM main.{table} WHERE {key} NOT IN ({discarded}) ORDER BY {order}"
                ))?;
                let mut right =
                    conn.prepare(&format!("SELECT * FROM main.{table} ORDER BY {order}"))?;
                compare_relist_rows_with_params(
                    &mut left,
                    &mut right,
                    rusqlite::params_from_iter(report.discard_progress.iter()),
                    &mut records,
                    &mut bytes,
                    deadline,
                )?;
            }
            check_time(deadline)
        })
    })
}

// 追加する履歴の元台帳は、準備領域内の自己照合だけでなく、読取り専用の
// 元バックアップとも一致させる。通常DB全体の真正性を保証するものではない。
fn compare_original_relist_ledgers(
    original: &Connection,
    staging: &Connection,
    deadline: Instant,
    detached: bool,
) -> Result<()> {
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    for (table, evidence) in [
        ("storage_state", None),
        ("history", None),
        ("restored_publication_history", None),
        ("disclosure_generations", None),
        ("disclosure_history", None),
        ("retired_disclosure_generations", None),
        ("retired_disclosure_history", None),
        ("replication_sources", None),
        ("replication_schedules", None),
        ("replication_public_sources", None),
        ("replication_public_scopes", None),
        (
            "replication_listings",
            Some("restore_relist_listing_evidence"),
        ),
        (
            "replication_listing_observations",
            Some("restore_relist_observation_evidence"),
        ),
        (
            "replication_listing_progress",
            Some("restore_relist_progress_evidence"),
        ),
        (
            "replication_listing_pages",
            Some("restore_relist_page_evidence"),
        ),
        (
            "replication_parent_frontier",
            Some("restore_relist_frontier_evidence"),
        ),
        (
            "replication_record_attempts",
            Some("restore_relist_attempt_evidence"),
        ),
        (
            "replication_schedule_attempts",
            Some("restore_relist_schedule_evidence"),
        ),
    ] {
        check_time(deadline)?;
        let definition = |conn: &Connection| -> Result<Option<String>> {
            Ok(conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                    [table],
                    |row| row.get(0),
                )
                .optional()?)
        };
        let saved = definition(original)?;
        if saved != definition(staging)? {
            return Err(StorageError::Corrupt);
        }
        if saved.is_none() {
            continue;
        }
        let query = format!("SELECT * FROM main.{table}");
        let original_stmt = original.prepare(&query)?;
        let columns = original_stmt.column_count();
        // 分離後は元schemaの列だけを保全表から射影し、残存台帳と重複を含めて照合する。
        // UNION（重複排除）を使うと、二重保持を見逃すためUNION ALLとする。
        let right_query = if let (true, Some(evidence)) = (detached, evidence) {
            let evidence_stmt = staging.prepare(&format!("SELECT * FROM main.{evidence}"))?;
            let evidence_columns = evidence_stmt.column_names();
            let names = original_stmt.column_names();
            if names.iter().any(|name| !evidence_columns.contains(name)) {
                return Err(StorageError::Corrupt);
            }
            // 列名はSQL識別子としてquoteする（元DB由来の文字列を直接連結しない）。
            let projection = names
                .iter()
                .map(|name| format!("\"{}\"", name.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(",");
            format!("{query} UNION ALL SELECT {projection} FROM main.{evidence}")
        } else {
            query.clone()
        };
        // 主キーだけでなく全列で順序を固定し、型と値の一致を逐次検査する。
        let order = (1..=columns)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let query = format!("{query} ORDER BY {order}");
        let mut left = original.prepare(&query)?;
        let mut right = staging.prepare(&format!("{right_query} ORDER BY {order}"))?;
        compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
    }
    Ok(())
}

fn compare_relist_rows(
    left: &mut rusqlite::Statement<'_>,
    right: &mut rusqlite::Statement<'_>,
    records: &mut u64,
    bytes: &mut u64,
    deadline: Instant,
) -> Result<()> {
    compare_relist_rows_with_params(left, right, [], records, bytes, deadline)
}

fn compare_relist_rows_with_params(
    left: &mut rusqlite::Statement<'_>,
    right: &mut rusqlite::Statement<'_>,
    left_params: impl rusqlite::Params,
    records: &mut u64,
    bytes: &mut u64,
    deadline: Instant,
) -> Result<()> {
    use rusqlite::types::ValueRef;

    let columns = left.column_count();
    if right.column_count() != columns {
        return Err(StorageError::Corrupt);
    }
    let mut left_rows = left.query(left_params)?;
    let mut right_rows = right.query([])?;
    loop {
        check_time(deadline)?;
        let (a, b) = match (left_rows.next()?, right_rows.next()?) {
            (Some(a), Some(b)) => (a, b),
            (None, None) => break,
            _ => return Err(StorageError::Corrupt),
        };
        *records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        for index in 0..columns {
            let a = a.get_ref(index)?;
            let b = b.get_ref(index)?;
            let length = match a {
                ValueRef::Null => 0,
                ValueRef::Integer(_) | ValueRef::Real(_) => 8,
                ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
            };
            *bytes = bytes
                .checked_sub(length)
                .ok_or(StorageError::BudgetExceeded)?;
            if a != b {
                return Err(StorageError::Corrupt);
            }
        }
    }
    Ok(())
}

fn valid_audit_actor(actor: &str) -> bool {
    actor
        .strip_prefix("uid:")
        .and_then(|uid| uid.parse::<u32>().ok())
        .is_some_and(|uid| format!("uid:{uid}") == actor)
}

// 現行実装では初期化の世代0から監査を一件ずつ同時確定し、履歴の退避・削除は
// 未実装。世代とnamespaceの連続性を検査するが、操作ごとの旧新状態を混同しない。
// 時刻の形式だけを検査し、世代に沿った壁時計の単調性は要求しない。
fn check_initial_history_rows(conn: &Connection, generation: i64, deadline: Instant) -> Result<()> {
    use rusqlite::types::ValueRef;
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut namespaces = std::collections::BTreeSet::new();
    let mut prior: Option<(i64, [u8; 32], String)> = None;
    let mut statement = conn.prepare(
        "SELECT generation,namespace,target,old_state,new_state,actor,reason,rules,at
         FROM history ORDER BY generation",
    )?;
    let mut rows = statement.query([])?;
    loop {
        check_time(deadline)?;
        let Some(row) = rows.next()? else {
            break;
        };
        records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
        for index in 0..9 {
            let length = match row.get_ref(index)? {
                ValueRef::Null => 0,
                ValueRef::Integer(_) | ValueRef::Real(_) => 8,
                ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
            };
            bytes = bytes
                .checked_sub(length)
                .ok_or(StorageError::BudgetExceeded)?;
        }
        let current: i64 = row.get(0)?;
        let namespace: [u8; 32] = row.get(1)?;
        let no_target = matches!(row.get_ref(2)?, ValueRef::Null);
        let old: String = row.get(3)?;
        let new: String = row.get(4)?;
        let actor: String = row.get(5)?;
        let reason: String = row.get(6)?;
        let rules: String = row.get(7)?;
        let at: String = row.get(8)?;
        if old.is_empty()
            || new.is_empty()
            || reason.is_empty()
            || rules != "lngnb-validation-1"
            || !valid_audit_actor(&actor)
            || !crate::replication::listing::valid_expiry(&at)
        {
            return Err(StorageError::Corrupt);
        }
        // 初期化・復元は対象なしの起動監査。対象付きの管理操作が
        // 自由入力の理由に同じ語を使っても、起動監査とは扱わない。
        let initialize = no_target && reason == "explicit_initialize";
        let restore = no_target && reason == "restore_pending_review";
        if let Some((previous, previous_namespace, previous_state)) = &prior {
            if previous.checked_add(1) != Some(current) || initialize {
                return Err(StorageError::Corrupt);
            }
            if namespace != *previous_namespace {
                let state = audit_storage_state(previous_state);
                if !restore
                    || !["clean", "running"].contains(&state)
                    || old != state
                    || new != "running"
                    || !namespaces.insert(namespace)
                {
                    return Err(StorageError::Corrupt);
                }
            } else if restore {
                return Err(StorageError::Corrupt);
            }
        } else if current != 0
            || !initialize
            || old != "absent"
            || new != "clean"
            || !namespaces.insert(namespace)
        {
            return Err(StorageError::Corrupt);
        }
        prior = Some((current, namespace, new));
    }
    if prior.map(|row| row.0) != Some(generation) {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)
}

// 元DBなしで検査できる初回の内部状態と直前・現世代監査の関係。
// 呼出側の読取りtransactionとSQL検査予算内で実行する。
fn check_initial_review_identity(
    conn: &Connection,
    deadline: Instant,
) -> Result<([u8; 32], i64, String)> {
    let (namespace, generation, state, implementation): ([u8; 32], i64, String, String) = conn
        .query_row(
            "SELECT namespace,generation,state,implementation FROM storage_state WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    if generation <= 0
        || state != "running"
        || implementation != IMPLEMENTATION
        || conn.query_row("SELECT count(*) FROM storage_state", [], |row| {
            row.get::<_, u64>(0)
        })? != 1
        || conn.query_row(
            "SELECT count(*) FROM history WHERE generation=?1",
            [generation],
            |row| row.get::<_, u64>(0),
        )? != 1
        || conn
            .prepare(
                "SELECT 1 FROM history WHERE generation>?2 OR (generation<>?2 AND namespace=?1)",
            )?
            .exists(params![namespace, generation])?
    {
        return Err(StorageError::Corrupt);
    }
    let prior: Option<([u8; 32], String, String)> = conn
        .query_row(
            "SELECT namespace,new_state,rules FROM history WHERE generation=?1",
            [generation - 1],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let (prior_namespace, prior_state, prior_rules) = prior.ok_or(StorageError::Corrupt)?;
    let old_state = audit_storage_state(&prior_state);
    if prior_namespace == namespace
        || prior_rules != "lngnb-validation-1"
        || !["clean", "running"].contains(&old_state)
    {
        return Err(StorageError::Corrupt);
    }

    let entry: Option<(String, String)> = conn
        .query_row(
            "SELECT actor,at FROM history
             WHERE generation=?1 AND namespace=?2 AND target IS NULL
             AND old_state=?3 AND new_state='running'
             AND reason='restore_pending_review' AND rules='lngnb-validation-1'
             AND length(actor) BETWEEN 5 AND 14 AND length(at)=24",
            params![generation, namespace, old_state],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (actor, at) = entry.ok_or(StorageError::Corrupt)?;
    if !valid_audit_actor(&actor) || !crate::replication::listing::valid_expiry(&at) {
        return Err(StorageError::Corrupt);
    }
    check_initial_history_rows(conn, generation, deadline)?;
    Ok((namespace, generation, old_state.to_owned()))
}

// 新しい内部namespaceと手動確認待ちの記録を、移行処理の戻り値ではなく
// 元バックアップと照合する。新しい乱数や監査時刻の真正性を証明するものではない。
fn check_reviewed_relist_identity(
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
            for table in ["storage_state", "history"] {
                let definition = |db: &Connection| -> Result<String> {
                    Ok(db.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                        [table],
                        |row| row.get(0),
                    )?)
                };
                if definition(conn)? != definition(original)? {
                    return Err(StorageError::UnsupportedFormat);
                }
            }
            let (old_namespace, old_generation, old_state, implementation): (
                [u8; 32],
                i64,
                String,
                String,
            ) = original.query_row(
                "SELECT namespace,generation,state,implementation FROM storage_state
                 WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            let (namespace, generation, prior_state) =
                check_initial_review_identity(conn, deadline)?;
            if namespace == old_namespace
                || old_generation.checked_add(1) != Some(generation)
                || implementation != IMPLEMENTATION
                || prior_state != old_state
                || original
                    .prepare("SELECT 1 FROM history WHERE namespace=?1 OR generation>=?2")?
                    .exists(params![namespace, generation])?
            {
                return Err(StorageError::Corrupt);
            }
            let mut left = original.prepare("SELECT * FROM history ORDER BY generation")?;
            let mut right = conn.prepare(&format!(
                "SELECT * FROM history WHERE generation<>{generation} ORDER BY generation"
            ))?;
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)
        })
    })
}

// 呼出側のSQL検査予算内で、現在の保存設定と監査から必要世代を再選択する。
// 保持・整理の検査は別のSQL予算で既に実行している。
fn select_relist_inherited_policies(
    conn: &Connection,
    mut expected: Vec<i64>,
    generation: i64,
    deadline: Instant,
) -> Result<Vec<i64>> {
    let limits = Limits::default();
    let (_, policies) = disclosures::check_saved_restrictions(conn, limits, deadline)?;
    expected.extend(policies);
    if let Some((_, generation)) = admin_config::load_with_generation(conn)? {
        expected.push(generation);
    }
    let sources = source_registry::checked_generations(conn, deadline)?;
    expected.extend_from_slice(&sources);
    expected.extend(source_listing::checked_schedule_generations(
        conn, &sources, deadline,
    )?);
    expected
        .extend(source_listing::checked_public_observations(conn, &sources, deadline)?.generations);
    expected.sort_unstable();
    if expected.windows(2).any(|pair| pair[0] == pair[1])
        || expected
            .iter()
            .any(|value| *value < 0 || *value >= generation)
    {
        return Err(StorageError::Corrupt);
    }
    if expected.len() as u64 > limits.scan_records
        || (expected.len() as u64).saturating_mul(16) > limits.scan_bytes
    {
        return Err(StorageError::BudgetExceeded);
    }
    check_time(deadline)?;
    Ok(expected)
}

struct InitialRelistInheritance {
    present: bool,
    generation: i64,
    policies: Vec<i64>,
}

// 元DBなしで、初回手動確認待ちの継承リンクの構造・参照先と、現世代の完全な
// 対応を検査する。過去のリンクがすべて保持されたことは元DBとの比較が必要。
fn check_initial_relist_inheritance(
    conn: &Connection,
    deadline: Instant,
) -> Result<InitialRelistInheritance> {
    check_relist_inheritance_at(conn, None, deadline)
}

// 再評価後は現在世代でなく、元DBから導出した復元世代のリンクを照合する。
fn check_relist_inheritance_at(
    conn: &Connection,
    restore_generation: Option<i64>,
    deadline: Instant,
) -> Result<InitialRelistInheritance> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let present = sql_inspection::run(conn, budget, || publication_history::check_layout(conn))?;
    let holds = checked_hold_generations(conn, deadline)?;
    sql_inspection::run(conn, budget, || {
        let current: i64 = conn.query_row(
            "SELECT generation FROM storage_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let generation = restore_generation.unwrap_or(current);
        if generation > current {
            return Err(StorageError::Corrupt);
        }
        let policies = select_relist_inherited_policies(conn, holds, generation, deadline)?;
        if !present {
            if !policies.is_empty() {
                return Err(StorageError::Corrupt);
            }
        } else {
            let mut statement = conn.prepare(
                "SELECT p.policy_generation,p.restore_generation,
                        h.generation IS NOT NULL AND r.generation IS NOT NULL
                        AND h.rules='lngnb-validation-1'
                        AND r.rules='lngnb-validation-1'
                        AND h.namespace<>r.namespace
                        AND r.target IS NULL AND r.old_state IN ('clean','running')
                        AND r.new_state='running' AND r.reason='restore_pending_review'
                 FROM restored_publication_history p
                 LEFT JOIN history h ON h.generation=p.policy_generation
                 LEFT JOIN history r ON r.generation=p.restore_generation
                 ORDER BY p.policy_generation,p.restore_generation",
            )?;
            let mut rows = statement.query([])?;
            let mut expected = policies.iter();
            let mut records = limits.scan_records;
            let mut bytes = limits.scan_bytes;
            while let Some(row) = rows.next()? {
                check_time(deadline)?;
                records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
                bytes = bytes.checked_sub(16).ok_or(StorageError::BudgetExceeded)?;
                let policy: i64 = row.get(0)?;
                let restore: i64 = row.get(1)?;
                if policy < 0
                    || policy >= restore
                    || restore > generation
                    || !row.get::<_, bool>(2)?
                    || (restore == generation && expected.next() != Some(&policy))
                {
                    return Err(StorageError::Corrupt);
                }
            }
            if expected.next().is_some() {
                return Err(StorageError::Corrupt);
            }
        }
        check_time(deadline)?;
        Ok(InitialRelistInheritance {
            present,
            generation,
            policies,
        })
    })
}

// 新namespaceの継承対象を移行処理の戻り値から取得せず、元バックアップの
// 保存設定・監査から再選択する。旧リンクは全行を保持し、追加は新世代だけとする。
fn check_reviewed_relist_inheritance(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    let local = check_initial_relist_inheritance(conn, deadline)?;
    check_reviewed_inheritance_rows(conn, original, local, deadline)
}

fn check_reviewed_ordinary_inheritance(
    conn: &Connection,
    original: &Connection,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget = Limits::default()
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let generation = sql_inspection::run(original, budget, || {
        let old: i64 = original.query_row(
            "SELECT generation FROM storage_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        old.checked_add(1).ok_or(StorageError::Corrupt)
    })?;
    let local = check_relist_inheritance_at(conn, Some(generation), deadline)?;
    check_reviewed_inheritance_rows(conn, original, local, deadline)
}

fn check_ordinary_inheritance_copy(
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
            let old = publication_history::check_layout(original)?;
            if publication_history::check_layout(conn)? != old {
                return Err(StorageError::Corrupt);
            }
            if old {
                let query = "SELECT * FROM restored_publication_history
                             ORDER BY policy_generation,restore_generation";
                let mut left = original.prepare(query)?;
                let mut right = conn.prepare(query)?;
                let mut records = limits.scan_records;
                let mut bytes = limits.scan_bytes;
                compare_relist_rows(&mut left, &mut right, &mut records, &mut bytes, deadline)?;
            }
            check_time(deadline)
        })
    })
}

fn check_reviewed_inheritance_rows(
    conn: &Connection,
    original: &Connection,
    local: InitialRelistInheritance,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    let old = sql_inspection::run(original, budget, || {
        publication_history::check_layout(original)
    })?;
    let holds = checked_hold_generations(original, deadline)?;
    sql_inspection::run(original, budget, || {
        let old_generation: i64 = original.query_row(
            "SELECT generation FROM storage_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let generation = old_generation.checked_add(1).ok_or(StorageError::Corrupt)?;
        let expected = select_relist_inherited_policies(original, holds, generation, deadline)?;
        if local.generation != generation
            || local.policies != expected
            || local.present != (old || !expected.is_empty())
        {
            return Err(StorageError::Corrupt);
        }
        if !local.present {
            return Ok(());
        }
        let mut records = limits
            .scan_records
            .checked_sub(expected.len() as u64)
            .ok_or(StorageError::BudgetExceeded)?;
        let mut bytes = limits
            .scan_bytes
            .checked_sub((expected.len() as u64).saturating_mul(16))
            .ok_or(StorageError::BudgetExceeded)?;
        sql_inspection::run(conn, budget, || {
            let mut previous = conn.prepare(&format!(
                "SELECT * FROM restored_publication_history
                 WHERE restore_generation<>{generation} ORDER BY policy_generation,restore_generation"
            ))?;
            if old {
                let mut saved = original.prepare(
                    "SELECT * FROM restored_publication_history
                     ORDER BY policy_generation,restore_generation",
                )?;
                compare_relist_rows(
                    &mut saved,
                    &mut previous,
                    &mut records,
                    &mut bytes,
                    deadline,
                )?;
            } else if previous.exists([])? {
                return Err(StorageError::Corrupt);
            }
            check_time(deadline)
        })
    })
}

fn sync_restore_target(target: &OwnedFd, destination: &Path, deadline: Instant) -> Result<()> {
    blobs::checked_file(target, DB)?.sync_all()?;
    fs::fsync(target)?;
    check_restore_target_identity(target, destination)?;
    check_time(deadline)
}

fn check_restore_target_identity(target: &OwnedFd, destination: &Path) -> Result<()> {
    let held = fs::fstat(target)?;
    let present = fs::fstat(directory(destination)?)?;
    if (held.st_dev, held.st_ino) != (present.st_dev, present.st_ino) {
        return Err(StorageError::UnsafePath);
    }
    Ok(())
}

fn rebuild_evaluation(
    conn: Connection,
    target: &OwnedFd,
    guard: Arc<DataLock>,
    mut limits: EvaluationLimits,
    deadline: Instant,
) -> Result<i64> {
    let dir = target.try_clone()?;
    let mut store_limits = Limits::default();
    limits.elapsed = limits
        .elapsed
        .min(deadline.saturating_duration_since(Instant::now()));
    store_limits.sql_inspection.elapsed = store_limits.sql_inspection.elapsed.min(limits.elapsed);
    let mut writer = RecordWriter::new(RecordStore {
        conn,
        lock: guard,
        dir,
        limits: store_limits,
        blob_recovery: BlobRecovery::default(),
        records_checked: false,
    });
    let result = writer.revalidate_restored(limits)?;
    writer
        .store
        .conn
        .close()
        .map_err(|(_, error)| StorageError::Sql(error))?;
    check_time(deadline)?;
    Ok(result.generation)
}

#[cfg(test)]
fn mark_restore_for_review(
    conn: &mut Connection,
    deadline: Instant,
    backup_created_at: &str,
) -> Result<([u8; 32], i64, usize, Vec<LegacyPublicObservationReview>)> {
    mark_restore_for_review_with_capacity(conn, deadline, backup_created_at, |_| Ok(()))
}

type RestoreReview = ([u8; 32], i64, usize, Vec<LegacyPublicObservationReview>);

#[cfg(test)]
fn mark_restore_for_review_with_capacity(
    conn: &mut Connection,
    deadline: Instant,
    backup_created_at: &str,
    check_evidence_capacity: impl FnOnce(u64) -> Result<()>,
) -> Result<RestoreReview> {
    mark_restore_for_review_with_checks(
        conn,
        deadline,
        backup_created_at,
        check_evidence_capacity,
        |_| Ok(()),
        |_, _| Ok(()),
    )
}

#[cfg(test)]
fn mark_restore_for_review_with_checks(
    conn: &mut Connection,
    deadline: Instant,
    backup_created_at: &str,
    check_evidence_capacity: impl FnOnce(u64) -> Result<()>,
    before: impl FnOnce(&Transaction<'_>) -> Result<()>,
    after: impl FnOnce(&Transaction<'_>, bool) -> Result<()>,
) -> Result<RestoreReview> {
    mark_restore_for_review_with_clock(
        conn,
        deadline,
        backup_created_at,
        check_evidence_capacity,
        before,
        |tx, review, _| after(tx, review.is_some()),
    )
    .map(|(review, _)| review)
}

fn mark_restore_for_review_with_clock(
    conn: &mut Connection,
    deadline: Instant,
    backup_created_at: &str,
    check_evidence_capacity: impl FnOnce(u64) -> Result<()>,
    before: impl FnOnce(&Transaction<'_>) -> Result<()>,
    after: impl FnOnce(&Transaction<'_>, Option<&RestoreReview>, Option<&str>) -> Result<()>,
) -> Result<(RestoreReview, Option<String>)> {
    check_time(deadline)?;
    let tx = conn.transaction()?;
    let result = (|| {
        before(&tx)?;
        // 元DBの独立再分類にも同じ時点を渡す。確定後の現在時刻を使わない。
        let progress_checked_at =
            if source_registry::schema_version(&tx)? >= LISTING_PROGRESS_SCHEMA_VERSION {
                Some(source_listing::clock(&tx)?)
            } else {
                None
            };
        let result = prepare_restore_review_in_transaction(
            &tx,
            deadline,
            backup_created_at,
            progress_checked_at.as_deref(),
            Some(check_evidence_capacity),
        )?;
        after(&tx, result.as_ref(), progress_checked_at.as_deref())?;
        check_time(deadline)?;
        Ok((result, progress_checked_at))
    })();
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            tx.rollback()?;
            return Err(error);
        }
    };
    tx.commit().map_err(|error| {
        StorageError::RestoreReviewCommitUnconfirmed(Box::new(StorageError::Sql(error)))
    })?;
    let (result, progress_checked_at) = result;
    Ok((
        result.ok_or(StorageError::RestoreRelistPending)?,
        progress_checked_at,
    ))
}

// 戻り値Noneは新規候補・専用形式印の保存が済んだ場合だけ。分離済み領域では
// 容量callbackを渡さず、候補の再作成を拒否する。commitは呼出側に限定する。
fn prepare_restore_review_in_transaction(
    tx: &Transaction<'_>,
    deadline: Instant,
    backup_created_at: &str,
    progress_checked_at: Option<&str>,
    check_evidence_capacity: Option<impl FnOnce(u64) -> Result<()>>,
) -> Result<Option<RestoreReview>> {
    check_time(deadline)?;
    let mut namespace = [0u8; 32];
    getrandom::getrandom(&mut namespace).map_err(|_| StorageError::RandomUnavailable)?;
    let now = Instant::now();
    let sql_budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let old: String = sql_inspection::run(tx, sql_budget, || {
        publication_history::check_layout(tx)?;
        // 復元元の追加triggerに、起動印や監査履歴の保存を任せない。
        let unexpected_trigger: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
               WHERE type='trigger' AND lower(tbl_name) IN ('storage_state','history'))",
            [],
            |row| row.get(0),
        )?;
        if unexpected_trigger {
            return Err(StorageError::UnsupportedFormat);
        }
        let reused: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM history WHERE namespace=?1)",
            [&namespace],
            |row| row.get(0),
        )?;
        if reused {
            return Err(StorageError::RandomUnavailable);
        }
        Ok(tx.query_row(
            "SELECT state FROM storage_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)
    })?;
    let saved_config =
        sql_inspection::run(tx, sql_budget, || admin_config::load_with_generation(tx))?;
    // 候補保存だけで終わる場合は開示namespaceの予約も引き継がない。
    tx.execute_batch("SAVEPOINT restore_relist_checks")?;
    let (disclosure_scopes, mut policies) = disclosures::prepare(tx, deadline)?;
    if let Some((_, config_generation)) = saved_config {
        policies.push(config_generation);
    }
    policies.extend(checked_hold_generations(tx, deadline)?);
    let source_generations = sql_inspection::run(tx, sql_budget, || {
        source_registry::checked_generations(tx, deadline)
    })?;
    policies.extend_from_slice(&source_generations);
    let schedule_generations = sql_inspection::run(tx, sql_budget, || {
        source_listing::checked_schedule_generations(tx, &source_generations, deadline)
    })?;
    policies.extend_from_slice(&schedule_generations);
    let public_observations = sql_inspection::run(tx, sql_budget, || {
        source_listing::checked_public_observations(tx, &source_generations, deadline)
    })?;
    policies.extend_from_slice(&public_observations.generations);
    let listings = sql_inspection::run(tx, sql_budget, || {
        source_listing::checked_restore_listings_at(
            tx,
            &source_generations,
            backup_created_at,
            deadline,
            progress_checked_at,
        )
    })?;
    // 候補でも再試行行の範囲・理由・回数・時刻は検査できる。
    let record_attempts = sql_inspection::run(tx, sql_budget, || {
        source_listing::checked_record_attempts(tx, &source_generations, deadline)
    })?;
    let schedule_attempts = sql_inspection::run(tx, sql_budget, || {
        source_listing::checked_schedule_attempts(
            tx,
            &source_generations,
            &listings.unconfirmed,
            deadline,
        )
    })?;
    // 候補だけを保存する。未照合の関連台帳を含むため復元成功にはしない。
    if !listings.unconfirmed.is_empty() {
        let check_evidence_capacity = check_evidence_capacity.ok_or(StorageError::Corrupt)?;
        tx.execute_batch("ROLLBACK TO restore_relist_checks; RELEASE restore_relist_checks;")?;
        sql_inspection::run(tx, sql_budget, || {
            source_listing::stage_restore_relist_candidates(
                tx,
                &listings,
                deadline,
                check_evidence_capacity,
            )
        })?;
        let version = source_registry::schema_version(tx)?;
        sql_inspection::run(tx, sql_budget, || {
            source_listing::check_relist_staging_evidence(tx, version, &listings, deadline)
        })?;
        tx.pragma_update(None, "user_version", RELIST_STAGING_VERSION)?;
        check_time(deadline)?;
        return Ok(None);
    }
    tx.execute_batch("RELEASE restore_relist_checks")?;
    source_listing::discard_restored_progress(tx, &listings.discard_progress, deadline)?;
    source_listing::discard_restored_coverage(tx, deadline)?;
    // 転送時の全Blob照合に加え、通常・隔離の一次Recordと不正根拠の対応を確認する。
    let start = Instant::now();
    let mut protection_budget = ProtectionBudget::default();
    protection_budget.elapsed = protection_budget
        .elapsed
        .min(deadline.saturating_duration_since(start));
    protection::collect(tx, protection_budget, start, None)?;
    disclosures::apply(tx, disclosure_scopes, deadline)?;
    advance(tx)?;
    if tx.execute(
        "UPDATE storage_state SET namespace=?1, state='running' WHERE singleton=1",
        [&namespace],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    audit(tx, None, &old, "running", "restore_pending_review")?;
    let generation = tx.query_row(
        "SELECT generation FROM storage_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    publication_history::inherit(tx, &policies, generation, deadline)?;
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    blobs::validate_holds(tx, budget)?;
    let inherited_sources = sql_inspection::run(tx, budget, || {
        source_registry::checked_generations(tx, deadline)
    })?;
    if inherited_sources != source_generations {
        return Err(StorageError::Corrupt);
    }
    let inherited_schedules = sql_inspection::run(tx, budget, || {
        source_listing::checked_schedule_generations(tx, &inherited_sources, deadline)
    })?;
    if inherited_schedules != schedule_generations {
        return Err(StorageError::Corrupt);
    }
    let inherited_record_attempts = sql_inspection::run(tx, budget, || {
        source_listing::checked_record_attempts(tx, &inherited_sources, deadline)
    })?;
    if inherited_record_attempts != record_attempts {
        return Err(StorageError::Corrupt);
    }
    let inherited_attempts = sql_inspection::run(tx, budget, || {
        source_listing::checked_schedule_attempts(tx, &inherited_sources, &[], deadline)
    })?;
    if inherited_attempts != schedule_attempts {
        return Err(StorageError::Corrupt);
    }
    let inherited_observations = sql_inspection::run(tx, budget, || {
        source_listing::checked_public_observations(tx, &inherited_sources, deadline)
    })?;
    if inherited_observations != public_observations {
        return Err(StorageError::Corrupt);
    }
    check_time(deadline)?;
    Ok(Some((
        namespace,
        generation,
        disclosure_scopes,
        inherited_observations.legacy_reviews,
    )))
}

// 期限切れの約束・整理履歴も保持する。旧整理予定を実行可能にはしない。
fn checked_hold_generations(conn: &Connection, deadline: Instant) -> Result<Vec<i64>> {
    let now = Instant::now();
    let limits = Limits::default();
    let budget = limits
        .sql_inspection
        .within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(conn, budget, || {
        blobs::validate_hold_rows(conn)?;
        cleanup::validate_inner(conn)?;
        let unfinished: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_cleanup_runs WHERE finished_generation IS NULL)",
            [],
            |row| row.get(0),
        )?;
        if unfinished {
            return Err(StorageError::CleanupPending);
        }
        let mut statement = conn.prepare(
            "SELECT generation FROM temporary_blob_holds
             UNION SELECT managed_generation FROM quarantine_records WHERE managed_genesis IS NOT NULL
             UNION SELECT planned_generation FROM blob_cleanup_plans
             UNION SELECT cancelled_generation FROM blob_cleanup_plans WHERE cancelled_generation IS NOT NULL
             UNION SELECT started_generation FROM blob_cleanup_runs
             UNION SELECT finished_generation FROM blob_cleanup_runs WHERE finished_generation IS NOT NULL
             ORDER BY 1",
        )?;
        let mut rows = statement.query([])?;
        let mut generations = Vec::new();
        while let Some(row) = rows.next()? {
            check_time(deadline)?;
            if generations.len() as u64 >= limits.scan_records {
                return Err(StorageError::BudgetExceeded);
            }
            generations.push(row.get(0)?);
        }
        Ok(generations)
    })
}

fn transfer(backup: &CheckedBackup, destination: &Path) -> Result<OwnedFd> {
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
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::backup::verify::tests::completed_backup;
    use crate::storage::tests::Temp;
    use std::fs as stdfs;

    const TEST_BACKUP_TIME: &str = "2000-01-01T00:00:00.000Z";
    const TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_BYTES: u64 = 4 * 1024 * 1024;

    type StoredIdentity = ([u8; 32], i64, String);

    fn stored_identity(conn: &Connection) -> StoredIdentity {
        conn.query_row(
            "SELECT namespace,generation,state FROM storage_state WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    }

    fn open_readonly_database(path: &Path) -> Connection {
        Connection::open_with_flags(path.join(DB), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }

    // WAL形式を読取り専用で開くと、close後も補助ファイルが残り得る。
    // 直後に専用領域を再照合する試験では、論理書込みを禁止したRW接続で検査する。
    fn open_staging_database_for_check(path: &Path) -> Connection {
        let conn =
            Connection::open_with_flags(path.join(DB), OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        conn.pragma_update(None, "query_only", true).unwrap();
        conn
    }

    #[test]
    fn review_preparation_assigns_a_new_identity_and_keeps_the_clean_backup_unchanged() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = stored_identity(&open_readonly_database(&source));
        assert_eq!(original.2, "clean");
        let mut previous = original.0;
        for name in ["restore-a", "restore-b"] {
            let destination = temp.root.join(name);
            let report =
                prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT)
                    .unwrap();
            assert_ne!(report.namespace, original.0);
            assert_ne!(report.namespace, previous);
            assert_eq!(report.generation, original.1 + 1);
            assert_eq!(report.backup.blob_count, 1);
            previous = report.namespace;

            let conn = open_readonly_database(&destination);
            assert_eq!(
                stored_identity(&conn),
                (report.namespace, report.generation, "running".into())
            );
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert_eq!(admin_config::load(&conn).unwrap(), None);
            let (old_namespace, old_state): ([u8; 32], String) = conn
                .query_row(
                    "SELECT namespace,new_state FROM history WHERE generation=?1",
                    [original.1],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!((old_namespace, old_state), (original.0, "clean".into()));
            let (from, to, reason): (String, String, String) = conn.query_row(
                "SELECT old_state,new_state,reason FROM history WHERE generation=?1 AND namespace=?2",
                params![report.generation, report.namespace], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ).unwrap();
            assert_eq!(
                (from.as_str(), to.as_str(), reason.as_str()),
                ("clean", "running", "restore_pending_review")
            );
            assert!(!destination.join("lock").exists());
            assert!(RecordStore::open(&destination, Limits::default()).is_err());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert_eq!(stored_identity(&open_readonly_database(&source)), original);
    }

    fn register_sources(temp: &Temp) -> Vec<SourceRegistration> {
        drop(temp.store());
        let sources = vec![
            SourceRegistration::check(
                SourceName::parse("first").unwrap(),
                "https://example.org/api",
                &[],
                &[],
            )
            .unwrap(),
            SourceRegistration::check(
                SourceName::parse("second").unwrap(),
                "https://10.0.0.1:8443",
                &["10.0.0.1".parse().unwrap()],
                &[],
            )
            .unwrap(),
        ];
        for source in &sources {
            assert!(source.register_stopped(&temp.data()).unwrap());
        }
        sources
    }

    fn backup_with_sources(temp: &Temp) -> (std::path::PathBuf, Vec<SourceRegistration>) {
        let sources = register_sources(temp);
        let backup = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &backup,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (backup, sources)
    }

    fn backup_with_listings(temp: &Temp) -> std::path::PathBuf {
        backup_with_listing_damage(temp, "")
    }

    fn backup_with_listing_damage(temp: &Temp, damage: &str) -> std::path::PathBuf {
        register_sources(temp);
        backup_registered_sources_with_listing_damage(temp, damage)
    }

    fn backup_registered_sources_with_listing_damage(
        temp: &Temp,
        damage: &str,
    ) -> std::path::PathBuf {
        backup_registered_sources_with_blob_budget(temp, damage, 0)
    }

    fn backup_registered_sources_with_blob_budget(
        temp: &Temp,
        damage: &str,
        max_blobs: usize,
    ) -> std::path::PathBuf {
        let conn = Connection::open(temp.data().join(DB)).unwrap();
        let snapshot = format!("st1_{}", "a".repeat(52));
        let cursor = format!("cu1_{}", "a".repeat(52));
        let partial_snapshot = format!("st1_b{}", "a".repeat(51));
        conn.execute(
            "INSERT INTO replication_listings
             SELECT generation,?1,zeroblob(32),zeroblob(32),'public','metadata',
                    ?2,'2000-01-01T00:10:00.000Z','2000-01-01T00:01:00.000Z',?3
             FROM replication_sources WHERE name='first'",
            params![crate::record::PROFILE, snapshot, vec![1u8; 32]],
        )
        .unwrap();
        for (id, mode, expiry) in [
            (1, "metadata", "9999-01-01T00:00:00.000Z"),
            (2, "with_payloads", "2000-01-01T00:10:00.000Z"),
        ] {
            conn.execute(
                "INSERT INTO replication_listing_progress
                 SELECT ?1,generation,?2,zeroblob(32),zeroblob(32),'public',?3,
                        ?4,?5,'2000-01-01T00:01:00.000Z',2
                 FROM replication_sources WHERE name='first'",
                params![id, crate::record::PROFILE, mode, partial_snapshot, expiry],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO replication_listing_pages VALUES(?1,0,?2,?3)",
                params![id, cursor, vec![2u8; 32]],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO replication_listing_observations
             SELECT generation,?1,zeroblob(32),zeroblob(32),'public','metadata',
                    '2000-01-01T00:01:00.000Z','2000-01-01T00:02:00.000Z',
                    'incomplete','job_budget'
             FROM replication_sources WHERE name='first'",
            [crate::record::PROFILE],
        )
        .unwrap();
        conn.execute_batch(damage).unwrap();
        drop(conn);
        let backup = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &backup,
            BackupBudget {
                blobs: max_blobs,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        backup
    }

    #[test]
    fn restored_listings_keep_expired_complete_and_only_reusable_partial_pages() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        let complete: (String, String, Vec<u8>) = conn
            .query_row(
                "SELECT expires_at,observed_at,record_ids FROM replication_listings",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            complete,
            (
                "2000-01-01T00:10:00.000Z".into(),
                "2000-01-01T00:01:00.000Z".into(),
                vec![1u8; 32]
            )
        );
        let partial: (i64, String, String, Vec<u8>) = conn
            .query_row(
                "SELECT p.id,p.expires_at,p.started_at,q.ids
                 FROM replication_listing_progress p JOIN replication_listing_pages q
                 ON p.id=q.progress",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            partial,
            (
                1,
                "9999-01-01T00:00:00.000Z".into(),
                "2000-01-01T00:01:00.000Z".into(),
                vec![2u8; 32]
            )
        );
        let count: u64 = conn
            .query_row(
                "SELECT count(*) FROM replication_listing_pages",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        let observation: (String, String, String) = conn
            .query_row(
                "SELECT last_attempt_at,clock_floor,result FROM replication_listing_observations",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            observation,
            (
                "2000-01-01T00:01:00.000Z".into(),
                "2000-01-01T00:02:00.000Z".into(),
                "incomplete".into()
            )
        );
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_unconfirmed_listing_observations_before_identity_change() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "profile",
                "UPDATE replication_listing_observations SET profile='other'",
            ),
            (
                "scope",
                "UPDATE replication_listing_observations SET scope='other'",
            ),
            (
                "time",
                "UPDATE replication_listing_observations SET last_attempt_at='2000-01-01T00:01:00.00Z'",
            ),
            (
                "floor",
                "UPDATE replication_listing_observations SET clock_floor='invalid'",
            ),
            (
                "reason",
                "UPDATE replication_listing_observations SET result='success',reason='job_budget'",
            ),
            (
                "no-listing",
                "UPDATE replication_listing_observations SET mode='with_payloads',result='success',reason=NULL",
            ),
            (
                "http-reason",
                "UPDATE replication_listing_observations SET result='failure',reason='http_020'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_keeps_observation_times_and_expires_only_clock_uncertain_progress() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        for (name, damage, expected_pages) in [
            ("reversed-attempt", "SELECT 1", 1),
            (
                "backup-before-floor",
                "UPDATE replication_listing_observations SET clock_floor='2000-01-01T00:04:00.000Z'",
                0,
            ),
            (
                "backup-before-observed",
                "UPDATE replication_listings SET observed_at='2000-01-01T00:04:00.000Z'",
                0,
            ),
            (
                "backup-before-start",
                "UPDATE replication_listing_progress SET started_at='2000-01-01T00:04:00.000Z' WHERE id=1",
                0,
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            // 最後の成功より壁時計が戻った後の失敗も、履歴として保持する。
            conn.execute(
                "UPDATE replication_listing_observations
                 SET last_attempt_at='2000-01-01T00:00:00.000Z',result='failure',reason='http_503'",
                [],
            )
            .unwrap();
            conn.execute_batch(damage).unwrap();
            let observe = |conn: &Connection| -> [String; 6] {
                conn.query_row(
                    "SELECT l.observed_at,l.expires_at,o.last_attempt_at,o.clock_floor,o.result,o.reason
                     FROM replication_listings l JOIN replication_listing_observations o
                     USING(source_generation,profile,knowledge,genesis,scope,mode)",
                    [],
                    |row| {
                        Ok([
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ])
                    },
                )
                .unwrap()
            };
            let original = observe(&conn);
            mark_restore_for_review(
                &mut conn,
                Instant::now() + TIMEOUT,
                "2000-01-01T00:03:00.000Z",
            )
            .unwrap();
            assert_eq!(observe(&conn), original);
            assert_eq!(
                table_count(&conn, "replication_listing_pages"),
                expected_pages
            );
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restored_listing_rejects_damaged_complete_and_discards_inconsistent_partial() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let destination = temp.root.join("corrupt-complete");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE replication_listings SET record_ids=?1",
            [vec![1u8; 64]],
        )
        .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::RestoreRelistPending)
        ));
        assert_eq!(stored_identity(&conn), original);
        assert!(!destination.join("lock").exists());

        for (name, damage, backup_time) in [
            (
                "invalid-offset",
                "UPDATE replication_listing_pages SET offset=1 WHERE progress=1",
                "2000-01-01T00:03:00.000Z",
            ),
            (
                "invalid-cursor",
                "UPDATE replication_listing_pages SET cursor=printf('%056d',0) WHERE progress=1",
                "2000-01-01T00:03:00.000Z",
            ),
            ("clock-reversed", "SELECT 1", "9999-01-01T00:00:00.000Z"),
            (
                "clock-floor",
                "UPDATE replication_listing_observations SET clock_floor='9999-01-01T00:00:00.000Z'",
                "2000-01-01T00:03:00.000Z",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, backup_time).unwrap();
            let count: u64 = conn
                .query_row(
                    "SELECT count(*) FROM replication_listing_pages",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0);
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_classifies_unconfirmed_listing_without_reusing_same_scope_pages() {
        use crate::replication::listing::{Mode, Scope};
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let backup_time = "2000-01-01T00:03:00.000Z";
        for (name, damage) in [
            ("duplicate", "record_ids=zeroblob(64)"),
            (
                "unsorted",
                "record_ids=X'02020202020202020202020202020202020202020202020202020202020202020101010101010101010101010101010101010101010101010101010101010101'",
            ),
            ("snapshot", "snapshot=printf('%056d',0)"),
            ("expiry", "expires_at=printf('%024d',0)"),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let generation: i64 = conn
                .query_row(
                    "SELECT generation FROM replication_sources WHERE name='first'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let sources: Vec<i64> = conn
                .prepare("SELECT generation FROM replication_sources")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            conn.execute_batch(
                "INSERT INTO replication_listings
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        snapshot,expires_at,observed_at,record_ids FROM replication_listings
                 WHERE mode='metadata';
                 UPDATE replication_listing_progress SET expires_at='9999-01-01T00:00:00.000Z'
                 WHERE id=2",
            )
            .unwrap();
            let before = source_listing::checked_restore_listings(
                &conn,
                &sources,
                backup_time,
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            assert!(before.unconfirmed.is_empty());
            assert!(before.discard_progress.is_empty());
            conn.execute_batch(&format!(
                "UPDATE replication_listings SET {damage} WHERE mode='metadata'"
            ))
            .unwrap();
            assert_eq!(
                conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap(),
                0,
                "{name}"
            );
            let report = source_listing::checked_restore_listings(
                &conn,
                &sources,
                backup_time,
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            assert_eq!(report.unconfirmed.len(), 1, "{name}");
            assert_eq!(report.unconfirmed[0].source_generation, generation);
            assert_eq!(report.unconfirmed[0].selection.mode, Mode::Metadata);
            assert_eq!(report.unconfirmed[0].selection.scope, Scope::Public);
            assert_eq!(report.unconfirmed[0].selection.knowledge.bytes, [0; 32]);
            assert_eq!(report.unconfirmed[0].selection.genesis.bytes, [0; 32]);
            assert_eq!(report.discard_progress, vec![1], "{name}");
            let original = stored_identity(&conn);
            let original_version = source_registry::schema_version(&conn).unwrap();
            let original_observation: (String, String, String, String) = conn
                .query_row(
                    "SELECT last_attempt_at,clock_floor,result,reason
                     FROM replication_listing_observations",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, backup_time),
                Err(StorageError::RestoreRelistPending)
            ));
            drop(conn);
            let conn = open_readonly_database(&destination);
            assert_eq!(stored_identity(&conn), original);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            assert!(matches!(
                check_format(&conn, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(table_count(&conn, "restore_relist_candidates"), 1);
            let staged: (i64, String, String, String, i64) = conn
                .query_row(
                    "SELECT source_generation,scope,mode,observed_at,original_schema_version
                     FROM restore_relist_candidates",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(
                staged,
                (
                    generation,
                    "public".into(),
                    "metadata".into(),
                    "2000-01-01T00:01:00.000Z".into(),
                    original_version
                )
            );
            let observation: (String, String, String, String) = conn
                .query_row(
                    "SELECT last_attempt_at,clock_floor,result,reason
                     FROM replication_listing_observations",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(original_observation, observation);
            assert_eq!(table_count(&conn, "restore_relist_observation_evidence"), 1);
            let observation_matches: u32 = conn
                .query_row(
                    "SELECT count(*) FROM restore_relist_observation_evidence e
                     JOIN replication_listing_observations o
                     USING(source_generation,profile,knowledge,genesis,scope,mode)
                     WHERE e.mode='metadata' AND e.last_attempt_at=o.last_attempt_at
                       AND e.clock_floor=o.clock_floor AND e.result=o.result
                       AND e.reason IS o.reason AND e.original_schema_version=?1",
                    [original_version],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(observation_matches, 1, "{name}");
            assert!(
                !conn
                    .prepare(
                        "SELECT 1 FROM sqlite_schema WHERE name='restore_disclosure_namespaces'"
                    )
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert_eq!(table_count(&conn, "replication_listings"), 2);
            assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
            let matches: u32 = conn
                .query_row(
                    "SELECT count(*) FROM restore_relist_listing_evidence e
                     JOIN replication_listings l
                     USING(source_generation,profile,knowledge,genesis,scope,mode)
                     WHERE e.mode='metadata' AND e.snapshot=l.snapshot
                       AND e.expires_at=l.expires_at AND e.observed_at=l.observed_at
                       AND e.record_ids=l.record_ids AND e.original_schema_version=?1",
                    [original_version],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(matches, 1, "{name}");
            assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_pending_is_durable_without_a_successful_restore() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_readonly_database(&destination);
        assert_eq!(table_count(&conn, "restore_relist_candidates"), 1);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        let original = open_readonly_database(&source);
        check_ordinary_source_copy(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        original.close().unwrap();
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_detachment_trial_preserves_old_and_unrelated_ledgers() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    snapshot,expires_at,observed_at,record_ids FROM replication_listings;
             UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata'",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        verify_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let identity = stored_identity(&conn);
        let tx = conn.transaction().unwrap();
        tx.pragma_update(None, "user_version", backup.verification.schema_version)
            .unwrap();
        source_listing::discard_restored_coverage(&tx, backup.deadline).unwrap();
        let report = checked_relist_staging_report(
            &tx,
            &backup.verification,
            backup.deadline,
            8,
            Some(&original),
        )
        .unwrap();
        source_listing::detach_relist_ledgers(
            &tx,
            backup.verification.schema_version,
            &report,
            backup.deadline,
        )
        .unwrap();
        assert_eq!(table_count(&tx, "replication_listings"), 1);
        assert_eq!(table_count(&tx, "replication_listing_progress"), 1);
        assert_eq!(table_count(&tx, "replication_listing_pages"), 1);
        assert_eq!(table_count(&tx, "replication_listing_observations"), 0);
        for table in [
            "restore_relist_candidates",
            "restore_relist_listing_evidence",
            "restore_relist_progress_evidence",
            "restore_relist_page_evidence",
            "restore_relist_observation_evidence",
        ] {
            assert_eq!(table_count(&tx, table), 1);
        }
        let saved: (String, Vec<u8>) = tx
            .query_row(
                "SELECT mode,record_ids FROM replication_listings",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(saved, ("with_payloads".into(), vec![1u8; 32]));
        let id: i64 = tx
            .query_row(
                "SELECT progress FROM replication_listing_pages",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(id, 2);
        let evidence: Vec<u8> = tx
            .query_row(
                "SELECT record_ids FROM restore_relist_listing_evidence",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(evidence, vec![0u8; 64]);
        let check = || -> Result<()> {
            source_listing::check_detached_relist_evidence(
                &tx,
                backup.verification.schema_version,
                &report,
                backup.deadline,
            )?;
            compare_original_relist_ledgers(&original, &tx, backup.deadline, true)
        };
        check().unwrap();
        for damage in [
            "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
            "DELETE FROM restore_relist_page_evidence",
            "UPDATE replication_listings SET record_ids=zeroblob(32)",
            "UPDATE restore_relist_candidates SET original_schema_version=41",
            "UPDATE restore_relist_observation_evidence SET original_schema_version=41",
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,mode,snapshot,
                    expires_at,observed_at,record_ids FROM restore_relist_listing_evidence",
        ] {
            tx.execute_batch("SAVEPOINT detached_damage").unwrap();
            tx.execute_batch(damage).unwrap();
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{damage}");
            tx.execute_batch("ROLLBACK TO detached_damage; RELEASE detached_damage")
                .unwrap();
            check().unwrap();
        }
        tx.rollback().unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        assert_eq!(stored_identity(&conn), identity);
        assert_eq!(table_count(&conn, "replication_listings"), 2);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        recheck_relist_staging(&mut conn, &backup.verification, backup.deadline).unwrap();
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn restore_relist_detachment_trial_preserves_fetch_and_schedule_history() {
        use crate::replication::listing::{Mode, Scope, Selection};
        use std::num::NonZeroU32;

        for version in SOURCE_SCHEDULE_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
            let has_attempts = version >= SOURCE_ATTEMPT_SCHEMA_VERSION;
            let evidence_count = if has_attempts { 1 } else { 0 };
            let temp = Temp::new();
            let genesis = crate::storage::tests::fixture();
            let (source, _, _) = backup_with_fetch_progress_and(&temp, |conn| {
                assert!(
                    RecordStore::set_source_schedule(
                        &temp.data(),
                        &SourceName::parse("first").unwrap(),
                        Selection {
                            knowledge: Id {
                                kind: Kind::Knowledge,
                                bytes: genesis.identity().knowledge,
                            },
                            genesis: genesis.id(),
                            scope: Scope::Public,
                            mode: Mode::Metadata,
                        },
                        NonZeroU32::new(120),
                    )
                    .unwrap()
                    .unwrap()
                    .changed
                );
                assert!(
                    RecordStore::set_source_schedule(
                        &temp.data(),
                        &SourceName::parse("first").unwrap(),
                        Selection {
                            knowledge: Id {
                                kind: Kind::Knowledge,
                                bytes: genesis.identity().knowledge,
                            },
                            genesis: genesis.id(),
                            scope: Scope::Public,
                            mode: Mode::WithPayloads,
                        },
                        NonZeroU32::new(120),
                    )
                    .unwrap()
                    .unwrap()
                    .changed
                );
                // 定期設定APIはschema 52まで準備する。再開台帳も実際のschemaで作成する。
                source_listing::prepare_attempt_schema_for_test(conn, version).unwrap();
                conn.execute_batch("UPDATE replication_listings SET record_ids=zeroblob(64)")
                    .unwrap();
                if has_attempts {
                    conn.execute_batch(
                        "INSERT INTO replication_schedule_attempts
                         (source_generation,profile,knowledge,genesis,scope,mode,last_clock,next_attempt,outcome)
                         SELECT source_generation,profile,knowledge,genesis,scope,mode,
                                unixepoch(configured_at)+3600,unixepoch(configured_at)+3660,'running'
                         FROM replication_schedules",
                    )
                    .unwrap();
                }
            });
            let destination = temp.root.join("restore");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            verify_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = open_staging_database_for_check(&destination);
            for (active, evidence, count) in [
                (
                    "replication_parent_frontier",
                    "restore_relist_frontier_evidence",
                    3,
                ),
                (
                    "replication_record_attempts",
                    "restore_relist_attempt_evidence",
                    2,
                ),
            ] {
                assert_eq!(table_count(&conn, active), count);
                assert_eq!(table_count(&conn, evidence), count);
            }
            if has_attempts {
                assert_eq!(table_count(&conn, "replication_schedule_attempts"), 2);
                let evaluation: Option<i64> = conn
                    .query_row(
                        "SELECT evaluation FROM restore_relist_schedule_evidence",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    evaluation,
                    (version == SOURCE_EVALUATION_PHASE_SCHEMA_VERSION).then_some(0)
                );
            }
            assert_eq!(
                table_count(&conn, "restore_relist_schedule_evidence"),
                evidence_count
            );
            assert_eq!(table_count(&conn, "replication_schedules"), 2);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            conn.close().unwrap();
            assert_eq!(
                blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
                ["blobs", DB]
            );
            persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            verify_detached_relist_review_transition(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            let original_bytes = stdfs::read(source.join(DB)).unwrap();
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            check_normal_layout_trial(&source, &destination);
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            let conn = open_staging_database_for_check(&destination);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name='restore_relist_resolution'")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            for (active, evidence, count) in [
                (
                    "replication_parent_frontier",
                    "restore_relist_frontier_evidence",
                    3,
                ),
                (
                    "replication_record_attempts",
                    "restore_relist_attempt_evidence",
                    2,
                ),
            ] {
                assert_eq!(table_count(&conn, active), 0);
                assert_eq!(table_count(&conn, evidence), count);
            }
            if has_attempts {
                assert_eq!(table_count(&conn, "replication_schedule_attempts"), 1);
            }
            assert_eq!(
                table_count(&conn, "restore_relist_schedule_evidence"),
                evidence_count
            );
            assert_eq!(table_count(&conn, "replication_schedules"), 2);
            assert!(!destination.join("lock").exists());
            conn.close().unwrap();
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_relist_source_settings_preserve_unbound_original_values() {
        use crate::replication::listing::{Mode, Scope, Selection};
        use std::num::NonZeroU32;

        let temp = Temp::new();
        register_sources(&temp);
        let genesis = crate::storage::tests::fixture();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: genesis.identity().knowledge,
            },
            genesis: genesis.id(),
            scope: Scope::Public,
            mode: Mode::Metadata,
        };
        let name = SourceName::parse("first").unwrap();
        assert!(
            RecordStore::set_source_schedule(&temp.data(), &name, selection, NonZeroU32::new(120),)
                .unwrap()
                .unwrap()
                .changed
        );
        assert_eq!(
            RecordStore::set_source_freshness_disclosure(&temp.data(), &name, selection, true)
                .unwrap(),
            Some(true)
        );
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64);
             UPDATE history SET reason='source_freshness_disclosed'
             WHERE reason GLOB 'source_freshness_disclosed:*'",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        let conn = Connection::open(destination.join(DB)).unwrap();
        let configured: String = conn
            .query_row(
                "SELECT configured_at FROM replication_schedules",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE replication_schedules SET configured_at='2000-01-01T00:00:00.000Z'",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        let changed = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), changed);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE replication_schedules SET configured_at=?1",
            [&configured],
        )
        .unwrap();
        conn.close().unwrap();

        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        let original = open_readonly_database(&source);
        let check = || check_reviewed_source_settings(&tx, &original, Instant::now() + TIMEOUT);
        check().unwrap();
        for change in [
            "UPDATE replication_sources SET url='https://example.net' WHERE name='first'",
            "UPDATE replication_schedules SET configured_at='2000-01-01T00:00:00.000Z'",
            "UPDATE replication_public_sources SET source_ref=zeroblob(32)",
            "UPDATE replication_public_scopes SET mode='with_payloads'",
            "DELETE FROM replication_public_scopes",
        ] {
            tx.execute_batch("SAVEPOINT changed_settings").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_settings; RELEASE changed_settings")
                .unwrap();
            check().unwrap();
        }
        tx.rollback().unwrap();
        conn.execute(
            "UPDATE replication_public_scopes SET mode='with_payloads'",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        original.close().unwrap();
        let changed = stdfs::read(destination.join(DB)).unwrap();
        // 旧監査のKnowledge単位の整合性は個別modeの真正性を証明しない。
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), changed);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_normal_layout_upgrades_public_coverage_schemas() {
        use crate::replication::listing::{Mode, Scope, Selection};

        for version in SCHEMA_VERSION..=PUBLIC_RECORD_SCHEMA_VERSION {
            let temp = Temp::new();
            let genesis = crate::storage::tests::fixture();
            let (source, _, _) = backup_with_fetch_progress_and(&temp, |conn| {
                let selection = Selection {
                    knowledge: Id {
                        kind: Kind::Knowledge,
                        bytes: genesis.identity().knowledge,
                    },
                    genesis: genesis.id(),
                    scope: Scope::Public,
                    mode: Mode::Metadata,
                };
                for (name, allowed) in [("first", true), ("second", true), ("second", false)] {
                    assert_eq!(
                        RecordStore::set_source_freshness_disclosure(
                            &temp.data(),
                            &SourceName::parse(name).unwrap(),
                            selection,
                            allowed,
                        )
                        .unwrap(),
                        Some(true)
                    );
                }
                if version == SCHEMA_VERSION {
                    // 旧許可を詳細監査済みに変更しない。
                    conn.execute_batch(
                        "UPDATE history SET reason=substr(reason,1,instr(reason,':')-1)
                         WHERE reason GLOB 'source_freshness_*'",
                    )
                    .unwrap();
                }
                source_listing::prepare_public_coverage_schema_for_test(conn, version).unwrap();
                conn.execute_batch("UPDATE replication_listings SET record_ids=zeroblob(64)")
                    .unwrap();
            });
            let original_bytes = stdfs::read(source.join(DB)).unwrap();
            let destination = temp.root.join("restore");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            if version == SCHEMA_VERSION {
                check_normal_layout_trial(&source, &destination);
            }
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = open_staging_database_for_check(&destination);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            for table in [
                "replication_schedules",
                "replication_schedule_attempts",
                "restore_relist_resolution",
            ] {
                assert!(
                    !conn
                        .prepare("SELECT 1 FROM sqlite_schema WHERE name=?1")
                        .unwrap()
                        .exists([table])
                        .unwrap()
                );
            }
            let original = open_readonly_database(&source);
            assert_eq!(public_source_scope(&conn), public_source_scope(&original));
            assert_eq!(table_count(&conn, "replication_public_sources"), 2);
            assert_eq!(table_count(&conn, "replication_public_scopes"), 1);
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
            original.close().unwrap();
            conn.close().unwrap();
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_relist_normal_layout_upgrades_derived_schemas() {
        // 元schemaを破棄用fixtureで再現し、公開観測の未導入と旧観測を区別する。
        for version in COMPLETE_LISTING_SCHEMA_VERSION..=VALIDATION_COVERAGE_SCHEMA_VERSION {
            let temp = Temp::new();
            let mut damage = String::from(
                "INSERT INTO replication_listings
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        snapshot,expires_at,observed_at,record_ids FROM replication_listings;
                 INSERT INTO replication_listing_observations
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        last_attempt_at,clock_floor,'success',NULL
                 FROM replication_listing_observations;
                 UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata';
                 DROP TABLE replication_public_scopes;
                 DROP TABLE replication_public_sources;",
            );
            for (since, sql) in [
                (
                    VALIDATION_COVERAGE_SCHEMA_VERSION,
                    "DROP TABLE replication_validation_coverage_evidence;
                     DROP TABLE replication_validation_coverage_queue;
                     DROP TABLE replication_validation_coverage;",
                ),
                (
                    PAYLOAD_COVERAGE_SCHEMA_VERSION,
                    "DROP TABLE replication_payload_coverage_facts;
                     DROP TABLE replication_payload_coverage;",
                ),
                (
                    RECORD_COVERAGE_SCHEMA_VERSION,
                    "DROP TABLE replication_record_coverage_queue;
                     DROP TABLE replication_record_coverage;",
                ),
                (
                    LISTING_OBSERVATION_SCHEMA_VERSION,
                    "DROP TABLE replication_listing_observations;",
                ),
                (
                    PARENT_FRONTIER_SCHEMA_VERSION,
                    "DROP TABLE replication_parent_frontier;",
                ),
                (
                    RECORD_RETRY_SCHEMA_VERSION,
                    "DROP TABLE replication_record_attempts;",
                ),
                (
                    LISTING_PROGRESS_SCHEMA_VERSION,
                    "DROP TABLE replication_listing_pages;
                     DROP TABLE replication_listing_progress;",
                ),
            ] {
                if version < since {
                    damage.push_str(sql);
                }
            }
            if version == COMPLETE_LISTING_SCHEMA_VERSION {
                // PR #286の実schema 41は掲載ID上限が320000 bytes。
                damage.push_str("ALTER TABLE replication_listings RENAME TO listing_fixture;");
                damage.push_str(&source_listing::SCHEMA.replace("3200000", "320000"));
                damage.push_str(
                    "INSERT INTO replication_listings SELECT * FROM listing_fixture;
                     DROP TABLE listing_fixture;",
                );
            }
            damage.push_str(&format!("PRAGMA user_version={version};"));
            let source = backup_with_listing_damage(&temp, &damage);
            let original_bytes = stdfs::read(source.join(DB)).unwrap();
            let destination = temp.root.join("restore");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            if matches!(
                version,
                COMPLETE_LISTING_SCHEMA_VERSION
                    | PARENT_FRONTIER_SCHEMA_VERSION
                    | LISTING_OBSERVATION_SCHEMA_VERSION
            ) {
                check_normal_layout_trial(&source, &destination);
            }
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = open_staging_database_for_check(&destination);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            assert_eq!(
                table_count(&conn, "restore_relist_observation_evidence"),
                if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
                    1
                } else {
                    0
                }
            );
            assert_eq!(table_count(&conn, "replication_listings"), 1);
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
            conn.close().unwrap();
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_relist_normal_layout_preserves_retained_fetch_ledgers() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_fetch_progress_and(&temp, |conn| {
            // 正常metadataの親探索と再試行を残し、別範囲だけを再照合候補にする。
            conn.execute_batch(
                "INSERT INTO replication_listings
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        snapshot,expires_at,observed_at,zeroblob(64) FROM replication_listings;",
            )
            .unwrap();
        });
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        check_normal_layout_trial(&source, &destination);
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        assert_eq!(table_count(&conn, "replication_parent_frontier"), 3);
        assert_eq!(table_count(&conn, "replication_record_attempts"), 2);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_normal_layout_preserves_only_reusable_partial_pages() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    snapshot,expires_at,observed_at,record_ids FROM replication_listings;
             UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata';
             INSERT INTO replication_listing_progress
             SELECT 3,source_generation,profile,knowledge,genesis,'untrusted',mode,
                    snapshot,expires_at,started_at,page_size
             FROM replication_listing_progress WHERE id=2;
             INSERT INTO replication_listing_pages
             SELECT 3,offset,cursor,ids FROM replication_listing_pages WHERE progress=2;
             UPDATE replication_listing_progress SET expires_at='9999-01-01T00:00:00.000Z'
             WHERE id=2;",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        check_normal_layout_trial(&source, &destination);
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        assert_eq!(table_count(&conn, "restore_relist_progress_evidence"), 1);
        assert_eq!(table_count(&conn, "restore_relist_page_evidence"), 1);
        assert_eq!(table_count(&conn, "replication_listing_progress"), 2);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    fn check_normal_layout_trial(source: &Path, destination: &Path) {
        with_checked_relist_staging(
            source,
            destination,
            0,
            MAX_BYTES,
            TIMEOUT,
            RELIST_DETACHED_VERSION,
            |conn, backup, _| {
                let original = verify::open_database(&backup.database)?;
                let report = recheck_detached_relist(
                    conn,
                    &backup.verification,
                    &original,
                    backup.deadline,
                )?;
                let before = stored_identity(conn);
                let tx = conn.transaction()?;
                let version = backup.verification.schema_version;
                tx.pragma_update(None, "user_version", version)?;
                prepare_restore_review_in_transaction(
                    &tx,
                    backup.deadline,
                    &backup.verification.created_at,
                    report.progress_checked_at.as_deref(),
                    None::<fn(u64) -> Result<()>>,
                )?
                .ok_or(StorageError::Corrupt)?;
                if version == COMPLETE_LISTING_SCHEMA_VERSION {
                    for change in [
                        "CREATE TABLE unexpected_listing_reference (
                             source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                             scope TEXT,mode TEXT,
                             FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                             REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
                         )",
                        "CREATE TRIGGER unexpected_listing_trigger AFTER INSERT ON replication_listings
                         BEGIN SELECT RAISE(ABORT,'unexpected'); END;",
                    ] {
                        tx.execute_batch("SAVEPOINT unexpected_listing_dependency")?;
                        tx.execute_batch(change)?;
                        assert!(matches!(
                            source_listing::prepare_relist_normal_layout(&tx, &report, backup.deadline),
                            Err(StorageError::UnsupportedFormat)
                        ));
                        tx.execute_batch(
                            "ROLLBACK TO unexpected_listing_dependency; RELEASE unexpected_listing_dependency",
                        )?;
                    }
                }
                if version == SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
                    for change in [
                        "CREATE INDEX extra_index ON restore_relist_listing_evidence(observed_at)",
                        "CREATE VIEW extra_view AS SELECT * FROM \"RESTORE_RELIST_CANDIDATES\"",
                        "CREATE TRIGGER extra_trigger AFTER INSERT ON replication_listings
                         BEGIN DELETE FROM restore_relist_observation_evidence; END;",
                        "CREATE TABLE extra_child (progress INTEGER
                         REFERENCES \"RESTORE_RELIST_PROGRESS_EVIDENCE\"(id) ON DELETE CASCADE)",
                    ] {
                        tx.execute_batch("SAVEPOINT extra_relist_dependency")?;
                        tx.execute_batch(change)?;
                        assert!(matches!(
                            source_listing::prepare_relist_normal_layout(&tx, &report, backup.deadline),
                            Err(StorageError::UnsupportedFormat)
                        ));
                        tx.execute_batch(
                            "ROLLBACK TO extra_relist_dependency; RELEASE extra_relist_dependency",
                        )?;
                    }
                }
                source_listing::prepare_relist_normal_layout(&tx, &report, backup.deadline)?;
                check_reviewed_relist_identity(&tx, &original, backup.deadline)?;
                let check = || {
                    source_listing::check_relist_normal_layout(
                        &tx,
                        &original,
                        &report,
                        backup.deadline,
                    )
                };
                check()?;
                assert_eq!(
                    source_registry::schema_version(&tx)?,
                    RELIST_HISTORY_SCHEMA_VERSION
                );
                assert_eq!(table_count(&tx, "restore_relist_resolution"), 1);
                assert_eq!(table_count(&tx, "restore_relist_candidates"), 1);
                assert_eq!(table_count(&tx, "restore_relist_review_clock"), 1);
                let saved: Option<String> = tx.query_row(
                    "SELECT progress_checked_at FROM restore_relist_review_clock WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(saved, report.progress_checked_at);
                assert_eq!(saved.is_some(), version >= LISTING_PROGRESS_SCHEMA_VERSION);
                // 独立再検査の実経路には、更新時の判定結果を渡さない。
                let independent =
                    || check_independent_relist_review_transition(&tx, backup, &original);
                let replay = independent()?;
                assert_eq!(replay, report);
                if version < SCHEMA_VERSION {
                    assert_eq!(table_count(&tx, "replication_public_sources"), 0);
                    assert_eq!(table_count(&tx, "replication_public_scopes"), 0);
                    assert_eq!(table_count(&tx, "replication_listings"), 1);
                    if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
                        let observation: (String, String, String, Option<String>) = tx.query_row(
                            "SELECT last_attempt_at,clock_floor,result,reason
                             FROM replication_listing_observations WHERE mode='with_payloads'",
                            [],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                        )?;
                        assert_eq!(
                            observation,
                            (
                                "2000-01-01T00:01:00.000Z".into(),
                                "2000-01-01T00:02:00.000Z".into(),
                                "success".into(),
                                None
                            )
                        );
                        assert_eq!(table_count(&tx, "restore_relist_observation_evidence"), 1);
                        tx.execute_batch(
                            "SAVEPOINT changed_retained_observation;
                             UPDATE replication_listing_observations
                             SET last_attempt_at='2000-01-01T00:00:00.000Z'
                             WHERE mode='with_payloads';",
                        )?;
                        assert!(matches!(check(), Err(StorageError::Corrupt)));
                        tx.execute_batch(
                            "ROLLBACK TO changed_retained_observation; RELEASE changed_retained_observation",
                        )?;
                        check()?;
                    } else {
                        assert_eq!(table_count(&tx, "replication_listing_observations"), 0);
                        assert_eq!(table_count(&tx, "restore_relist_observation_evidence"), 0);
                    }
                    // 正常範囲の一覧だけの改変も独立照合で拒否する。
                    tx.execute_batch(
                        "SAVEPOINT changed_retained_listing;
                         UPDATE replication_listings SET record_ids=zeroblob(32);",
                    )?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)));
                    tx.execute_batch(
                        "ROLLBACK TO changed_retained_listing; RELEASE changed_retained_listing",
                    )?;
                    check()?;
                    tx.execute_batch(
                        "SAVEPOINT unexpected_public_source;
                         INSERT INTO replication_public_sources
                         SELECT source_generation,zeroblob(32) FROM restore_relist_candidates;",
                    )?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)));
                    tx.execute_batch(
                        "ROLLBACK TO unexpected_public_source; RELEASE unexpected_public_source",
                    )?;
                    check()?;
                }
                let has_schedule = version >= SOURCE_ATTEMPT_SCHEMA_VERSION;
                assert_eq!(
                    table_count(&tx, "restore_relist_schedule_evidence"),
                    if has_schedule { 1 } else { 0 }
                );
                if version < SOURCE_SCHEDULE_SCHEMA_VERSION {
                    tx.execute_batch(
                        "SAVEPOINT unexpected_schedule;
                         INSERT INTO replication_schedules
                         SELECT source_generation,profile,knowledge,genesis,scope,mode,120,
                                '2000-01-01T00:00:00.000Z'
                         FROM restore_relist_candidates;",
                    )?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)));
                    tx.execute_batch("ROLLBACK TO unexpected_schedule; RELEASE unexpected_schedule")?;
                    check()?;
                }
                if table_count(&tx, "replication_listing_progress") != 0 {
                    // 再検査を後日の時計でやり直すと分類が変わり得る。
                    tx.execute_batch(
                        "SAVEPOINT changed_review_clock;
                         UPDATE restore_relist_review_clock
                         SET progress_checked_at='9999-12-31T23:59:59.999Z';",
                    )?;
                    assert!(matches!(independent(), Err(StorageError::Corrupt)));
                    tx.execute_batch(
                        "ROLLBACK TO changed_review_clock; RELEASE changed_review_clock",
                    )?;
                    assert_eq!(independent()?, report);
                    check()?;
                    // 正常な途中ページを削除・書換えしても復元成功としない。
                    for change in [
                        "DELETE FROM replication_listing_pages",
                        "UPDATE replication_listing_progress SET page_size=
                         CASE WHEN page_size=1 THEN 2 ELSE 1 END",
                    ] {
                        tx.execute_batch("SAVEPOINT changed_retained_progress")?;
                        tx.execute_batch(change)?;
                        assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
                        tx.execute_batch(
                            "ROLLBACK TO changed_retained_progress; RELEASE changed_retained_progress",
                        )?;
                        check()?;
                    }
                    // 候補とは別の期限切れ進捗を元の値のまま戻しても拒否する。
                    for id in &report.discard_progress {
                        if tx
                            .prepare("SELECT 1 FROM restore_relist_progress_evidence WHERE id=?1")?
                            .exists([id])?
                        {
                            continue;
                        }
                        let values = original.query_row(
                            "SELECT * FROM replication_listing_progress WHERE id=?1",
                            [id],
                            |row| {
                                (0..11)
                                    .map(|index| row.get::<_, rusqlite::types::Value>(index))
                                    .collect::<rusqlite::Result<Vec<_>>>()
                            },
                        )?;
                        tx.execute_batch("SAVEPOINT resurrected_expired_progress")?;
                        tx.execute(
                            "INSERT INTO replication_listing_progress VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            rusqlite::params_from_iter(values.iter()),
                        )?;
                        assert!(matches!(check(), Err(StorageError::Corrupt)));
                        tx.execute_batch(
                            "ROLLBACK TO resurrected_expired_progress; RELEASE resurrected_expired_progress",
                        )?;
                        check()?;
                    }
                }
                // 保全側だけでなく、正常範囲の取得台帳の欠損・改変も拒否する。
                for (table, change) in [
                    (
                        "replication_parent_frontier",
                        "DELETE FROM replication_parent_frontier",
                    ),
                    (
                        "replication_record_attempts",
                        "UPDATE replication_record_attempts SET last_at=last_at-1",
                    ),
                    (
                        "replication_schedule_attempts",
                        "UPDATE replication_schedule_attempts SET next_attempt=next_attempt+1",
                    ),
                ] {
                    if table_count(&tx, table) == 0 {
                        continue;
                    }
                    tx.execute_batch("SAVEPOINT changed_retained_ledger")?;
                    tx.execute_batch(change)?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
                    tx.execute_batch(
                        "ROLLBACK TO changed_retained_ledger; RELEASE changed_retained_ledger",
                    )?;
                    check()?;
                }
                if version < SOURCE_EVALUATION_PHASE_SCHEMA_VERSION
                    && table_count(&tx, "replication_schedule_attempts") != 0
                {
                    tx.execute_batch(
                        "SAVEPOINT unexpected_new_phase;
                         UPDATE replication_schedule_attempts SET evaluation=1;",
                    )?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)));
                    tx.execute_batch(
                        "ROLLBACK TO unexpected_new_phase; RELEASE unexpected_new_phase",
                    )?;
                    check()?;
                }
                for version in [
                    SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                    RELIST_HISTORY_SCHEMA_VERSION,
                ] {
                    tx.pragma_update(None, "user_version", version)?;
                    assert!(matches!(
                        check_format(&tx, SqlInspectionBudget::default()),
                        Err(StorageError::UnsupportedFormat)
                    ));
                }
                for change in [
                    "DELETE FROM restore_relist_review_clock",
                    "UPDATE restore_relist_review_clock SET progress_checked_at=
                     CASE WHEN progress_checked_at IS NULL THEN '2000-01-01T00:00:00.000Z'
                          ELSE NULL END",
                    "UPDATE restore_relist_review_clock SET progress_checked_at=
                     CASE WHEN progress_checked_at='2000-01-01T00:00:00.000Z'
                          THEN '2001-01-01T00:00:00.000Z' ELSE '2000-01-01T00:00:00.000Z' END",
                    "UPDATE restore_relist_review_clock SET progress_checked_at='2000-02-30T00:00:00.000Z'",
                    "DELETE FROM restore_relist_resolution",
                    "UPDATE restore_relist_resolution
                     SET resolved_snapshot=printf('%056d',1),resolved_at='2000-01-01T00:00:00.000Z'",
                    "UPDATE restore_relist_schedule_evidence SET next_attempt=next_attempt+1",
                ] {
                    if !has_schedule && change.contains("restore_relist_schedule_evidence") {
                        continue;
                    }
                    tx.execute_batch("SAVEPOINT damaged_layout")?;
                    tx.execute_batch(change)?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
                    if matches!(
                        change,
                        "DELETE FROM restore_relist_review_clock"
                            | "UPDATE restore_relist_review_clock SET progress_checked_at='2000-02-30T00:00:00.000Z'"
                            | "DELETE FROM restore_relist_resolution"
                    ) {
                        assert!(
                            matches!(independent(), Err(StorageError::Corrupt)),
                            "{change}"
                        );
                    }
                    tx.execute_batch("ROLLBACK TO damaged_layout; RELEASE damaged_layout")?;
                    check()?;
                }
                for change in [
                    "DROP TABLE restore_relist_review_clock",
                    "CREATE INDEX extra_clock_index ON restore_relist_review_clock(progress_checked_at)",
                    "CREATE VIEW extra_clock_view AS SELECT * FROM restore_relist_review_clock",
                    "CREATE TRIGGER extra_clock_trigger AFTER INSERT ON replication_listings
                     BEGIN DELETE FROM restore_relist_review_clock; END;",
                    "CREATE TABLE extra_clock_child (id INTEGER
                     REFERENCES restore_relist_review_clock(singleton))",
                    "DROP TABLE restore_relist_resolution",
                    "CREATE TRIGGER unknown_resolution BEFORE UPDATE ON restore_relist_resolution
                     BEGIN SELECT RAISE(ABORT,'unknown_resolution'); END;",
                    "CREATE INDEX extra_resolution_index ON restore_relist_resolution(resolved_at)",
                    "CREATE VIEW extra_resolution_view AS SELECT * FROM restore_relist_resolution",
                    "CREATE TRIGGER extra_resolution_trigger AFTER INSERT ON replication_listings
                     BEGIN DELETE FROM restore_relist_resolution; END;",
                    "CREATE TABLE extra_resolution_child (
                         source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                         scope TEXT,mode TEXT,
                         FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                         REFERENCES restore_relist_resolution(source_generation,profile,knowledge,genesis,scope,mode)
                     )",
                ] {
                    tx.execute_batch("SAVEPOINT unknown_layout")?;
                    tx.execute_batch(change)?;
                    assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
                    assert!(matches!(independent(), Err(StorageError::UnsupportedFormat)));
                    tx.execute_batch("ROLLBACK TO unknown_layout; RELEASE unknown_layout")?;
                    check()?;
                }
                tx.rollback()?;
                assert_eq!(stored_identity(conn), before);
                assert!(
                    !conn
                        .prepare("SELECT 1 FROM sqlite_schema WHERE name='restore_relist_review_clock'")?
                        .exists([])?
                );
                assert_eq!(
                    source_registry::schema_version(conn)?,
                    RELIST_DETACHED_VERSION
                );
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn restore_relist_detachment_persists_only_special_format_and_rechecks() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    snapshot,expires_at,observed_at,record_ids FROM replication_listings;
             UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata'",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let before = {
            let conn = open_staging_database_for_check(&destination);
            let identity = stored_identity(&conn);
            conn.close().unwrap();
            identity
        };
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
        // 残存物を拒否する製品側の検査は変更しない。
        let extra = destination.join("unexpected");
        stdfs::write(&extra, b"preserve").unwrap();
        assert!(matches!(
            persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::BudgetExceeded)
        ));
        assert_eq!(stdfs::read(&extra).unwrap().as_slice(), b"preserve");
        stdfs::remove_file(extra).unwrap();
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_review_transition(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER unexpected_review BEFORE UPDATE ON storage_state
                 BEGIN SELECT RAISE(ABORT,'unexpected_review'); END;",
            )
            .unwrap();
        }
        assert!(matches!(
            verify_detached_relist_review_transition(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        {
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(stored_identity(&conn), before);
            assert!(
                !conn
                    .prepare(
                        "SELECT 1 FROM sqlite_schema WHERE name='restore_disclosure_namespaces'"
                    )
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.execute_batch("DROP TRIGGER unexpected_review;")
                .unwrap();
        }
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(matches!(
            verify_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        {
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            configure(&conn).unwrap();
            assert_eq!(stored_identity(&conn), before);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            assert_eq!(table_count(&conn, "replication_listings"), 1);
            assert_eq!(table_count(&conn, "replication_listing_progress"), 1);
            assert_eq!(table_count(&conn, "replication_listing_pages"), 1);
            assert_eq!(table_count(&conn, "replication_listing_observations"), 0);
            assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
            assert_eq!(table_count(&conn, "restore_relist_page_evidence"), 1);
            assert!(matches!(
                check_format(&conn, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            let tx = conn.transaction().unwrap();
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                .unwrap();
            assert!(matches!(
                check_format(&tx, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.rollback().unwrap();
            conn.execute_batch(
                "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
            )
            .unwrap();
        }
        assert!(matches!(
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_detached_relist_review_transition(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        let conn = open_readonly_database(&destination);
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        assert_eq!(stored_identity(&conn), before);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn restore_relist_reviewed_layout_reopens_for_independent_inspection() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        for _ in 0..2 {
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        }
        let target = directory(&destination).unwrap();
        assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
        fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
        assert!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .is_err()
        );
        assert!(verify_initial_relist_local_layout(&destination, TIMEOUT).is_err());
        fs::flock(&target, FlockOperation::Unlock).unwrap();
        let mut leftover = create_file(&target, "database.sqlite-wal").unwrap();
        leftover.write_all(b"preserve").unwrap();
        drop(leftover);
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsafePath | StorageError::BudgetExceeded)
        ));
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::UnsafePath | StorageError::BudgetExceeded)
        ));
        assert_eq!(
            stdfs::read(destination.join("database.sqlite-wal"))
                .unwrap()
                .as_slice(),
            b"preserve"
        );
        stdfs::remove_file(destination.join("database.sqlite-wal")).unwrap();

        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute("DELETE FROM restore_relist_resolution", [])
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());

        // 内容が同じでも、保持中のDBと異なるinodeへの置換は拒否する。
        let held = blobs::checked_file(&target, DB).unwrap();
        let before = fingerprint(&held.metadata().unwrap());
        let replaced = temp.root.join("held.sqlite");
        stdfs::rename(destination.join(DB), &replaced).unwrap();
        stdfs::copy(&replaced, destination.join(DB)).unwrap();
        assert!(matches!(
            check_reopened_relist_identity(&target, &destination, &held, &before),
            Err(StorageError::UnsafePath)
        ));
    }

    #[test]
    fn restore_relist_initial_storage_layout_rejects_structural_changes() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let check = || verify_initial_relist_local_layout(&destination, TIMEOUT);
        check().unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || {
            sql_inspection::run(&tx, SqlInspectionBudget::default(), || {
                check_initial_relist_storage_layout(&tx, Instant::now() + TIMEOUT)
            })
        };
        local().unwrap();
        for change in [
            "ALTER TABLE records ADD COLUMN unexpected INTEGER",
            "ALTER TABLE quarantine_records ADD COLUMN unexpected INTEGER",
            "ALTER TABLE quarantine_admissions ADD COLUMN unexpected INTEGER",
            "DROP TRIGGER records_no_update",
            "DROP TRIGGER records_no_delete;
             CREATE TRIGGER records_no_delete BEFORE DELETE ON records BEGIN SELECT 1; END",
            "DROP TRIGGER quarantine_admissions_no_update",
            "DROP TRIGGER record_invalidates_inspection",
            "DROP TRIGGER quarantine_invalidates_inspection",
            "DROP TRIGGER record_invalidates_evaluation",
            "DROP INDEX quarantine_inspection_key",
            "CREATE INDEX extra_record_index ON records(length(bytes))",
            "CREATE TRIGGER extra_record_trigger AFTER INSERT ON history
             BEGIN DELETE FROM records; END",
            r#"CREATE VIEW extra_record_view AS SELECT * FROM "RECORDS""#,
            "CREATE TABLE extra_record_child (id BLOB REFERENCES records(id))",
            r#"CREATE TABLE extra_quarantine_child (id BLOB REFERENCES "QUARANTINE_RECORDS"(id))"#,
            "CREATE TABLE extra_admission_child (id BLOB REFERENCES quarantine_admissions(record_id))",
            "ALTER TABLE evaluation_work ADD COLUMN extra BLOB REFERENCES records(id)",
            "DROP TABLE evaluation_work;
             CREATE TABLE evaluation_work (
                record_id BLOB PRIMARY KEY NOT NULL,
                result BLOB NOT NULL CHECK(length(result) BETWEEN 1 AND 1024)
             ) STRICT",
            "DROP TABLE evaluation_work;
             CREATE TABLE evaluation_work (
                record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id) ON DELETE CASCADE,
                result BLOB NOT NULL CHECK(length(result) BETWEEN 1 AND 1024)
             ) STRICT",
            "ALTER TABLE blobs ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_objects ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_failures ADD COLUMN unexpected INTEGER",
            "ALTER TABLE known_invalid ADD COLUMN unexpected INTEGER",
            "ALTER TABLE record_inspection ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_inspection_inventory ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_inspection_files ADD COLUMN unexpected INTEGER",
            "DROP TRIGGER objects_no_delete",
            "DROP TRIGGER blob_register_object",
            "DROP TRIGGER blob_invalidates_inspection",
            "DROP TRIGGER replication_schedule_payload_removed",
            "DROP TRIGGER replication_schedule_payload_removed;
             CREATE TRIGGER replication_schedule_payload_removed AFTER DELETE ON blobs
             BEGIN SELECT 1; END",
            "DROP TRIGGER evidence_no_update",
            "CREATE INDEX extra_blob_index ON blobs(byte_length)",
            "CREATE TRIGGER extra_blob_trigger AFTER INSERT ON history
             BEGIN DELETE FROM blob_inspection_files; END",
            r#"CREATE VIEW extra_blob_view AS SELECT * FROM "BLOBS""#,
            r#"CREATE TABLE extra_blob_child (id BLOB REFERENCES "BLOB_OBJECTS"(id))"#,
            "CREATE TABLE extra_inspection_child (id INTEGER REFERENCES record_inspection(singleton))",
            "ALTER TABLE manual_blob_holds ADD COLUMN unexpected INTEGER",
            "ALTER TABLE temporary_blob_holds ADD COLUMN unexpected INTEGER",
            "ALTER TABLE open_blob_charges ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_cleanup_plans ADD COLUMN unexpected INTEGER",
            "ALTER TABLE blob_cleanup_runs ADD COLUMN unexpected INTEGER",
            "DROP TRIGGER temporary_no_update",
            "DROP TRIGGER temporary_no_delete",
            "DROP TRIGGER cleanup_no_delete",
            "DROP TRIGGER cleanup_only_cancel;
             CREATE TRIGGER cleanup_only_cancel BEFORE UPDATE ON blob_cleanup_plans
             BEGIN SELECT 1; END",
            "DROP TRIGGER cleanup_run_no_delete",
            "DROP TRIGGER cleanup_run_only_finish",
            "DROP INDEX one_pending_blob_cleanup",
            "DROP INDEX open_charges_by_source",
            "DROP VIEW blob_receipt_facts",
            "CREATE TRIGGER extra_hold_trigger AFTER INSERT ON history
             BEGIN DELETE FROM manual_blob_holds; END",
            r#"CREATE VIEW extra_cleanup_view AS SELECT * FROM "BLOB_CLEANUP_RUNS""#,
            r#"CREATE TABLE extra_cleanup_child (id BLOB REFERENCES "BLOB_CLEANUP_PLANS"(plan_id))"#,
            "CREATE TABLE extra_hold_child (id BLOB REFERENCES temporary_blob_holds(hold_id))",
            "ALTER TABLE submission_tokens ADD COLUMN unexpected INTEGER",
            "ALTER TABLE submission_token_scope ADD COLUMN unexpected INTEGER",
            "ALTER TABLE submission_receipts ADD COLUMN unexpected INTEGER",
            "ALTER TABLE submission_rate_events ADD COLUMN unexpected INTEGER",
            "DROP INDEX submission_receipt_blob_link",
            "DROP INDEX submission_receipt_link_ref",
            "DROP INDEX submission_record_receipt_expiry;
             CREATE INDEX submission_record_receipt_expiry ON submission_receipts(received_at,id)",
            "CREATE INDEX extra_submission_token_index ON submission_tokens(revoked)",
            "CREATE TRIGGER extra_submission_trigger AFTER INSERT ON history
             BEGIN UPDATE submission_tokens SET revoked=0; END",
            r#"CREATE VIEW extra_submission_view AS SELECT * FROM "SUBMISSION_RECEIPTS""#,
            "CREATE TABLE extra_submission_child (id BLOB REFERENCES submission_tokens(verifier))",
            r#"CREATE TABLE extra_receipt_child (id BLOB REFERENCES "SUBMISSION_RECEIPTS"(id))"#,
            "ALTER TABLE auto_publication_changes ADD COLUMN unexpected INTEGER",
            "ALTER TABLE revision_first_receipts ADD COLUMN unexpected INTEGER",
            "ALTER TABLE publication_changes ADD COLUMN unexpected INTEGER",
            "ALTER TABLE admin_config ADD COLUMN unexpected INTEGER",
            "DROP INDEX history_admin_config",
            "DROP INDEX history_blob_retention",
            "CREATE INDEX extra_config_index ON admin_config(generation)",
            "CREATE TRIGGER extra_config_trigger AFTER INSERT ON history
             BEGIN UPDATE admin_config SET max_new_records=1; END",
            "CREATE TABLE extra_config_child (id INTEGER REFERENCES admin_config(singleton))",
            r#"CREATE VIEW extra_config_view AS SELECT * FROM "ADMIN_CONFIG""#,
            "ALTER TABLE pin_changes ADD COLUMN unexpected INTEGER",
            "DROP INDEX pin_by_genesis",
            "DROP INDEX history_pin_by_knowledge",
            "DROP TRIGGER pin_changes_no_update",
            "DROP TRIGGER pin_changes_no_delete",
            "CREATE INDEX extra_pin_index ON pin_changes(old_genesis)",
            "CREATE TABLE extra_pin_child (id INTEGER REFERENCES pin_changes(generation))",
            r#"CREATE VIEW extra_pin_view AS SELECT * FROM "PIN_CHANGES""#,
            "DROP INDEX auto_publication_scope",
            "DROP INDEX auto_publication_scope;
             CREATE INDEX auto_publication_scope ON auto_publication_changes(generation)",
            "DROP TRIGGER auto_publication_changes_no_update",
            "DROP TRIGGER auto_publication_changes_no_delete",
            "DROP TRIGGER revision_first_receipts_no_update;
             CREATE TRIGGER revision_first_receipts_no_update BEFORE UPDATE ON revision_first_receipts
             BEGIN SELECT 1; END",
            "DROP TRIGGER revision_first_receipts_no_delete",
            "DROP TRIGGER publication_changes_no_update",
            "DROP TRIGGER publication_changes_no_delete",
            "CREATE INDEX extra_auto_publication_index ON auto_publication_changes(enabled)",
            "CREATE TRIGGER extra_auto_publication_trigger AFTER INSERT ON history
             BEGIN DELETE FROM revision_first_receipts; END",
            r#"CREATE VIEW extra_first_receipt_view AS SELECT * FROM "REVISION_FIRST_RECEIPTS""#,
            r#"CREATE TABLE extra_auto_publication_child (id INTEGER REFERENCES "AUTO_PUBLICATION_CHANGES"(generation))"#,
            "CREATE TABLE extra_first_receipt_child (id BLOB REFERENCES revision_first_receipts(record_id))",
            "CREATE TABLE extra_publication_child (id INTEGER REFERENCES publication_changes(generation))",
            "ALTER TABLE replication_sources ADD COLUMN unexpected INTEGER",
            "ALTER TABLE replication_schedules ADD COLUMN unexpected INTEGER",
            "ALTER TABLE replication_public_sources ADD COLUMN unexpected INTEGER",
            "ALTER TABLE replication_public_scopes ADD COLUMN unexpected INTEGER",
            "CREATE INDEX extra_source_index ON replication_sources(url)",
            "CREATE TRIGGER extra_source_trigger AFTER INSERT ON history
             BEGIN DELETE FROM replication_public_scopes; END",
            r#"CREATE VIEW extra_schedule_view AS SELECT * FROM "REPLICATION_SCHEDULES""#,
            r#"CREATE TABLE extra_source_child (id INTEGER REFERENCES "REPLICATION_SOURCES"(generation))"#,
            "CREATE TABLE extra_public_source_child (id INTEGER REFERENCES replication_public_sources(source_generation))",
            "CREATE TABLE extra_schedule_child (
                source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,scope TEXT,mode TEXT,
                FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                REFERENCES replication_schedules(source_generation,profile,knowledge,genesis,scope,mode)
             )",
            "CREATE TABLE extra_public_scope_child (
                knowledge BLOB,genesis BLOB,scope TEXT,profile TEXT,source_generation INTEGER,mode TEXT,
                FOREIGN KEY(knowledge,genesis,scope,profile,source_generation,mode)
                REFERENCES replication_public_scopes(knowledge,genesis,scope,profile,source_generation,mode)
             )",
            "DROP TABLE replication_schedule_attempts",
            "ALTER TABLE storage_state ADD COLUMN unexpected INTEGER",
            "ALTER TABLE history ADD COLUMN unexpected INTEGER",
            "DROP INDEX history_publication_by_record",
            "DROP INDEX history_publication_by_record;
             CREATE INDEX history_publication_by_record ON history(generation)",
            "CREATE INDEX extra_audit_index ON history(at)",
            "CREATE TRIGGER extra_state_trigger AFTER UPDATE ON storage_state
             BEGIN SELECT 1; END",
            r#"CREATE VIEW extra_audit_view AS SELECT * FROM "HISTORY""#,
            "CREATE TABLE extra_state_child (id INTEGER REFERENCES storage_state(singleton))",
            r#"CREATE TABLE extra_audit_child (id INTEGER REFERENCES "HISTORY"(generation))"#,
            "ALTER TABLE evaluation_state ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_blob_input ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_blob_facts ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_input ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_nodes ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_job ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluation_work ADD COLUMN unexpected INTEGER",
            "ALTER TABLE parent_edges ADD COLUMN unexpected INTEGER",
            "ALTER TABLE evaluations ADD COLUMN unexpected INTEGER",
            "DROP INDEX parent_reverse",
            "DROP INDEX verified_blob_revisions;
             CREATE INDEX verified_blob_revisions ON evaluations(payload_blob,record_id)",
            "CREATE INDEX extra_evaluation_index ON evaluation_state(generation)",
            "CREATE TABLE extra_evaluation_child (id INTEGER REFERENCES evaluation_job(singleton))",
            "ALTER TABLE disclosure_records ADD COLUMN unexpected INTEGER",
            "ALTER TABLE disclosure_generations ADD COLUMN unexpected INTEGER",
            "ALTER TABLE disclosure_history ADD COLUMN unexpected INTEGER",
            "ALTER TABLE disclosure_heads ADD COLUMN unexpected INTEGER",
            "ALTER TABLE metadata_search_index ADD COLUMN unexpected INTEGER",
            "DROP INDEX disclosure_catalog_scopes",
            "DROP INDEX disclosure_removals;
             CREATE INDEX disclosure_removals ON disclosure_history(namespace,genesis,generation)",
            "DROP TRIGGER disclosure_history_no_update",
            "CREATE INDEX extra_search_index ON metadata_search_index(generation)",
            "CREATE TRIGGER extra_disclosure_trigger AFTER INSERT ON history
             BEGIN DELETE FROM disclosure_heads; END",
            "CREATE VIEW extra_search_view AS SELECT * FROM metadata_search_index",
            "CREATE TABLE extra_disclosure_child (ns BLOB REFERENCES disclosure_generations(namespace))",
            "DROP VIEW record_listing_members",
            "DROP TRIGGER disclosure_history_no_delete",
            "DROP TRIGGER disclosure_history_no_delete;
             CREATE TRIGGER disclosure_history_no_delete BEFORE DELETE ON disclosure_history
             BEGIN SELECT 1; END",
            "DROP VIEW quarantine_blob_usage",
            "DROP VIEW stored_record_sizes;
             CREATE VIEW stored_record_sizes AS
             SELECT id AS scan_key,length(bytes) AS size FROM records WHERE 0",
        ] {
            tx.execute_batch("SAVEPOINT damaged_record_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(
                matches!(local(), Err(StorageError::UnsupportedFormat)),
                "{change}"
            );
            tx.execute_batch("ROLLBACK TO damaged_record_layout; RELEASE damaged_record_layout")
                .unwrap();
            local().unwrap();
        }
        assert!(matches!(
            check_initial_relist_storage_layout(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        check().unwrap();

        // 保存された構造の欠損を各再open経路で拒否し、その場で補修しない。
        for change in [
            "DROP VIEW stored_record_sizes",
            "DROP INDEX parent_reverse",
            "DROP INDEX disclosure_removals",
            "DROP VIEW record_listing_members",
        ] {
            let conn = Connection::open(destination.join(DB)).unwrap();
            let name = change.split_whitespace().last().unwrap();
            let definition: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name=?1",
                    [name],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute_batch(change).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
            assert!(matches!(
                verify_initial_relist_local_contents(&destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            assert!(matches!(
                verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&definition).unwrap();
            conn.close().unwrap();
            check().unwrap();
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_disclosure_evaluation_layout_failure_rolls_back() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        for (change, work_layout) in [
            ("DROP INDEX disclosure_catalog_scopes", false),
            (
                "ALTER TABLE evaluation_input ADD COLUMN unexpected INTEGER",
                true,
            ),
            (
                "CREATE INDEX extra_evaluation_job ON evaluation_job(total)",
                true,
            ),
            (
                "CREATE TRIGGER extra_evaluation_reset AFTER UPDATE ON evaluation_state
                 BEGIN DELETE FROM evaluation_work; END",
                true,
            ),
            (
                "CREATE TABLE extra_work_reference(id INTEGER REFERENCES evaluation_state(singleton))",
                true,
            ),
        ] {
            with_checked_relist_staging(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                RELIST_DETACHED_VERSION,
                |conn, backup, _| {
                    let original = verify::open_database(&backup.database)?;
                    let report = recheck_detached_relist(
                        conn,
                        &backup.verification,
                        &original,
                        backup.deadline,
                    )?;
                    let before = stored_identity(conn);
                    let tx = conn.transaction()?;
                    tx.execute_batch(change)?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    assert!(matches!(
                        prepare_checked_relist_review_transition(
                            &tx,
                            backup,
                            &original,
                            &report,
                            true,
                            || Ok(()),
                        ),
                        Err(StorageError::UnsupportedFormat)
                    ));
                    if work_layout {
                        assert_eq!(stored_identity(&tx), before);
                        assert_eq!(
                            source_registry::schema_version(&tx)?,
                            RELIST_DETACHED_VERSION
                        );
                    }
                    tx.rollback()?;
                    assert_eq!(stored_identity(conn), before);
                    assert_eq!(
                        source_registry::schema_version(conn)?,
                        RELIST_DETACHED_VERSION
                    );
                    Ok(())
                },
            )
            .unwrap();
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_evaluation_work_layout_checks_both_copies() {
        let make = |version| {
            let mut conn = Connection::open_in_memory().unwrap();
            let tx = conn.transaction().unwrap();
            source_listing::prepare_ordinary_reference_schema(&tx, version).unwrap();
            tx.pragma_update(None, "user_version", version).unwrap();
            tx.commit().unwrap();
            conn
        };
        for version in COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
            let original = make(version);
            let conn = make(version);
            conn.pragma_update(None, "user_version", RELIST_DETACHED_VERSION)
                .unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_relist_evaluation_work_layout(&conn, &original, deadline).unwrap();
            // 空表に同じ列を追加しても元DBとの見かけの一致では受理しない。
            original
                .execute_batch("ALTER TABLE evaluation_input ADD COLUMN unexpected INTEGER")
                .unwrap();
            assert!(matches!(
                check_relist_evaluation_work_layout(&conn, &original, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.execute_batch("ALTER TABLE evaluation_input ADD COLUMN unexpected INTEGER")
                .unwrap();
            assert!(matches!(
                check_relist_evaluation_work_layout(&conn, &original, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
        }
    }

    #[test]
    fn restore_relist_storage_layout_checks_optional_audit_inheritance() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        prepare_initial_schema(&tx).unwrap();
        source_listing::prepare_relist_reference_schema(&tx).unwrap();
        tx.execute_batch(disclosures::ARCHIVE_SCHEMA).unwrap();
        let check = || check_initial_relist_storage_layout(&tx, Instant::now() + TIMEOUT);
        // 通常初期化時と従来の実復元後では、同じ不変triggerでも保存DDLの空白が異なる。
        assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
        tx.execute_batch(
            "DROP TRIGGER disclosure_history_no_delete;
        CREATE TRIGGER disclosure_history_no_delete BEFORE DELETE ON disclosure_history
        BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;",
        )
        .unwrap();
        check().unwrap();
        for definition in publication_history::INHERITANCE_SCHEMA {
            tx.execute_batch(definition).unwrap();
        }
        check().unwrap();
        tx.execute_batch("DROP TRIGGER restored_publication_history_no_delete")
            .unwrap();
        assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
        tx.rollback().unwrap();
    }

    #[test]
    fn restore_relist_storage_foreign_keys_are_checked_before_commit_and_after_reopen() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let add_unknown = |parent: &str, column: &str| {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE unexpected_child (
                    id BLOB REFERENCES {parent}({column}) ON DELETE CASCADE
                 ) STRICT",
            ))
            .unwrap();
            // 空の子表であっても未知参照であり、行の外部キー違反とは区別する。
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
        };
        let before = {
            let conn = open_staging_database_for_check(&destination);
            let identity = stored_identity(&conn);
            conn.close().unwrap();
            identity
        };
        for (parent, column) in [
            ("records", "id"),
            ("blob_objects", "id"),
            ("temporary_blob_holds", "hold_id"),
            ("submission_tokens", "verifier"),
            ("auto_publication_changes", "generation"),
            ("revision_first_receipts", "record_id"),
            ("publication_changes", "generation"),
            ("replication_sources", "generation"),
            ("replication_public_sources", "source_generation"),
            ("storage_state", "singleton"),
            ("history", "generation"),
        ] {
            add_unknown(parent, column);
            assert!(matches!(
                verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            assert!(matches!(
                persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(stored_identity(&conn), before);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            assert_eq!(table_count(&conn, "unexpected_child"), 0);
            // 破棄可能な試験領域でだけ異常を取り除く。
            conn.execute_batch("DROP TABLE unexpected_child").unwrap();
            conn.close().unwrap();
        }
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        for (parent, column) in [
            ("records", "id"),
            ("blob_objects", "id"),
            ("temporary_blob_holds", "hold_id"),
            ("submission_tokens", "verifier"),
            ("auto_publication_changes", "generation"),
            ("revision_first_receipts", "record_id"),
            ("publication_changes", "generation"),
            ("replication_sources", "generation"),
            ("replication_public_sources", "source_generation"),
            ("storage_state", "singleton"),
            ("history", "generation"),
        ] {
            verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            add_unknown(parent, column);
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            assert!(matches!(
                verify_initial_relist_local_layout(&destination, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            assert!(matches!(
                verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch("DROP TABLE unexpected_child").unwrap();
            conn.close().unwrap();
        }
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
    }

    fn prepare_blob_hold_restore_fixture(temp: &Temp) -> Id {
        register_sources(temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let bodies = [b"cancelled".as_slice(), b"pending", b"completed"];
        let mut holds = Vec::new();
        for body in bodies {
            holds.push(
                writer
                    .stage_blob(
                        crate::id::blob_id(body),
                        body,
                        1,
                        TemporaryLimits::default(),
                    )
                    .unwrap(),
            );
        }
        let now = holds.iter().map(|hold| hold.expires_at).max().unwrap();
        let mut plans = Vec::new();
        for hold in &holds {
            let decision = writer.plan_for_restore_test(hold.id, now).unwrap();
            let CleanupDecision::Planned(plan) = decision else {
                panic!("eligible expired hold");
            };
            plans.push(plan);
        }
        writer.put_blob(holds[0].id, bodies[0]).unwrap();
        writer
            .execute_for_restore_test(plans[2].plan_id, now)
            .unwrap();
        writer.finish().unwrap();
        holds[0].id
    }

    #[test]
    fn restore_relist_blob_hold_rows_preserve_cleanup_history() {
        let temp = Temp::new();
        let retained = prepare_blob_hold_restore_fixture(&temp);
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            2,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            conn.execute("DELETE FROM manual_blob_holds", []).unwrap(),
            1
        );
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute("INSERT INTO manual_blob_holds VALUES(?1)", [retained.bytes])
            .unwrap();
        conn.close().unwrap();
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 2, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "manual_blob_holds"), 1);
        assert_eq!(table_count(&tx, "blob_cleanup_plans"), 3);
        assert_eq!(table_count(&tx, "blob_cleanup_runs"), 1);
        let local = || check_initial_manual_blob_holds(&tx, Instant::now() + TIMEOUT);
        for change in [
            "DELETE FROM manual_blob_holds",
            "UPDATE history SET reason='unknown' WHERE new_state='blob_retained_local_only'",
            "UPDATE history SET old_state='unknown' WHERE new_state='blob_retained_local_only'",
            "UPDATE history SET rules='unknown' WHERE new_state='blob_retained_local_only'",
            "UPDATE history SET target=zeroblob(32) WHERE new_state='blob_retained_local_only'",
        ] {
            tx.execute_batch("SAVEPOINT bad_hold").unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO bad_hold; RELEASE bad_hold")
                .unwrap();
            local().unwrap();
        }
        let source_conn = open_readonly_database(&source);
        // 両側を整合させた改変は局所検査だけでは区別できない。
        for change in [
            "DELETE FROM manual_blob_holds;
             DELETE FROM history WHERE new_state='blob_retained_local_only'",
            "DROP TRIGGER cleanup_only_cancel;
             UPDATE blob_cleanup_plans SET fingerprint='changed'
             WHERE cancelled_generation IS NULL AND completed_generation IS NULL;
             UPDATE history SET reason=(
                SELECT 'plan_blob_cleanup:'||lower(hex(plan_id))||':'||planned_at||':'||
                    byte_length||':'||fingerprint FROM blob_cleanup_plans
                WHERE planned_generation=history.generation)
             WHERE generation IN (SELECT planned_generation FROM blob_cleanup_plans
                WHERE cancelled_generation IS NULL AND completed_generation IS NULL)",
            "DROP TRIGGER cleanup_run_only_finish;
             UPDATE blob_cleanup_runs SET outcome='recovery_removed';
             UPDATE history SET reason=(
                SELECT 'finish_blob_cleanup:'||lower(hex(run_id))||':'||
                    lower(hex(plan_id))||':'||outcome FROM blob_cleanup_runs
                WHERE finished_generation=history.generation)
             WHERE generation IN (SELECT finished_generation FROM blob_cleanup_runs)",
        ] {
            tx.execute_batch("SAVEPOINT changed_hold").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            local().unwrap();
            checked_hold_generations(&tx, Instant::now() + TIMEOUT).unwrap();
            assert!(matches!(
                check_blob_hold_rows(&tx, &source_conn, Instant::now() + TIMEOUT),
                Err(StorageError::Corrupt)
            ));
            tx.execute_batch("ROLLBACK TO changed_hold; RELEASE changed_hold")
                .unwrap();
            check_blob_hold_rows(&tx, &source_conn, Instant::now() + TIMEOUT).unwrap();
        }
        source_conn.close().unwrap();
        assert!(matches!(
            check_initial_manual_blob_holds(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    fn prepare_blob_ledger_restore_fixture(temp: &Temp) -> Id {
        register_sources(temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let body = b"retained";
        let present = crate::id::blob_id(body);
        let retired = crate::id::blob_id(b"retired");
        let missing = crate::id::blob_id(b"missing");
        writer.put_blob(present, body.as_slice()).unwrap();
        let hold = writer
            .stage_blob(
                retired,
                b"retired".as_slice(),
                1,
                TemporaryLimits::default(),
            )
            .unwrap();
        let CleanupDecision::Planned(plan) = writer
            .plan_for_restore_test(retired, hold.expires_at)
            .unwrap()
        else {
            panic!("eligible expired hold");
        };
        writer
            .execute_for_restore_test(plan.plan_id, hold.expires_at)
            .unwrap();
        writer
            .observe_blob_failure(missing, "transfer_hash_mismatch")
            .unwrap();
        writer
            .observe_blob_failure(missing, "transfer_failed")
            .unwrap();
        writer
            .observe_blob_failure(present, "transfer_hash_mismatch")
            .unwrap();
        writer.finish().unwrap();
        missing
    }

    #[test]
    fn restore_relist_blob_ledgers_preserve_original_rows() {
        let temp = Temp::new();
        let missing = prepare_blob_ledger_restore_fixture(&temp);
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();

        // 時刻は別々のSQL文で保存されるため監査時刻と等しいとは限らない。
        // 形式上正しい時刻への変更は局所検査でなく元DBとの比較で拒否する。
        let change_time = |conn: &Connection| {
            assert_eq!(
                conn.execute(
                    "UPDATE blob_failures SET at='2000-01-01T00:00:00.000Z' WHERE id=?1",
                    [missing.bytes],
                )
                .unwrap(),
                1
            );
        };
        let conn = Connection::open(destination.join(DB)).unwrap();
        let at: String = conn
            .query_row(
                "SELECT at FROM blob_failures WHERE id=?1",
                [missing.bytes],
                |row| row.get(0),
            )
            .unwrap();
        let epoch: i64 = conn
            .query_row("SELECT payload_epoch FROM evaluation_state", [], |row| {
                row.get(0)
            })
            .unwrap();
        change_time(&conn);
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE blob_failures SET at=?1 WHERE id=?2",
            params![at, missing.bytes],
        )
        .unwrap();
        // 時刻を元に戻してもUPDATEの正当なtriggerはepochを二度進めている。
        // 変更epochまで推測補修せず、元DB付き照合が相違を拒否することを確認する。
        let changed_epoch: i64 = conn
            .query_row("SELECT payload_epoch FROM evaluation_state", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(changed_epoch, epoch + 2);
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert!(!destination.join("lock").exists());

        // 正常系は未改変の別領域に転送し直す。異常な領域を上書きしない。
        let destination = temp.root.join("restore-clean");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        let source_conn = open_readonly_database(&source);
        assert_eq!(table_count(&tx, "blob_objects"), 2);
        assert_eq!(table_count(&tx, "blobs"), 1);
        assert_eq!(table_count(&tx, "blob_failures"), 2);
        let local = || check_initial_blob_failures(&tx, Instant::now() + TIMEOUT);
        let check = || check_reviewed_blob_ledger_rows(&tx, &source_conn, Instant::now() + TIMEOUT);
        for change in [
            "UPDATE blob_failures SET at='invalid'",
            "UPDATE blob_failures SET generation=0",
            "UPDATE blob_failures SET reason='transfer_hash_mismatch' WHERE reason='transfer_failed'",
            "DELETE FROM blob_failures",
            "UPDATE blob_failures SET generation=(SELECT min(generation) FROM history
             WHERE new_state='blob_failure_observed'),reason='transfer_hash_mismatch'
             WHERE reason='transfer_failed'",
        ] {
            tx.execute_batch("SAVEPOINT changed_blob").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_blob; RELEASE changed_blob")
                .unwrap();
            local().unwrap();
        }
        for change in [
            "DROP TRIGGER objects_no_update;
             UPDATE blob_objects SET byte_length=byte_length+1
             WHERE NOT EXISTS(SELECT 1 FROM blobs b WHERE b.id=blob_objects.id)",
            "DROP TRIGGER blobs_no_update; UPDATE blobs SET byte_length=byte_length+1",
        ] {
            tx.execute_batch("SAVEPOINT changed_blob").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_blob; RELEASE changed_blob")
                .unwrap();
            check().unwrap();
        }
        source_conn.close().unwrap();
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        let conn = Connection::open(destination.join(DB)).unwrap();
        change_time(&conn);
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_staging_database_for_check(&destination);
        let source_conn = open_readonly_database(&source);
        let deadline = Instant::now() + TIMEOUT;
        check_initial_blob_failures(&conn, deadline).unwrap();
        assert!(matches!(
            check_reviewed_blob_ledger_rows(&conn, &source_conn, deadline),
            Err(StorageError::Corrupt)
        ));
        source_conn.close().unwrap();
        conn.close().unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_primary_layout_checks_versioned_dependencies() {
        let make = |version| {
            let mut conn = Connection::open_in_memory().unwrap();
            let tx = conn.transaction().unwrap();
            source_listing::prepare_ordinary_reference_schema(&tx, version).unwrap();
            tx.pragma_update(None, "user_version", version).unwrap();
            tx.commit().unwrap();
            conn
        };
        for version in PRE_REGISTRY_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
            let original = make(version);
            let mut conn = make(version);
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
            conn.execute_batch(disclosures::ARCHIVE_SCHEMA).unwrap();
            conn.execute_batch("DROP TRIGGER disclosure_history_no_delete;")
                .unwrap();
            conn.execute_batch(disclosures::RESTORED_HISTORY_DELETE_TRIGGER)
                .unwrap();
            check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            original.execute_batch(disclosures::ARCHIVE_SCHEMA).unwrap();
            original
                .execute_batch("DROP TRIGGER disclosure_history_no_delete;")
                .unwrap();
            original
                .execute_batch(disclosures::RESTORED_HISTORY_DELETE_TRIGGER)
                .unwrap();
            // 正当な継承表は旧DBにも復元先にも存在し得る。
            for definition in publication_history::INHERITANCE_SCHEMA {
                conn.execute_batch(definition).unwrap();
            }
            check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for definition in publication_history::INHERITANCE_SCHEMA {
                original.execute_batch(definition).unwrap();
            }
            check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
            for damage in [
                "ALTER TABLE records ADD COLUMN unexpected INTEGER",
                "DROP TRIGGER objects_no_update",
                "DROP INDEX quarantine_inspection_key",
                "DROP VIEW stored_record_sizes",
                "CREATE TRIGGER extra_primary_trigger AFTER INSERT ON history
                 BEGIN DELETE FROM blob_inspection_files; END",
                "CREATE VIEW extra_primary_view AS SELECT * FROM quarantine_records",
                "CREATE TABLE extra_primary_child (id BLOB REFERENCES blob_objects(id))",
                "ALTER TABLE manual_blob_holds ADD COLUMN unexpected INTEGER",
                "ALTER TABLE temporary_blob_holds ADD COLUMN unexpected INTEGER",
                "ALTER TABLE open_blob_charges ADD COLUMN unexpected INTEGER",
                "ALTER TABLE blob_cleanup_plans ADD COLUMN unexpected INTEGER",
                "ALTER TABLE blob_cleanup_runs ADD COLUMN unexpected INTEGER",
                "DROP TRIGGER temporary_no_update",
                "DROP TRIGGER cleanup_run_only_finish",
                "DROP INDEX one_pending_blob_cleanup",
                "DROP INDEX open_charges_by_source",
                "DROP INDEX history_blob_retention",
                "DROP VIEW blob_receipt_facts",
                "DROP VIEW quarantine_blob_usage",
                "CREATE TRIGGER extra_hold_trigger AFTER INSERT ON history
                 BEGIN DELETE FROM manual_blob_holds; END",
                "CREATE VIEW extra_hold_view AS SELECT * FROM blob_cleanup_runs",
                "CREATE TABLE extra_hold_child (id BLOB REFERENCES temporary_blob_holds(hold_id))",
                "ALTER TABLE submission_receipts ADD COLUMN unexpected INTEGER",
                "ALTER TABLE submission_rate_events ADD COLUMN unexpected INTEGER",
                "DROP INDEX submission_receipt_blob_link",
                "DROP INDEX submission_receipt_link_ref",
                "DROP INDEX submission_record_receipt_expiry;
                 CREATE INDEX submission_record_receipt_expiry ON submission_receipts(received_at,id)",
                "CREATE INDEX extra_rate_index ON submission_rate_events(tick)",
                "CREATE TRIGGER extra_rate_trigger AFTER INSERT ON history
                 BEGIN DELETE FROM submission_rate_events; END",
                "CREATE VIEW extra_receipt_view AS SELECT * FROM submission_receipts",
                "CREATE TABLE extra_receipt_child (id BLOB REFERENCES submission_receipts(id))",
                "ALTER TABLE storage_state ADD COLUMN unexpected INTEGER",
                "ALTER TABLE history ADD COLUMN unexpected INTEGER",
                "DROP INDEX history_publication_by_record",
                "CREATE INDEX extra_audit_index ON history(at)",
                "CREATE TRIGGER extra_audit_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM history; END",
                "CREATE VIEW extra_state_view AS SELECT * FROM storage_state",
                "CREATE TABLE extra_state_child (id INTEGER REFERENCES storage_state(singleton))",
                "CREATE TABLE extra_audit_child (id INTEGER REFERENCES history(generation))",
                "ALTER TABLE evaluation_state ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_blob_input ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_blob_facts ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_input ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_nodes ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_job ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluation_work ADD COLUMN unexpected INTEGER",
                "ALTER TABLE parent_edges ADD COLUMN unexpected INTEGER",
                "ALTER TABLE evaluations ADD COLUMN unexpected INTEGER",
                "DROP INDEX parent_reverse",
                "DROP INDEX verified_blob_revisions;
                 CREATE INDEX verified_blob_revisions ON evaluations(payload_blob,record_id)",
                "DROP TRIGGER failed_blob_invalidates_evaluation",
                "CREATE INDEX extra_evaluation_index ON evaluation_state(generation)",
                "CREATE TRIGGER extra_evaluation_trigger AFTER INSERT ON history
                 BEGIN DELETE FROM evaluation_blob_facts; END",
                "CREATE VIEW extra_evaluation_view AS SELECT * FROM evaluation_job",
                "CREATE TABLE extra_evaluation_child (id INTEGER REFERENCES evaluation_job(singleton))",
                "ALTER TABLE disclosure_records ADD COLUMN unexpected INTEGER",
                "ALTER TABLE disclosure_generations ADD COLUMN unexpected INTEGER",
                "ALTER TABLE disclosure_history ADD COLUMN unexpected INTEGER",
                "ALTER TABLE disclosure_heads ADD COLUMN unexpected INTEGER",
                "ALTER TABLE metadata_search_index ADD COLUMN unexpected INTEGER",
                "DROP INDEX disclosure_catalog_scopes",
                "DROP INDEX disclosure_removals;
                 CREATE INDEX disclosure_removals ON disclosure_history(namespace,genesis,generation)",
                "DROP TRIGGER disclosure_history_no_update",
                "CREATE INDEX extra_search_index ON metadata_search_index(generation)",
                "CREATE TRIGGER extra_disclosure_trigger AFTER INSERT ON history
                 BEGIN DELETE FROM disclosure_heads; END",
                "CREATE VIEW extra_search_view AS SELECT * FROM metadata_search_index",
                "CREATE TABLE extra_disclosure_child (ns BLOB REFERENCES disclosure_generations(namespace))",
                "DROP TRIGGER disclosure_history_no_delete;
                 CREATE TRIGGER disclosure_history_no_delete BEFORE DELETE ON disclosure_history
                 BEGIN SELECT 1; END",
                "DROP TRIGGER restored_publication_history_no_delete",
            ] {
                let tx = conn.transaction().unwrap();
                tx.execute_batch(damage).unwrap();
                assert!(
                    !tx.prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                assert!(matches!(
                    check_ordinary_storage_layout(&tx, &original, false, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                tx.rollback().unwrap();
            }
            // 同じ誤った監査索引でも通常DDLを基準に拒否する。
            for db in [&original, &conn] {
                db.execute_batch(
                    "SAVEPOINT same_history_layout; DROP INDEX history_publication_by_record",
                )
                .unwrap();
            }
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for db in [&original, &conn] {
                db.execute_batch("ROLLBACK TO same_history_layout; RELEASE same_history_layout")
                    .unwrap();
            }
            // 元と復元先が同じ保持・整理構造の欠損を持つ場合も拒否する。
            for db in [&original, &conn] {
                db.execute_batch("SAVEPOINT same_hold_layout; DROP INDEX one_pending_blob_cleanup")
                    .unwrap();
            }
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for db in [&original, &conn] {
                db.execute_batch("ROLLBACK TO same_hold_layout; RELEASE same_hold_layout")
                    .unwrap();
            }
            // 元と復元先が同じ開示関連の索引欠損を持つ場合も許容しない。
            for db in [&original, &conn] {
                db.execute_batch(
                    "SAVEPOINT same_disclosure_layout; DROP INDEX disclosure_records_by_scope",
                )
                .unwrap();
            }
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for db in [&original, &conn] {
                db.execute_batch(
                    "ROLLBACK TO same_disclosure_layout; RELEASE same_disclosure_layout",
                )
                .unwrap();
            }
            // 正当な自己参照を削除時cascadeへ置換しても、空表なら行違反はない。
            let mut statement = original
                .prepare(
                    "SELECT sql FROM main.sqlite_schema
                     WHERE tbl_name='submission_receipts' AND sql IS NOT NULL
                     ORDER BY type DESC,name",
                )
                .unwrap();
            let definitions = statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(definitions.len(), 4);
            drop(statement);
            let tx = conn.transaction().unwrap();
            tx.execute_batch("DROP TABLE submission_receipts").unwrap();
            for definition in &definitions {
                tx.execute_batch(&definition.replace(
                    "REFERENCES submission_receipts(hold_id)",
                    "REFERENCES submission_receipts(hold_id) ON DELETE CASCADE",
                ))
                .unwrap();
            }
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                check_ordinary_storage_layout(&tx, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.rollback().unwrap();
            for db in [&original, &conn] {
                db.execute_batch(
                    "SAVEPOINT same_receipt_layout; DROP INDEX submission_receipt_link_ref",
                )
                .unwrap();
            }
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for db in [&original, &conn] {
                db.execute_batch("ROLLBACK TO same_receipt_layout; RELEASE same_receipt_layout")
                    .unwrap();
            }
            // 両方で親逆依存索引が欠損しても、通常DDLを比較基準として拒否する。
            for db in [&original, &conn] {
                db.execute_batch("SAVEPOINT same_evaluation_layout; DROP INDEX parent_reverse")
                    .unwrap();
            }
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            for db in [&original, &conn] {
                db.execute_batch(
                    "ROLLBACK TO same_evaluation_layout; RELEASE same_evaluation_layout",
                )
                .unwrap();
            }
            // 双方が同じ誤った構造でも通常DDLと一致しなければ拒否する。
            original
                .execute_batch("DROP TRIGGER records_no_update")
                .unwrap();
            conn.execute_batch("DROP TRIGGER records_no_update")
                .unwrap();
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
        }
    }

    #[test]
    fn ordinary_restore_discards_inspection_checkpoint_without_repair() {
        for candidate in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let mut inspection = RecordInspection::open(&temp.data(), Limits::default()).unwrap();
            for _ in 0..10 {
                if inspection
                    .step(InspectionBudget::default())
                    .unwrap()
                    .checks_complete
                {
                    break;
                }
            }
            drop(inspection.into_store().unwrap());
            let source = backup_registered_sources_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            assert_eq!(table_count(&original, "blob_inspection_inventory"), 1);
            let deadline = Instant::now() + TIMEOUT;
            let transferred = temp.root.join("inspection-transfer");
            prepare_backup_restore(&source, &transferred, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(transferred.join(DB)).unwrap();
            check_inspection_copy(&conn, &original, deadline).unwrap();
            {
                let tx = conn.transaction().unwrap();
                discard_restored_inspection(&tx, deadline).unwrap();
                check_restored_inspection_reset(&tx, &original, deadline).unwrap();
                assert!(matches!(
                    check_inspection_copy(&tx, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
                tx.rollback().unwrap();
            }
            check_inspection_copy(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            let destination = temp.root.join("inspection-review");
            if candidate {
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_readonly_database(&destination);
                check_inspection_copy(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                for rebuilt in [false, true] {
                    let destination = temp.root.join(format!("inspection-review-{rebuilt}"));
                    let report = if rebuilt {
                        rebuild_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                            EvaluationLimits::default(),
                        )
                        .unwrap()
                    } else {
                        prepare_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                        )
                        .unwrap()
                    };
                    let conn = Connection::open(destination.join(DB)).unwrap();
                    check_restored_inspection_reset(&conn, &original, deadline).unwrap();
                    for change in [
                        "UPDATE record_inspection SET source_epoch=source_epoch+1",
                        "UPDATE record_inspection SET phase='records'",
                        "UPDATE record_inspection SET checked_blob_files=1",
                        "INSERT INTO blob_inspection_inventory VALUES(1,0,'old','old',zeroblob(32))",
                        "INSERT INTO blob_inspection_files VALUES('blobs','old',NULL,NULL,NULL,'pending',0)",
                        "DELETE FROM record_inspection",
                    ] {
                        conn.execute_batch("SAVEPOINT damaged_inspection").unwrap();
                        conn.execute_batch(change).unwrap();
                        assert!(matches!(
                            check_restored_inspection_reset(&conn, &original, deadline),
                            Err(StorageError::Corrupt)
                        ));
                        conn.execute_batch(
                            "ROLLBACK TO damaged_inspection; RELEASE damaged_inspection",
                        )
                        .unwrap();
                    }
                    conn.execute_batch("UPDATE record_inspection SET phase='records'")
                        .unwrap();
                    conn.close().unwrap();
                    let damaged = stdfs::read(destination.join(DB)).unwrap();
                    let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                    let target = directory(&destination).unwrap();
                    fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                    assert!(matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ));
                    assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                    assert!(!destination.join("lock").exists());
                }
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_relist_initial_inspection_discards_checkpoint_without_repair() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let body = bytes();
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer.insert(&crate::storage::tests::fixture()).unwrap();
        writer
            .insert(&rev(
                &[],
                body.len() as u64,
                "restore inspection checkpoint",
            ))
            .unwrap();
        writer
            .put_blob(crate::id::blob_id(&body), body.as_slice())
            .unwrap();
        writer.finish().unwrap();
        let mut inspection = RecordInspection::open(&temp.data(), Limits::default()).unwrap();
        for _ in 0..10 {
            if inspection
                .step(InspectionBudget::default())
                .unwrap()
                .checks_complete
            {
                break;
            }
        }
        drop(inspection.into_store().unwrap());
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "blob_inspection_inventory"), 1);
        assert!(
            original
                .prepare("SELECT 1 FROM blob_inspection_files WHERE result='verified'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(
            original
                .prepare(
                    "SELECT 1 FROM record_inspection WHERE phase='complete'
                     AND source_epoch>0 AND checkpoint_generation IS NOT NULL",
                )
                .unwrap()
                .exists([])
                .unwrap()
        );
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let check_old = || {
            let conn = open_staging_database_for_check(&destination);
            check_inspection_copy(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            conn.close().unwrap();
        };
        check_old();
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        check_old();
        verify_detached_relist_review_transition(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        check_old();
        verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        check_old();

        // 無効化によって元の異常が覆い隠されないことを実際の永続化経路で確認する。
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch("UPDATE record_inspection SET checked_records=checked_records+1")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch("UPDATE record_inspection SET checked_records=checked_records-1")
            .unwrap();
        conn.close().unwrap();
        check_old();

        // 全検査後の確定前失敗では旧checkpointと旧形式を維持する。
        assert!(matches!(
            persist_relist_layout(
                &source,
                &destination,
                1,
                MAX_BYTES,
                TIMEOUT,
                |tx| {
                    check_restored_inspection_reset(tx, &original, Instant::now() + TIMEOUT)?;
                    Err(StorageError::UnsafePath)
                },
                || Ok(()),
            ),
            Err(StorageError::UnsafePath)
        ));
        check_old();
        verify_detached_relist_staging(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        check_restored_inspection_reset(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        for change in [
            "UPDATE record_inspection SET phase='complete'",
            "UPDATE record_inspection SET cursor=zeroblob(32)",
            "UPDATE record_inspection SET checked_records=1",
            "UPDATE record_inspection SET checked_bytes=1",
            "UPDATE record_inspection SET checked_blob_files=1",
            "UPDATE record_inspection SET checked_blob_bytes=1",
            "UPDATE record_inspection SET checkpoint_generation=1",
            "INSERT INTO blob_inspection_inventory VALUES(1,0,'old','old',zeroblob(32))",
            "INSERT INTO blob_inspection_files VALUES('blobs','old',NULL,NULL,NULL,'pending',0)",
            "DELETE FROM record_inspection",
        ] {
            conn.execute_batch("SAVEPOINT changed_inspection").unwrap();
            conn.execute_batch(change).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                check_inspection_reset_local(&conn, None, deadline),
                Err(StorageError::Corrupt)
            ));
            assert!(matches!(
                check_restored_inspection_reset(&conn, &original, deadline),
                Err(StorageError::Corrupt)
            ));
            conn.execute_batch("ROLLBACK TO changed_inspection; RELEASE changed_inspection")
                .unwrap();
        }
        // 元なしの局所検査は変更epochの真正性まで証明しない。
        conn.execute_batch("UPDATE record_inspection SET source_epoch=source_epoch+1")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch("UPDATE record_inspection SET phase='complete'")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_discards_evaluation_progress_without_repair() {
        use crate::storage::evaluation::tests::{bytes, rev};

        for candidate in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let body = bytes();
            let mut writer = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            writer.insert(&crate::storage::tests::fixture()).unwrap();
            writer
                .insert(&rev(&[], body.len() as u64, "checkpoint progress"))
                .unwrap();
            writer
                .put_blob(crate::id::blob_id(&body), body.as_slice())
                .unwrap();
            writer.finish().unwrap();
            let mut job = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .evaluation_job()
                .unwrap();
            let limits = EvaluationLimits::default();
            assert!(
                job.prepare(limits, EvaluationInputBudget::default())
                    .unwrap()
                    .complete
            );
            assert!(
                job.prepare_blobs(limits, EvaluationBlobBudget::default())
                    .unwrap()
                    .checks_complete
            );
            assert!(
                job.step(limits, EvaluationStepBudget::default())
                    .unwrap()
                    .processed_complete
            );
            job.pause().unwrap();
            let source = backup_registered_sources_with_blob_budget(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
                1,
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            for table in [
                "evaluation_input",
                "evaluation_nodes",
                "evaluation_blob_input",
                "evaluation_blob_facts",
                "evaluation_job",
                "evaluation_work",
            ] {
                assert!(table_count(&original, table) > 0, "{table}");
            }
            let deadline = Instant::now() + TIMEOUT;
            let transferred = temp.root.join("evaluation-transfer");
            prepare_backup_restore(&source, &transferred, 1, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(transferred.join(DB)).unwrap();
            check_evaluation_copy(&conn, &original, deadline).unwrap();
            {
                let tx = conn.transaction().unwrap();
                discard_restored_evaluation_progress(&tx, deadline).unwrap();
                check_restored_evaluation_reset(&tx, &original, None, deadline).unwrap();
                assert!(matches!(
                    check_evaluation_copy(&tx, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
                tx.rollback().unwrap();
            }
            check_evaluation_copy(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            if candidate {
                let destination = temp.root.join("evaluation-candidate");
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_readonly_database(&destination);
                check_evaluation_copy(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                for rebuilt in [false, true] {
                    let destination = temp.root.join(format!("evaluation-review-{rebuilt}"));
                    let report = if rebuilt {
                        rebuild_backup_restore_for_review(
                            &source,
                            &destination,
                            1,
                            MAX_BYTES,
                            TIMEOUT,
                            EvaluationLimits::default(),
                        )
                        .unwrap()
                    } else {
                        prepare_backup_restore_for_review(
                            &source,
                            &destination,
                            1,
                            MAX_BYTES,
                            TIMEOUT,
                        )
                        .unwrap()
                    };
                    let conn = Connection::open(destination.join(DB)).unwrap();
                    let generation = rebuilt.then_some(report.generation);
                    check_restored_evaluation_reset(&conn, &original, generation, deadline)
                        .unwrap();
                    for change in [
                        "UPDATE evaluation_state SET record_epoch=record_epoch+1",
                        "UPDATE evaluation_state SET payload_epoch=payload_epoch+1",
                        "UPDATE evaluation_state SET generation=coalesce(generation,0)+1",
                        "UPDATE evaluation_state SET dirty=1-dirty",
                        "UPDATE evaluation_state SET job_started=1",
                        "UPDATE evaluation_state SET input_started=1",
                        "UPDATE evaluation_state SET blob_input_started=1",
                        "INSERT INTO evaluation_job VALUES(1,zeroblob(32),zeroblob(32),0,0,0)",
                        "DELETE FROM evaluation_state",
                    ] {
                        conn.execute_batch("SAVEPOINT damaged_evaluation").unwrap();
                        conn.execute_batch(change).unwrap();
                        assert!(matches!(
                            check_restored_evaluation_reset(&conn, &original, generation, deadline),
                            Err(StorageError::Corrupt)
                        ));
                        conn.execute_batch(
                            "ROLLBACK TO damaged_evaluation; RELEASE damaged_evaluation",
                        )
                        .unwrap();
                    }
                    conn.execute_batch("UPDATE evaluation_state SET job_started=1")
                        .unwrap();
                    conn.close().unwrap();
                    let damaged = stdfs::read(destination.join(DB)).unwrap();
                    let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
                    let target = directory(&destination).unwrap();
                    fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                    assert!(matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ));
                    assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                    assert!(!destination.join("lock").exists());
                }
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_relist_initial_evaluation_discards_progress_without_repair() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let body = bytes();
        let parent = rev(&[], body.len() as u64, "parent");
        let child = rev(&[parent.id()], body.len() as u64, "child");
        let later = rev(&[child.id()], body.len() as u64, "later");
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer.insert(&crate::storage::tests::fixture()).unwrap();
        writer.insert(&parent).unwrap();
        writer.insert(&child).unwrap();
        writer
            .put_blob(crate::id::blob_id(&body), body.as_slice())
            .unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.insert(&later).unwrap();
        writer.finish().unwrap();
        let mut job = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .evaluation_job()
            .unwrap();
        let limits = EvaluationLimits::default();
        assert!(
            job.prepare(limits, EvaluationInputBudget::default())
                .unwrap()
                .complete
        );
        assert!(
            job.prepare_blobs(limits, EvaluationBlobBudget::default())
                .unwrap()
                .checks_complete
        );
        // 全件のstepは新しい評価行を確定するため、1件だけ処理して旧評価を残す。
        let progress = job.step(limits, EvaluationStepBudget { nodes: 1 }).unwrap();
        assert_eq!((progress.processed, progress.total), (1, 4));
        assert!(!progress.processed_complete);
        assert!(progress.snapshot.is_none());
        job.pause().unwrap();
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for table in [
            "evaluation_input",
            "evaluation_nodes",
            "evaluation_blob_input",
            "evaluation_blob_facts",
            "evaluation_job",
            "evaluation_work",
        ] {
            assert!(table_count(&original, table) > 0, "{table}");
        }
        assert_eq!(table_count(&original, "evaluations"), 3);
        assert_eq!(table_count(&original, "parent_edges"), 1);
        assert_eq!(table_count(&original, "evaluation_work"), 1);
        assert!(
            original
                .prepare("SELECT 1 FROM evaluation_job WHERE complete=0")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(
            original
                .prepare("SELECT 1 FROM evaluation_state WHERE generation IS NOT NULL")
                .unwrap()
                .exists([])
                .unwrap()
        );
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let check_old = || {
            let conn = open_staging_database_for_check(&destination);
            let deadline = Instant::now() + TIMEOUT;
            check_evaluation_copy(&conn, &original, deadline).unwrap();
            check_ordinary_evaluation_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
        };
        check_old();
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        check_old();
        verify_detached_relist_review_transition(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        check_old();
        verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        check_old();

        for (damage, undo) in [
            (
                "UPDATE evaluation_state SET payload_epoch=payload_epoch+1",
                "UPDATE evaluation_state SET payload_epoch=payload_epoch-1",
            ),
            (
                "UPDATE evaluation_job SET total=total+1",
                "UPDATE evaluation_job SET total=total-1",
            ),
        ] {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            assert!(matches!(
                persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(undo).unwrap();
            conn.close().unwrap();
            check_old();
        }
        assert!(matches!(
            persist_relist_layout(
                &source,
                &destination,
                1,
                MAX_BYTES,
                TIMEOUT,
                |tx| {
                    check_restored_evaluation_reset(tx, &original, None, Instant::now() + TIMEOUT)?;
                    Err(StorageError::UnsafePath)
                },
                || Ok(()),
            ),
            Err(StorageError::UnsafePath)
        ));
        check_old();
        verify_detached_relist_staging(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        check_restored_evaluation_reset(&conn, &original, None, deadline).unwrap();
        check_ordinary_evaluation_rows(&conn, &original, deadline).unwrap();
        for change in [
            "UPDATE evaluation_state SET dirty=0",
            "UPDATE evaluation_state SET job_started=1",
            "UPDATE evaluation_state SET input_started=1",
            "UPDATE evaluation_state SET blob_input_started=1",
            "INSERT INTO evaluation_job VALUES(1,zeroblob(32),zeroblob(32),0,0,0)",
            "INSERT INTO evaluation_input VALUES(1,0,NULL,0,0,0,0,zeroblob(32),0)",
            "INSERT INTO evaluation_blob_input VALUES(1,0,0,'old',zeroblob(32),0,0,0)",
            "INSERT INTO evaluation_blob_facts VALUES(zeroblob(32),NULL,NULL,NULL,NULL,'pending',0)",
            "INSERT INTO evaluation_nodes SELECT id,1,x'00' FROM records LIMIT 1",
            "INSERT INTO evaluation_work SELECT id,x'00' FROM records LIMIT 1",
            "DELETE FROM evaluation_state",
        ] {
            conn.execute_batch("SAVEPOINT changed_evaluation").unwrap();
            conn.execute_batch(change).unwrap();
            assert!(matches!(
                check_evaluation_reset_local(&conn, None, true, deadline),
                Err(StorageError::Corrupt)
            ));
            assert!(matches!(
                check_restored_evaluation_reset(&conn, &original, None, deadline),
                Err(StorageError::Corrupt)
            ));
            conn.execute_batch("ROLLBACK TO changed_evaluation; RELEASE changed_evaluation")
                .unwrap();
        }
        for change in [
            "UPDATE evaluation_state SET record_epoch=record_epoch+1",
            "UPDATE evaluation_state SET payload_epoch=payload_epoch+1",
            "UPDATE evaluation_state SET generation=NULL",
        ] {
            conn.execute_batch("SAVEPOINT changed_evaluation").unwrap();
            conn.execute_batch(change).unwrap();
            check_evaluation_reset_local(&conn, None, true, deadline).unwrap();
            assert!(matches!(
                check_restored_evaluation_reset(&conn, &original, None, deadline),
                Err(StorageError::Corrupt)
            ));
            conn.execute_batch("ROLLBACK TO changed_evaluation; RELEASE changed_evaluation")
                .unwrap();
        }
        conn.execute_batch("UPDATE evaluation_state SET record_epoch=record_epoch+1")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch("UPDATE evaluation_state SET input_started=1")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_preserves_previous_evaluation_rows_without_repair() {
        use crate::storage::evaluation::tests::rev;

        for candidate in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let mut writer = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            let parent = rev(&[], 14, "previous parent");
            let child = rev(&[parent.id()], 14, "previous child");
            let later = rev(&[child.id()], 14, "later child");
            writer.insert(&crate::storage::tests::fixture()).unwrap();
            writer.insert(&parent).unwrap();
            writer.insert(&child).unwrap();
            writer.revalidate(EvaluationLimits::default()).unwrap();
            writer.insert(&later).unwrap();
            writer.finish().unwrap();
            let source = backup_registered_sources_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            assert_eq!(table_count(&original, "records"), 4);
            assert_eq!(table_count(&original, "evaluations"), 3);
            assert_eq!(table_count(&original, "parent_edges"), 1);
            for before_review in [true, false] {
                let destination = temp.root.join(format!("old-evaluation-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                for damage in [
                    "DELETE FROM parent_edges",
                    "UPDATE parent_edges SET parent=zeroblob(32)",
                    "INSERT INTO parent_edges SELECT id,zeroblob(32) FROM records
                     WHERE id NOT IN (SELECT child FROM parent_edges) LIMIT 1",
                    "DELETE FROM evaluations WHERE payload_blob IS NOT NULL",
                    "INSERT INTO evaluations(record_id,validation)
                     SELECT id,'pending' FROM records
                     WHERE id NOT IN (SELECT record_id FROM evaluations)",
                    "UPDATE evaluations SET declared_length=declared_length+1
                     WHERE payload_blob IS NOT NULL",
                    "UPDATE evaluations SET reason='changed' WHERE payload_blob IS NOT NULL",
                ] {
                    let deadline = Instant::now() + TIMEOUT;
                    assert!(matches!(
                        mark_restore_for_review_with_clock(
                            &mut conn,
                            deadline,
                            TEST_BACKUP_TIME,
                            |_| Ok(()),
                            |tx| {
                                if before_review {
                                    tx.execute_batch(damage)?;
                                }
                                check_ordinary_evaluation_rows(tx, &original, deadline)
                            },
                            |tx, review, _| {
                                assert_eq!(review.is_none(), candidate);
                                tx.execute_batch(damage)?;
                                check_ordinary_evaluation_rows(tx, &original, deadline)
                            },
                        ),
                        Err(StorageError::Corrupt)
                    ));
                    assert_eq!(stored_identity(&conn), identity);
                    check_ordinary_evaluation_rows(&conn, &original, deadline).unwrap();
                }
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("old-evaluation-review");
            let result =
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT);
            if candidate {
                assert!(matches!(result, Err(StorageError::RestoreRelistPending)));
                let conn = open_readonly_database(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_evaluation_rows(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                let report = result.unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_evaluation_rows(&conn, &original, deadline).unwrap();
                conn.execute_batch("UPDATE parent_edges SET parent=zeroblob(32)")
                    .unwrap();
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        false,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert!(!destination.join("lock").exists());
                let rebuilt = temp.root.join("old-evaluation-rebuilt");
                rebuild_backup_restore_for_review(
                    &source,
                    &rebuilt,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = open_readonly_database(&rebuilt);
                assert_eq!(table_count(&conn, "evaluations"), 4);
                assert_eq!(table_count(&conn, "parent_edges"), 2);
                conn.close().unwrap();
                assert!(!rebuilt.join("lock").exists());
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_history_rows_before_commit() {
        for candidate in [false, true] {
            let temp = Temp::new();
            let source = backup_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("history-rows-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    assert_eq!(
                        tx.execute(
                            "UPDATE history SET actor=CASE actor WHEN 'uid:0'
                             THEN 'uid:1' ELSE 'uid:0' END WHERE generation=0",
                            [],
                        )?,
                        1
                    );
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    let generation = stored_identity(tx).1;
                    check_initial_history_rows(tx, generation, deadline)
                };
                assert!(matches!(
                    mark_restore_for_review_with_clock(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_identity_copy(tx, &original, deadline)
                        },
                        |tx, review, _| {
                            assert_eq!(review.is_none(), candidate);
                            damage(tx)?;
                            if let Some(review) = review {
                                check_ordinary_review_identity(
                                    tx,
                                    &original,
                                    false,
                                    (review.0, review.1),
                                    deadline,
                                )
                            } else {
                                check_ordinary_identity_copy(tx, &original, deadline)
                            }
                        }
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_identity_copy(&conn, &original, deadline).unwrap();
                assert_eq!(
                    source_registry::schema_version(&conn).unwrap(),
                    verified.verification.schema_version
                );
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            // 元と一致するだけでは局所的な監査欠損を受理しない。
            let first = temp.root.join("local-first");
            let second = temp.root.join("local-second");
            for destination in [&first, &second] {
                prepare_backup_restore(&source, destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            }
            let left = Connection::open(first.join(DB)).unwrap();
            let right = Connection::open(second.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            for change in [
                "DELETE FROM history WHERE generation=0",
                "UPDATE history SET actor='uid:0001' WHERE generation=0",
                "UPDATE history SET at='2000-02-30T00:00:00.000Z' WHERE generation=0",
                "UPDATE history SET reason='changed' WHERE generation=0",
                "UPDATE history SET namespace=zeroblob(32) WHERE generation=0",
            ] {
                for db in [&left, &right] {
                    db.execute_batch("SAVEPOINT same_bad_history").unwrap();
                    db.execute_batch(change).unwrap();
                    assert!(
                        !db.prepare("PRAGMA foreign_key_check")
                            .unwrap()
                            .exists([])
                            .unwrap()
                    );
                }
                assert!(matches!(
                    check_ordinary_identity_copy(&right, &left, deadline),
                    Err(StorageError::Corrupt)
                ));
                for db in [&left, &right] {
                    db.execute_batch("ROLLBACK TO same_bad_history; RELEASE same_bad_history")
                        .unwrap();
                }
            }
            check_ordinary_identity_copy(&right, &left, deadline).unwrap();
            left.close().unwrap();
            right.close().unwrap();
            if !candidate {
                let destination = temp.root.join("new-identity");
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                assert!(matches!(
                    mark_restore_for_review_with_clock(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| check_ordinary_identity_copy(tx, &original, deadline),
                        |tx, review, _| {
                            let review = review.unwrap();
                            let expected = (review.0, review.1);
                            check_ordinary_review_identity(
                                tx, &original, false, expected, deadline,
                            )?;
                            tx.execute_batch(
                                "UPDATE storage_state SET namespace=randomblob(32);
                                 UPDATE history SET namespace=(SELECT namespace FROM storage_state)
                                 WHERE generation=(SELECT generation FROM storage_state)",
                            )?;
                            let changed = stored_identity(tx);
                            // 局所条件を満たす別の新namespaceでも更新結果とは一致しない。
                            check_ordinary_review_identity(
                                tx,
                                &original,
                                false,
                                (changed.0, changed.1),
                                deadline,
                            )?;
                            check_ordinary_review_identity(tx, &original, false, expected, deadline)
                        }
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_identity_copy(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_history_layout_without_repair() {
        for candidate in [false, true] {
            let temp = Temp::new();
            let source = backup_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("history-rollback-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    tx.execute_batch(
                        "CREATE TABLE extra_audit_child (id INTEGER REFERENCES history(generation))",
                    )?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_checks(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_storage_layout(tx, &original, false, false, deadline)
                        },
                        |tx, prepared| {
                            assert_eq!(prepared, !candidate);
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )?;
                            damage(tx)?;
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )
                        }
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(
                    table_count(&conn, "history"),
                    table_count(&original, "history")
                );
                check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("review");
            if candidate {
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_staging_database_for_check(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
                assert_eq!(stored_identity(&conn), stored_identity(&original));
                assert_eq!(
                    table_count(&conn, "history"),
                    table_count(&original, "history")
                );
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
                let identity = (report.namespace, report.generation);
                conn.execute_batch("CREATE INDEX extra_audit_index ON history(at)")
                    .unwrap();
                // 全履歴の内容が一致していても未知の索引を拒否する。
                check_ordinary_review_identity(&conn, &original, true, identity, deadline).unwrap();
                assert!(matches!(
                    check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        identity,
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_evaluation_layout_without_repair() {
        for candidate in [false, true] {
            let temp = Temp::new();
            let source = backup_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("evaluation-layout-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    // 空の子表による追加参照はforeign_key_checkだけでは検出できない。
                    tx.execute_batch(
                        "CREATE TABLE extra_evaluation_child
                         (id INTEGER REFERENCES evaluation_job(singleton))",
                    )?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_checks(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_storage_layout(tx, &original, false, false, deadline)
                        },
                        |tx, prepared| {
                            assert_eq!(prepared, !candidate);
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )?;
                            damage(tx)?;
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )
                        }
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            if candidate {
                let destination = temp.root.join("evaluation-layout-candidate");
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_staging_database_for_check(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                for rebuilt in [false, true] {
                    let destination = temp
                        .root
                        .join(format!("evaluation-layout-review-{rebuilt}"));
                    let report = if rebuilt {
                        rebuild_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                            EvaluationLimits::default(),
                        )
                        .unwrap()
                    } else {
                        prepare_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                        )
                        .unwrap()
                    };
                    let conn = Connection::open(destination.join(DB)).unwrap();
                    let deadline = Instant::now() + TIMEOUT;
                    check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
                    conn.execute_batch("DROP INDEX parent_reverse").unwrap();
                    assert!(matches!(
                        check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                        Err(StorageError::UnsupportedFormat)
                    ));
                    conn.close().unwrap();
                    let damaged = stdfs::read(destination.join(DB)).unwrap();
                    let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                    let target = directory(&destination).unwrap();
                    fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                    assert!(matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::UnsupportedFormat)
                    ));
                    assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                    assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                    assert!(!destination.join("lock").exists());
                }
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_disclosure_layout_without_repair() {
        for candidate in [false, true] {
            let temp = Temp::new();
            let source = backup_with_listing_damage(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("disclosure-layout-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    // 空の子表による追加参照はforeign_key_checkだけでは検出できない。
                    tx.execute_batch(
                        "CREATE TABLE extra_disclosure_child
                         (ns BLOB REFERENCES disclosure_generations(namespace))",
                    )?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_checks(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_storage_layout(tx, &original, false, false, deadline)
                        },
                        |tx, prepared| {
                            assert_eq!(prepared, !candidate);
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )?;
                            damage(tx)?;
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )
                        }
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            if candidate {
                let destination = temp.root.join("disclosure-layout-candidate");
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_staging_database_for_check(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                for rebuilt in [false, true] {
                    let destination = temp
                        .root
                        .join(format!("disclosure-layout-review-{rebuilt}"));
                    let report = if rebuilt {
                        rebuild_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                            EvaluationLimits::default(),
                        )
                        .unwrap()
                    } else {
                        prepare_backup_restore_for_review(
                            &source,
                            &destination,
                            0,
                            MAX_BYTES,
                            TIMEOUT,
                        )
                        .unwrap()
                    };
                    let conn = Connection::open(destination.join(DB)).unwrap();
                    let deadline = Instant::now() + TIMEOUT;
                    check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
                    conn.execute_batch("DROP INDEX disclosure_removals")
                        .unwrap();
                    assert!(matches!(
                        check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                        Err(StorageError::UnsupportedFormat)
                    ));
                    conn.close().unwrap();
                    let damaged = stdfs::read(destination.join(DB)).unwrap();
                    let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                    let target = directory(&destination).unwrap();
                    fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                    assert!(matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::UnsupportedFormat)
                    ));
                    assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                    assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                    assert!(!destination.join("lock").exists());
                }
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_primary_layout_without_repair() {
        let temp = Temp::new();
        let (source, _) = backup_with_sources(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&verified.database).unwrap();
        for rebuilt in [false, true] {
            let destination = temp.root.join(format!("primary-{rebuilt}"));
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
            conn.execute_batch("DROP TRIGGER records_no_update")
                .unwrap();
            assert!(matches!(
                check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp.root.join(format!("primary-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute_batch(
                    "CREATE TABLE extra_primary_child (id BLOB REFERENCES records(id))",
                )?;
                assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_storage_layout(tx, &original, false, false, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_storage_layout(tx, &original, false, true, deadline)
                    }
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_hold_layout_without_repair() {
        for candidate in [false, true] {
            let temp = Temp::new();
            prepare_blob_ledger_restore_fixture(&temp);
            let source = backup_registered_sources_with_blob_budget(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
                1,
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("hold-rollback-{before_review}"));
                prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    tx.execute_batch(
                        "CREATE TABLE extra_hold_child (
                         id BLOB REFERENCES temporary_blob_holds(hold_id))",
                    )?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_checks(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_storage_layout(tx, &original, false, false, deadline)
                        },
                        |tx, prepared| {
                            assert_eq!(prepared, !candidate);
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )?;
                            damage(tx)?;
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )
                        }
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
                check_blob_hold_rows(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("review");
            if candidate {
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_staging_database_for_check(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
                check_blob_hold_rows(&conn, &original, deadline).unwrap();
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    1,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                let deadline = Instant::now() + TIMEOUT;
                assert_eq!(table_count(&conn, "blob_cleanup_runs"), 1);
                check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
                check_blob_hold_rows(&conn, &original, deadline).unwrap();
                conn.execute_batch("DROP INDEX one_pending_blob_cleanup")
                    .unwrap();
                // 保存行の照合は成功しても、整理の部分unique indexの欠損は拒否する。
                check_blob_hold_rows(&conn, &original, deadline).unwrap();
                assert!(matches!(
                    check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_blob_ledger_copy_before_candidate_commit() {
        let temp = Temp::new();
        prepare_blob_ledger_restore_fixture(&temp);
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "blob_objects"), 2);
        assert_eq!(table_count(&original, "blobs"), 1);
        assert_eq!(table_count(&original, "blob_failures"), 2);
        let version = source_registry::schema_version(&original).unwrap();
        for before_review in [true, false] {
            let destination = temp.root.join(format!("blob-copy-{before_review}"));
            prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            for (trigger, change) in [
                (
                    Some("objects_no_update"),
                    "UPDATE blob_objects SET byte_length=byte_length+1
                     WHERE NOT EXISTS(SELECT 1 FROM blobs b WHERE b.id=blob_objects.id)",
                ),
                (
                    Some("blobs_no_update"),
                    "UPDATE blobs SET byte_length=byte_length+1",
                ),
                (
                    None,
                    "UPDATE blob_failures SET at='2000-01-01T00:00:00.000Z'",
                ),
                (None, "DELETE FROM blob_failures"),
            ] {
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    let ddl: Option<String> = trigger
                        .map(|name| {
                            tx.query_row(
                                "SELECT sql FROM sqlite_schema WHERE name=?1",
                                [name],
                                |row| row.get(0),
                            )
                        })
                        .transpose()?;
                    if let Some(name) = trigger {
                        tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                    }
                    assert!(tx.execute(change, [])? > 0);
                    if let Some(ddl) = ddl {
                        tx.execute_batch(&ddl)?;
                    }
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_clock(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_blob_ledger_copy(tx, &original, deadline)
                        },
                        |tx, review, _| {
                            assert!(review.is_none());
                            damage(tx)?;
                            check_ordinary_blob_ledger_copy(tx, &original, deadline)
                        },
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                check_ordinary_blob_ledger_copy(&conn, &original, deadline).unwrap();
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("blob-copy-candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_readonly_database(&destination);
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_blob_ledger_copy(&conn, &original, deadline).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_blob_holds_before_candidate_commit() {
        let temp = Temp::new();
        prepare_blob_hold_restore_fixture(&temp);
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            2,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "manual_blob_holds"), 1);
        assert_eq!(table_count(&original, "blob_cleanup_plans"), 3);
        assert_eq!(table_count(&original, "blob_cleanup_runs"), 1);
        let version = source_registry::schema_version(&original).unwrap();
        for before_review in [true, false] {
            let destination = temp.root.join(format!("hold-copy-{before_review}"));
            prepare_backup_restore(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            for (trigger, change) in [
                (None, "DELETE FROM manual_blob_holds"),
                (
                    Some("cleanup_only_cancel"),
                    "UPDATE blob_cleanup_plans SET fingerprint='changed'
                     WHERE cancelled_generation IS NULL AND completed_generation IS NULL",
                ),
                (
                    Some("cleanup_no_delete"),
                    "DELETE FROM blob_cleanup_plans WHERE cancelled_generation IS NOT NULL",
                ),
                (
                    Some("cleanup_run_only_finish"),
                    "UPDATE blob_cleanup_runs SET outcome='recovery_removed'",
                ),
                (
                    Some("cleanup_run_no_delete"),
                    "DELETE FROM blob_cleanup_runs",
                ),
            ] {
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    let ddl: Option<String> = trigger
                        .map(|name| {
                            tx.query_row(
                                "SELECT sql FROM sqlite_schema WHERE name=?1",
                                [name],
                                |row| row.get(0),
                            )
                        })
                        .transpose()?;
                    if let Some(name) = trigger {
                        tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                    }
                    assert!(tx.execute(change, [])? > 0);
                    if let Some(ddl) = ddl {
                        tx.execute_batch(&ddl)?;
                    }
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_clock(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_blob_hold_rows(tx, &original, deadline)
                        },
                        |tx, review, _| {
                            assert!(review.is_none());
                            damage(tx)?;
                            check_blob_hold_rows(tx, &original, deadline)
                        },
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                check_blob_hold_rows(&conn, &original, deadline).unwrap();
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("hold-copy-candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_readonly_database(&destination);
        let deadline = Instant::now() + TIMEOUT;
        check_blob_hold_rows(&conn, &original, deadline).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_blob_ledgers_and_holds_without_repair() {
        let temp = Temp::new();
        prepare_blob_ledger_restore_fixture(&temp);
        let source = backup_registered_sources_with_blob_budget(&temp, "", 1);
        let original = stdfs::read(source.join(DB)).unwrap();
        for rebuilt in [false, true] {
            for (name, damage) in [
                (
                    "failure-time",
                    "UPDATE blob_failures SET at='2000-01-01T00:00:00.000Z'",
                ),
                ("manual-hold", "DELETE FROM manual_blob_holds"),
                (
                    "retired-length",
                    "DROP TRIGGER objects_no_update;
                     UPDATE blob_objects SET byte_length=byte_length+1
                     WHERE NOT EXISTS(SELECT 1 FROM blobs b WHERE b.id=blob_objects.id)",
                ),
                (
                    "cleanup-outcome",
                    "DROP TRIGGER cleanup_run_only_finish;
                     UPDATE blob_cleanup_runs SET outcome='recovery_removed'",
                ),
            ] {
                let destination = temp.root.join(format!("restore-{rebuilt}-{name}"));
                let report = if rebuilt {
                    rebuild_backup_restore_for_review(
                        &source,
                        &destination,
                        1,
                        MAX_BYTES,
                        TIMEOUT,
                        EvaluationLimits::default(),
                    )
                    .unwrap()
                } else {
                    prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT)
                        .unwrap()
                };
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(table_count(&conn, "blob_objects"), 2);
                assert_eq!(table_count(&conn, "blobs"), 1);
                assert_eq!(table_count(&conn, "blob_failures"), 2);
                assert_eq!(table_count(&conn, "manual_blob_holds"), 1);
                assert_eq!(table_count(&conn, "blob_cleanup_runs"), 1);
                let definition: Option<String> = damage
                    .strip_prefix("DROP TRIGGER ")
                    .and_then(|sql| sql.split_once(';'))
                    .map(|(trigger, _)| {
                        conn.query_row(
                            "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                            [trigger],
                            |r| r.get(0),
                        )
                        .unwrap()
                    });
                conn.execute_batch(damage).unwrap();
                // 行検査の試験を構造異常だけで早期終了させない。
                if let Some(definition) = definition {
                    conn.execute_batch(&definition).unwrap();
                }
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        rebuilt,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
    }

    #[test]
    fn ordinary_restore_rechecks_evaluation_audit_without_repair() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = crate::storage::tests::fixture();
        let changed = rev(&[], 14, "body arrives after evaluation");
        let added = rev(&[], 14, "new record after evaluation");
        writer.insert(&genesis).unwrap();
        writer.insert(&changed).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        let body = bytes();
        writer
            .put_blob(crate::id::blob_id(&body), body.as_slice())
            .unwrap();
        writer.insert(&added).unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let (_, old_generation, _) = stored_identity(&original);

        for (name, damage) in [
            (
                "wrong-target",
                "UPDATE history SET target=zeroblob(32)
                 WHERE generation=(SELECT generation-1 FROM evaluation_state)",
            ),
            (
                "old-state",
                "UPDATE history SET old_state='other_old_state'
                 WHERE generation=(SELECT generation-1 FROM evaluation_state)",
            ),
            (
                "new-state",
                "UPDATE history SET new_state='other_new_state'
                 WHERE generation=(SELECT generation-1 FROM evaluation_state)",
            ),
            (
                "audit-actor",
                "UPDATE history SET actor='uid:4294967295'
                 WHERE generation=(SELECT generation-1 FROM evaluation_state)",
            ),
            (
                "final-audit",
                "UPDATE history SET reason='other_evaluation'
                 WHERE generation=(SELECT generation FROM evaluation_state)",
            ),
            ("dirty", "UPDATE evaluation_state SET dirty=1"),
            ("missing-evaluation", "DELETE FROM evaluations"),
        ] {
            let destination = temp.root.join(name);
            let report = rebuild_backup_restore_for_review(
                &source,
                &destination,
                1,
                MAX_BYTES,
                TIMEOUT,
                EvaluationLimits::default(),
            )
            .unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            // 復元監査、変更された評価2件、全体評価確定監査。Genesisは変更なし。
            assert_eq!(report.generation, old_generation + 4);
            for id in [changed.id(), added.id()] {
                assert!(
                    conn.prepare(
                        "SELECT 1 FROM history WHERE generation>?1 AND target=?2
                         AND reason='record_dependency_evaluation'",
                    )
                    .unwrap()
                    .exists(params![old_generation, id.bytes])
                    .unwrap()
                );
            }
            conn.execute_batch(damage).unwrap();
            assert!(conn.changes() > 0, "{name}");
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            // 旧検査の世代連続性・形式だけでは識別できない変更を拒否する。
            let deadline = Instant::now() + TIMEOUT;
            check_initial_history_rows(&conn, report.generation, deadline).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(
                matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_primary_record_copy_before_candidate_commit() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let bad = rev(&[], 15, "candidate evidence");
        let admitted = rev(&[], 14, "candidate admission");
        let pending = rev(&[], 17, "candidate quarantine");
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        writer.insert(&bad).unwrap();
        writer.receive_record(&admitted).unwrap();
        writer.receive_record(&pending).unwrap();
        let body = bytes();
        writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
            )
            .unwrap();
        assert_eq!(
            writer
                .admit_quarantined_revision(admitted.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "records"), 3);
        assert_eq!(table_count(&original, "quarantine_records"), 2);
        assert_eq!(table_count(&original, "quarantine_admissions"), 1);
        assert_eq!(table_count(&original, "known_invalid"), 1);
        let version = source_registry::schema_version(&original).unwrap();
        for before_review in [true, false] {
            let destination = temp.root.join(format!("record-copy-{before_review}"));
            prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            for (trigger, change) in [
                (
                    Some("records_no_update"),
                    "UPDATE records SET bytes=zeroblob(length(bytes))",
                ),
                (
                    None,
                    "UPDATE quarantine_records SET adopted=1 WHERE adopted=0",
                ),
                (
                    Some("quarantine_admissions_no_delete"),
                    "DELETE FROM quarantine_admissions",
                ),
                (
                    Some("evidence_no_update"),
                    "UPDATE known_invalid SET at='2000-01-01T00:00:00.000Z'",
                ),
            ] {
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    let ddl: Option<String> = trigger
                        .map(|name| {
                            tx.query_row(
                                "SELECT sql FROM sqlite_schema WHERE name=?1",
                                [name],
                                |row| row.get(0),
                            )
                        })
                        .transpose()?;
                    if let Some(name) = trigger {
                        tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                    }
                    assert!(tx.execute(change, [])? > 0);
                    if let Some(ddl) = ddl {
                        tx.execute_batch(&ddl)?;
                    }
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_clock(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_record_copy(tx, &original, deadline)
                        },
                        |tx, review, _| {
                            assert!(review.is_none());
                            damage(tx)?;
                            check_ordinary_record_copy(tx, &original, deadline)
                        },
                    ),
                    Err(StorageError::Corrupt)
                ));
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                check_ordinary_record_copy(&conn, &original, deadline).unwrap();
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("record-copy-candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_readonly_database(&destination);
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_record_copy(&conn, &original, deadline).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_record_evidence_without_repair() {
        use crate::storage::evaluation::tests::{bytes, key, rev, set};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let bad = rev(&[], 15, "old evidence");
        let new_bad = rev(&[], 16, "unevaluated evidence");
        let admitted = rev(&[], 14, "admitted quarantine");
        let pending = rev(&[], 17, "quarantine length mismatch");
        let mut missing_body = rev(&[], 18, "missing payload").body().clone();
        let crate::cbor::Value::Map(fields) = &mut missing_body else {
            panic!("map");
        };
        let payload = &mut fields.iter_mut().find(|(k, _)| k == "payload").unwrap().1;
        set(
            payload,
            "blob_id",
            crate::cbor::Value::Bytes(crate::id::blob_id(b"not held").bytes.to_vec()),
        );
        let missing = LocalRecord::sign(missing_body, &key()).unwrap();
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        writer.insert(&bad).unwrap();
        writer.receive_record(&admitted).unwrap();
        writer.receive_record(&pending).unwrap();
        let body = bytes();
        writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
            )
            .unwrap();
        assert_eq!(
            writer
                .admit_quarantined_revision(admitted.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        writer.revalidate(EvaluationLimits::default()).unwrap();
        // 復元後の全体再評価で初めて根拠が確定する署名済みRecord。
        writer.insert(&new_bad).unwrap();
        writer.insert(&missing).unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let original = stdfs::read(source.join(DB)).unwrap();
        let source_conn = open_readonly_database(&source);
        assert_eq!(table_count(&source_conn, "known_invalid"), 1);
        source_conn.close().unwrap();

        for rebuilt in [false, true] {
            for (name, damage) in [
                (
                    "record",
                    "DROP TRIGGER records_no_update;
                     UPDATE records SET bytes=zeroblob(length(bytes))",
                ),
                (
                    "quarantine",
                    "UPDATE quarantine_records SET adopted=1 WHERE adopted=0",
                ),
                (
                    "admission",
                    "DROP TRIGGER quarantine_admissions_no_delete;
                     DELETE FROM quarantine_admissions",
                ),
                (
                    "old-evidence-time",
                    "DROP TRIGGER evidence_no_update;
                     UPDATE known_invalid SET at='2000-01-01T00:00:00.000Z'",
                ),
                (
                    "old-evidence-reclassified",
                    "DROP TRIGGER evidence_no_update;
                     UPDATE known_invalid SET generation=(SELECT generation FROM evaluation_state)",
                ),
                (
                    "new-evidence-missing",
                    "DROP TRIGGER evidence_no_delete;
                     DELETE FROM known_invalid WHERE generation=(SELECT generation FROM evaluation_state)",
                ),
                (
                    "extra-evidence",
                    "INSERT INTO known_invalid
                     SELECT a.record_id,k.reason,k.blob_id,k.actual_length,k.rules,k.generation,k.at
                     FROM quarantine_admissions a CROSS JOIN known_invalid k LIMIT 1",
                ),
            ] {
                let needs_rebuild = matches!(
                    name,
                    "old-evidence-reclassified" | "new-evidence-missing" | "extra-evidence"
                );
                if needs_rebuild && !rebuilt {
                    continue;
                }
                let destination = temp.root.join(format!("record-restore-{rebuilt}-{name}"));
                let report = if rebuilt {
                    rebuild_backup_restore_for_review(
                        &source,
                        &destination,
                        1,
                        MAX_BYTES,
                        TIMEOUT,
                        EvaluationLimits::default(),
                    )
                    .unwrap()
                } else {
                    prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT)
                        .unwrap()
                };
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(table_count(&conn, "records"), 5);
                assert_eq!(table_count(&conn, "quarantine_records"), 2);
                assert_eq!(table_count(&conn, "quarantine_admissions"), 1);
                let expected_evidence = if rebuilt { 2 } else { 1 };
                assert_eq!(table_count(&conn, "known_invalid"), expected_evidence);
                assert_eq!(
                    conn.prepare("SELECT 1 FROM known_invalid WHERE record_id=?1")
                        .unwrap()
                        .exists([new_bad.id().bytes])
                        .unwrap(),
                    rebuilt
                );
                let definition: Option<String> = damage
                    .strip_prefix("DROP TRIGGER ")
                    .and_then(|sql| sql.split_once(';'))
                    .map(|(trigger, _)| {
                        conn.query_row(
                            "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                            [trigger],
                            |r| r.get(0),
                        )
                        .unwrap()
                    });
                conn.execute_batch(damage).unwrap();
                assert!(conn.changes() > 0, "{name}");
                // 行検査の試験を構造異常だけで早期終了させない。
                if let Some(definition) = definition {
                    conn.execute_batch(&definition).unwrap();
                }
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                if name == "new-evidence-missing" {
                    let source_conn = open_readonly_database(&source);
                    // 旧根拠の全行照合と局所検査は通るが、期待集合は欠けている。
                    let deadline = Instant::now() + TIMEOUT;
                    check_reviewed_record_rows(&conn, &source_conn, true, deadline).unwrap();
                    source_conn.close().unwrap();
                }
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
                if name == "extra-evidence" {
                    let original = verify::open_database(&verified.database).unwrap();
                    let restored = open_staging_database_for_check(&destination);
                    assert!(matches!(
                        check_rebuilt_record_inputs(
                            &restored,
                            &original,
                            &verified.inventory,
                            verified.deadline
                        ),
                        Err(StorageError::Corrupt)
                    ));
                    restored.close().unwrap();
                    original.close().unwrap();
                }
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(
                    matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "{name}: rebuilt={rebuilt}"
                );
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
    }

    #[test]
    fn ordinary_restore_rechecks_signed_evaluation_inputs_without_repair() {
        use crate::storage::evaluation::tests::rev;

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = crate::storage::tests::fixture();
        let parent = rev(&[], 14, "parent");
        let absent = rev(&[], 14, "absent parent");
        let quarantine = rev(&[parent.id()], 14, "quarantine parent");
        let child = rev(&[parent.id(), absent.id(), quarantine.id()], 14, "child");
        writer.insert(&genesis).unwrap();
        writer.insert(&parent).unwrap();
        writer.insert(&child).unwrap();
        writer.receive_record(&quarantine).unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let original = stdfs::read(source.join(DB)).unwrap();

        for (name, damage) in [
            ("missing-edge", "DELETE FROM parent_edges"),
            (
                "extra-edge",
                "INSERT INTO parent_edges SELECT parent,child FROM parent_edges
                 WHERE parent IN (SELECT id FROM records) LIMIT 1",
            ),
            (
                "changed-edge",
                "UPDATE parent_edges SET parent=zeroblob(32)
                 WHERE parent=(SELECT min(parent) FROM parent_edges)",
            ),
            (
                "changed-length",
                "UPDATE evaluations SET declared_length=declared_length+1
                 WHERE payload_blob IS NOT NULL",
            ),
            (
                "changed-blob",
                "UPDATE evaluations SET payload_blob=zeroblob(32)
                 WHERE payload_blob IS NOT NULL",
            ),
            (
                "missing-payload",
                "UPDATE evaluations SET payload_blob=NULL,declared_length=NULL
                 WHERE payload_blob IS NOT NULL",
            ),
            (
                "extra-payload",
                "UPDATE evaluations SET payload_blob=zeroblob(32),declared_length=0
                 WHERE payload_blob IS NULL",
            ),
        ] {
            let destination = temp.root.join(format!("signed-inputs-{name}"));
            let report = rebuild_backup_restore_for_review(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                EvaluationLimits::default(),
            )
            .unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "records"), 3);
            assert_eq!(table_count(&conn, "quarantine_records"), 1);
            assert_eq!(table_count(&conn, "parent_edges"), 3);
            for signed_parent in [parent.id(), absent.id(), quarantine.id()] {
                assert!(
                    conn.prepare("SELECT 1 FROM parent_edges WHERE child=?1 AND parent=?2")
                        .unwrap()
                        .exists([child.id().bytes, signed_parent.bytes])
                        .unwrap()
                );
            }
            conn.execute_batch(damage).unwrap();
            assert!(conn.changes() > 0, "{name}");
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(
                matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
    }

    #[test]
    fn ordinary_restore_rechecks_evaluation_values_despite_matching_audit() {
        use crate::storage::evaluation::tests::{bytes, key, rev, set};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let genesis = crate::storage::tests::fixture();
        let good = rev(&[], 14, "verified");
        let bad = rev(&[], 15, "length conflict");
        let child = rev(&[bad.id()], 14, "invalid parent");
        let missing = crate::id::blob_id(b"not held");
        let mut body = rev(&[], 14, "failed transfer").body().clone();
        let crate::cbor::Value::Map(fields) = &mut body else {
            panic!("map");
        };
        let payload = &mut fields.iter_mut().find(|(k, _)| k == "payload").unwrap().1;
        set(
            payload,
            "blob_id",
            crate::cbor::Value::Bytes(missing.bytes.to_vec()),
        );
        let failed = LocalRecord::sign(body, &key()).unwrap();
        for record in [&genesis, &good, &bad, &child, &failed] {
            writer.insert(record).unwrap();
        }
        let body = bytes();
        let blob = crate::id::blob_id(&body);
        writer.put_blob(blob, body.as_slice()).unwrap();
        // 現存する真正本文は過去の転送失敗より優先する。
        writer
            .observe_blob_failure(blob, "transfer_failed")
            .unwrap();
        writer
            .observe_blob_failure(missing, "transfer_hash_mismatch")
            .unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let (_, old_generation, _) = stored_identity(&original);

        for (name, target_id, damage) in [
            (
                "validation",
                bad.id(),
                "UPDATE evaluations SET validation='valid' WHERE record_id=?1",
            ),
            (
                "payload",
                good.id(),
                "UPDATE evaluations SET payload='missing' WHERE record_id=?1",
            ),
            (
                "reason",
                child.id(),
                "UPDATE evaluations SET reason='missing_parent' WHERE record_id=?1",
            ),
            (
                "related",
                child.id(),
                "UPDATE evaluations SET related=zeroblob(32) WHERE record_id=?1",
            ),
            (
                "payload-reason",
                failed.id(),
                "UPDATE evaluations SET payload_reason='transfer_failed' WHERE record_id=?1",
            ),
        ] {
            let destination = temp.root.join(format!("evaluation-values-{name}"));
            let report = rebuild_backup_restore_for_review(
                &source,
                &destination,
                1,
                MAX_BYTES,
                TIMEOUT,
                EvaluationLimits::default(),
            )
            .unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            for (id, validation, payload, reason) in [
                (good.id(), "valid", "verified", None),
                (
                    bad.id(),
                    "invalid",
                    "unavailable",
                    Some("declared_length_mismatch"),
                ),
                (child.id(), "invalid", "verified", Some("invalid_parent")),
                (failed.id(), "valid", "unavailable", None),
            ] {
                let saved: (String, String, Option<String>) = conn
                    .query_row(
                        "SELECT validation,payload,reason FROM evaluations WHERE record_id=?1",
                        [id.bytes],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .unwrap();
                assert_eq!(
                    (saved.0.as_str(), saved.1.as_str(), saved.2.as_deref()),
                    (validation, payload, reason)
                );
            }
            assert_eq!(conn.execute(damage, [target_id.bytes]).unwrap(), 1);
            // 評価行だけでなく新規監査を同じ誤った内容に合わせる。
            let mut statement = conn
                .prepare(
                    "SELECT record_id,validation,payload,reason,related,payload_reason
                     FROM evaluations WHERE record_id=?1",
                )
                .unwrap();
            let mut rows = statement.query([target_id.bytes]).unwrap();
            let mut remaining = MAX_BYTES;
            let value =
                restored_evaluation_audit_value(rows.next().unwrap().unwrap(), &mut remaining)
                    .unwrap();
            drop(rows);
            drop(statement);
            assert_eq!(
                conn.execute(
                    "UPDATE history SET new_state=?1 WHERE target=?2 AND generation>?3
                     AND reason='record_dependency_evaluation'",
                    params![value, target_id.bytes, old_generation],
                )
                .unwrap(),
                1
            );
            check_ordinary_review_identity(
                &conn,
                &original,
                true,
                (report.namespace, report.generation),
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(
                matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_disclosure_projection_without_repair() {
        use crate::storage::evaluation::tests::rev;

        for pinned in [false, true] {
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            let root = crate::storage::tests::fixture();
            let genesis = root.id();
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: root.identity().knowledge,
            };
            let visible = rev(&[], 14, "visible");
            let other_scope = rev(&[], 14, "other permission");
            let stopped = rev(&[], 14, "stopped");
            let never = rev(&[], 14, "never approved");
            let absent = rev(&[], 14, "absent parent");
            let pending = rev(&[absent.id()], 14, "pending");
            for record in [&root, &visible, &other_scope, &stopped, &never, &pending] {
                writer.insert(record).unwrap();
            }
            writer.revalidate(EvaluationLimits::default()).unwrap();
            if pinned {
                writer
                    .save_pin(knowledge, Some(genesis), "fixture pin")
                    .unwrap();
            }
            let approved = if pinned {
                ManualPublicationChange::ApprovePublic
            } else {
                ManualPublicationChange::ApproveUntrusted
            };
            let other = if pinned {
                ManualPublicationChange::ApproveUntrusted
            } else {
                ManualPublicationChange::ApprovePublic
            };
            for id in [visible.id(), pending.id(), stopped.id()] {
                writer
                    .save_manual_publication_change(id, approved, "fixture")
                    .unwrap();
            }
            writer
                .save_manual_publication_change(other_scope.id(), other, "other")
                .unwrap();
            writer
                .save_manual_publication_change(
                    stopped.id(),
                    ManualPublicationChange::Revoke,
                    "stop",
                )
                .unwrap();
            writer.finish().unwrap();
            let source = temp.root.join("backup");
            RecordStore::begin_stopped_backup(
                &temp.data(),
                Limits::default(),
                &source,
                BackupBudget {
                    blobs: 0,
                    bytes: MAX_BYTES,
                    snapshot_time: TIMEOUT,
                },
            )
            .unwrap()
            .copy_all_and_complete(TIMEOUT)
            .unwrap();
            let source_bytes = stdfs::read(source.join(DB)).unwrap();

            for (name, target_id, damage) in [
                (
                    "missing-candidate",
                    pending.id(),
                    "DELETE FROM disclosure_records WHERE record_id=?1",
                ),
                (
                    "changed-knowledge",
                    visible.id(),
                    "UPDATE disclosure_records SET knowledge_id=zeroblob(32) WHERE record_id=?1",
                ),
                (
                    "changed-genesis",
                    visible.id(),
                    "UPDATE disclosure_records SET genesis=zeroblob(32) WHERE record_id=?1",
                ),
                (
                    "hidden-visible",
                    visible.id(),
                    "UPDATE disclosure_records SET visible_scope=NULL,visible_payload=NULL
                     WHERE record_id=?1",
                ),
                (
                    "wrong-scope",
                    visible.id(),
                    "UPDATE disclosure_records SET visible_scope=zeroblob(32) WHERE record_id=?1",
                ),
                (
                    "invented-payload",
                    visible.id(),
                    "UPDATE disclosure_records SET visible_payload='verified' WHERE record_id=?1",
                ),
                (
                    "invented-failure",
                    visible.id(),
                    "UPDATE disclosure_records SET visible_payload='unavailable',
                     visible_reason='transfer_failed' WHERE record_id=?1",
                ),
                (
                    "extra-stopped",
                    stopped.id(),
                    "INSERT INTO disclosure_records(record_id,knowledge_id,genesis)
                     SELECT ?1,knowledge_id,genesis FROM disclosure_records LIMIT 1",
                ),
                (
                    "extra-unapproved",
                    never.id(),
                    "INSERT INTO disclosure_records(record_id,knowledge_id,genesis)
                     SELECT ?1,knowledge_id,genesis FROM disclosure_records LIMIT 1",
                ),
            ] {
                if !pinned && !matches!(name, "hidden-visible" | "wrong-scope") {
                    continue;
                }
                let destination = temp.root.join(format!("projection-{name}"));
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(table_count(&conn, "disclosure_records"), 3);
                let expected_scope = if pinned {
                    vec![]
                } else {
                    genesis.bytes.to_vec()
                };
                let saved: (Vec<u8>, String) = conn
                    .query_row(
                        "SELECT visible_scope,visible_payload FROM disclosure_records
                         WHERE record_id=?1",
                        [visible.id().bytes],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(saved, (expected_scope, "missing".into()));
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM disclosure_records WHERE visible_scope IS NULL",
                        [],
                        |r| r.get::<_, u64>(0),
                    )
                    .unwrap(),
                    2
                );
                assert_eq!(conn.execute(damage, [target_id.bytes]).unwrap(), 1);
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(
                    matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            true,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "pinned={pinned}: {name}"
                );
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_listing_members_without_repair() {
        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let root = crate::storage::tests::fixture();
        writer.insert(&root).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        for change in [
            ManualPublicationChange::ApproveUntrusted,
            ManualPublicationChange::Revoke,
            ManualPublicationChange::ApproveUntrusted,
        ] {
            writer
                .save_manual_publication_change(root.id(), change, "fixture")
                .unwrap();
        }
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original_backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&original_backup.database).unwrap();
        let ddl: String = original
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='record_listing_members'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let epoch = |conn: &Connection| -> i64 {
            conn.query_row(
                "SELECT disclosure_epoch FROM record_listing_members",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(epoch(&original) > 0);
        disclosures::check_listing_members(&original, Instant::now() + TIMEOUT).unwrap();
        for rebuilt in [false, true] {
            let destination = temp.root.join(format!("listing-members-{rebuilt}"));
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            if rebuilt {
                assert_eq!(epoch(&conn), 0);
            } else {
                assert_eq!(table_count(&conn, "record_listing_members"), 0);
            }
            let deadline = Instant::now() + TIMEOUT;
            disclosures::check_listing_members(&conn, deadline).unwrap();
            conn.execute_batch("DROP VIEW record_listing_members;")
                .unwrap();
            conn.execute_batch(&ddl.replace("COALESCE(", "1+COALESCE("))
                .unwrap();
            if rebuilt {
                assert_eq!(epoch(&conn), 1);
                assert!(matches!(
                    disclosures::check_listing_members(&conn, deadline),
                    Err(StorageError::Corrupt)
                ));
            } else {
                // 空集合は同じでもDDL差分を拒否する。
                disclosures::check_listing_members(&conn, deadline).unwrap();
            }
            assert!(matches!(
                check_ordinary_source_layout(&conn, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp.root.join(format!("listing-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute_batch(
                    "CREATE VIEW extra_listing_view AS SELECT * FROM record_listing_members",
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_layout(tx, &original, false, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_layout(tx, &original, false, deadline)
                    }
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_disclosure_series_and_history_without_repair() {
        use crate::storage::evaluation::tests::rev;

        for new_scope in [false, true] {
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            let root = crate::storage::tests::fixture();
            let genesis = root.id();
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: root.identity().knowledge,
            };
            writer.insert(&root).unwrap();
            writer.revalidate(EvaluationLimits::default()).unwrap();
            writer
                .save_manual_publication_change(
                    genesis,
                    ManualPublicationChange::ApproveUntrusted,
                    "old scope",
                )
                .unwrap();
            writer
                .save_manual_publication_change(genesis, ManualPublicationChange::Revoke, "stop")
                .unwrap();
            writer
                .save_pin(knowledge, Some(genesis), "fixture pin")
                .unwrap();
            if !new_scope {
                writer
                    .save_manual_publication_change(
                        genesis,
                        ManualPublicationChange::ApprovePublic,
                        "old public scope",
                    )
                    .unwrap();
            }
            let revision = rev(&[], 14, "newly evaluated");
            writer.insert(&revision).unwrap();
            writer
                .save_manual_publication_change(
                    revision.id(),
                    ManualPublicationChange::ApprovePublic,
                    "approval before evaluation",
                )
                .unwrap();
            writer.finish().unwrap();
            let source = temp.root.join("backup");
            RecordStore::begin_stopped_backup(
                &temp.data(),
                Limits::default(),
                &source,
                BackupBudget {
                    blobs: 0,
                    bytes: MAX_BYTES,
                    snapshot_time: TIMEOUT,
                },
            )
            .unwrap()
            .copy_all_and_complete(TIMEOUT)
            .unwrap();
            let source_bytes = stdfs::read(source.join(DB)).unwrap();

            for (name, rebuilt, trigger, damage) in [
                (
                    "old-generation",
                    false,
                    Some("retired_disclosure_generations_no_update"),
                    "UPDATE retired_disclosure_generations SET generation=generation+1",
                ),
                (
                    "old-history",
                    true,
                    Some("retired_disclosure_history_no_update"),
                    "UPDATE retired_disclosure_history SET rules='changed'",
                ),
                (
                    "current-generation",
                    true,
                    None,
                    "UPDATE disclosure_generations SET generation=generation+1",
                ),
                (
                    "missing-scope",
                    true,
                    None,
                    "DELETE FROM disclosure_generations WHERE length(scope_genesis)=32",
                ),
                (
                    "extra-scope",
                    true,
                    None,
                    "INSERT INTO disclosure_generations VALUES(zeroblob(32),X'',zeroblob(32),1)",
                ),
                (
                    "old-namespace",
                    true,
                    None,
                    "UPDATE disclosure_generations SET namespace=(
                         SELECT namespace FROM retired_disclosure_generations
                         WHERE length(scope_genesis)=32)
                     WHERE length(scope_genesis)=32",
                ),
                (
                    "missing-history",
                    true,
                    Some("disclosure_history_no_delete"),
                    "DELETE FROM disclosure_history",
                ),
                (
                    "extra-history",
                    true,
                    None,
                    "INSERT INTO disclosure_history
                     SELECT namespace,generation+1,record_id,genesis,visible,payload,reason,rules
                     FROM disclosure_history LIMIT 1",
                ),
                (
                    "changed-history",
                    true,
                    Some("disclosure_history_no_update"),
                    "UPDATE disclosure_history SET rules='changed'",
                ),
            ] {
                if new_scope && !matches!(name, "current-generation" | "missing-history") {
                    continue;
                }
                let destination = temp.root.join(name);
                let report = if rebuilt {
                    rebuild_backup_restore_for_review(
                        &source,
                        &destination,
                        0,
                        MAX_BYTES,
                        TIMEOUT,
                        EvaluationLimits::default(),
                    )
                    .unwrap()
                } else {
                    prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                        .unwrap()
                };
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(
                    table_count(&conn, "retired_disclosure_generations"),
                    if new_scope { 1 } else { 2 }
                );
                if rebuilt {
                    let generation: i64 = conn
                        .query_row(
                            "SELECT generation FROM disclosure_generations WHERE scope_genesis=X''",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(generation, if new_scope { 1 } else { 2 });
                    assert_eq!(
                        table_count(&conn, "disclosure_history"),
                        if new_scope { 1 } else { 2 }
                    );
                } else {
                    assert_eq!(table_count(&conn, "disclosure_history"), 0);
                }
                let definition: Option<String> = trigger.map(|name| {
                    conn.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                        [name],
                        |r| r.get(0),
                    )
                    .unwrap()
                });
                if let Some(trigger) = trigger {
                    conn.execute_batch(&format!("DROP TRIGGER {trigger}"))
                        .unwrap();
                }
                conn.execute_batch(damage).unwrap();
                assert!(conn.changes() > 0, "{name}");
                if let Some(definition) = definition {
                    conn.execute_batch(&definition).unwrap();
                }
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(
                    matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            rebuilt,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "new_scope={new_scope}: {name}"
                );
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_disclosure_heads_without_repair() {
        use crate::storage::evaluation::tests::rev;

        for pinned in [false, true] {
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            let root = crate::storage::tests::fixture();
            let genesis = root.id();
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: root.identity().knowledge,
            };
            let ancestor = rev(&[], 14, "ancestor");
            let intermediate = rev(&[ancestor.id()], 14, "private intermediate");
            let head = rev(&[intermediate.id()], 14, "head");
            let branch = rev(&[ancestor.id()], 14, "branch");
            for record in [&root, &ancestor, &intermediate, &head, &branch] {
                writer.insert(record).unwrap();
            }
            writer.revalidate(EvaluationLimits::default()).unwrap();
            if pinned {
                writer
                    .save_pin(knowledge, Some(genesis), "fixture pin")
                    .unwrap();
            }
            let approved = if pinned {
                ManualPublicationChange::ApprovePublic
            } else {
                ManualPublicationChange::ApproveUntrusted
            };
            for id in [genesis, ancestor.id(), head.id(), branch.id()] {
                writer
                    .save_manual_publication_change(id, approved, "fixture")
                    .unwrap();
            }
            writer.finish().unwrap();
            let source = temp.root.join("backup");
            RecordStore::begin_stopped_backup(
                &temp.data(),
                Limits::default(),
                &source,
                BackupBudget {
                    blobs: 0,
                    bytes: MAX_BYTES,
                    snapshot_time: TIMEOUT,
                },
            )
            .unwrap()
            .copy_all_and_complete(TIMEOUT)
            .unwrap();
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            for (name, id, damage) in [
                (
                    "missing-head",
                    head.id(),
                    "DELETE FROM disclosure_heads WHERE record_id=?1",
                ),
                (
                    "ancestor-head",
                    ancestor.id(),
                    "INSERT INTO disclosure_heads
                     SELECT knowledge_id,scope_genesis,?1 FROM disclosure_heads LIMIT 1",
                ),
                (
                    "private-head",
                    intermediate.id(),
                    "INSERT INTO disclosure_heads
                     SELECT knowledge_id,scope_genesis,?1 FROM disclosure_heads LIMIT 1",
                ),
                (
                    "genesis-head",
                    genesis,
                    "INSERT INTO disclosure_heads
                     SELECT knowledge_id,scope_genesis,?1 FROM disclosure_heads LIMIT 1",
                ),
            ] {
                if !pinned && name != "ancestor-head" {
                    continue;
                }
                let destination = temp.root.join(name);
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(table_count(&conn, "disclosure_heads"), 2);
                let scope = if pinned {
                    vec![]
                } else {
                    genesis.bytes.to_vec()
                };
                for id in [head.id(), branch.id()] {
                    let present: bool = conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM disclosure_heads
                             WHERE knowledge_id=?1 AND scope_genesis=?2 AND record_id=?3)",
                            params![knowledge.bytes, scope, id.bytes],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert!(present);
                }
                assert_eq!(conn.execute(damage, [id.bytes]).unwrap(), 1);
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(
                    matches!(
                        check_reopened_ordinary_review(
                            &target,
                            &destination,
                            &verified,
                            true,
                            (report.namespace, report.generation),
                            report.progress_checked_at.as_deref(),
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "pinned={pinned}: {name}"
                );
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_metadata_search_index_without_repair() {
        use crate::storage::{evaluation::tests::rev, search_index::digest};

        for pinned in [false, true] {
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            let root = crate::storage::tests::fixture();
            let genesis = root.id();
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: root.identity().knowledge,
            };
            let visible = rev(&[], 14, "Ｓtraße 資料");
            let private = rev(&[], 14, "private");
            for record in [&root, &visible, &private] {
                writer.insert(record).unwrap();
            }
            writer.revalidate(EvaluationLimits::default()).unwrap();
            if pinned {
                writer
                    .save_pin(knowledge, Some(genesis), "fixture pin")
                    .unwrap();
            }
            let (approved, other) = if pinned {
                (
                    ManualPublicationChange::ApprovePublic,
                    ManualPublicationChange::ApproveUntrusted,
                )
            } else {
                (
                    ManualPublicationChange::ApproveUntrusted,
                    ManualPublicationChange::ApprovePublic,
                )
            };
            for id in [genesis, visible.id()] {
                writer
                    .save_manual_publication_change(id, approved, "fixture")
                    .unwrap();
            }
            writer
                .save_manual_publication_change(private.id(), other, "private candidate")
                .unwrap();
            writer.finish().unwrap();
            let source = temp.root.join("backup");
            RecordStore::begin_stopped_backup(
                &temp.data(),
                Limits::default(),
                &source,
                BackupBudget {
                    blobs: 0,
                    bytes: MAX_BYTES,
                    snapshot_time: TIMEOUT,
                },
            )
            .unwrap()
            .copy_all_and_complete(TIMEOUT)
            .unwrap();
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            for (name, damage) in [
                ("missing-cache", "DELETE FROM metadata_search_index"),
                (
                    "generation",
                    "UPDATE metadata_search_index SET generation=generation+1",
                ),
                (
                    "scope",
                    "UPDATE metadata_search_index SET visible_scope=zeroblob(32)",
                ),
                ("rules", "UPDATE metadata_search_index SET rules='old'"),
                (
                    "digest",
                    "UPDATE metadata_search_index SET digest=zeroblob(32)",
                ),
                (
                    "values",
                    "UPDATE metadata_search_index SET values_json='[]'",
                ),
                ("consistent-forgery", ""),
                ("genesis-cache", ""),
                ("private-cache", ""),
            ] {
                if !pinned && !matches!(name, "missing-cache" | "consistent-forgery") {
                    continue;
                }
                let destination = temp.root.join(name);
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                assert_eq!(table_count(&conn, "metadata_search_index"), 1);
                let values: String = conn
                    .query_row(
                        "SELECT values_json FROM metadata_search_index WHERE record_id=?1",
                        [visible.id().bytes],
                        |r| r.get(0),
                    )
                    .unwrap();
                let values: Vec<String> = serde_json::from_str(&values).unwrap();
                assert!(values.iter().any(|value| value == "strasse 資料"));
                let changed = match name {
                    "consistent-forgery" => conn
                        .execute(
                            "UPDATE metadata_search_index SET values_json='[]',digest=?1",
                            [digest(visible.id(), "[]")],
                        )
                        .unwrap(),
                    "genesis-cache" | "private-cache" => {
                        let id = if name == "genesis-cache" {
                            genesis
                        } else {
                            private.id()
                        };
                        conn.execute(
                            "INSERT INTO metadata_search_index
                             SELECT ?1,visible_scope,namespace,generation,rules,values_json,digest
                             FROM metadata_search_index LIMIT 1",
                            [id.bytes],
                        )
                        .unwrap()
                    }
                    _ => conn.execute(damage, []).unwrap(),
                };
                assert_eq!(changed, 1, "{name}");
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                let result = check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    true,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                );
                if name == "missing-cache" {
                    result.unwrap();
                } else {
                    assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
                }
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_relist_record_evidence_preserves_original_rows() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let bad = rev(&[], 15, "restore evidence");
        let admitted = rev(&[], 14, "admitted quarantine");
        let pending = rev(&[], 14, "pending quarantine");
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        writer.insert(&bad).unwrap();
        writer.receive_record(&admitted).unwrap();
        writer.receive_record(&pending).unwrap();
        let body = bytes();
        writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
            )
            .unwrap();
        assert_eq!(
            writer
                .admit_quarantined_revision(admitted.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();

        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();

        // 根拠の時刻だけを変更し、正しい不変triggerを再作成する。
        // 保存構造と参照が正しくても元DBとは一致しない。
        let change_evidence = |conn: &Connection| {
            let ddl: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE name='evidence_no_update'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute_batch("DROP TRIGGER evidence_no_update")
                .unwrap();
            assert_eq!(
                conn.execute("UPDATE known_invalid SET at='2000-01-01T00:00:00.000Z'", [])
                    .unwrap(),
                1
            );
            conn.execute_batch(&ddl).unwrap();
        };
        let conn = Connection::open(destination.join(DB)).unwrap();
        let old_at: String = conn
            .query_row("SELECT at FROM known_invalid", [], |row| row.get(0))
            .unwrap();
        change_evidence(&conn);
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);

        let conn = Connection::open(destination.join(DB)).unwrap();
        let ddl: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='evidence_no_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute_batch("DROP TRIGGER evidence_no_update")
            .unwrap();
        conn.execute("UPDATE known_invalid SET at=?1", [&old_at])
            .unwrap();
        conn.execute_batch(&ddl).unwrap();
        conn.close().unwrap();
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        let source_conn = open_readonly_database(&source);
        assert_eq!(table_count(&tx, "records"), 3);
        assert_eq!(table_count(&tx, "quarantine_records"), 2);
        assert_eq!(table_count(&tx, "quarantine_admissions"), 1);
        assert_eq!(table_count(&tx, "known_invalid"), 1);
        let local = || check_initial_known_invalid(&tx, Instant::now() + TIMEOUT);
        local().unwrap();
        for change in [
            "DROP TRIGGER evidence_no_update;
             UPDATE known_invalid SET actual_length=actual_length+1",
            "DROP TRIGGER evidence_no_update;
             UPDATE known_invalid SET record_id=(SELECT record_id FROM quarantine_admissions)",
            "DROP TRIGGER evidence_no_update;
             UPDATE known_invalid SET generation=(SELECT generation FROM storage_state)",
            "DROP TRIGGER evidence_no_update;
             UPDATE known_invalid SET generation=(SELECT min(generation) FROM history)",
            "DROP TRIGGER evidence_no_update; UPDATE known_invalid SET at='invalid'",
            "UPDATE history SET reason='changed'
             WHERE generation IN (SELECT generation FROM known_invalid)",
            "UPDATE history SET at='2000-02-30T00:00:00.000Z'
             WHERE generation IN (SELECT generation FROM known_invalid)",
            "UPDATE history SET target=zeroblob(32)
             WHERE generation IN (SELECT generation FROM known_invalid)",
        ] {
            tx.execute_batch("SAVEPOINT local_evidence").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO local_evidence; RELEASE local_evidence")
                .unwrap();
            local().unwrap();
        }
        let check =
            || check_reviewed_record_evidence_rows(&tx, &source_conn, Instant::now() + TIMEOUT);
        check().unwrap();
        for change in [
            "DROP TRIGGER records_no_update;
             UPDATE records SET bytes=zeroblob(length(bytes))",
            "UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
            "DROP TRIGGER quarantine_admissions_no_delete;
             DELETE FROM quarantine_admissions",
            "DROP TRIGGER evidence_no_delete; DELETE FROM known_invalid",
        ] {
            tx.execute_batch("SAVEPOINT changed_evidence").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_evidence; RELEASE changed_evidence")
                .unwrap();
            check().unwrap();
        }
        source_conn.close().unwrap();
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        let conn = Connection::open(destination.join(DB)).unwrap();
        change_evidence(&conn);
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_quarantine_admissions_validate_historical_pin_and_audit() {
        use crate::storage::evaluation::tests::rev;

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let new = rev(&[], 14, "new admission");
        let existing = rev(&[], 14, "already stored admission");
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        writer.insert(&existing).unwrap();
        for record in [&new, &existing] {
            writer.receive_record(record).unwrap();
        }
        assert_eq!(
            writer
                .admit_quarantined_revision(new.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            writer
                .admit_quarantined_revision(existing.id(), Some(14))
                .unwrap(),
            Some(false)
        );
        writer
            .save_pin(knowledge, None, "register_quarantine_admission")
            .unwrap();
        writer.finish().unwrap();

        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "quarantine_admissions"), 2);
        assert_eq!(table_count(&tx, "blobs"), 0);
        let local = || check_initial_quarantine_admissions(&tx, Instant::now() + TIMEOUT);
        local().unwrap();
        for change in [
            "DROP TRIGGER quarantine_admissions_no_update;
             UPDATE quarantine_admissions SET genesis_id=record_id",
            "DROP TRIGGER quarantine_admissions_no_delete; DELETE FROM quarantine_admissions",
            "UPDATE history SET reason='changed' WHERE old_state='admission_unrecorded'",
            "UPDATE history SET rules='unknown' WHERE old_state='admission_unrecorded'",
            "UPDATE history SET at='invalid' WHERE old_state='admission_unrecorded'",
            "UPDATE history SET old_state='absent' WHERE old_state='admission_unrecorded'",
            "UPDATE history SET reason='changed' WHERE reason='admit_quarantined_revision'",
            "DROP TRIGGER pin_changes_no_update;
             UPDATE pin_changes SET new_genesis=(SELECT record_id FROM quarantine_admissions LIMIT 1)
             WHERE new_genesis IS NOT NULL",
        ] {
            tx.execute_batch("SAVEPOINT changed_admission").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_admission; RELEASE changed_admission")
                .unwrap();
            local().unwrap();
        }
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        // 正しい構造を維持した監査異常を公開局所検査でも拒否する。
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE history SET reason='changed' WHERE old_state='admission_unrecorded'",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_quarantine_management_preserves_released_and_current_audits() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let current = rev(&[], 14, "managed again");
        let released = rev(&[], 14, "released management");
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        for record in [&current, &released] {
            writer.receive_record(record).unwrap();
            writer.adopt_quarantine_record(record.id(), 1024).unwrap();
        }
        let body = bytes();
        writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
            )
            .unwrap();
        for record in [&current, &released] {
            assert!(
                writer
                    .promote_quarantine_payload(record.id(), None)
                    .unwrap()
            );
        }
        writer
            .save_pin(knowledge, None, "quarantined_payload")
            .unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture repin")
            .unwrap();
        assert!(
            writer
                .promote_quarantine_payload(current.id(), None)
                .unwrap()
        );
        writer.finish().unwrap();

        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "quarantine_admissions"), 0);
        let local = || check_initial_quarantine_management(&tx, Instant::now() + TIMEOUT);
        local().unwrap();
        for change in [
            "UPDATE history SET reason='changed' WHERE new_state='payload_managed_local_only'",
            "UPDATE history SET at='invalid' WHERE new_state='payload_managed_local_only'",
            "UPDATE history SET rules='unknown' WHERE new_state='payload_managed_local_only'",
            "UPDATE quarantine_records SET managed_generation=NULL,managed_genesis=NULL",
            "UPDATE quarantine_records SET managed_generation=(SELECT min(h.generation)
             FROM history h WHERE h.target=quarantine_records.id
               AND h.new_state='payload_managed_local_only') WHERE managed_genesis IS NOT NULL",
            "UPDATE quarantine_records SET managed_generation=(SELECT max(h.generation)
             FROM history h WHERE h.target=quarantine_records.id
               AND h.new_state='payload_managed_local_only'),
             managed_genesis=(SELECT id FROM records LIMIT 1) WHERE managed_genesis IS NULL",
            "UPDATE quarantine_records SET adopted=0 WHERE managed_genesis IS NULL",
        ] {
            tx.execute_batch("SAVEPOINT changed_management").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO changed_management; RELEASE changed_management")
                .unwrap();
            local().unwrap();
        }
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE history SET reason='changed' WHERE new_state='payload_managed_local_only'
             AND target=?1",
            [released.id().bytes],
        )
        .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_known_invalid_accepts_checkpoint_evidence() {
        use crate::storage::evaluation::tests::{bytes, rev};

        for blob_checkpoint in [false, true] {
            let temp = Temp::new();
            let mut writer = temp.store().begin().unwrap();
            writer.insert(&crate::storage::tests::fixture()).unwrap();
            writer.insert(&rev(&[], 15, "checkpoint evidence")).unwrap();
            let body = bytes();
            writer
                .put_blob(crate::id::blob_id(&body), body.as_slice())
                .unwrap();
            writer.finish().unwrap();
            let mut job = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .evaluation_job()
                .unwrap();
            let limits = EvaluationLimits::default();
            let expected = if blob_checkpoint {
                assert!(
                    job.prepare(limits, EvaluationInputBudget::default())
                        .unwrap()
                        .complete
                );
                assert!(
                    job.prepare_blobs(limits, EvaluationBlobBudget::default())
                        .unwrap()
                        .checks_complete
                );
                "evaluation_blob_complete"
            } else {
                assert!(
                    !job.step(limits, EvaluationStepBudget { nodes: 1 })
                        .unwrap()
                        .processed_complete
                );
                "evaluation_job_pending"
            };
            job.pause().unwrap();
            let conn = Connection::open(temp.data().join(DB)).unwrap();
            assert_eq!(table_count(&conn, "known_invalid"), 1);
            let kind: String = conn
                .query_row(
                    "SELECT h.new_state FROM known_invalid k
                     JOIN history h ON h.generation=k.generation",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(kind, expected);
            check_initial_known_invalid(&conn, Instant::now() + TIMEOUT).unwrap();
            conn.close().unwrap();
        }
    }

    #[test]
    fn restore_relist_admin_config_preserves_saved_limits_and_audit() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let latest = AdminConfig {
            request_timeout_ms: 5000,
            max_new_records: 100,
            max_diagnostic_records: 500,
            startup_records_per_step: 1,
        };
        writer
            .save_admin_config(AdminConfig {
                max_new_records: 200,
                ..latest
            })
            .unwrap();
        writer.save_admin_config(latest).unwrap();
        // 同一設定の明示再保存も別の管理世代として保持する。
        writer.save_admin_config(latest).unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let update = |count: u64| {
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let tx = conn.transaction().unwrap();
            assert_eq!(
                tx.execute("UPDATE admin_config SET max_new_records=?1", [count])
                    .unwrap(),
                1
            );
            assert_eq!(
                tx.execute(
                    "UPDATE history SET reason=?1
                     WHERE generation=(SELECT generation FROM admin_config)",
                    [format!("admin_config_v1:5000,{count},500,1")],
                )
                .unwrap(),
                1
            );
            tx.commit().unwrap();
            conn.close().unwrap();
        };
        // 設定と最新監査の両方が変わっていても、元DBとの照合を要求する。
        update(101);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        update(100);
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(admin_config::load(&tx).unwrap(), Some(latest));
        let local = || check_initial_admin_config(&tx, Instant::now() + TIMEOUT);
        for change in [
            "DELETE FROM admin_config",
            "UPDATE admin_config SET max_new_records=1",
            "UPDATE history SET old_state='unknown'
             WHERE generation=(SELECT generation FROM admin_config)",
            "UPDATE history SET target=zeroblob(32)
             WHERE generation=(SELECT min(generation) FROM history
                 WHERE new_state='admin_config_saved_local_only')",
            "DELETE FROM history WHERE generation=(SELECT min(generation) FROM history
                 WHERE new_state='admin_config_saved_local_only')",
            "UPDATE history SET reason=printf('%070d',1)
             WHERE generation=(SELECT min(generation) FROM history
                 WHERE new_state='admin_config_saved_local_only')",
        ] {
            tx.execute_batch("SAVEPOINT bad_config").unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO bad_config; RELEASE bad_config")
                .unwrap();
            local().unwrap();
        }
        // 過去行と直後のold_stateを同時に変えても、保存形式・範囲を要求する。
        for bad in [
            "admin_config_v1:5000,0200,500,1",
            "admin_config_v1:5000,10001,500,1",
            "admin_config_v1:5000,200,500,1,1",
        ] {
            tx.execute_batch("SAVEPOINT bad_description").unwrap();
            assert_eq!(
                tx.execute(
                    "UPDATE history SET reason=?1
                     WHERE generation=(SELECT min(generation) FROM history
                         WHERE new_state='admin_config_saved_local_only')",
                    [bad],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                tx.execute(
                    "UPDATE history SET old_state=?1
                     WHERE generation=(SELECT generation FROM history
                         WHERE new_state='admin_config_saved_local_only'
                         ORDER BY generation LIMIT 1 OFFSET 1)",
                    [bad],
                )
                .unwrap(),
                1
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)));
            tx.execute_batch("ROLLBACK TO bad_description; RELEASE bad_description")
                .unwrap();
            local().unwrap();
        }
        assert!(matches!(
            check_initial_admin_config(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        update(101);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        let old = open_readonly_database(&source);
        assert!(matches!(
            check_reviewed_admin_config(&conn, &old, Instant::now() + TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        old.close().unwrap();
        conn.close().unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_pin_changes_preserve_history_and_reject_changes() {
        use crate::{cbor::Value, storage::tests::fixture};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let root = fixture();
        let first = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        // 公開試験鍵のみを使用し、同じKnowledgeの別Genesisを作る。
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let mut body = root.body().clone();
        let Value::Map(fields) = &mut body else {
            panic!("Genesis body");
        };
        for (name, value) in fields {
            if name == "publisher_public_key" {
                *value = Value::Bytes(key.verifying_key().to_bytes().to_vec());
            }
        }
        let replacement = LocalRecord::sign(body, &key).unwrap();
        let second = replacement.id();
        writer.insert(&root).unwrap();
        writer.insert(&replacement).unwrap();
        let revision = crate::storage::evaluation::tests::rev(&[], 14, "not a Genesis");
        writer.insert(&revision).unwrap();
        for (target, reason) in [
            (Some(first), "explicit_initialize"),
            (Some(second), "restore_pending_review"),
            (None, "pin change"),
            (Some(second), "pin change"),
        ] {
            assert!(writer.save_pin(knowledge, target, reason).unwrap());
        }
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let update = |target: Id| {
            let conn = Connection::open(destination.join(DB)).unwrap();
            let trigger: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name='pin_changes_no_update'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute_batch("DROP TRIGGER pin_changes_no_update")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE pin_changes SET new_genesis=?1
                     WHERE generation=(SELECT max(generation) FROM pin_changes)",
                    [target.bytes],
                )
                .unwrap(),
                1
            );
            conn.execute_batch(&trigger).unwrap();
            conn.close().unwrap();
        };
        // 別Genesisの採用自体は局所的には正当でも、元来歴とは異なる。
        update(first);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        update(second);
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "pin_changes"), 4);
        let local = || check_initial_pin_changes(&tx, Instant::now() + TIMEOUT);
        for change in [
            "UPDATE pin_changes SET old_genesis=NULL
             WHERE new_genesis IS NOT NULL AND old_genesis IS NOT NULL",
            "UPDATE history SET old_state='pinned'
             WHERE generation=(SELECT min(generation) FROM pin_changes)",
            "UPDATE history SET target=zeroblob(32)
             WHERE generation=(SELECT min(generation) FROM pin_changes)",
            "UPDATE history SET new_state='unknown'
             WHERE generation=(SELECT min(generation) FROM pin_changes)",
            "DELETE FROM pin_changes WHERE new_genesis IS NULL",
            "UPDATE pin_changes SET generation=(
                SELECT min(generation) FROM history WHERE new_state='stored_local_only')
             WHERE generation=(SELECT min(generation) FROM pin_changes)",
            "UPDATE history SET new_state='unknown' WHERE target=(
                SELECT new_genesis FROM pin_changes ORDER BY generation LIMIT 1)
             AND new_state='stored_local_only'",
        ] {
            tx.execute_batch(
                "SAVEPOINT bad_pin;
                 DROP TRIGGER pin_changes_no_update;
                 DROP TRIGGER pin_changes_no_delete",
            )
            .unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO bad_pin; RELEASE bad_pin")
                .unwrap();
            local().unwrap();
        }
        tx.execute_batch("SAVEPOINT bad_kind; DROP TRIGGER pin_changes_no_update")
            .unwrap();
        assert_eq!(
            tx.execute(
                "UPDATE pin_changes SET new_genesis=?1
                 WHERE generation=(SELECT max(generation) FROM pin_changes)",
                [revision.id().bytes],
            )
            .unwrap(),
            1
        );
        assert!(
            !tx.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(matches!(local(), Err(StorageError::Corrupt)));
        tx.execute_batch("ROLLBACK TO bad_kind; RELEASE bad_kind")
            .unwrap();
        local().unwrap();
        assert!(matches!(
            check_initial_pin_changes(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        update(first);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_auto_publication_rules_preserve_generations_and_reject_changes() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let record = crate::storage::tests::fixture();
        let genesis = record.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        writer.insert(&record).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        for (enabled, reason) in [
            (true, "explicit_initialize"),
            (false, "restore_pending_review"),
            (true, "rule change"),
        ] {
            assert!(
                writer
                    .save_auto_publication_rule(
                        crate::record::PROFILE,
                        knowledge,
                        genesis,
                        enabled,
                        reason,
                    )
                    .unwrap()
            );
        }
        writer.save_pin(knowledge, None, "release").unwrap();
        writer.save_pin(knowledge, Some(genesis), "repin").unwrap();
        assert!(
            writer
                .save_auto_publication_rule(
                    crate::record::PROFILE,
                    knowledge,
                    genesis,
                    true,
                    "enable again",
                )
                .unwrap()
        );
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        // 保存構造を元に戻してから、制約上正当な規則行の改変だけを検査する。
        let update_rule = |change: &str| {
            let conn = Connection::open(destination.join(DB)).unwrap();
            let trigger: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name='auto_publication_changes_no_update'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute_batch("DROP TRIGGER auto_publication_changes_no_update")
                .unwrap();
            assert_eq!(conn.execute(change, []).unwrap(), 1);
            conn.execute_batch(&trigger).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
        };
        update_rule(
            "UPDATE auto_publication_changes SET profile_id='unknown'
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
        );
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        update_rule(
            "UPDATE auto_publication_changes SET profile_id='lngnb-library-core-1'
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
        );
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        let saved = stdfs::read(destination.join(DB)).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "auto_publication_changes"), 5);
        let local = || check_initial_auto_publication_rules(&tx, Instant::now() + TIMEOUT);
        local().unwrap();
        for change in [
            "UPDATE auto_publication_changes SET enabled=0
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
            "UPDATE auto_publication_changes SET knowledge_id=zeroblob(32)
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
            "UPDATE history SET old_state='enabled'
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
            "DELETE FROM auto_publication_changes
             WHERE generation=(SELECT min(generation) FROM auto_publication_changes)",
            "DELETE FROM auto_publication_changes
             WHERE generation IN (SELECT generation FROM pin_changes WHERE old_genesis IS NOT NULL)",
        ] {
            tx.execute_batch(
                "SAVEPOINT bad_rule;
                 DROP TRIGGER auto_publication_changes_no_update;
                 DROP TRIGGER auto_publication_changes_no_delete",
            )
            .unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO bad_rule; RELEASE bad_rule")
                .unwrap();
            local().unwrap();
        }
        // 規則と対応する明示監査が全て失われれば局所の規則検査だけでは分からない。
        // 元DBの比較は履歴照合とは独立に規則行の欠落を拒否する。
        tx.execute_batch(
            "SAVEPOINT missing_rules;
             DROP TRIGGER auto_publication_changes_no_delete;
             DELETE FROM auto_publication_changes;
             DELETE FROM history WHERE new_state='auto_publication_rule_saved_local_only'",
        )
        .unwrap();
        local().unwrap();
        let original_conn = open_readonly_database(&source);
        assert!(matches!(
            check_reviewed_auto_publication_rules(&tx, &original_conn, Instant::now() + TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        original_conn.close().unwrap();
        tx.execute_batch("ROLLBACK TO missing_rules; RELEASE missing_rules")
            .unwrap();
        local().unwrap();
        assert!(matches!(
            check_initial_auto_publication_rules(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        update_rule(
            "UPDATE auto_publication_changes SET enabled=0
             WHERE generation=(SELECT max(generation) FROM auto_publication_changes)",
        );
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_revision_receipts_preserve_first_scope_and_order() {
        use crate::storage::evaluation::tests::rev;

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let record = crate::storage::tests::fixture();
        let genesis = record.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        writer.insert(&record).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        let before = rev(&[], 14, "before");
        let first = rev(&[], 14, "first");
        let isolated = rev(&[], 14, "isolated");
        let dual = rev(&[], 14, "dual");
        let late = rev(&[], 14, "late");
        writer.insert(&before).unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, true, "on")
            .unwrap();
        writer.insert(&first).unwrap();
        writer.receive_record(&isolated).unwrap();
        writer.receive_record(&dual).unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, false, "off")
            .unwrap();
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis,
                true,
                "on again",
            )
            .unwrap();
        writer.insert(&dual).unwrap();
        writer.receive_record(&dual).unwrap();
        writer.insert(&late).unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        let first_generation: i64 = conn
            .query_row(
                "SELECT min(generation) FROM auto_publication_changes",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let last_generation: i64 = conn
            .query_row(
                "SELECT max(generation) FROM auto_publication_changes",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let disabled: i64 = conn
            .query_row(
                "SELECT generation FROM auto_publication_changes WHERE enabled=0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for (record, expected) in [
            (&before, None),
            (&first, Some(first_generation)),
            (&isolated, Some(first_generation)),
            (&dual, Some(first_generation)),
            (&late, Some(last_generation)),
        ] {
            let actual: Option<i64> = conn
                .query_row(
                    "SELECT rule_generation FROM revision_first_receipts WHERE record_id=?1",
                    [record.id().bytes],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(actual, expected);
        }
        conn.close().unwrap();

        // 隔離受信の確定世代は保存されない。一見正当な世代への変更も元DBで拒否する。
        let update = |id: Id, generation: i64| {
            let conn = Connection::open(destination.join(DB)).unwrap();
            let trigger: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name='revision_first_receipts_no_update'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute_batch("DROP TRIGGER revision_first_receipts_no_update")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE revision_first_receipts SET rule_generation=?1 WHERE record_id=?2",
                    params![generation, id.bytes],
                )
                .unwrap(),
                1
            );
            conn.execute_batch(&trigger).unwrap();
            conn.close().unwrap();
        };
        update(isolated.id(), last_generation);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        update(isolated.id(), first_generation);
        let saved = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || check_initial_revision_receipts(&tx, Instant::now() + TIMEOUT);
        for (id, generation) in [
            (before.id(), Some(first_generation)),
            (first.id(), Some(last_generation)),
            (late.id(), Some(first_generation)),
            (late.id(), None),
            (isolated.id(), Some(disabled)),
        ] {
            tx.execute_batch(
                "SAVEPOINT bad_receipt; DROP TRIGGER revision_first_receipts_no_update",
            )
            .unwrap();
            assert_eq!(
                tx.execute(
                    "UPDATE revision_first_receipts SET rule_generation=?1 WHERE record_id=?2",
                    params![generation, id.bytes],
                )
                .unwrap(),
                1
            );
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)));
            tx.execute_batch("ROLLBACK TO bad_receipt; RELEASE bad_receipt")
                .unwrap();
            local().unwrap();
        }
        for id in [genesis.bytes, [0; 32]] {
            tx.execute_batch("SAVEPOINT bad_target").unwrap();
            tx.execute("INSERT INTO revision_first_receipts VALUES(?1,NULL)", [id])
                .unwrap();
            assert!(matches!(local(), Err(StorageError::Corrupt)));
            tx.execute_batch("ROLLBACK TO bad_target; RELEASE bad_target")
                .unwrap();
            local().unwrap();
        }
        // 来歴なしを捏造しない。元DBなしでは欠落と旧来歴なしを区別できない。
        tx.execute_batch(
            "SAVEPOINT missing_receipt; DROP TRIGGER revision_first_receipts_no_delete",
        )
        .unwrap();
        tx.execute(
            "DELETE FROM revision_first_receipts WHERE record_id=?1",
            [late.id().bytes],
        )
        .unwrap();
        local().unwrap();
        let original_conn = open_readonly_database(&source);
        assert!(matches!(
            check_reviewed_revision_receipts(&tx, &original_conn, Instant::now() + TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        original_conn.close().unwrap();
        tx.execute_batch("ROLLBACK TO missing_receipt; RELEASE missing_receipt")
            .unwrap();
        assert!(matches!(
            check_initial_revision_receipts(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        update(dual.id(), last_generation);
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_publication_decisions_preserve_historical_authority() {
        use crate::storage::{evaluation::tests::rev, tests::fixture};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let root = fixture();
        let genesis = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        let revision = rev(&[], 14, "restore decision");
        writer.insert(&root).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, true, "enable")
            .unwrap();
        writer.insert(&revision).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        assert_eq!(
            writer
                .store
                .saved_publication_permission(revision.id())
                .unwrap()
                .unwrap()
                .permission,
            PublicationPermission::Public
        );
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis,
                false,
                "disable",
            )
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::Revoke,
                "explicit_initialize",
            )
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApproveUntrusted,
                "restore_pending_review",
            )
            .unwrap();
        writer.save_pin(knowledge, None, "release").unwrap();
        writer.finish().unwrap();

        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let update = |decision: &str| {
            let conn = Connection::open(destination.join(DB)).unwrap();
            let trigger: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name='publication_changes_no_update'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute_batch("DROP TRIGGER publication_changes_no_update")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE publication_changes SET decision=?1
                     WHERE generation=(SELECT max(generation) FROM publication_changes)",
                    [decision],
                )
                .unwrap(),
                1
            );
            conn.execute_batch(&trigger).unwrap();
            conn.close().unwrap();
        };
        // 最新の手動決定の種別は監査のnew_stateだけでは束縛されない。
        update("approve_public");
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        update("approve_untrusted");
        let saved = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "publication_changes"), 3);
        let local = || check_initial_publication_decisions(&tx, Instant::now() + TIMEOUT);
        for change in [
            "UPDATE history SET old_state='unset'
             WHERE generation=(SELECT max(generation) FROM publication_changes)",
            "UPDATE history SET reason='manual'
             WHERE generation=(SELECT min(generation) FROM publication_changes)",
            "UPDATE history SET target=zeroblob(32)
             WHERE generation=(SELECT min(generation) FROM publication_changes)",
            "DELETE FROM publication_changes WHERE decision='revoke'",
            "UPDATE publication_changes SET decision='approve_untrusted',rule_generation=NULL
             WHERE decision='auto_public'",
            "UPDATE revision_first_receipts SET rule_generation=NULL
             WHERE rule_generation IS NOT NULL",
            "UPDATE auto_publication_changes SET enabled=0 WHERE enabled=1",
            "UPDATE history SET new_state='unknown'
             WHERE generation=(SELECT min(generation) FROM pin_changes)",
            "UPDATE history SET new_state='unknown'
             WHERE target IN (SELECT record_id FROM publication_changes)
               AND new_state='stored_local_only'",
        ] {
            tx.execute_batch(
                "SAVEPOINT bad_decision;
                 DROP TRIGGER publication_changes_no_update;
                 DROP TRIGGER publication_changes_no_delete;
                 DROP TRIGGER revision_first_receipts_no_update;
                 DROP TRIGGER auto_publication_changes_no_update",
            )
            .unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO bad_decision; RELEASE bad_decision")
                .unwrap();
            local().unwrap();
        }
        assert!(matches!(
            check_initial_publication_decisions(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);

        update("approve_public");
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_submission_receipt_layout_without_repair() {
        use crate::storage::evaluation::tests::{bytes, rev};

        for candidate in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let mut writer = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            let (_, verifier) = writer.issue_submission_token(None, None).unwrap();
            for source in [
                SubmissionSource::Open("127.0.0.1".parse().unwrap()),
                SubmissionSource::Restricted(verifier),
            ] {
                assert!(
                    writer
                        .reserve_submission_attempt(source, &SubmissionRateLimits::default())
                        .unwrap()
                );
            }
            let body = bytes();
            let (_, receipt) = writer
                .receive_blob_submission(
                    crate::id::blob_id(&body),
                    body.as_slice(),
                    60,
                    TemporaryLimits::default(),
                    None,
                    100,
                )
                .unwrap();
            writer
                .receive_record_submission(
                    &rev(&[], 14, "restore receipt layout"),
                    Some((&receipt.id, &receipt.secret)),
                )
                .unwrap();
            writer.finish().unwrap();
            let source = backup_registered_sources_with_blob_budget(
                &temp,
                if candidate {
                    "UPDATE replication_listings SET record_ids=zeroblob(64)"
                } else {
                    ""
                },
                1,
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&verified.database).unwrap();
            assert_eq!(table_count(&original, "submission_receipts"), 2);
            assert_eq!(table_count(&original, "submission_rate_events"), 2);
            for before_review in [true, false] {
                let destination = temp.root.join(format!("receipt-rollback-{before_review}"));
                prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                let identity = stored_identity(&conn);
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    tx.execute_batch(
                        "CREATE TRIGGER extra_rate_trigger AFTER INSERT ON history
                         BEGIN DELETE FROM submission_rate_events; END",
                    )?;
                    Ok(())
                };
                assert!(matches!(
                    mark_restore_for_review_with_checks(
                        &mut conn,
                        deadline,
                        TEST_BACKUP_TIME,
                        |_| Ok(()),
                        |tx| {
                            if before_review {
                                damage(tx)?;
                            }
                            check_ordinary_storage_layout(tx, &original, false, false, deadline)
                        },
                        |tx, prepared| {
                            assert_eq!(prepared, !candidate);
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )?;
                            damage(tx)?;
                            check_ordinary_storage_layout(
                                tx, &original, candidate, prepared, deadline,
                            )
                        }
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stored_identity(&conn), identity);
                check_ordinary_storage_layout(&conn, &original, false, false, deadline).unwrap();
                check_submission_token_copy(&conn, &original, deadline, false).unwrap();
                assert_eq!(table_count(&conn, "submission_receipts"), 2);
                assert_eq!(table_count(&conn, "submission_rate_events"), 2);
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("review");
            if candidate {
                assert!(matches!(
                    prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
                    Err(StorageError::RestoreRelistPending)
                ));
                let conn = open_staging_database_for_check(&destination);
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
                check_submission_token_copy(&conn, &original, deadline, false).unwrap();
                assert_eq!(table_count(&conn, "submission_receipts"), 2);
                assert_eq!(table_count(&conn, "submission_rate_events"), 2);
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            } else {
                let report = rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    1,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap();
                let conn = Connection::open(destination.join(DB)).unwrap();
                let deadline = Instant::now() + TIMEOUT;
                check_ordinary_storage_layout(&conn, &original, false, true, deadline).unwrap();
                check_reviewed_submission_rows(&conn, &original, deadline).unwrap();
                conn.execute_batch("DROP INDEX submission_receipt_link_ref")
                    .unwrap();
                // 保存行と参照先が一致していても索引欠損を検出する。
                check_reviewed_submission_rows(&conn, &original, deadline).unwrap();
                assert!(matches!(
                    check_ordinary_storage_layout(&conn, &original, false, true, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert!(
                    !conn
                        .prepare("PRAGMA foreign_key_check")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                conn.close().unwrap();
                let damaged = stdfs::read(destination.join(DB)).unwrap();
                let verified = verify::check_backup(&source, 1, MAX_BYTES, TIMEOUT).unwrap();
                let target = directory(&destination).unwrap();
                fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
                assert!(matches!(
                    check_reopened_ordinary_review(
                        &target,
                        &destination,
                        &verified,
                        true,
                        (report.namespace, report.generation),
                        report.progress_checked_at.as_deref(),
                    ),
                    Err(StorageError::UnsupportedFormat)
                ));
                assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
                assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
                assert!(!destination.join("lock").exists());
            }
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn ordinary_restore_rechecks_submission_rows_before_candidate_commit() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let (_, verifier) = writer.issue_submission_token(None, None).unwrap();
        let (_, revoked) = writer.issue_submission_token(None, None).unwrap();
        assert!(writer.revoke_submission_token(revoked).unwrap());
        for source in [
            SubmissionSource::Open("127.0.0.1".parse().unwrap()),
            SubmissionSource::Restricted(verifier),
        ] {
            assert!(
                writer
                    .reserve_submission_attempt(source, &SubmissionRateLimits::default())
                    .unwrap()
            );
        }
        let body = bytes();
        let (_, receipt) = writer
            .receive_open_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
                OpenBlobBudget::new("127.0.0.1".parse().unwrap()),
                100,
            )
            .unwrap();
        writer
            .receive_record_submission(
                &rev(&[], 14, "restore candidate receipt"),
                Some((&receipt.id, &receipt.secret)),
            )
            .unwrap();
        // 同じ本文への別の約束。受付票・課金から参照されない行の欠損も調べる。
        writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                120,
                TemporaryLimits::default(),
            )
            .unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64);
             INSERT INTO submission_rate_events
             SELECT mode,source,tick FROM submission_rate_events WHERE mode=0",
            1,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "temporary_blob_holds"), 2);
        assert_eq!(table_count(&original, "submission_receipts"), 2);
        assert_eq!(table_count(&original, "submission_rate_events"), 3);
        assert_eq!(table_count(&original, "open_blob_charges"), 1);
        let version = source_registry::schema_version(&original).unwrap();
        for before_review in [true, false] {
            let destination = temp.root.join(format!("submission-copy-{before_review}"));
            prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            for (trigger, change, locally_valid) in [
                (
                    Some("temporary_no_update"),
                    "UPDATE temporary_blob_holds SET expires_at=expires_at+1",
                    true,
                ),
                (
                    Some("temporary_no_delete"),
                    "DELETE FROM temporary_blob_holds WHERE hold_id NOT IN (
                         SELECT hold_id FROM submission_receipts WHERE hold_id IS NOT NULL)",
                    true,
                ),
                (
                    None,
                    "UPDATE submission_receipts SET received_at=received_at+1
                     WHERE record_id IS NOT NULL",
                    true,
                ),
                (
                    None,
                    "UPDATE submission_receipts SET verifier=zeroblob(32)",
                    true,
                ),
                (
                    None,
                    "DELETE FROM submission_receipts WHERE record_id IS NOT NULL",
                    true,
                ),
                (None, "UPDATE submission_rate_events SET tick=tick+1", true),
                (
                    None,
                    "DELETE FROM submission_rate_events WHERE rowid=(
                         SELECT max(rowid) FROM submission_rate_events WHERE mode=0)",
                    true,
                ),
                (None, "UPDATE open_blob_charges SET tick=tick+1", true),
                (None, "UPDATE open_blob_charges SET bytes=bytes+1", false),
                (None, "DELETE FROM open_blob_charges", true),
            ] {
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    let ddl: Option<String> = trigger
                        .map(|name| {
                            tx.query_row(
                                "SELECT sql FROM sqlite_schema WHERE name=?1",
                                [name],
                                |row| row.get(0),
                            )
                        })
                        .transpose()?;
                    if let Some(name) = trigger {
                        tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                    }
                    assert!(tx.execute(change, [])? > 0);
                    if let Some(ddl) = ddl {
                        tx.execute_batch(&ddl)?;
                    }
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    check_submission_token_copy(tx, &original, deadline, false).unwrap();
                    if locally_valid {
                        check_initial_submission_receipts(tx).unwrap();
                        check_initial_submission_budgets(tx, deadline).unwrap();
                    } else {
                        assert!(matches!(
                            check_initial_submission_budgets(tx, deadline),
                            Err(StorageError::Corrupt)
                        ));
                    }
                    Ok(())
                };
                assert!(
                    matches!(
                        mark_restore_for_review_with_clock(
                            &mut conn,
                            deadline,
                            TEST_BACKUP_TIME,
                            |_| Ok(()),
                            |tx| {
                                if before_review {
                                    damage(tx)?;
                                }
                                check_submission_rows(tx, &original, deadline)
                            },
                            |tx, review, _| {
                                assert!(review.is_none());
                                damage(tx)?;
                                check_submission_rows(tx, &original, deadline)
                            },
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "{change}"
                );
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                check_submission_token_copy(&conn, &original, deadline, false).unwrap();
                check_submission_rows(&conn, &original, deadline).unwrap();
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("submission-copy-candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_readonly_database(&destination);
        let deadline = Instant::now() + TIMEOUT;
        check_submission_token_copy(&conn, &original, deadline, false).unwrap();
        check_submission_rows(&conn, &original, deadline).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restored_submission_tokens_revoke_without_changing_receipts_or_budgets() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let (_, verifier) = writer.issue_submission_token(None, None).unwrap();
        assert!(
            writer
                .reserve_submission_attempt(
                    SubmissionSource::Restricted(verifier),
                    &SubmissionRateLimits::default(),
                )
                .unwrap()
        );
        let body = b"restored submission receipt";
        writer
            .receive_blob_submission(
                crate::id::blob_id(body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        let charged = b"restored submission charge";
        writer
            .stage_open_blob(
                crate::id::blob_id(charged),
                charged.as_slice(),
                60,
                TemporaryLimits::default(),
                OpenBlobBudget::new("127.0.0.1".parse().unwrap()),
            )
            .unwrap();
        writer.finish().unwrap();
        // 試験用固定照合値のみ。過去期限、将来期限、失効済み、空範囲を含む。
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "INSERT INTO submission_tokens VALUES
                 (zeroblob(32),x'0000000000000000',1,0),
                 (CAST(x'01'||zeroblob(31) AS BLOB),x'ffffffffffffffff',1,0),
                 (CAST(x'02'||zeroblob(31) AS BLOB),NULL,0,1);
             INSERT INTO submission_token_scope VALUES
                 (CAST(x'01'||zeroblob(31) AS BLOB),zeroblob(32))",
            2,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for rebuild in [false, true] {
            let destination = temp.root.join(if rebuild { "rebuild" } else { "review" });
            let report = if rebuild {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    2,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 2, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = open_readonly_database(&destination);
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert_eq!(table_count(&conn, "submission_tokens"), 4);
            check_revoked_submission_tokens(&conn).unwrap();
            check_reviewed_submission_rows(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            assert!(!destination.join("lock").exists());
            assert!(RecordStore::open(&destination, Limits::default()).is_err());
            conn.close().unwrap();
            // 読取り専用の再open検査に先立ち、WAL補助ファイルを残さない。
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute("UPDATE submission_tokens SET revoked=0", [])
                .unwrap();
            conn.close().unwrap();
            let verified = verify::check_backup(&source, 2, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuild,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert!(!destination.join("lock").exists());
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
        }

        // 元DBの資格と範囲は変更せず、転送だけの経路も失効させない。
        let destination = temp.root.join("transfer");
        prepare_backup_restore(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        check_submission_token_copy(&conn, &original, Instant::now() + TIMEOUT, false).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
        conn.close().unwrap();

        // 未知triggerは失効前に拒否する。異常な書込みは実行しない。
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let before = stored_identity(&conn);
        conn.execute_batch(
            "CREATE TRIGGER unexpected_token_update AFTER UPDATE ON submission_tokens
             BEGIN DELETE FROM submission_receipts; END",
        )
        .unwrap();
        assert!(matches!(
            check_restore_submission_token_layout(&conn, Instant::now() + TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        conn.execute_batch("DROP TRIGGER unexpected_token_update")
            .unwrap();
        // 最終照合の失敗を注入し、namespace更新と失効が同時に巻き戻ることを確認。
        let verified = verify::check_backup(&source, 2, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            mark_restore_for_review_with_checks(
                &mut conn,
                Instant::now() + TIMEOUT,
                &verified.verification.created_at,
                |_| Ok(()),
                |_| Ok(()),
                |tx, prepared| {
                    assert!(prepared);
                    revoke_restored_submission_tokens(tx, Instant::now() + TIMEOUT)?;
                    check_revoked_submission_tokens(tx)?;
                    Err(StorageError::Capacity)
                },
            ),
            Err(StorageError::Capacity)
        ));
        assert_eq!(stored_identity(&conn), before);
        check_submission_token_copy(&conn, &original, Instant::now() + TIMEOUT, false).unwrap();
    }

    #[test]
    fn restore_relist_submission_tokens_preserve_policy_and_reject_changes() {
        let temp = Temp::new();
        // 試験専用の照合値。期限なし、過去期限、u64最大、空範囲、失効済みを含む。
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64);
             INSERT INTO submission_tokens VALUES
                 (zeroblob(32),NULL,0,0),
                 (CAST(x'01'||zeroblob(31) AS BLOB),x'0000000000000000',1,0),
                 (CAST(x'02'||zeroblob(31) AS BLOB),x'ffffffffffffffff',1,1),
                 (CAST(x'03'||zeroblob(31) AS BLOB),x'ffffffffffffffff',1,0);
             INSERT INTO submission_token_scope VALUES
                 (CAST(x'02'||zeroblob(31) AS BLOB),zeroblob(32)),
                 (CAST(x'03'||zeroblob(31) AS BLOB),zeroblob(32))",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let staged = open_staging_database_for_check(&destination);
        let source_conn = open_readonly_database(&source);
        check_submission_token_copy(&staged, &source_conn, Instant::now() + TIMEOUT, false)
            .unwrap();
        staged.close().unwrap();
        source_conn.close().unwrap();
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();

        // 制約・外部キーに違反しない期限改変でも元DBとの照合は拒否する。
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE submission_tokens SET expires_at=x'0000000000000001' WHERE verifier=CAST(x'01'||zeroblob(31) AS BLOB)",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        assert_eq!(
            conn.query_row(
                "SELECT expires_at FROM submission_tokens WHERE verifier=CAST(x'01'||zeroblob(31) AS BLOB)",
                [],
                |row| row.get::<_, [u8; 8]>(0),
            )
            .unwrap(),
            1u64.to_be_bytes()
        );
        conn.execute(
            "UPDATE submission_tokens SET expires_at=x'0000000000000000' WHERE verifier=CAST(x'01'||zeroblob(31) AS BLOB)",
            [],
        )
        .unwrap();
        // 失効処理に先立ち、期限以外の整合する改変も拒否する。
        conn.execute("UPDATE submission_tokens SET revoked=1 WHERE revoked=0", [])
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        conn.execute(
            "UPDATE submission_tokens SET revoked=0
             WHERE verifier!=CAST(x'02'||zeroblob(31) AS BLOB)",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        // 正常な巻戻し試行と確定直前の失敗では、元の資格状態を維持する。
        let before = stdfs::read(destination.join(DB)).unwrap();
        verify_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        assert!(matches!(
            persist_relist_layout(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                |tx| {
                    check_revoked_submission_tokens(tx)?;
                    Err(StorageError::Capacity)
                },
                || panic!("commit前の失敗後に進んだ"),
            ),
            Err(StorageError::Capacity)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), before);
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(table_count(&conn, "submission_tokens"), 4);
        check_revoked_submission_tokens(&conn).unwrap();
        conn.close().unwrap();
        let local = || verify_initial_relist_local_layout(&destination, TIMEOUT);
        let independent =
            || verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT);
        local().unwrap();
        independent().unwrap();

        // 局所的には正当な状態への改変も、独立検査では拒否する。
        for (change, undo, locally_valid) in [
            (
                "INSERT INTO submission_token_scope VALUES(zeroblob(32),zeroblob(32))",
                "DELETE FROM submission_token_scope WHERE verifier=zeroblob(32)",
                false,
            ),
            (
                "UPDATE submission_tokens SET revoked=0 WHERE verifier=zeroblob(32)",
                "UPDATE submission_tokens SET revoked=1 WHERE verifier=zeroblob(32)",
                false,
            ),
            (
                "UPDATE submission_tokens SET expires_at=x'0000000000000001' WHERE verifier=zeroblob(32)",
                "UPDATE submission_tokens SET expires_at=NULL WHERE verifier=zeroblob(32)",
                true,
            ),
            (
                "DELETE FROM submission_token_scope",
                "INSERT INTO submission_token_scope VALUES
                    (CAST(x'02'||zeroblob(31) AS BLOB),zeroblob(32)),
                    (CAST(x'03'||zeroblob(31) AS BLOB),zeroblob(32))",
                true,
            ),
            (
                "DELETE FROM submission_tokens WHERE scoped=0",
                "INSERT INTO submission_tokens VALUES(zeroblob(32),NULL,0,1)",
                true,
            ),
        ] {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            if locally_valid {
                local().unwrap();
            } else {
                assert!(matches!(local(), Err(StorageError::Corrupt)));
            }
            assert!(matches!(independent(), Err(StorageError::Corrupt)));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(undo).unwrap();
            conn.close().unwrap();
            independent().unwrap();
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_submission_receipts_reject_changed_times_and_links() {
        use crate::storage::evaluation::tests::{bytes, rev};

        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let body = bytes();
        let (hold, receipt) = writer
            .receive_blob_submission(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        let other = b"other receipt body";
        writer
            .receive_blob_submission(
                crate::id::blob_id(other),
                other.as_slice(),
                120,
                TemporaryLimits::default(),
                None,
                100,
            )
            .unwrap();
        writer
            .receive_record_submission(
                &rev(&[], 14, "restore receipt link"),
                Some((&receipt.id, &receipt.secret)),
            )
            .unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            2,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 2, MAX_BYTES, TIMEOUT).unwrap();

        // 正当な型・値でも元の受付時刻を変更して確定してはならない。
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE submission_receipts SET received_at=received_at+1 WHERE record_id IS NOT NULL",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        conn.execute(
            "UPDATE submission_receipts SET received_at=received_at-1 WHERE record_id IS NOT NULL",
            [],
        )
        .unwrap();
        conn.close().unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT)
            .unwrap();
        let local = || verify_initial_relist_local_layout(&destination, TIMEOUT);
        let independent =
            || verify_reviewed_relist_normal_layout(&source, &destination, 2, MAX_BYTES, TIMEOUT);
        local().unwrap();
        independent().unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        for change in [
            "UPDATE submission_receipts SET received_at=-1 WHERE record_id IS NOT NULL",
            "UPDATE submission_receipts SET received_at=received_at+1 WHERE hold_id IS NOT NULL",
            "UPDATE submission_receipts SET linked_blob_hold_id=(
                 SELECT hold_id FROM submission_receipts
                 WHERE hold_id IS NOT NULL AND hold_id NOT IN (
                     SELECT linked_blob_hold_id FROM submission_receipts WHERE linked_blob_hold_id IS NOT NULL))
             WHERE record_id IS NOT NULL",
            "UPDATE submission_receipts SET linked_blob_retention=NULL WHERE record_id IS NOT NULL",
        ] {
            tx.execute_batch("SAVEPOINT receipt_damage").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                check_initial_submission_receipts(&tx),
                Err(StorageError::Corrupt)
            ));
            tx.execute_batch("ROLLBACK TO receipt_damage; RELEASE receipt_damage")
                .unwrap();
            check_initial_submission_receipts(&tx).unwrap();
        }
        tx.rollback().unwrap();
        conn.close().unwrap();

        for (change, undo, locally_valid) in [
            (
                "UPDATE submission_receipts SET received_at=received_at+1 WHERE hold_id IS NOT NULL",
                "UPDATE submission_receipts SET received_at=received_at-1 WHERE hold_id IS NOT NULL",
                false,
            ),
            (
                "UPDATE submission_receipts SET received_at=received_at+1 WHERE record_id IS NOT NULL",
                "UPDATE submission_receipts SET received_at=received_at-1 WHERE record_id IS NOT NULL",
                true,
            ),
            (
                "UPDATE submission_receipts SET retired_link_retention=1,retired_link_at=0 WHERE hold_id IS NOT NULL",
                "UPDATE submission_receipts SET retired_link_retention=NULL,retired_link_at=NULL WHERE hold_id IS NOT NULL",
                true,
            ),
        ] {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            if locally_valid {
                local().unwrap();
            } else {
                assert!(matches!(local(), Err(StorageError::Corrupt)));
            }
            assert!(matches!(independent(), Err(StorageError::Corrupt)));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(undo).unwrap();
            conn.close().unwrap();
            independent().unwrap();
        }
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT expires_at FROM temporary_blob_holds WHERE hold_id=?1",
                [hold.hold_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            hold.expires_at
        );
        conn.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_submission_budgets_preserve_ticks_and_charges() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let (_, verifier) = writer.issue_submission_token(None, None).unwrap();
        for source in [
            SubmissionSource::Open("::ffff:127.0.0.1".parse().unwrap()),
            SubmissionSource::Open("2001:db8::1".parse().unwrap()),
            SubmissionSource::Restricted(verifier),
        ] {
            assert!(
                writer
                    .reserve_submission_attempt(source, &SubmissionRateLimits::default())
                    .unwrap()
            );
        }
        let body = b"charged body";
        for source in ["::ffff:127.0.0.1", "2001:db8::1"] {
            writer
                .stage_open_blob(
                    crate::id::blob_id(body),
                    body.as_slice(),
                    60,
                    TemporaryLimits::default(),
                    OpenBlobBudget::new(source.parse().unwrap()),
                )
                .unwrap();
        }
        writer.finish().unwrap();
        // 同tickの同一元からの別試行も独立イベントとして保持する。
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64);
             INSERT INTO submission_rate_events
             SELECT mode,source,tick FROM submission_rate_events WHERE mode=0 AND source=x'7f000001'",
            1,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();

        // 形式・順序として正当でも元の計上時点を変更して確定してはならない。
        let change = "UPDATE open_blob_charges SET tick=tick+1 WHERE source='2001:db8::1'";
        let undo = "UPDATE open_blob_charges SET tick=tick-1 WHERE source='2001:db8::1'";
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch(change).unwrap();
        conn.close().unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        conn.execute_batch(undo).unwrap();
        conn.close().unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        let local = || verify_initial_relist_local_layout(&destination, TIMEOUT);
        let independent =
            || verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT);
        local().unwrap();
        independent().unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let check = || check_initial_submission_budgets(&tx, Instant::now() + TIMEOUT);
        for change in [
            "UPDATE submission_rate_events SET source=x'00000000000000000000ffff7f000001'
             WHERE mode=0 AND length(source)=4",
            "UPDATE submission_rate_events SET tick=0;
             UPDATE submission_rate_events SET tick=60000000000
             WHERE mode=1",
            "UPDATE open_blob_charges SET bytes=bytes+1",
            "UPDATE open_blob_charges SET source='::ffff:127.0.0.1' WHERE source='127.0.0.1'",
            "UPDATE open_blob_charges SET source='invalid address'",
            "UPDATE open_blob_charges SET tick=1 WHERE source='127.0.0.1';
             UPDATE open_blob_charges SET tick=0 WHERE source='2001:db8::1'",
        ] {
            tx.execute_batch("SAVEPOINT budget_damage").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO budget_damage; RELEASE budget_damage")
                .unwrap();
            check().unwrap();
        }
        tx.execute_batch("SAVEPOINT equal_ticks; UPDATE open_blob_charges SET tick=0")
            .unwrap();
        check().unwrap();
        tx.execute_batch("ROLLBACK TO equal_ticks; RELEASE equal_ticks")
            .unwrap();
        tx.rollback().unwrap();
        conn.close().unwrap();

        for (change, undo, locally_valid) in [
            (change, undo, true),
            (
                "DELETE FROM submission_rate_events WHERE rowid=(
                     SELECT max(rowid) FROM submission_rate_events WHERE mode=0 AND source=x'7f000001')",
                "INSERT INTO submission_rate_events
                 SELECT mode,source,tick FROM submission_rate_events WHERE mode=0 AND source=x'7f000001'",
                true,
            ),
            (
                "UPDATE open_blob_charges SET bytes=bytes+1",
                "UPDATE open_blob_charges SET bytes=bytes-1",
                false,
            ),
        ] {
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            if locally_valid {
                local().unwrap();
            } else {
                assert!(matches!(local(), Err(StorageError::Corrupt)));
            }
            assert!(matches!(independent(), Err(StorageError::Corrupt)));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(undo).unwrap();
            conn.close().unwrap();
            independent().unwrap();
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_contents_checks_all_record_copies() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let normal = crate::storage::tests::fixture();
        let quarantined = crate::storage::evaluation::tests::rev(&[], 14, "initial quarantine");
        writer.insert(&normal).unwrap();
        writer.receive_record(&quarantined).unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let check = || verify_initial_relist_local_contents(&destination, 0, MAX_BYTES, TIMEOUT);
        check().unwrap();

        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(table_count(&tx, "records"), 1);
        assert_eq!(table_count(&tx, "quarantine_records"), 1);
        let local =
            || check_initial_relist_records(&tx, Limits::default(), Instant::now() + TIMEOUT);
        local().unwrap();
        for limits in [
            Limits {
                scan_records: 1,
                ..Limits::default()
            },
            Limits {
                scan_bytes: 1,
                ..Limits::default()
            },
        ] {
            assert!(matches!(
                check_initial_relist_records(&tx, limits, Instant::now() + TIMEOUT),
                Err(StorageError::BudgetExceeded)
            ));
        }
        assert!(matches!(
            check_initial_relist_records(&tx, Limits::default(), Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        for change in [
            "DROP TRIGGER records_no_update;
             UPDATE records SET bytes=zeroblob(length(bytes))",
            "UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
            "UPDATE quarantine_records SET declared_length=declared_length+1",
            "DROP VIEW stored_record_sizes;
             CREATE VIEW stored_record_sizes AS
             SELECT id AS scan_key,length(bytes) AS size FROM records WHERE 0;
             UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
        ] {
            tx.execute_batch("SAVEPOINT damaged_record").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_record; RELEASE damaged_record")
                .unwrap();
            local().unwrap();
        }
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        check().unwrap();

        // 永続済みの破損も再open経路で拒否し、DBを補修・更新しない。
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
                [],
            )
            .unwrap(),
            1
        );
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(check(), Err(StorageError::Corrupt)));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
    }

    #[test]
    fn restore_relist_initial_contents_checks_local_blob_inventory() {
        let temp = Temp::new();
        register_sources(&temp);
        let body = b"retained initial contents";
        let id = crate::id::blob_id(body);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer.put_blob(id, &body[..]).unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_blob_budget(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
            1,
        );
        let original = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        assert!(matches!(
            verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        persist_detached_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let name = blobs::hex(&id.bytes);
        let blob = destination.join("blobs").join(&name);
        let check = || verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, TIMEOUT);
        check().unwrap();
        for (count, bytes) in [(0, MAX_BYTES), (1, saved.len() as u64)] {
            assert!(matches!(
                verify_initial_relist_local_contents(&destination, count, bytes, TIMEOUT),
                Err(StorageError::BudgetExceeded)
            ));
        }
        assert!(matches!(
            verify_initial_relist_local_contents(&destination, 1, MAX_BYTES, Duration::ZERO),
            Err(StorageError::BudgetExceeded)
        ));
        // 局所DB検査だけではBlob実体の異常を判定しない。
        stdfs::write(&blob, vec![0; body.len()]).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        assert!(matches!(check(), Err(StorageError::Corrupt)));
        assert_eq!(stdfs::read(&blob).unwrap(), vec![0; body.len()]);
        stdfs::write(&blob, body).unwrap();
        check().unwrap();
        let held = temp.root.join("held-blob");
        stdfs::rename(&blob, &held).unwrap();
        assert!(matches!(check(), Err(StorageError::Corrupt)));
        stdfs::rename(&held, &blob).unwrap();
        let extra = destination.join("blobs").join("extra");
        stdfs::write(&extra, b"preserve").unwrap();
        assert!(matches!(check(), Err(StorageError::Corrupt)));
        assert_eq!(stdfs::read(&extra).unwrap(), b"preserve");
        stdfs::remove_file(&extra).unwrap();
        check().unwrap();
        assert_eq!(stdfs::read(&blob).unwrap(), body);
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert_eq!(stdfs::read(source.join("blobs").join(name)).unwrap(), body);
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
        verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();

        // 本文と台帳の値は正常でも、不変制約の欠損を再openで拒否する。
        let conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch("DROP TRIGGER objects_no_delete")
            .unwrap();
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 1, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(&blob).unwrap(), body);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original);
        assert_eq!(
            blobs::entries(&directory(&destination).unwrap(), &mut 2).unwrap(),
            ["blobs", DB]
        );
    }

    #[test]
    fn restore_relist_initial_gate_checks_each_component_without_original() {
        let temp = Temp::new();
        register_sources(&temp);
        save_fixture_publication(
            RecordStore::open(&temp.data(), Limits::default()).unwrap(),
            true,
        );
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || check_initial_relist_review(&tx, Instant::now() + TIMEOUT);
        local().unwrap();
        for change in [
            "DELETE FROM restore_relist_resolution",
            "UPDATE history SET actor='uid:0001'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE evaluation_state SET dirty=0",
            "INSERT INTO restored_publication_history
             SELECT min(h.generation),s.generation FROM history h,storage_state s",
        ] {
            tx.execute_batch("SAVEPOINT damaged_gate").unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_gate; RELEASE damaged_gate")
                .unwrap();
            local().unwrap();
        }
        assert!(matches!(
            check_format(&tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        verify_initial_relist_local_layout(&destination, TIMEOUT).unwrap();
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_layout_checks_local_evidence_and_pending_rows() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    snapshot,expires_at,observed_at,record_ids FROM replication_listings;
             UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || {
            sql_inspection::run(&tx, SqlInspectionBudget::default(), || {
                source_listing::check_initial_relist_layout(&tx, Instant::now() + TIMEOUT)
            })
        };
        assert!(local().is_ok());
        assert_eq!(table_count(&tx, "restore_relist_candidates"), 2);
        assert_eq!(table_count(&tx, "restore_relist_resolution"), 2);
        for change in [
            "DELETE FROM restore_relist_resolution WHERE mode='metadata'",
            "UPDATE restore_relist_resolution SET
                resolved_snapshot=(SELECT snapshot FROM restore_relist_listing_evidence LIMIT 1),
                resolved_at='2000-01-01T00:00:00.000Z'",
            "DELETE FROM restore_relist_resolution WHERE mode='metadata';
             DELETE FROM restore_relist_candidates WHERE mode='metadata';",
            "UPDATE restore_relist_candidates SET observed_at='2000-01-02T00:00:00.000Z'",
            "UPDATE restore_relist_listing_evidence SET observed_at='2000-99-01T00:00:00.000Z';
             UPDATE restore_relist_candidates SET observed_at='2000-99-01T00:00:00.000Z';",
            "UPDATE restore_relist_listing_evidence SET original_schema_version=48
                WHERE mode='metadata';
             UPDATE restore_relist_candidates SET original_schema_version=48
                WHERE mode='metadata';",
            "UPDATE restore_relist_observation_evidence SET original_schema_version=48",
            "DELETE FROM restore_relist_review_clock",
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,mode,
                    snapshot,expires_at,observed_at,record_ids
             FROM restore_relist_listing_evidence;",
        ] {
            tx.execute_batch("SAVEPOINT damaged_local_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_local_layout; RELEASE damaged_local_layout")
                .unwrap();
            assert!(local().is_ok());
        }
        for change in [
            "CREATE INDEX unknown_index ON restore_relist_listing_evidence(observed_at)",
            "DROP TABLE restore_relist_review_clock",
            "PRAGMA user_version=57",
            "UPDATE storage_state SET state='clean'",
        ] {
            tx.execute_batch("SAVEPOINT unexpected_local_layout")
                .unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                matches!(local(), Err(StorageError::UnsupportedFormat)),
                "{change}"
            );
            tx.execute_batch(
                "ROLLBACK TO unexpected_local_layout; RELEASE unexpected_local_layout",
            )
            .unwrap();
            assert!(local().is_ok());
        }
        assert!(matches!(
            source_listing::check_initial_relist_layout(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));

        // 局所検査は保存された候補と保全行の対応を見るだけで、元の不正値
        // 自体の真正性は証明しない。同じ範囲内の改変は元DBとの照合で拒否する。
        tx.execute_batch("UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(96)")
            .unwrap();
        assert!(local().is_ok());
        check_initial_relist_review(&tx, Instant::now() + TIMEOUT).unwrap();
        assert!(matches!(
            check_independent_relist_review_transition(&tx, &backup, &original),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            check_format(&tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_identity_checks_local_audit_boundary() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || {
            sql_inspection::run(&tx, SqlInspectionBudget::default(), || {
                check_initial_review_identity(&tx, Instant::now() + TIMEOUT)
            })
        };
        assert!(local().is_ok());
        for change in [
            "DELETE FROM history WHERE generation=0",
            "UPDATE history SET actor='uid:4294967296' WHERE generation=0",
            "UPDATE history SET at='2000-02-30T00:00:00.000Z' WHERE generation=0",
            "UPDATE history SET rules='unknown' WHERE generation=0",
            "UPDATE history SET reason='changed' WHERE generation=0",
            "UPDATE history SET old_state='' WHERE generation=0",
            "UPDATE storage_state SET implementation='changed'",
            "UPDATE storage_state SET state='clean'",
            "UPDATE storage_state SET generation=generation+1",
            "UPDATE history SET reason='changed'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE history SET actor='uid:0001'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE history SET at='2000-99-01T00:00:00.000Z'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE history SET old_state='changed'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE history SET rules='changed'
             WHERE generation=(SELECT generation-1 FROM storage_state)",
            "UPDATE history SET new_state='changed'
             WHERE generation=(SELECT generation-1 FROM storage_state)",
            "UPDATE history SET namespace=(SELECT namespace FROM storage_state)
             WHERE generation=(SELECT generation-1 FROM storage_state)",
            "UPDATE history SET namespace=(SELECT namespace FROM storage_state)
             WHERE generation=(SELECT min(generation) FROM history)",
            "INSERT INTO history
             SELECT generation+1,namespace,target,old_state,new_state,actor,reason,rules,at
             FROM history WHERE generation=(SELECT generation FROM storage_state)",
        ] {
            tx.execute_batch("SAVEPOINT damaged_identity").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_identity; RELEASE damaged_identity")
                .unwrap();
            assert!(local().is_ok());
        }

        // 正規の別uidへの改変は局所検査だけでは検出できない。
        tx.execute_batch(
            "UPDATE history SET actor=CASE actor WHEN 'uid:0' THEN 'uid:1' ELSE 'uid:0' END
             WHERE generation=(SELECT min(generation) FROM history)",
        )
        .unwrap();
        assert!(local().is_ok());
        assert!(matches!(
            check_reviewed_relist_identity(&tx, &original, backup.deadline),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            check_format(&tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        // 確定後の過去行欠損は、元DBなし・ありの両経路で拒否する。
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            conn.execute("DELETE FROM history WHERE generation=0", [])
                .unwrap(),
            1
        );
        conn.close().unwrap();
        let damaged = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            verify_initial_relist_local_layout(&destination, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_history_rows_check_prior_namespaces_and_generation_gaps() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        prepare_initial_schema(&tx).unwrap();
        // 旧復元が二回あり、壁時計が戻った履歴も正当な保存状態。
        tx.execute_batch(
            "INSERT INTO history VALUES
             (0,zeroblob(32),NULL,'absent','clean','uid:0','explicit_initialize',
                 'lngnb-validation-1','2026-01-01T00:00:00.000Z'),
             (1,zeroblob(32),NULL,'clean','running','uid:4294967295','begin_record_session',
                 'lngnb-validation-1','2025-01-01T00:00:00.000Z'),
             (2,CAST(zeroblob(31)||x'01' AS BLOB),NULL,'running','running','uid:1','restore_pending_review',
                 'lngnb-validation-1','2025-01-01T00:00:00.000Z'),
             (3,CAST(zeroblob(31)||x'01' AS BLOB),NULL,'running','clean','uid:1','finish_record_session',
                 'lngnb-validation-1','2025-01-01T00:00:00.000Z'),
             (4,CAST(zeroblob(31)||x'02' AS BLOB),NULL,'clean','running','uid:1','restore_pending_review',
                 'lngnb-validation-1','2024-01-01T00:00:00.000Z')",
        )
        .unwrap();
        let check = || check_initial_history_rows(&tx, 4, Instant::now() + TIMEOUT);
        check().unwrap();
        // 対象付き管理操作の自由入力理由は初期化・復元監査とは別。
        for reason in ["explicit_initialize", "restore_pending_review"] {
            tx.execute_batch("SAVEPOINT targeted_reason").unwrap();
            tx.execute(
                "UPDATE history SET target=zeroblob(32),old_state='unpinned',
                 new_state='pin_saved_local_only',reason=?1 WHERE generation=1",
                [reason],
            )
            .unwrap();
            check().unwrap();
            // ただし対象付きの行を新namespaceの開始行にはできない。
            tx.execute_batch(
                "UPDATE history SET namespace=CAST(zeroblob(31)||x'03' AS BLOB)
                 WHERE generation=1",
            )
            .unwrap();
            assert!(matches!(check(), Err(StorageError::Corrupt)));
            tx.execute_batch("ROLLBACK TO targeted_reason; RELEASE targeted_reason")
                .unwrap();
            check().unwrap();
        }
        for change in [
            "DELETE FROM history WHERE generation=1",
            "UPDATE history SET reason='explicit_initialize' WHERE generation=1",
            "UPDATE history SET reason='restore_pending_review' WHERE generation=1",
            "UPDATE history SET reason='changed' WHERE generation=2",
            "UPDATE history SET target=zeroblob(32) WHERE generation=2",
            "UPDATE history SET old_state='clean' WHERE generation=2",
            "UPDATE history SET new_state='clean' WHERE generation=2",
            "UPDATE history SET namespace=zeroblob(32) WHERE generation=4",
            "UPDATE history SET namespace=CAST(zeroblob(31)||x'03' AS BLOB) WHERE generation=3",
            "UPDATE history SET reason='' WHERE generation=3",
            "UPDATE history SET new_state='' WHERE generation=3",
            "DELETE FROM history WHERE generation=4",
        ] {
            tx.execute_batch("SAVEPOINT damaged_audit").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_audit; RELEASE damaged_audit")
                .unwrap();
            check().unwrap();
        }
        assert!(matches!(
            check_initial_history_rows(&tx, 4, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        let maximum = Limits::default().scan_records as i64;
        tx.execute(
            "WITH RECURSIVE generations(g) AS (
                 SELECT 5 UNION ALL SELECT g+1 FROM generations WHERE g<?1
             )
             INSERT INTO history SELECT g,namespace,NULL,'running','running','uid:1',
                 'checkpoint','lngnb-validation-1',at FROM generations,history WHERE generation=4",
            [maximum],
        )
        .unwrap();
        assert!(matches!(
            check_initial_history_rows(&tx, maximum, Instant::now() + TIMEOUT),
            Err(StorageError::BudgetExceeded)
        ));
        tx.rollback().unwrap();
    }

    #[test]
    fn restore_relist_persistence_distinguishes_commit_boundaries() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let before = {
            let conn = open_staging_database_for_check(&destination);
            let identity = stored_identity(&conn);
            conn.close().unwrap();
            identity
        };
        let assert_detached = || {
            verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = open_staging_database_for_check(&destination);
            assert_eq!(stored_identity(&conn), before);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_DETACHED_VERSION
            );
            conn.close().unwrap();
        };
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, 1, TIMEOUT),
            Err(StorageError::BudgetExceeded)
        ));
        assert_detached();
        assert!(matches!(
            persist_relist_layout(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                |_| Err(StorageError::Capacity),
                || panic!("commit前の失敗後に進んだ"),
            ),
            Err(StorageError::Capacity)
        ));
        assert_detached();
        assert!(matches!(
            persist_relist_layout(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                |tx| {
                    tx.commit_hook(Some(|| true));
                    Ok(())
                },
                || panic!("commit失敗後に進んだ"),
            ),
            Err(StorageError::RestoreRelistCommitUnconfirmed(_))
        ));
        assert_detached();
        let reached = std::cell::Cell::new(false);
        let result = persist_relist_layout(
            &source,
            &destination,
            0,
            MAX_BYTES,
            TIMEOUT,
            |_| Ok(()),
            || {
                // commit・close後にも独立したdirectory fdは排他を取得できない。
                let other = directory(&destination)?;
                assert!(fs::flock(&other, FlockOperation::NonBlockingLockExclusive).is_err());
                reached.set(true);
                Err(StorageError::Capacity)
            },
        );
        assert!(matches!(
            result,
            Err(StorageError::RestoreRelistCommittedUnverified(error))
                if matches!(*error, StorageError::Capacity)
        ));
        assert!(reached.get());
        let saved = stdfs::read(destination.join(DB)).unwrap();
        assert!(matches!(
            persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_staging_database_for_check(&destination);
        let after = stored_identity(&conn);
        assert_ne!(after.0, before.0);
        assert_eq!(after.1, before.1 + 1);
        assert_eq!(after.2, "running");
        assert_eq!(table_count(&conn, "restore_relist_resolution"), 1);
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_persistence_does_not_succeed_without_independent_recheck() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let result = persist_relist_layout(
            &source,
            &destination,
            0,
            MAX_BYTES,
            TIMEOUT,
            |_| Ok(()),
            || {
                // 非協調的な書込みを破棄可能な領域だけで模擬する。
                let conn = Connection::open(destination.join(DB))?;
                conn.execute("DELETE FROM restore_relist_resolution", [])?;
                conn.close()
                    .map_err(|(_, error)| StorageError::Sql(error))?;
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(StorageError::RestoreRelistCommittedUnverified(error))
                if matches!(*error, StorageError::Corrupt)
        ));
        let conn = open_staging_database_for_check(&destination);
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_HISTORY_SCHEMA_VERSION
        );
        assert_eq!(table_count(&conn, "restore_relist_resolution"), 0);
        assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
        conn.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_normal_layout_final_boundary_failure_rolls_back() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let before = {
            let conn = open_staging_database_for_check(&destination);
            let identity = stored_identity(&conn);
            conn.close().unwrap();
            identity
        };
        // 全行・構造検査後、実際の試行経路で領域同一性検査に失敗させる。
        let reached = std::cell::Cell::new(false);
        assert!(matches!(
            trial_detached_relist_review_transition(
                &source,
                &destination,
                0,
                MAX_BYTES,
                TIMEOUT,
                true,
                |target, _| {
                    reached.set(true);
                    check_restore_target_identity(target, &source)
                },
            ),
            Err(StorageError::UnsafePath)
        ));
        assert!(reached.get());
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_staging_database_for_check(&destination);
        assert_eq!(stored_identity(&conn), before);
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_DETACHED_VERSION
        );
        assert!(
            !conn
                .prepare(
                    "SELECT 1 FROM sqlite_schema WHERE name IN
                     ('restore_relist_resolution','restore_relist_review_clock')",
                )
                .unwrap()
                .exists([])
                .unwrap()
        );
        conn.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_review_rechecks_preserved_rows_after_namespace_change() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        with_checked_relist_staging(
            &source,
            &destination,
            0,
            MAX_BYTES,
            TIMEOUT,
            RELIST_DETACHED_VERSION,
            |conn, backup, _| {
                let original = verify::open_database(&backup.database)?;
                let report = recheck_detached_relist(
                    conn,
                    &backup.verification,
                    &original,
                    backup.deadline,
                )?;
                let before = stored_identity(conn);
                let version = backup.verification.schema_version;
                let tx = conn.transaction().unwrap();
                tx.pragma_update(None, "user_version", version).unwrap();
                tx.execute_batch(
                    "SAVEPOINT changed_old_history;
                     UPDATE history SET actor=actor||':changed'
                     WHERE generation=(SELECT min(generation) FROM history);",
                )?;
                assert!(matches!(
                    compare_original_relist_ledgers(&original, &tx, backup.deadline, true),
                    Err(StorageError::Corrupt)
                ));
                tx.execute_batch("ROLLBACK TO changed_old_history; RELEASE changed_old_history")?;
                prepare_restore_review_in_transaction(
                    &tx,
                    backup.deadline,
                    &backup.verification.created_at,
                    report.progress_checked_at.as_deref(),
                    None::<fn(u64) -> Result<()>>,
                )?
                .ok_or(StorageError::Corrupt)?;
                assert_ne!(stored_identity(&tx), before);
                let check_identity =
                    || check_reviewed_relist_identity(&tx, &original, backup.deadline);
                check_identity()?;
                // 新世代の監査が形式上正常でも、元の履歴と一致しなければ拒否する。
                for change in [
                    "UPDATE history SET actor=actor||':changed'
                     WHERE generation=(SELECT min(generation) FROM history)",
                    "UPDATE history SET reason='changed'
                     WHERE generation=(SELECT generation FROM storage_state)",
                    "UPDATE history SET actor='uid:0001'
                     WHERE generation=(SELECT generation FROM storage_state)",
                    "UPDATE history SET at='2000-99-01T00:00:00.000Z'
                     WHERE generation=(SELECT generation FROM storage_state)",
                    "UPDATE storage_state SET state='clean'",
                    "UPDATE storage_state SET implementation='changed'",
                    "UPDATE storage_state SET generation=generation+1",
                    "UPDATE storage_state SET namespace=(
                         SELECT namespace FROM history ORDER BY generation LIMIT 1)",
                    "INSERT INTO history
                     SELECT generation+1,namespace,target,old_state,new_state,actor,reason,rules,at
                     FROM history WHERE generation=(SELECT generation FROM storage_state)",
                ] {
                    tx.execute_batch("SAVEPOINT changed_review_identity")?;
                    tx.execute_batch(change)?;
                    assert!(
                        matches!(check_identity(), Err(StorageError::Corrupt)),
                        "{change}"
                    );
                    tx.execute_batch(
                        "ROLLBACK TO changed_review_identity; RELEASE changed_review_identity",
                    )?;
                    check_identity()?;
                }
                // 候補外の期限切れ進捗は復元処理で除去されても、旧保全は一致する。
                assert_eq!(table_count(&tx, "replication_listing_progress"), 0);
                assert_eq!(table_count(&tx, "restore_relist_progress_evidence"), 1);
                let check = || {
                    source_listing::check_reviewed_relist_evidence(
                        &tx,
                        &original,
                        version,
                        &report,
                        backup.deadline,
                    )
                };
                check()?;
                for change in [
                    "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
                    "UPDATE restore_relist_observation_evidence SET reason='changed'",
                    "UPDATE restore_relist_progress_evidence SET snapshot='changed'",
                    "DELETE FROM restore_relist_page_evidence",
                    "DELETE FROM restore_relist_candidates",
                    "INSERT INTO replication_listings
                     SELECT source_generation,profile,knowledge,genesis,scope,mode,
                            snapshot,expires_at,observed_at,record_ids
                     FROM restore_relist_listing_evidence",
                ] {
                    tx.execute_batch("SAVEPOINT damage")?;
                    tx.execute_batch(change)?;
                    assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
                    tx.execute_batch("ROLLBACK TO damage; RELEASE damage")?;
                    check()?;
                }
                tx.rollback()?;
                assert_eq!(stored_identity(conn), before);
                assert_eq!(
                    source_registry::schema_version(conn)?,
                    RELIST_DETACHED_VERSION
                );
                Ok(())
            },
        )
        .unwrap();
        verify_detached_relist_staging(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_detachment_failed_commit_precheck_keeps_original_staging() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let before = stored_identity(&conn);
        assert!(matches!(
            relist_detachment(
                &mut conn,
                &backup.verification,
                &original,
                backup.deadline,
                true,
                || Ok(()),
                || Err(StorageError::Corrupt),
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        assert_eq!(stored_identity(&conn), before);
        assert_eq!(table_count(&conn, "replication_listings"), 1);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        recheck_relist_staging(&mut conn, &backup.verification, backup.deadline).unwrap();
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_detachment_refuses_unknown_or_damaged_state() {
        for (damage, capacity_failure) in [
            ("", true),
            ("DROP TABLE restore_relist_schedule_evidence", false),
            (
                "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
                false,
            ),
            (
                "CREATE TRIGGER unexpected AFTER DELETE ON replication_listings
              BEGIN SELECT 1; END",
                false,
            ),
        ] {
            let temp = Temp::new();
            let source = backup_with_listing_damage(
                &temp,
                "UPDATE replication_listings SET record_ids=zeroblob(64)",
            );
            let destination = temp.root.join("restore");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = verify::open_database(&backup.database).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            configure(&conn).unwrap();
            conn.execute_batch(damage).unwrap();
            let result = trial_relist_detachment(
                &mut conn,
                &backup.verification,
                &original,
                backup.deadline,
                || {
                    if capacity_failure {
                        Err(StorageError::Capacity)
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(result.is_err(), "{damage}");
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            assert_eq!(table_count(&conn, "replication_listings"), 1);
            assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
            assert_eq!(table_count(&conn, "restore_relist_candidates"), 1);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_relist_independent_recheck_keeps_special_format_on_all_paths() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let backup = verify::verify_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        for (name, damage) in [
            ("valid", ""),
            (
                "both-listings",
                "UPDATE replication_listings SET record_ids=zeroblob(32);
                 UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
            ),
            (
                "both-observations",
                "UPDATE replication_listing_observations SET reason='invalid';
                 UPDATE restore_relist_observation_evidence SET reason='invalid'",
            ),
            (
                "missing-evidence",
                "DROP TABLE restore_relist_schedule_evidence",
            ),
            (
                "wrong-original-version",
                "UPDATE restore_relist_candidates SET original_schema_version=41;
                 UPDATE restore_relist_listing_evidence SET original_schema_version=41",
            ),
        ] {
            let destination = temp.root.join(name);
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let identity = stored_identity(&conn);
            let result = recheck_relist_staging(&mut conn, &backup, Instant::now() + TIMEOUT);
            if name == "valid" {
                result.unwrap();
                assert!(matches!(
                    recheck_relist_staging(&mut conn, &backup, Instant::now()),
                    Err(StorageError::BudgetExceeded)
                ));
                let wrong_backup = BackupVerification {
                    blob_count: backup.blob_count,
                    schema_version: COMPLETE_LISTING_SCHEMA_VERSION,
                    created_at: backup.created_at.clone(),
                };
                assert!(
                    recheck_relist_staging(&mut conn, &wrong_backup, Instant::now() + TIMEOUT)
                        .is_err()
                );
            } else {
                assert!(
                    matches!(
                        result,
                        Err(StorageError::Corrupt | StorageError::UnsupportedFormat)
                    ),
                    "{name}: {result:?}"
                );
            }
            assert_eq!(stored_identity(&conn), identity);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            assert!(matches!(
                check_format(&conn, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.close().unwrap();
            let conn = open_readonly_database(&destination);
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            assert_eq!(stored_identity(&conn), identity);
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    // 各旧PRの定義は現形式の先頭の表と同一。後から導入された表だけを除く。
    fn legacy_relist_fixture(conn: &Connection, format: LegacyRelistStagingFormat) {
        let tables = [
            "restore_relist_candidates",
            "restore_relist_listing_evidence",
            "restore_relist_observation_evidence",
            "restore_relist_progress_evidence",
            "restore_relist_page_evidence",
            "restore_relist_frontier_evidence",
            "restore_relist_attempt_evidence",
            "restore_relist_schedule_evidence",
        ];
        for table in tables[format.tables()..].iter().rev() {
            conn.execute_batch(&format!("DROP TABLE {table}")).unwrap();
        }
    }

    #[test]
    fn restore_relist_legacy_upgrade_preserves_old_rows_and_special_format() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let backup = verify::verify_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        for format in [
            LegacyRelistStagingFormat::CandidatesOnly,
            LegacyRelistStagingFormat::ListingEvidence,
            LegacyRelistStagingFormat::ObservationEvidence,
            LegacyRelistStagingFormat::ProgressEvidence,
            LegacyRelistStagingFormat::FetchEvidence,
        ] {
            let destination = temp.root.join(format!("legacy-{}", format.tables()));
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            let conn = Connection::open(destination.join(DB)).unwrap();
            legacy_relist_fixture(&conn, format);
            let identity = stored_identity(&conn);
            let candidate_root: i64 = conn
                .query_row(
                    "SELECT rootpage FROM sqlite_schema WHERE name='restore_relist_candidates'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.close().unwrap();
            upgrade_legacy_relist_staging(&source, &destination, format, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            recheck_relist_staging(&mut conn, &backup, Instant::now() + TIMEOUT).unwrap();
            assert_eq!(stored_identity(&conn), identity);
            assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
            assert_eq!(table_count(&conn, "restore_relist_observation_evidence"), 1);
            assert_eq!(table_count(&conn, "restore_relist_progress_evidence"), 1);
            assert_eq!(table_count(&conn, "restore_relist_page_evidence"), 1);
            assert_eq!(table_count(&conn, "replication_listing_progress"), 2);
            assert_eq!(
                conn.query_row(
                    "SELECT rootpage FROM sqlite_schema WHERE name='restore_relist_candidates'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                candidate_root
            );
            assert!(matches!(
                check_format(&conn, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
            // 明示した旧形式とは異なるため、再実行で現形式を上書きしない。
            assert!(matches!(
                upgrade_legacy_relist_staging(&source, &destination, format, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
        }
    }

    #[test]
    fn restore_relist_legacy_upgrade_refuses_damage_and_capacity_without_additions() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let destination = temp.root.join("legacy");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let format = LegacyRelistStagingFormat::ListingEvidence;
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        legacy_relist_fixture(&conn, format);
        let identity = stored_identity(&conn);
        assert!(matches!(
            inspect_relist_staging(
                &mut conn,
                &backup.verification,
                Instant::now() + TIMEOUT,
                Some((format, &original)),
                |_| Err(StorageError::Capacity),
            ),
            Err(StorageError::Capacity)
        ));
        for (damage, undo) in [
            (
                "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
                "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(64)",
            ),
            // 両方を整合させても元バックアップの履歴と不一致なら拒否する。
            (
                "UPDATE replication_listings SET record_ids=zeroblob(96);
              UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(96)",
                "UPDATE replication_listings SET record_ids=zeroblob(64);
              UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(64)",
            ),
            (
                "CREATE TABLE restore_relist_unknown (unexpected INTEGER)",
                "DROP TABLE restore_relist_unknown",
            ),
        ] {
            conn.execute_batch(damage).unwrap();
            assert!(matches!(
                inspect_relist_staging(
                    &mut conn,
                    &backup.verification,
                    Instant::now() + TIMEOUT,
                    Some((format, &original)),
                    |_| Ok(()),
                ),
                Err(StorageError::UnsupportedFormat | StorageError::Corrupt)
            ));
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            assert_eq!(stored_identity(&conn), identity);
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name='restore_relist_observation_evidence'")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.execute_batch(undo).unwrap();
        }
        assert!(matches!(
            inspect_relist_staging(
                &mut conn,
                &backup.verification,
                Instant::now() + TIMEOUT,
                Some((LegacyRelistStagingFormat::ObservationEvidence, &original)),
                |_| Ok(()),
            ),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(matches!(
            recheck_relist_staging(&mut conn, &backup.verification, Instant::now() + TIMEOUT),
            Err(StorageError::UnsupportedFormat)
        ));
        // 空きpageを除き、実際のDDL書込みをSQLITE_FULLにする。
        conn.execute_batch("VACUUM").unwrap();
        let pages: i64 = conn
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        conn.pragma_update(None, "max_page_count", pages).unwrap();
        assert!(matches!(
            inspect_relist_staging(
                &mut conn,
                &backup.verification,
                Instant::now() + TIMEOUT,
                Some((format, &original)),
                |_| Ok(()),
            ),
            Err(StorageError::Sql(_))
        ));
        assert!(
            !conn
                .prepare(
                    "SELECT 1 FROM sqlite_schema WHERE name='restore_relist_observation_evidence'"
                )
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert_eq!(stored_identity(&conn), identity);
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_staging_recheck_rejects_changed_or_missing_evidence() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let version = source_registry::schema_version(&conn).unwrap();
        let sources =
            source_registry::checked_generations(&conn, Instant::now() + TIMEOUT).unwrap();
        let report = source_listing::checked_restore_listings(
            &conn,
            &sources,
            TEST_BACKUP_TIME,
            Instant::now() + TIMEOUT,
        )
        .unwrap();
        let identity = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::RestoreRelistPending)
        ));
        let check = |conn: &Connection| {
            source_listing::check_relist_staging_evidence(
                conn,
                version,
                &report,
                Instant::now() + TIMEOUT,
            )
        };
        check(&conn).unwrap();
        for damage in [
            "UPDATE restore_relist_candidates SET original_schema_version=41",
            "UPDATE restore_relist_candidates SET observed_at='2000-01-01T00:02:00.000Z'",
            "UPDATE restore_relist_listing_evidence SET record_ids=zeroblob(32)",
            "UPDATE restore_relist_observation_evidence SET reason=NULL",
            "UPDATE restore_relist_progress_evidence SET page_size=3",
            "DELETE FROM restore_relist_page_evidence",
            "UPDATE replication_listing_pages SET ids=zeroblob(32) WHERE progress=1",
            "INSERT INTO restore_relist_page_evidence SELECT progress,offset+1,cursor,ids
                 FROM restore_relist_page_evidence",
        ] {
            conn.execute_batch("SAVEPOINT evidence_damage").unwrap();
            conn.execute_batch(damage).unwrap();
            assert!(
                matches!(check(&conn), Err(StorageError::Corrupt)),
                "{damage}"
            );
            conn.execute_batch("ROLLBACK TO evidence_damage; RELEASE evidence_damage")
                .unwrap();
            check(&conn).unwrap();
        }
        for damage in [
            "DROP TABLE restore_relist_schedule_evidence",
            "ALTER TABLE restore_relist_attempt_evidence ADD COLUMN unexpected INTEGER",
            "CREATE TABLE restore_relist_unknown (unexpected INTEGER)",
            "CREATE TRIGGER unexpected AFTER INSERT ON restore_relist_listing_evidence
             BEGIN SELECT 1; END",
        ] {
            conn.execute_batch("SAVEPOINT evidence_damage").unwrap();
            conn.execute_batch(damage).unwrap();
            assert!(
                matches!(check(&conn), Err(StorageError::UnsupportedFormat)),
                "{damage}"
            );
            conn.execute_batch("ROLLBACK TO evidence_damage; RELEASE evidence_damage")
                .unwrap();
            check(&conn).unwrap();
        }
        conn.execute_batch(
            "SAVEPOINT evidence_budget;
             WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM numbers WHERE n<10000)
             INSERT INTO restore_relist_page_evidence
             SELECT 1,n,printf('%056d',n),zeroblob(32) FROM numbers;",
        )
        .unwrap();
        assert!(matches!(check(&conn), Err(StorageError::BudgetExceeded)));
        conn.execute_batch("ROLLBACK TO evidence_budget; RELEASE evidence_budget")
            .unwrap();
        check(&conn).unwrap();
        assert_eq!(stored_identity(&conn), identity);
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_evidence_is_independent_and_capacity_failure_rolls_back() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let original = stored_identity(&conn);
        let version = source_registry::schema_version(&conn).unwrap();
        assert!(matches!(
            mark_restore_for_review_with_capacity(
                &mut conn,
                Instant::now() + TIMEOUT,
                TEST_BACKUP_TIME,
                |bytes| {
                    // 一覧168、観測68、未完了一覧104、部分ページ88bytes。
                    assert_eq!(bytes, 4 * (168 + 68 + 104 + 88) + 4 * 4096);
                    Err(StorageError::Capacity)
                },
            ),
            Err(StorageError::Capacity)
        ));
        assert_eq!(stored_identity(&conn), original);
        assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
        for table in [
            "restore_relist_candidates",
            "restore_relist_listing_evidence",
            "restore_relist_observation_evidence",
            "restore_relist_progress_evidence",
            "restore_relist_page_evidence",
            "restore_relist_frontier_evidence",
            "restore_relist_attempt_evidence",
            "restore_relist_schedule_evidence",
        ] {
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name=?1")
                    .unwrap()
                    .exists([table])
                    .unwrap()
            );
        }
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::RestoreRelistPending)
        ));
        // 破棄用領域でのみ、将来の一覧置換を模した更新を行う。
        conn.execute_batch(
            "DROP TABLE restore_relist_candidates;
             UPDATE replication_listings SET record_ids=zeroblob(32);",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", version).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT record_ids FROM restore_relist_listing_evidence",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            vec![0u8; 64]
        );
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        // 観測の保全表だけでも拒否し、旧観測を書き換えても保全行を保持する。
        conn.execute_batch(
            "DROP TABLE restore_relist_listing_evidence;
             DROP TABLE restore_relist_page_evidence;
             DROP TABLE restore_relist_progress_evidence;
             DROP TABLE restore_relist_frontier_evidence;
             DROP TABLE restore_relist_attempt_evidence;
             DROP TABLE restore_relist_schedule_evidence;
             UPDATE replication_listing_observations SET result='failure',reason='transport',
                 last_attempt_at='2000-01-01T00:03:00.000Z',
                 clock_floor='2000-01-01T00:04:00.000Z';",
        )
        .unwrap();
        let saved: (String, String, String, String, i64) = conn
            .query_row(
                "SELECT last_attempt_at,clock_floor,result,reason,original_schema_version
                 FROM restore_relist_observation_evidence",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            saved,
            (
                "2000-01-01T00:01:00.000Z".into(),
                "2000-01-01T00:02:00.000Z".into(),
                "incomplete".into(),
                "job_budget".into(),
                version
            )
        );
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_observation_evidence_preserves_null_and_absence_by_scope() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        for (name, change, expected) in [
            (
                "success",
                "UPDATE replication_listing_observations SET result='success',reason=NULL",
                1,
            ),
            ("absent", "DELETE FROM replication_listing_observations", 0),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            conn.execute_batch(
                "INSERT INTO replication_listing_observations
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        '2000-01-01T00:01:00.000Z','2000-01-01T00:02:00.000Z',
                        'failure','transport' FROM replication_listings;",
            )
            .unwrap();
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::RestoreRelistPending)
            ));
            assert_eq!(
                table_count(&conn, "restore_relist_observation_evidence"),
                expected
            );
            let copied: u32 = conn
                .query_row(
                    "SELECT count(*) FROM restore_relist_observation_evidence
                     WHERE mode='metadata' AND result='success' AND reason IS NULL",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(copied, expected as u32);
            assert_eq!(
                table_count(&conn, "replication_listing_observations"),
                expected + 1
            );
        }
    }

    #[test]
    fn restore_relist_progress_evidence_is_independent_and_scoped() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let version = source_registry::schema_version(&conn).unwrap();
        // 形式上の長さは正しいが、再利用できない元token・cursor・位置もそのまま保全する。
        conn.execute_batch(
            "UPDATE replication_listing_progress SET snapshot=printf('%056d',0) WHERE id=1;
             UPDATE replication_listing_pages SET offset=9,cursor=printf('%056d',0) WHERE progress=1;",
        )
        .unwrap();
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::RestoreRelistPending)
        ));
        assert_eq!(table_count(&conn, "restore_relist_progress_evidence"), 1);
        assert_eq!(table_count(&conn, "restore_relist_page_evidence"), 1);
        let matches: u32 = conn
            .query_row(
                "SELECT count(*) FROM restore_relist_progress_evidence e
                 JOIN replication_listing_progress p
                 USING(id,source_generation,profile,knowledge,genesis,scope,mode)
                 WHERE e.id=1 AND e.mode='metadata' AND e.snapshot=p.snapshot
                   AND e.expires_at=p.expires_at AND e.started_at=p.started_at
                   AND e.page_size=p.page_size AND e.original_schema_version=?1",
                [version],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matches, 1);
        let matches: u32 = conn
            .query_row(
                "SELECT count(*) FROM restore_relist_page_evidence e
                 JOIN replication_listing_pages p USING(progress,offset)
                 WHERE e.progress=1 AND e.offset=9 AND e.cursor=p.cursor AND e.ids=p.ids",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matches, 1);
        assert_eq!(table_count(&conn, "replication_listing_progress"), 2);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        // 破棄用領域のみで、旧進捗の除去を模す。生きた台帳には依存しない。
        conn.execute_batch(
            "DELETE FROM replication_listing_pages WHERE progress=1;
             DELETE FROM replication_listing_progress WHERE id=1;
             DROP TABLE restore_relist_candidates;
             DROP TABLE restore_relist_listing_evidence;
             DROP TABLE restore_relist_observation_evidence;
             DROP TABLE restore_relist_frontier_evidence;
             DROP TABLE restore_relist_attempt_evidence;
             DROP TABLE restore_relist_schedule_evidence;",
        )
        .unwrap();
        assert_eq!(table_count(&conn, "replication_listing_pages"), 1);
        assert_eq!(
            conn.query_row(
                "SELECT snapshot FROM restore_relist_progress_evidence WHERE id=1",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "0".repeat(56)
        );
        assert_eq!(
            conn.query_row(
                "SELECT ids FROM restore_relist_page_evidence WHERE progress=1 AND offset=9",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            vec![2u8; 32]
        );
        conn.pragma_update(None, "user_version", version).unwrap();
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        conn.execute_batch("DROP TABLE restore_relist_page_evidence;")
            .unwrap();
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_progress_evidence_preserves_absence_and_empty_progress() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        for (name, change, expected) in [
            (
                "empty",
                "DELETE FROM replication_listing_pages WHERE progress=1",
                1,
            ),
            (
                "absent",
                "DELETE FROM replication_listing_pages WHERE progress=1;
                 DELETE FROM replication_listing_progress WHERE id=1",
                0,
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::RestoreRelistPending)
            ));
            assert_eq!(
                table_count(&conn, "restore_relist_progress_evidence"),
                expected
            );
            assert_eq!(table_count(&conn, "restore_relist_page_evidence"), 0);
            assert_eq!(
                table_count(&conn, "replication_listing_progress"),
                expected + 1
            );
            assert_eq!(table_count(&conn, "replication_listing_pages"), 1);
        }
    }

    #[test]
    fn restore_relist_progress_evidence_rejects_excess_pages_without_staging() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let original = stored_identity(&conn);
        let version = source_registry::schema_version(&conn).unwrap();
        conn.execute_batch(
            "WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM numbers WHERE n<10000)
             INSERT INTO replication_listing_pages
             SELECT 1,n,printf('%056d',n),zeroblob(32) FROM numbers;",
        )
        .unwrap();
        assert!(matches!(
            mark_restore_for_review_with_capacity(
                &mut conn,
                Instant::now() + TIMEOUT,
                TEST_BACKUP_TIME,
                |_| panic!("capacity check after row budget exhaustion"),
            ),
            Err(StorageError::BudgetExceeded)
        ));
        assert_eq!(stored_identity(&conn), original);
        assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 10002);
        assert!(
            !conn
                .prepare("SELECT 1 FROM sqlite_schema WHERE name GLOB 'restore_relist_*'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_before_observation_schema_does_not_invent_history() {
        let temp = Temp::new();
        let source = backup_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        for version in [
            PARENT_FRONTIER_SCHEMA_VERSION,
            COMPLETE_LISTING_SCHEMA_VERSION,
        ] {
            let destination = temp.root.join(version.to_string());
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            // 観測・部分ページ導入前のschema 44/41を破棄用fixtureで再現する。
            conn.execute_batch(
                "DROP TABLE replication_public_scopes;
                 DROP TABLE replication_public_sources;
                 DROP TABLE replication_validation_coverage_evidence;
                 DROP TABLE replication_validation_coverage_queue;
                 DROP TABLE replication_validation_coverage;
                 DROP TABLE replication_payload_coverage_facts;
                 DROP TABLE replication_payload_coverage;
                 DROP TABLE replication_record_coverage_queue;
                 DROP TABLE replication_record_coverage;
                 DROP TABLE replication_listing_observations;",
            )
            .unwrap();
            if version == COMPLETE_LISTING_SCHEMA_VERSION {
                conn.execute_batch(
                    "DROP TABLE replication_parent_frontier;
                     DROP TABLE replication_record_attempts;
                     DROP TABLE replication_listing_pages;
                     DROP TABLE replication_listing_progress;",
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", version).unwrap();
            check_format(&conn, SqlInspectionBudget::default()).unwrap();
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::RestoreRelistPending)
            ));
            assert_eq!(table_count(&conn, "restore_relist_observation_evidence"), 0);
            assert_eq!(table_count(&conn, "restore_relist_listing_evidence"), 1);
            assert_eq!(
                conn.query_row(
                    "SELECT original_schema_version FROM restore_relist_listing_evidence",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                version
            );
            let expected = usize::from(version >= LISTING_PROGRESS_SCHEMA_VERSION);
            assert_eq!(
                table_count(&conn, "restore_relist_progress_evidence"),
                expected
            );
            assert_eq!(table_count(&conn, "restore_relist_page_evidence"), expected);
            assert_eq!(table_count(&conn, "restore_relist_frontier_evidence"), 0);
            assert_eq!(table_count(&conn, "restore_relist_attempt_evidence"), 0);
            assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 0);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restore_relist_staging_failure_does_not_change_identity_or_format() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch(
            "UPDATE replication_listings SET record_ids=zeroblob(64);
             CREATE TABLE restore_relist_candidates (unexpected INTEGER);",
        )
        .unwrap();
        let original = stored_identity(&conn);
        let version = source_registry::schema_version(&conn).unwrap();
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::Sql(_))
        ));
        assert_eq!(stored_identity(&conn), original);
        assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
        assert_eq!(table_count(&conn, "restore_relist_candidates"), 0);
        conn.execute_batch(
            "DROP TABLE restore_relist_candidates;
             CREATE TABLE restore_relist_schedule_evidence (unexpected INTEGER);",
        )
        .unwrap();
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::Sql(_))
        ));
        assert_eq!(stored_identity(&conn), original);
        assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
        for table in [
            "restore_relist_candidates",
            "restore_relist_listing_evidence",
            "restore_relist_observation_evidence",
            "restore_relist_progress_evidence",
            "restore_relist_page_evidence",
            "restore_relist_frontier_evidence",
            "restore_relist_attempt_evidence",
        ] {
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name=?1")
                    .unwrap()
                    .exists([table])
                    .unwrap()
            );
        }
        assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 0);
        assert_eq!(table_count(&conn, "replication_listing_pages"), 2);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_does_not_classify_unconfirmed_scope_or_observation_as_relistable() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        for (name, damage) in [
            ("profile", "profile='unconfirmed'"),
            ("observed", "observed_at=printf('%024d',0)"),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            let sources = conn
                .prepare("SELECT generation FROM replication_sources")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<i64>>>()
                .unwrap();
            assert!(matches!(
                source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    Instant::now(),
                ),
                Err(StorageError::BudgetExceeded)
            ));
            conn.execute_batch(&format!("UPDATE replication_listings SET {damage}"))
                .unwrap();
            assert!(matches!(
                source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    Instant::now() + TIMEOUT,
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(table_count(&conn, "replication_listings"), 1);
        }
    }

    fn backup_with_fetch_progress(temp: &Temp) -> (std::path::PathBuf, Id, Id) {
        backup_with_fetch_progress_and(temp, |_| {})
    }

    fn backup_with_fetch_progress_and(
        temp: &Temp,
        seed: impl FnOnce(&mut Connection),
    ) -> (std::path::PathBuf, Id, Id) {
        use crate::storage::evaluation::tests::rev;
        register_sources(temp);
        let genesis = crate::storage::tests::fixture();
        let parent = rev(&[], 14, "restore missing parent");
        let root = rev(&[parent.id()], 14, "restore frontier root");
        let manual_parent = rev(&[], 14, "restore manual parent");
        let manual_root = rev(&[manual_parent.id()], 14, "restore manual root");
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        for record in [&genesis, &root, &manual_root] {
            writer.insert(record).unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();
        let mut conn = Connection::open(temp.data().join(DB)).unwrap();
        let mut ids = [root.id().bytes, manual_root.id().bytes];
        ids.sort_unstable();
        let ids: Vec<u8> = ids.into_iter().flatten().collect();
        let snapshot = format!("st1_{}", "a".repeat(52));
        conn.execute(
            "INSERT INTO replication_listings
             SELECT generation,?1,?2,?3,'public','metadata',
                    ?4,'2000-01-01T00:10:00.000Z','2000-01-01T00:01:00.000Z',?5
             FROM replication_sources WHERE name='first'",
            params![
                crate::record::PROFILE,
                genesis.identity().knowledge,
                genesis.id().bytes,
                snapshot,
                ids
            ],
        )
        .unwrap();
        for (id, depth, kind, state) in [
            (root.id(), 0, 1, 1),
            (genesis.id(), 1, 0, 1),
            (parent.id(), 1, 1, 0),
        ] {
            conn.execute(
                "INSERT INTO replication_parent_frontier
                 SELECT source_generation,profile,knowledge,genesis,scope,mode,?1,?2,?3,?4,?5
                 FROM replication_listings",
                params![root.id().bytes, id.bytes, depth, kind, state],
            )
            .unwrap();
        }
        // 一覧外の親を二つ待機中。一方は手動取得でありfrontier行がない。
        for id in [parent.id(), manual_parent.id()] {
            conn.execute(
                "INSERT INTO replication_record_attempts
                 SELECT source_generation,profile,knowledge,genesis,scope,mode,
                        ?1,2,100,130,'transport' FROM replication_listings",
                [id.bytes],
            )
            .unwrap();
        }
        seed(&mut conn);
        drop(conn);
        let backup = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &backup,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (backup, parent.id(), manual_parent.id())
    }

    const RESTORE_COVERAGE_TABLES: [&str; 11] = [
        "replication_record_coverage",
        "replication_record_coverage_queue",
        "replication_payload_coverage",
        "replication_payload_coverage_facts",
        "replication_validation_coverage",
        "replication_validation_coverage_queue",
        "replication_validation_coverage_evidence",
        "replication_public_payload_steps",
        "replication_public_payload_missing",
        "replication_public_record_steps",
        "replication_public_record_queue",
    ];

    fn backup_with_coverage(temp: &Temp) -> std::path::PathBuf {
        backup_with_coverage_and(temp, |_| {})
    }

    fn backup_with_coverage_and(
        temp: &Temp,
        seed: impl FnOnce(&mut Connection),
    ) -> std::path::PathBuf {
        use crate::replication::listing::{Mode, Scope, Selection};
        backup_with_fetch_progress_and(temp, |conn| {
            // 観測の公開許可は通常の管理操作で保存し、非許可のmodeも区別する。
            let genesis = crate::storage::tests::fixture();
            let selection = Selection {
                knowledge: Id {
                    kind: Kind::Knowledge,
                    bytes: genesis.identity().knowledge,
                },
                genesis: genesis.id(),
                scope: Scope::Public,
                mode: Mode::WithPayloads,
            };
            assert_eq!(
                RecordStore::set_source_freshness_disclosure(
                    &temp.data(),
                    &SourceName::parse("first").unwrap(),
                    selection,
                    true,
                )
                .unwrap(),
                Some(true)
            );
            // 取消し後も同期元の不透明IDと許可・取消し履歴は残る。
            let second = SourceName::parse("second").unwrap();
            for allowed in [true, false] {
                assert_eq!(
                    RecordStore::set_source_freshness_disclosure(
                        &temp.data(),
                        &second,
                        selection,
                        allowed,
                    )
                    .unwrap(),
                    Some(true)
                );
            }
            conn.execute_batch(
                "INSERT INTO replication_listings
                 SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        snapshot,expires_at,observed_at,record_ids FROM replication_listings;
                 INSERT INTO replication_record_coverage
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,
                        s.namespace,e.record_epoch,1,1,0,0,0
                 FROM replication_listings,storage_state s,evaluation_state e WHERE mode='metadata';
                 INSERT INTO replication_record_coverage_queue VALUES(1,zeroblob(32),0);
                 INSERT INTO replication_payload_coverage
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,
                        s.namespace,e.record_epoch,e.payload_epoch,2,0
                 FROM replication_listings,storage_state s,evaluation_state e WHERE mode='with_payloads';
                 INSERT INTO replication_payload_coverage_facts VALUES(1,zeroblob(32),0,'old stamp',0);
                 INSERT INTO replication_validation_coverage
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,
                        s.namespace,e.record_epoch,e.payload_epoch,e.generation,1,1,0,0,0,0
                 FROM replication_listings,storage_state s,evaluation_state e WHERE mode='metadata';
                 INSERT INTO replication_validation_coverage_queue VALUES(1,zeroblob(32),0);
                 INSERT INTO replication_validation_coverage_evidence VALUES(1,zeroblob(32),0,'old stamp');",
            )
            .unwrap();
            source_listing::prepare_public_coverage_schema_for_test(conn, PUBLIC_RECORD_SCHEMA_VERSION)
                .unwrap();
            conn.execute_batch(
                "INSERT INTO replication_public_payload_steps
                 (id,source_generation,profile,knowledge,genesis,scope,mode,namespace,position,missing)
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,zeroblob(32),2,1
                 FROM replication_public_scopes;
                 INSERT INTO replication_public_payload_missing VALUES(1,zeroblob(32));
                 INSERT INTO replication_public_record_steps
                 (id,source_generation,profile,knowledge,genesis,scope,mode,namespace,position,queued)
                 SELECT 1,source_generation,profile,knowledge,genesis,scope,mode,zeroblob(32),1,1
                 FROM replication_public_scopes;
                 INSERT INTO replication_public_record_queue VALUES(1,zeroblob(32),0);",
            )
            .unwrap();
            seed(conn);
        })
        .0
    }

    fn table_count(conn: &Connection, table: &str) -> usize {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    type PublicSourceScope = (i64, [u8; 32], [u8; 32], [u8; 32], String);

    fn public_source_scope(conn: &Connection) -> PublicSourceScope {
        conn.query_row(
            "SELECT a.source_generation,s.source_ref,a.knowledge,a.genesis,a.mode
             FROM replication_public_scopes a JOIN replication_public_sources s USING(source_generation)
             WHERE a.scope='public' AND a.profile=?1",
            [crate::record::PROFILE],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .unwrap()
    }

    #[test]
    fn restore_discards_old_coverage_without_losing_fetch_progress() {
        let temp = Temp::new();
        let source = backup_with_coverage(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let destination = temp.root.join("restore");
        let report =
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
        assert!(report.legacy_public_observations.is_empty());
        let conn = open_readonly_database(&destination);
        for table in RESTORE_COVERAGE_TABLES {
            assert_eq!(table_count(&original, table), 1, "{table}");
            assert_eq!(table_count(&conn, table), 0, "{table}");
        }
        assert_eq!(table_count(&conn, "replication_public_sources"), 2);
        assert_eq!(table_count(&conn, "replication_public_scopes"), 1);
        assert_eq!(public_source_scope(&conn), public_source_scope(&original));
        assert_eq!(public_source_scope(&conn).4, "with_payloads");
        let inherited: usize = conn
            .query_row(
                "SELECT count(*) FROM restored_publication_history p
                 JOIN history h ON h.generation=p.policy_generation
                 WHERE h.reason GLOB 'source_freshness_*'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(inherited, 3);
        for (table, count) in [
            ("replication_listings", 2),
            ("replication_parent_frontier", 3),
            ("replication_record_attempts", 2),
            ("records", 3),
        ] {
            assert_eq!(table_count(&conn, table), count, "{table}");
        }
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    // 試験用の一行だけを読取り専用の元DBから復元先に戻す。
    fn insert_saved_coverage_row(conn: &Connection, original: &Connection, table: &str) {
        let mut stmt = original
            .prepare(&format!("SELECT * FROM main.{table}"))
            .unwrap();
        let columns = stmt.column_count();
        let values = stmt
            .query_row([], |row| {
                (0..columns)
                    .map(|index| row.get::<_, rusqlite::types::Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        let placeholders = vec!["?"; columns].join(",");
        assert_eq!(
            conn.execute(
                &format!("INSERT INTO main.{table} VALUES({placeholders})"),
                rusqlite::params_from_iter(values.iter()),
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn ordinary_restore_rechecks_discarded_coverage_without_repair() {
        let temp = Temp::new();
        let source = backup_with_coverage(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (table, rebuilt) in [
            ("replication_record_coverage", false),
            ("replication_payload_coverage", true),
            ("replication_validation_coverage", false),
            ("replication_public_payload_steps", true),
            ("replication_public_record_steps", false),
        ] {
            let destination = temp.root.join(table);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_coverage_empty(&conn, deadline).unwrap();
            // 参照先を保持したまま旧集計だけを復活させ、局所外部キー違反で止めない。
            insert_saved_coverage_row(&conn, &original, table);
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            assert!(matches!(
                check_ordinary_coverage_empty(&conn, deadline),
                Err(StorageError::Corrupt)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }

        // 構造異常はnamespace変更前、除去不足は確定前に拒否して全変更を巻き戻す。
        for (name, layout) in [("coverage-layout", true), ("coverage-row", false)] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let result = mark_restore_for_review_with_checks(
                &mut conn,
                deadline,
                TEST_BACKUP_TIME,
                |_| Ok(()),
                |tx| {
                    if layout {
                        tx.execute_batch("DROP INDEX replication_record_coverage_pending")?;
                    }
                    check_ordinary_source_layout(tx, &original, false, deadline)
                },
                |tx, prepared| {
                    assert!(prepared);
                    insert_saved_coverage_row(tx, &original, "replication_record_coverage");
                    check_ordinary_coverage_empty(tx, deadline)
                },
            );
            if layout {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            for table in RESTORE_COVERAGE_TABLES {
                assert_eq!(table_count(&conn, table), 1, "{table}");
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_coverage_layout_rejects_unknown_dependencies() {
        let make = || {
            let mut conn = Connection::open_in_memory().unwrap();
            let tx = conn.transaction().unwrap();
            source_listing::prepare_ordinary_reference_schema(&tx, PUBLIC_RECORD_SCHEMA_VERSION)
                .unwrap();
            tx.commit().unwrap();
            conn
        };
        let original = make();
        let mut conn = make();
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
        for damage in [
            "CREATE INDEX extra_coverage_index ON replication_payload_coverage(cursor)",
            "DROP TRIGGER replication_public_record_visibility",
            "CREATE TRIGGER extra_coverage_trigger AFTER INSERT ON records
             BEGIN DELETE FROM replication_validation_coverage_evidence; END",
            "CREATE VIEW extra_coverage_view AS SELECT * FROM replication_public_record_queue",
            "CREATE TABLE extra_coverage_child (
                 coverage INTEGER REFERENCES replication_record_coverage(id))",
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(damage).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                check_ordinary_source_layout(&tx, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.rollback().unwrap();
        }
        check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
        original
            .execute_batch("DROP INDEX replication_public_record_pending")
            .unwrap();
        conn.execute_batch("DROP INDEX replication_public_record_pending")
            .unwrap();
        assert!(matches!(
            check_ordinary_source_layout(&conn, &original, false, deadline),
            Err(StorageError::UnsupportedFormat)
        ));
    }

    #[test]
    fn ordinary_restore_preserves_coverage_during_candidate_staging() {
        let temp = Temp::new();
        let source = backup_with_coverage_and(&temp, |conn| {
            // 掲載IDを変えると通常triggerで公開用集計が消えるため、
            // 長さが正しい不正snapshotだけで候補を作る。
            conn.execute_batch(
                "UPDATE replication_listings SET snapshot='xx1_'||substr(snapshot,5)
                 WHERE mode='metadata'",
            )
            .unwrap();
        });
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let destination = temp.root.join("candidate-rollback");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let deadline = Instant::now() + TIMEOUT;
        assert!(matches!(
            mark_restore_for_review_with_checks(
                &mut conn,
                deadline,
                TEST_BACKUP_TIME,
                |_| Ok(()),
                |tx| check_ordinary_source_layout(tx, &original, false, deadline),
                |tx, prepared| {
                    assert!(!prepared);
                    check_ordinary_source_layout(tx, &original, true, deadline)?;
                    check_ordinary_storage_layout(tx, &original, true, false, deadline)?;
                    check_candidate_coverage_copy(tx, &original, deadline)?;
                    tx.execute("DELETE FROM replication_public_record_queue", [])?;
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    check_candidate_coverage_copy(tx, &original, deadline)
                }
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), identity);
        check_candidate_coverage_copy(&conn, &original, deadline).unwrap();
        conn.close().unwrap();
        assert!(!destination.join("lock").exists());

        let destination = temp.root.join("candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_staging_database_for_check(&destination);
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_source_layout(&conn, &original, true, deadline).unwrap();
        check_ordinary_storage_layout(&conn, &original, true, false, deadline).unwrap();
        check_candidate_coverage_copy(&conn, &original, deadline).unwrap();
        for table in RESTORE_COVERAGE_TABLES {
            assert_eq!(table_count(&conn, table), 1, "{table}");
        }
        conn.close().unwrap();
        assert!(!destination.join("lock").exists());
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn restore_accepts_legacy_public_observation_history_before_detailed_changes() {
        let temp = Temp::new();
        let source = backup_with_coverage(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, legacy_history) in [
            (
                "legacy-only",
                "UPDATE history SET reason=substr(reason,1,instr(reason,':')-1)
                 WHERE reason GLOB 'source_freshness_*'",
            ),
            (
                "legacy-grants",
                "UPDATE history SET reason='source_freshness_disclosed'
                 WHERE reason GLOB 'source_freshness_disclosed:*'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(legacy_history).unwrap();
            let saved = public_source_scope(&conn);
            let (_, _, _, reviews) =
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME)
                    .unwrap();
            assert_eq!(reviews.len(), 1);
            let review = &reviews[0];
            assert_eq!(review.source_generation, saved.0);
            assert_eq!(review.source_name, "first");
            assert_eq!(review.source_url, "https://example.org/api");
            assert_eq!(review.source_ref, saved.1);
            assert_eq!(review.profile, crate::record::PROFILE);
            assert_eq!(review.selection.knowledge.bytes, saved.2);
            assert_eq!(review.selection.genesis.bytes, saved.3);
            assert_eq!(review.selection.scope.as_str(), "public");
            assert_eq!(review.selection.mode.as_str(), saved.4);
            assert_eq!(public_source_scope(&conn), saved);
            assert_eq!(table_count(&conn, "replication_public_sources"), 2);
            assert_eq!(table_count(&conn, "replication_public_scopes"), 1);
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_reports_only_active_legacy_public_observation_scopes() {
        use crate::replication::listing::{Mode, Scope, Selection};
        let temp = Temp::new();
        let genesis = crate::storage::tests::fixture();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: genesis.identity().knowledge,
            },
            genesis: genesis.id(),
            scope: Scope::Public,
            mode: Mode::WithPayloads,
        };
        let source = backup_with_fetch_progress_and(&temp, |conn| {
            let first = SourceName::parse("first").unwrap();
            let second = SourceName::parse("second").unwrap();
            for name in [&first, &second] {
                assert_eq!(
                    RecordStore::set_source_freshness_disclosure(
                        &temp.data(),
                        name,
                        selection,
                        true,
                    )
                    .unwrap(),
                    Some(true)
                );
            }
            conn.execute_batch(
                "UPDATE history SET reason='source_freshness_disclosed'
                 WHERE reason GLOB 'source_freshness_disclosed:*'",
            )
            .unwrap();
            // 同じKnowledgeの旧許可を一件取消し、別modeの詳細許可を追加する。
            assert_eq!(
                RecordStore::set_source_freshness_disclosure(
                    &temp.data(),
                    &second,
                    selection,
                    false,
                )
                .unwrap(),
                Some(true)
            );
            let detailed = Selection {
                mode: Mode::Metadata,
                ..selection
            };
            assert_eq!(
                RecordStore::set_source_freshness_disclosure(&temp.data(), &first, detailed, true,)
                    .unwrap(),
                Some(true)
            );
        })
        .0;
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let expected: (i64, [u8; 32]) = original
            .query_row(
                "SELECT r.generation,s.source_ref FROM replication_sources r
                 JOIN replication_public_sources s ON s.source_generation=r.generation
                 WHERE r.name='first'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let destination = temp.root.join("legacy-review");
        let report =
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
        assert_eq!(
            report.legacy_public_observations,
            vec![LegacyPublicObservationReview {
                source_generation: expected.0,
                source_name: "first".into(),
                source_url: "https://example.org/api".into(),
                profile: crate::record::PROFILE,
                selection,
                source_ref: expected.1,
            }]
        );
        let conn = open_readonly_database(&destination);
        assert_eq!(table_count(&conn, "replication_public_scopes"), 2);
        assert_eq!(table_count(&conn, "replication_public_sources"), 2);
        assert_eq!(
            table_count(&conn, "history"),
            table_count(&original, "history") + 1
        );
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert!(RecordStore::open(&destination, Limits::default()).is_err());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_inconsistent_public_observation_permissions() {
        let temp = Temp::new();
        let source = backup_with_coverage(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "profile",
                "UPDATE replication_public_scopes SET profile='other'",
            ),
            (
                "knowledge",
                "UPDATE replication_public_scopes SET knowledge=zeroblob(32)",
            ),
            ("missing-scope", "DELETE FROM replication_public_scopes"),
            (
                "extra-scope",
                "INSERT INTO replication_public_scopes
                 SELECT source_generation,profile,knowledge,genesis,scope,'metadata'
                 FROM replication_public_scopes",
            ),
            (
                "mode-swap",
                "UPDATE replication_public_scopes SET mode='metadata'",
            ),
            (
                "genesis-swap",
                "UPDATE replication_public_scopes SET genesis=zeroblob(32)",
            ),
            (
                "source-swap",
                "UPDATE replication_public_scopes SET source_generation=(
                    SELECT generation FROM replication_sources WHERE name='second')",
            ),
            (
                "withdrawn-reference",
                "UPDATE replication_public_sources SET source_ref=zeroblob(32)
                 WHERE source_generation=(SELECT generation FROM replication_sources WHERE name='second')",
            ),
            (
                "scope-swap",
                "UPDATE replication_public_scopes SET scope='untrusted'",
            ),
            (
                "audit-repeat",
                "UPDATE history SET reason=replace(reason,'withdrawn','disclosed')
                 WHERE reason GLOB 'source_freshness_withdrawn:*'",
            ),
            (
                "legacy-after-detail",
                "UPDATE history SET reason='source_freshness_withdrawn'
                 WHERE reason GLOB 'source_freshness_withdrawn:*'",
            ),
            (
                "missing-grant",
                "DELETE FROM history WHERE reason GLOB 'source_freshness_disclosed:*'",
            ),
            (
                "audit-state",
                "UPDATE history SET old_state='running' WHERE reason GLOB 'source_freshness_withdrawn:*'",
            ),
            (
                "audit-time",
                "UPDATE history SET at='invalid' WHERE reason GLOB 'source_freshness_withdrawn:*'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            // 外部キーを無効化せず、派生集計を先に試験用コピーから除く。
            // 許可と監査の不一致そのものを復元検査に渡す。
            conn.execute_batch(
                "DELETE FROM replication_public_payload_missing;
                 DELETE FROM replication_public_record_queue;
                 DELETE FROM replication_public_payload_steps;
                 DELETE FROM replication_public_record_steps;",
            )
            .unwrap();
            conn.execute_batch(damage)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let violations: usize = conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(violations, 0, "{name}");
            let original = stored_identity(&conn);
            let result =
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME);
            assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            assert_eq!(stored_identity(&conn), original);
            assert_eq!(table_count(&conn, "replication_record_attempts"), 2);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_unexpected_coverage_trigger_without_discarding_progress() {
        let temp = Temp::new();
        let source = backup_with_coverage(&temp);
        let saved_scope = public_source_scope(&open_readonly_database(&source));
        for table in [
            "replication_validation_coverage",
            "replication_public_record_steps",
        ] {
            let destination = temp.root.join(table);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&format!(
                "CREATE TRIGGER unexpected BEFORE DELETE ON {table}
                 BEGIN DELETE FROM replication_record_attempts; END;"
            ))
            .unwrap();
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stored_identity(&conn), original);
            for table in RESTORE_COVERAGE_TABLES {
                assert_eq!(table_count(&conn, table), 1, "{table}");
            }
            assert_eq!(table_count(&conn, "replication_record_attempts"), 2);
            assert_eq!(public_source_scope(&conn), saved_scope);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn restored_fetch_progress_preserves_signed_frontier_and_manual_retry() {
        let temp = Temp::new();
        let (source, parent, manual_parent) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        for id in [parent, manual_parent] {
            let attempt: (u32, i64, i64, String) = conn
                .query_row(
                    "SELECT attempts,last_at,next_at,reason FROM replication_record_attempts
                     WHERE record_id=?1",
                    [id.bytes],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(attempt, (2, 100, 130, "transport".into()));
        }
        let frontier: (u32, u32) = conn
            .query_row(
                "SELECT depth,state FROM replication_parent_frontier WHERE record_id=?1",
                [parent.bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(frontier, (1, 0));
        let count: u32 = conn
            .query_row(
                "SELECT count(*) FROM replication_parent_frontier",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_unconfirmed_parent_frontier_and_retry_before_identity_change() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "root",
                "UPDATE replication_parent_frontier SET root_id=zeroblob(32)",
            ),
            (
                "depth",
                "UPDATE replication_parent_frontier SET depth=2 WHERE state=0",
            ),
            (
                "edge",
                "UPDATE replication_parent_frontier SET record_id=zeroblob(32) WHERE state=0",
            ),
            (
                "omitted-parent",
                "DELETE FROM replication_parent_frontier WHERE state=0",
            ),
            (
                "false-expansion",
                "UPDATE replication_parent_frontier SET state=1 WHERE state=0",
            ),
            (
                "false-rejection",
                "UPDATE replication_parent_frontier SET state=2 WHERE depth=0",
            ),
            (
                "retry",
                "UPDATE replication_record_attempts SET record_id=zeroblob(32)
                 WHERE record_id NOT IN (SELECT record_id FROM replication_parent_frontier)",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let sources: Vec<i64> = conn
                .prepare("SELECT generation FROM replication_sources")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(matches!(
                source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    Instant::now() + TIMEOUT,
                ),
                Err(StorageError::Corrupt)
            ));
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_fetch_evidence_is_independent_and_scoped() {
        let temp = Temp::new();
        let (source, parent, manual_parent) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let version = source_registry::schema_version(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO replication_listings
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    snapshot,expires_at,observed_at,record_ids FROM replication_listings;
             INSERT INTO replication_parent_frontier
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    root_id,record_id,depth,kind,state FROM replication_parent_frontier;
             INSERT INTO replication_record_attempts
             SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                    record_id,attempts,last_at,next_at,reason FROM replication_record_attempts;
             UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata';",
        )
        .unwrap();
        conn.execute(
            "UPDATE replication_record_attempts SET attempts=4,next_at=NULL
             WHERE mode='metadata' AND record_id=?1",
            [manual_parent.bytes],
        )
        .unwrap();
        let sources =
            source_registry::checked_generations(&conn, Instant::now() + TIMEOUT).unwrap();
        let report = source_listing::checked_restore_listings(
            &conn,
            &sources,
            TEST_BACKUP_TIME,
            Instant::now() + TIMEOUT,
        )
        .unwrap();
        assert!(matches!(
            mark_restore_for_review_with_capacity(
                &mut conn,
                Instant::now() + TIMEOUT,
                TEST_BACKUP_TIME,
                |bytes| {
                    // 一覧168、親探索3*64、再試行2*(32+9)bytesと6行の余裕。
                    assert_eq!(bytes, 4 * (168 + 3 * 64 + 2 * 41) + 6 * 4096);
                    Err(StorageError::Capacity)
                },
            ),
            Err(StorageError::Capacity)
        ));
        assert_eq!(stored_identity(&conn), identity);
        assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
        assert!(
            !conn
                .prepare("SELECT 1 FROM sqlite_schema WHERE name GLOB 'restore_relist_*'")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::RestoreRelistPending)
        ));
        for damage in [
            "UPDATE restore_relist_frontier_evidence SET depth=depth+1",
            "UPDATE restore_relist_attempt_evidence SET reason='budget'",
        ] {
            conn.execute_batch("SAVEPOINT evidence_damage").unwrap();
            conn.execute_batch(damage).unwrap();
            assert!(matches!(
                source_listing::check_relist_staging_evidence(
                    &conn,
                    version,
                    &report,
                    Instant::now() + TIMEOUT,
                ),
                Err(StorageError::Corrupt)
            ));
            conn.execute_batch("ROLLBACK TO evidence_damage; RELEASE evidence_damage")
                .unwrap();
        }
        assert_eq!(table_count(&conn, "restore_relist_frontier_evidence"), 3);
        assert_eq!(table_count(&conn, "restore_relist_attempt_evidence"), 2);
        let matched: u32 = conn
            .query_row(
                "SELECT count(*) FROM restore_relist_frontier_evidence e
                 JOIN replication_parent_frontier f
                 USING(source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id)
                 WHERE e.mode='metadata' AND e.depth=f.depth AND e.kind=f.kind AND e.state=f.state
                   AND e.original_schema_version=?1",
                [version],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matched, 3);
        let matched: u32 = conn
            .query_row(
                "SELECT count(*) FROM restore_relist_attempt_evidence e
                 JOIN replication_record_attempts a
                 USING(source_generation,profile,knowledge,genesis,scope,mode,record_id)
                 WHERE e.mode='metadata' AND e.attempts=a.attempts AND e.last_at=a.last_at
                   AND e.next_at IS a.next_at AND e.reason=a.reason AND e.original_schema_version=?1",
                [version],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matched, 2);
        assert_eq!(table_count(&conn, "replication_parent_frontier"), 6);
        assert_eq!(table_count(&conn, "replication_record_attempts"), 4);
        // 破棄用領域のみで旧取得台帳・一覧・候補を除去しても保全記録が残る。
        conn.execute_batch(
            "DELETE FROM replication_parent_frontier WHERE mode='metadata';
             DELETE FROM replication_record_attempts WHERE mode='metadata';
             DROP TABLE restore_relist_candidates;
             DELETE FROM replication_listings WHERE mode='metadata';
             DROP TABLE restore_relist_listing_evidence;
             DROP TABLE restore_relist_observation_evidence;
             DROP TABLE restore_relist_page_evidence;
             DROP TABLE restore_relist_progress_evidence;
             DROP TABLE restore_relist_schedule_evidence;",
        )
        .unwrap();
        assert_eq!(table_count(&conn, "replication_parent_frontier"), 3);
        assert_eq!(table_count(&conn, "replication_record_attempts"), 2);
        assert_eq!(
            conn.query_row(
                "SELECT depth,state FROM restore_relist_frontier_evidence WHERE record_id=?1",
                [parent.bytes],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)),
            )
            .unwrap(),
            (1, 0)
        );
        for (id, attempts, next_at) in [(parent, 2, Some(130)), (manual_parent, 4, None)] {
            let saved: (u32, i64, Option<i64>, String) = conn
                .query_row(
                    "SELECT attempts,last_at,next_at,reason FROM restore_relist_attempt_evidence
                     WHERE record_id=?1",
                    [id.bytes],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(saved, (attempts, 100, next_at, "transport".into()));
        }
        conn.pragma_update(None, "user_version", version).unwrap();
        conn.execute_batch("SAVEPOINT guard_one; DROP TABLE restore_relist_attempt_evidence;")
            .unwrap();
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        conn.execute_batch(
            "ROLLBACK TO guard_one; RELEASE guard_one; DROP TABLE restore_relist_frontier_evidence;",
        )
        .unwrap();
        assert!(matches!(
            check_format(&conn, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_relist_checks_parent_edges_and_attempt_state_before_staging() {
        let temp = Temp::new();
        let (source, parent, manual_parent) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            ("valid-ledgers", ""),
            (
                "bad-depth",
                "UPDATE replication_parent_frontier SET depth=2 WHERE state=0",
            ),
            (
                "bad-edge",
                "UPDATE replication_parent_frontier SET record_id=zeroblob(32) WHERE state=0",
            ),
            (
                "missing-parent",
                "DELETE FROM replication_parent_frontier WHERE state=0",
            ),
            (
                "invalid-attempt",
                "UPDATE replication_record_attempts SET reason='http_403'",
            ),
            (
                "invalid-time",
                "UPDATE replication_record_attempts SET next_at=9223372036854775807",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch("UPDATE replication_listings SET record_ids=zeroblob(64)")
                .unwrap();
            conn.execute_batch(damage).unwrap();
            let violations: u32 = conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(violations, 0, "{name}");
            let identity = stored_identity(&conn);
            let version = source_registry::schema_version(&conn).unwrap();
            let result =
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME);
            assert_eq!(stored_identity(&conn), identity);
            assert!(!destination.join("lock").exists());
            if name == "valid-ledgers" {
                assert!(matches!(result, Err(StorageError::RestoreRelistPending)));
                drop(conn);
                let conn = open_readonly_database(&destination);
                assert_eq!(table_count(&conn, "restore_relist_candidates"), 1);
                assert_eq!(table_count(&conn, "replication_parent_frontier"), 3);
                for id in [parent, manual_parent] {
                    let saved: (u32, i64, i64, String) = conn
                        .query_row(
                            "SELECT attempts,last_at,next_at,reason FROM replication_record_attempts
                             WHERE record_id=?1",
                            [id.bytes],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                        )
                        .unwrap();
                    assert_eq!(saved, (2, 100, 130, "transport".into()));
                }
                assert_eq!(
                    source_registry::schema_version(&conn).unwrap(),
                    RELIST_STAGING_VERSION
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                assert!(
                    !conn
                        .prepare("SELECT 1 FROM sqlite_schema WHERE name GLOB 'restore_relist_*'")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
            }
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_preserves_record_attempt_outcomes_and_waits() {
        let temp = Temp::new();
        let (source, parent, manual_parent) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, saved) in [
            (
                "interrupted",
                "attempts=1,last_at=100,next_at=280,reason='in_progress'",
            ),
            (
                "exhausted",
                "attempts=4,last_at=100,next_at=NULL,reason='in_progress'",
            ),
            (
                "clock-reversed",
                "attempts=2,last_at=100,next_at=100,reason='transport'",
            ),
            (
                "http-retry",
                "attempts=3,last_at=100,next_at=250,reason='http_429'",
            ),
            (
                "http-blocked",
                "attempts=2,last_at=100,next_at=NULL,reason='http_403'",
            ),
            (
                "storage-blocked",
                "attempts=1,last_at=100,next_at=NULL,reason='storage_capacity'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&format!("UPDATE replication_record_attempts SET {saved}"))
                .unwrap();
            let read = |conn: &Connection, id: Id| -> (u32, i64, Option<i64>, String) {
                conn.query_row(
                    "SELECT attempts,last_at,next_at,reason FROM replication_record_attempts WHERE record_id=?1",
                    [id.bytes],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap()
            };
            let before = [read(&conn, parent), read(&conn, manual_parent)];
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME).unwrap();
            assert_eq!([read(&conn, parent), read(&conn, manual_parent)], before);
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_invalid_record_attempt_state_before_identity_change() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_fetch_progress(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            ("unknown", "reason='unknown'"),
            ("noncanonical-http", "reason='http_0429'"),
            ("successful-http", "reason='http_200'"),
            ("blocked-with-wait", "reason='http_403'"),
            ("retry-without-wait", "next_at=NULL"),
            ("bad-interruption", "reason='in_progress'"),
            ("unknown-clock", "last_at=253402300800,next_at=253402300830"),
            ("unreachable-clock", "next_at=9223372036854775807"),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&format!("UPDATE replication_record_attempts SET {damage}"))
                .unwrap();
            let violations = conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap();
            assert_eq!(violations, 0, "{name}");
            let original = stored_identity(&conn);
            assert!(
                matches!(
                    mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restored_source_registrations_keep_endpoint_permissions_and_generation() {
        let temp = Temp::new();
        let (source, expected) = backup_with_sources(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let generations =
            source_registry::checked_generations(&original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(generations.len(), expected.len());
        let destination = temp.root.join("restore");
        let report =
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::checked_generations(&conn, Instant::now() + TIMEOUT).unwrap(),
            generations
        );
        for entry in expected {
            let loaded = source_registry::load(&conn, entry.name()).unwrap();
            assert_eq!(loaded, Some(entry));
        }
        let inherited: Vec<i64> = conn
            .prepare("SELECT policy_generation FROM restored_publication_history WHERE restore_generation=?1 ORDER BY policy_generation")
            .unwrap()
            .query_map([report.generation], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(inherited, generations);
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        conn.execute("UPDATE storage_state SET namespace=randomblob(32)", [])
            .unwrap();
        assert!(matches!(
            source_registry::checked_generations(&conn, Instant::now() + TIMEOUT),
            Err(StorageError::Corrupt)
        ));
    }

    #[test]
    fn restore_rejects_changed_or_missing_source_registration_before_identity_change() {
        let temp = Temp::new();
        let (source, _) = backup_with_sources(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "url",
                "UPDATE replication_sources SET url='https://example.net' WHERE name='first'",
            ),
            (
                "ips",
                "UPDATE replication_sources SET permitted='10.0.0.1' WHERE name='first'",
            ),
            (
                "removed",
                "DELETE FROM replication_sources WHERE name='first'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    fn backup_with_schedules(temp: &Temp) -> std::path::PathBuf {
        use crate::replication::listing::{Mode, Scope, Selection};
        use std::num::NonZeroU32;
        let sources = register_sources(temp);
        let genesis = crate::storage::tests::fixture();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: genesis.identity().knowledge,
            },
            genesis: genesis.id(),
            scope: Scope::Public,
            mode: Mode::Metadata,
        };
        let payloads = Selection {
            mode: Mode::WithPayloads,
            ..selection
        };
        for (selected, interval) in [
            (selection, NonZeroU32::new(60)),
            (selection, NonZeroU32::new(120)),
            (payloads, NonZeroU32::new(90)),
            (payloads, None),
        ] {
            let status = RecordStore::set_source_schedule(
                &temp.data(),
                sources[0].name(),
                selected,
                interval,
            )
            .unwrap()
            .unwrap();
            assert!(status.changed);
        }
        let backup = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &backup,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        backup
    }

    #[test]
    fn ordinary_restore_rechecks_source_settings_without_repair() {
        use crate::replication::listing::{Mode, Scope, Selection};
        use std::num::NonZeroU32;

        let temp = Temp::new();
        let sources = register_sources(&temp);
        let genesis = crate::storage::tests::fixture();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: genesis.identity().knowledge,
            },
            genesis: genesis.id(),
            scope: Scope::Public,
            mode: Mode::Metadata,
        };
        assert!(
            RecordStore::set_source_schedule(
                &temp.data(),
                sources[0].name(),
                selection,
                NonZeroU32::new(120),
            )
            .unwrap()
            .unwrap()
            .changed
        );
        assert_eq!(
            RecordStore::set_source_freshness_disclosure(
                &temp.data(),
                sources[0].name(),
                selection,
                true,
            )
            .unwrap(),
            Some(true)
        );
        // 旧監査はKnowledge単位。個別modeの過去の真正性は束縛しない。
        let conn = Connection::open(temp.data().join(DB)).unwrap();
        conn.execute_batch(
            "UPDATE history SET reason='source_freshness_disclosed'
             WHERE reason GLOB 'source_freshness_disclosed:*'",
        )
        .unwrap();
        conn.close().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt) in [
            (
                "time",
                "UPDATE replication_schedules SET configured_at='2000-01-01T00:00:00.000Z'",
                true,
            ),
            (
                "mode",
                "UPDATE replication_public_scopes SET mode='with_payloads'",
                false,
            ),
            (
                "url",
                "UPDATE replication_sources SET url='https://example.net' WHERE name='first'",
                false,
            ),
            (
                "scope-missing",
                "DELETE FROM replication_public_scopes",
                true,
            ),
            (
                "ref",
                "UPDATE replication_public_sources SET source_ref=zeroblob(32)",
                false,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            assert_eq!(report.legacy_public_observations.len(), 1);
            let conn = Connection::open(destination.join(DB)).unwrap();
            check_ordinary_source_rows(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            assert_eq!(conn.execute(change, []).unwrap(), 1);
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            if matches!(name, "time" | "mode") {
                let deadline = Instant::now() + TIMEOUT;
                let generations = source_registry::checked_generations(&conn, deadline).unwrap();
                source_listing::checked_schedule_generations(&conn, &generations, deadline)
                    .unwrap();
                source_listing::checked_public_observations(&conn, &generations, deadline).unwrap();
            }
            assert!(matches!(
                check_ordinary_source_rows(&conn, &original, Instant::now() + TIMEOUT),
                Err(StorageError::Corrupt)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp.root.join(format!("rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute(
                    "UPDATE replication_public_scopes SET mode='with_payloads'",
                    [],
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_rows(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_rows(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_complete_listings_without_repair() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt, layout) in [
            (
                "expiry",
                "UPDATE replication_listings SET expires_at='2000-01-01T00:20:00.000Z'",
                false,
                false,
            ),
            ("missing", "DELETE FROM replication_listings", true, false),
            (
                "index",
                "CREATE INDEX extra_listing_index ON replication_listings(observed_at)",
                true,
                true,
            ),
            (
                "trigger",
                "CREATE TRIGGER extra_listing_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM replication_listings; END;",
                false,
                true,
            ),
            (
                "foreign-key",
                "CREATE TABLE extra_listing_child (
                     source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                     scope TEXT,mode TEXT,
                     FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                     REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
                 )",
                false,
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            if layout {
                assert!(matches!(
                    check_ordinary_source_layout(&conn, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
            } else {
                let sources = source_registry::checked_generations(&conn, deadline).unwrap();
                let checked = source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    deadline,
                )
                .unwrap();
                assert!(checked.unconfirmed.is_empty());
                assert!(matches!(
                    check_ordinary_source_rows(&conn, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
            }
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if layout {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp.root.join(format!("listing-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute(
                    "UPDATE replication_listings SET expires_at='2000-01-01T00:20:00.000Z'",
                    [],
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_rows(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_rows(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_listing_observations_without_repair() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt, layout) in [
            (
                "clock",
                "UPDATE replication_listing_observations
                 SET last_attempt_at='2000-01-01T00:00:00.000Z',
                     clock_floor='2000-01-01T00:03:00.000Z'",
                false,
                false,
            ),
            (
                "result",
                "UPDATE replication_listing_observations SET result='success',reason=NULL",
                true,
                false,
            ),
            (
                "reason",
                "UPDATE replication_listing_observations SET reason='interrupted_or_unconfirmed'",
                false,
                false,
            ),
            (
                "missing",
                "DELETE FROM replication_listing_observations",
                true,
                false,
            ),
            (
                "index",
                "CREATE INDEX extra_observation_index ON replication_listing_observations(clock_floor)",
                true,
                true,
            ),
            (
                "trigger",
                "CREATE TRIGGER extra_observation_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM replication_listing_observations; END;",
                false,
                true,
            ),
            (
                "foreign-key",
                "CREATE TABLE extra_observation_child (
                     source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                     scope TEXT,mode TEXT,
                     FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                     REFERENCES replication_listing_observations(
                         source_generation,profile,knowledge,genesis,scope,mode)
                 )",
                false,
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            if layout {
                assert!(matches!(
                    check_ordinary_source_layout(&conn, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
            } else {
                let sources = source_registry::checked_generations(&conn, deadline).unwrap();
                let checked = source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    deadline,
                )
                .unwrap();
                assert!(checked.unconfirmed.is_empty());
                assert!(matches!(
                    check_ordinary_source_rows(&conn, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
            }
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if layout {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp
                .root
                .join(format!("observation-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute(
                    "UPDATE replication_listing_observations SET reason='interrupted_or_unconfirmed'",
                    [],
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_rows(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_rows(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_acquisition_ledgers_without_repair() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_fetch_progress(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt, layout) in [
            (
                "retry-time",
                "UPDATE replication_record_attempts SET last_at=101,next_at=131",
                false,
                false,
            ),
            (
                "retry-reason",
                "UPDATE replication_record_attempts SET reason='http_503'",
                true,
                false,
            ),
            (
                "retry-missing",
                "DELETE FROM replication_record_attempts",
                false,
                false,
            ),
            (
                "frontier-missing",
                "DELETE FROM replication_parent_frontier",
                true,
                false,
            ),
            (
                "frontier-index",
                "DROP INDEX replication_parent_ready",
                true,
                true,
            ),
            (
                "retry-trigger",
                "CREATE TRIGGER extra_retry_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM replication_record_attempts; END;",
                false,
                true,
            ),
            (
                "frontier-foreign-key",
                "CREATE TABLE extra_frontier_child (
                     source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                     scope TEXT,mode TEXT,root_id BLOB,record_id BLOB,
                     FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id)
                     REFERENCES replication_parent_frontier(
                         source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id)
                 )",
                false,
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            if layout {
                assert!(matches!(
                    check_ordinary_source_layout(&conn, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
            } else {
                let sources = source_registry::checked_generations(&conn, deadline).unwrap();
                let checked = source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    deadline,
                )
                .unwrap();
                assert!(checked.unconfirmed.is_empty());
                source_listing::checked_record_attempts(&conn, &sources, deadline).unwrap();
                assert!(matches!(
                    check_ordinary_source_rows(&conn, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
            }
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if layout {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp
                .root
                .join(format!("acquisition-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute(
                    "UPDATE replication_record_attempts SET reason='http_503'",
                    [],
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_rows(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_rows(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_preserves_acquisition_ledgers_during_candidate_staging() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_fetch_progress_and(&temp, |conn| {
            conn.execute(
                "UPDATE replication_listings SET record_ids=zeroblob(64)",
                [],
            )
            .unwrap();
        });
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, damage) in [
            (
                "retry",
                "UPDATE replication_record_attempts SET reason='http_503'",
            ),
            ("frontier", "DELETE FROM replication_parent_frontier"),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| check_ordinary_source_copy(tx, &original, deadline),
                    |tx, prepared| {
                        assert!(!prepared);
                        check_ordinary_source_layout(tx, &original, true, deadline)?;
                        check_ordinary_source_copy(tx, &original, deadline)?;
                        tx.execute_batch(damage)?;
                        assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                        check_ordinary_source_copy(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            check_ordinary_source_copy(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_schedule_attempts_without_repair() {
        let temp = Temp::new();
        let source = backup_with_schedule_attempt_mode(
            &temp,
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            crate::replication::listing::Mode::WithPayloads,
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt, layout) in [
            (
                "attempt-time",
                "UPDATE replication_schedule_attempts SET last_clock=last_clock+1,
                 next_attempt=next_attempt+1",
                false,
                false,
            ),
            (
                "attempt-outcome",
                "UPDATE replication_schedule_attempts SET outcome='partial'",
                true,
                false,
            ),
            (
                "attempt-snapshot",
                "UPDATE replication_schedule_attempts SET record_snapshot=NULL",
                false,
                false,
            ),
            (
                "parent-phase",
                "UPDATE replication_schedule_attempts SET parent_index=0,parent_owned=1,
                 outcome='running'",
                false,
                false,
            ),
            (
                "payload-phase",
                "UPDATE replication_schedule_attempts SET payload_index=0,payload_attempts=2,
                 outcome='partial',next_attempt=last_clock+30",
                true,
                false,
            ),
            (
                "evaluation-phase",
                "UPDATE replication_schedule_attempts SET payload_index=2,evaluation=1",
                false,
                false,
            ),
            (
                "attempt-missing",
                "DELETE FROM replication_schedule_attempts",
                false,
                false,
            ),
            (
                "attempt-index",
                "CREATE INDEX extra_schedule_attempt_index ON replication_schedule_attempts(last_clock)",
                true,
                true,
            ),
            (
                "attempt-trigger",
                "DROP TRIGGER replication_schedule_payload_removed",
                false,
                true,
            ),
            (
                "attempt-view",
                "CREATE VIEW extra_schedule_attempt_view AS SELECT * FROM replication_schedule_attempts",
                false,
                true,
            ),
            (
                "attempt-foreign-key",
                "CREATE TABLE extra_schedule_attempt_child (
                     source_generation INTEGER,profile TEXT,knowledge BLOB,genesis BLOB,
                     scope TEXT,mode TEXT,
                     FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                     REFERENCES replication_schedule_attempts(
                         source_generation,profile,knowledge,genesis,scope,mode)
                 )",
                false,
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            if layout {
                assert!(matches!(
                    check_ordinary_source_layout(&conn, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
            } else {
                let sources = source_registry::checked_generations(&conn, deadline).unwrap();
                let checked = source_listing::checked_restore_listings(
                    &conn,
                    &sources,
                    TEST_BACKUP_TIME,
                    deadline,
                )
                .unwrap();
                assert!(checked.unconfirmed.is_empty());
                source_listing::checked_schedule_attempts(&conn, &sources, &[], deadline).unwrap();
                assert!(matches!(
                    check_ordinary_source_rows(&conn, &original, deadline),
                    Err(StorageError::Corrupt)
                ));
            }
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if layout {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp
                .root
                .join(format!("schedule-attempt-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute(
                    "UPDATE replication_schedule_attempts SET outcome='partial'",
                    [],
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_rows(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_rows(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_rows(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_preserves_schedule_attempts_during_candidate_staging() {
        let temp = Temp::new();
        let source = backup_with_schedule_attempt_and(
            &temp,
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            crate::replication::listing::Mode::Metadata,
            |conn| {
                conn.execute_batch(
                    "UPDATE replication_listings SET record_ids=zeroblob(64);
                     UPDATE replication_schedule_attempts SET record_snapshot=(
                         SELECT snapshot FROM replication_listings WHERE mode='metadata');",
                )
                .unwrap();
            },
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, damage) in [
            (
                "attempt-time",
                "UPDATE replication_schedule_attempts SET last_clock=last_clock+1,
                 next_attempt=next_attempt+1",
            ),
            (
                "attempt-missing",
                "DELETE FROM replication_schedule_attempts",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| check_ordinary_source_copy(tx, &original, deadline),
                    |tx, prepared| {
                        assert!(!prepared);
                        check_ordinary_source_layout(tx, &original, true, deadline)?;
                        check_ordinary_source_copy(tx, &original, deadline)?;
                        tx.execute_batch(damage)?;
                        assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                        check_ordinary_source_copy(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            check_ordinary_source_copy(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_staging_database_for_check(&destination);
        assert_eq!(table_count(&conn, "replication_schedule_attempts"), 1);
        assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 1);
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_source_layout(&conn, &original, true, deadline).unwrap();
        check_ordinary_source_copy(&conn, &original, deadline).unwrap();
        conn.close().unwrap();
        assert!(!destination.join("lock").exists());
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_progress_result_at_same_clock_without_repair() {
        let temp = Temp::new();
        let source = backup_with_listings(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, damage, rebuilt) in [
            (
                "missing",
                "DELETE FROM replication_listing_pages WHERE progress=1",
                false,
            ),
            (
                "changed",
                "UPDATE replication_listing_progress SET page_size=3 WHERE id=1",
                true,
            ),
            (
                "page",
                "UPDATE replication_listing_pages SET ids=zeroblob(32) WHERE progress=1",
                false,
            ),
            (
                "expired",
                "INSERT INTO replication_listing_progress
                 SELECT 2,source_generation,profile,knowledge,genesis,scope,'with_payloads',
                        snapshot,'2000-01-01T00:10:00.000Z',started_at,page_size
                 FROM replication_listing_progress WHERE id=1;
                 INSERT INTO replication_listing_pages
                 SELECT 2,offset,cursor,ids FROM replication_listing_pages WHERE progress=1;",
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            let at = report.progress_checked_at.as_deref();
            assert!(at.is_some());
            assert_eq!(table_count(&conn, "replication_listing_progress"), 1);
            assert_eq!(table_count(&conn, "replication_listing_pages"), 1);
            check_ordinary_progress_result(&conn, &original, &report.backup, at, deadline).unwrap();
            // 別の判定時点で旧一覧が失効しても、元の判定時点の結果を書き換えない。
            for wrong in [None, Some("invalid"), Some("9999-01-01T00:00:00.000Z")] {
                assert!(matches!(
                    check_ordinary_progress_result(
                        &conn,
                        &original,
                        &report.backup,
                        wrong,
                        deadline
                    ),
                    Err(StorageError::Corrupt)
                ));
            }
            conn.execute_batch(damage).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                check_ordinary_progress_result(&conn, &original, &report.backup, at, deadline),
                Err(StorageError::Corrupt)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    at,
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("progress-rollback");
        let backup = prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let deadline = Instant::now() + TIMEOUT;
        assert!(matches!(
            mark_restore_for_review_with_clock(
                &mut conn,
                deadline,
                &backup.created_at,
                |_| Ok(()),
                |tx| check_ordinary_source_copy(tx, &original, deadline),
                |tx, review, at| {
                    assert!(review.is_some());
                    check_ordinary_progress_result(tx, &original, &backup, at, deadline)?;
                    assert_eq!(
                        tx.execute("DELETE FROM replication_listing_pages WHERE progress=1", [])?,
                        1
                    );
                    check_ordinary_progress_result(tx, &original, &backup, at, deadline)
                }
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), identity);
        check_ordinary_source_copy(&conn, &original, deadline).unwrap();
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_progress_copy_before_discard_or_staging() {
        for (candidate, before_review, change) in [
            (
                false,
                true,
                "UPDATE replication_listing_progress SET expires_at='9998-01-01T00:00:00.000Z'
                 WHERE id=1",
            ),
            (
                false,
                true,
                "UPDATE replication_listing_pages SET ids=zeroblob(32) WHERE progress=1",
            ),
            (
                true,
                false,
                "DELETE FROM replication_listing_pages WHERE progress=2",
            ),
            (
                true,
                false,
                "UPDATE replication_listing_progress SET expires_at='9998-01-01T00:00:00.000Z'
                 WHERE id=1",
            ),
            (
                true,
                false,
                "UPDATE replication_listing_observations SET reason='interrupted_or_unconfirmed'",
            ),
        ] {
            let temp = Temp::new();
            let source = if candidate {
                backup_with_listing_damage(
                    &temp,
                    "UPDATE replication_listings SET record_ids=zeroblob(64)",
                )
            } else {
                backup_with_listings(&temp)
            };
            let original_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            let destination = temp.root.join("restore");
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                assert_eq!(tx.execute(change, [])?, 1);
                assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                Ok(())
            };
            check_ordinary_source_copy(&conn, &original, deadline).unwrap();
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_copy(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(!prepared);
                        check_ordinary_source_layout(tx, &original, true, deadline)?;
                        check_ordinary_source_copy(tx, &original, deadline)?;
                        damage(tx)?;
                        check_ordinary_source_copy(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            check_ordinary_source_copy(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn ordinary_source_layout_rejects_wrong_complete_listing_limit() {
        for (version, expected, wrong) in [
            (COMPLETE_LISTING_SCHEMA_VERSION, "320000", "3200000"),
            (LISTING_PROGRESS_SCHEMA_VERSION, "3200000", "320000"),
        ] {
            let make = || {
                let mut conn = Connection::open_in_memory().unwrap();
                let tx = conn.transaction().unwrap();
                source_listing::prepare_ordinary_reference_schema(&tx, version).unwrap();
                tx.pragma_update(None, "user_version", version).unwrap();
                tx.commit().unwrap();
                conn
            };
            let original = make();
            let conn = make();
            let deadline = Instant::now() + TIMEOUT;
            let definition: String = original
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE name='replication_listings'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            // 旧版の実DDL（PR #286、#287）に保存された上限を直接確認する。
            assert!(definition.contains(&format!("length(record_ids)<={expected} AND")));
            let damage = |db: &Connection| {
                db.execute_batch("DROP TABLE replication_listings;")
                    .unwrap();
                db.execute_batch(&source_listing::SCHEMA.replace("3200000", wrong))
                    .unwrap();
            };
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            damage(&conn);
            assert!(matches!(
                check_ordinary_source_layout(&conn, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            // 元DBと保存先に同じ誤ったDDLがあっても受理しない。
            damage(&original);
            assert!(matches!(
                check_ordinary_source_layout(&conn, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
        }
    }

    #[test]
    fn ordinary_source_layout_distinguishes_supported_versions() {
        for version in PRE_REGISTRY_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
            let make = || {
                let mut conn = Connection::open_in_memory().unwrap();
                let tx = conn.transaction().unwrap();
                source_listing::prepare_ordinary_reference_schema(&tx, version).unwrap();
                tx.pragma_update(None, "user_version", version).unwrap();
                tx.commit().unwrap();
                conn
            };
            let original = make();
            let mut conn = make();
            let deadline = Instant::now() + TIMEOUT;
            source_registry::check_schema(&conn, version).unwrap();
            source_listing::check_schema(&conn, version).unwrap();
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            let tx = conn.transaction().unwrap();
            if version >= REGISTRY_SCHEMA_VERSION {
                tx.execute_batch(
                    "CREATE TABLE extra_source_child (
                         g INTEGER REFERENCES replication_sources(generation))",
                )
                .unwrap();
            } else {
                tx.execute_batch("CREATE VIEW replication_sources AS SELECT 1")
                    .unwrap();
            }
            assert!(matches!(
                check_ordinary_source_layout(&tx, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.rollback().unwrap();
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            let tx = conn.transaction().unwrap();
            if version < LISTING_OBSERVATION_SCHEMA_VERSION {
                tx.execute_batch("CREATE VIEW replication_listing_observations AS SELECT 1")
                    .unwrap();
            } else {
                tx.execute_batch("DROP TABLE replication_listing_observations")
                    .unwrap();
            }
            assert!(matches!(
                check_ordinary_source_layout(&tx, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.rollback().unwrap();
            for (table, since) in [
                (
                    "replication_parent_frontier",
                    PARENT_FRONTIER_SCHEMA_VERSION,
                ),
                ("replication_record_attempts", RECORD_RETRY_SCHEMA_VERSION),
                (
                    "replication_schedule_attempts",
                    SOURCE_ATTEMPT_SCHEMA_VERSION,
                ),
                (
                    "replication_record_coverage_queue",
                    RECORD_COVERAGE_SCHEMA_VERSION,
                ),
                (
                    "replication_payload_coverage_facts",
                    PAYLOAD_COVERAGE_SCHEMA_VERSION,
                ),
                (
                    "replication_validation_coverage_evidence",
                    VALIDATION_COVERAGE_SCHEMA_VERSION,
                ),
                (
                    "replication_public_payload_missing",
                    PUBLIC_PAYLOAD_SCHEMA_VERSION,
                ),
                (
                    "replication_public_record_queue",
                    PUBLIC_RECORD_SCHEMA_VERSION,
                ),
            ] {
                let tx = conn.transaction().unwrap();
                let change = if version < since {
                    format!("CREATE VIEW {table} AS SELECT 1")
                } else {
                    format!("DROP TABLE {table}")
                };
                tx.execute_batch(&change).unwrap();
                assert!(matches!(
                    check_ordinary_source_layout(&tx, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                tx.rollback().unwrap();
            }
            if version >= COMPLETE_LISTING_SCHEMA_VERSION {
                let tx = conn.transaction().unwrap();
                source_listing::prepare_staging_reference_schema(&tx).unwrap();
                tx.pragma_update(None, "user_version", RELIST_STAGING_VERSION)
                    .unwrap();
                check_ordinary_source_layout(&tx, &original, true, deadline).unwrap();
                assert!(matches!(
                    check_ordinary_source_layout(&tx, &original, false, deadline),
                    Err(StorageError::UnsupportedFormat)
                ));
                tx.rollback().unwrap();
            }
            original
                .execute_batch("CREATE VIEW extra_source_view AS SELECT * FROM replication_sources")
                .unwrap();
            assert!(matches!(
                check_ordinary_source_layout(&conn, &original, false, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
        }
    }

    #[test]
    fn ordinary_restore_rechecks_source_layout_without_repair() {
        let temp = Temp::new();
        let source = backup_with_schedules(&temp);
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        for (name, change, rebuilt) in [
            (
                "extra-index",
                "CREATE INDEX extra_source_index ON replication_sources(url)",
                false,
            ),
            (
                "extra-trigger",
                "CREATE TRIGGER extra_source_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM replication_schedules; END;",
                true,
            ),
            (
                "extra-view",
                "CREATE VIEW extra_source_view AS SELECT * FROM replication_public_scopes",
                false,
            ),
            (
                "extra-child",
                "CREATE TABLE extra_source_child (
                     g INTEGER REFERENCES replication_public_sources(source_generation))",
                true,
            ),
            (
                "extra-column",
                "ALTER TABLE replication_schedules ADD COLUMN extra TEXT",
                false,
            ),
            (
                "progress-index",
                "CREATE INDEX extra_progress_index ON replication_listing_progress(started_at)",
                false,
            ),
            (
                "page-trigger",
                "CREATE TRIGGER extra_page_trigger AFTER INSERT ON records
                 BEGIN DELETE FROM replication_listing_pages; END;",
                true,
            ),
            (
                "page-child",
                "CREATE TABLE extra_page_child (
                     id INTEGER,offset INTEGER,
                     FOREIGN KEY(id,offset) REFERENCES replication_listing_pages(progress,offset))",
                false,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(change).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                check_ordinary_source_layout(&conn, &original, false, Instant::now() + TIMEOUT),
                Err(StorageError::UnsupportedFormat)
            ));
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            assert!(matches!(
                check_reopened_ordinary_review(
                    &target,
                    &destination,
                    &verified,
                    rebuilt,
                    (report.namespace, report.generation),
                    report.progress_checked_at.as_deref(),
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        for before_review in [true, false] {
            let destination = temp.root.join(format!("layout-rollback-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            let damage = |tx: &Transaction<'_>| -> Result<()> {
                tx.execute_batch(
                    "CREATE VIEW extra_source_view AS SELECT * FROM replication_schedules",
                )?;
                Ok(())
            };
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx)?;
                        }
                        check_ordinary_source_layout(tx, &original, false, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx)?;
                        check_ordinary_source_layout(tx, &original, false, deadline)
                    }
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_source_layout(&conn, &original, false, deadline).unwrap();
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
    }

    #[test]
    fn ordinary_source_settings_rejects_unintroduced_table() {
        let temp = Temp::new();
        let (source, _) = backup_with_sources(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(
            source_registry::schema_version(&original).unwrap(),
            SCHEMA_VERSION
        );
        check_ordinary_source_rows(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        conn.execute_batch("CREATE TABLE replication_schedules (unexpected INTEGER)")
            .unwrap();
        assert!(matches!(
            check_ordinary_source_rows(&conn, &original, Instant::now() + TIMEOUT),
            Err(StorageError::Corrupt)
        ));
        conn.close().unwrap();
        original.close().unwrap();
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restored_schedule_preserves_setting_time_and_disabled_history() {
        let temp = Temp::new();
        let source = backup_with_schedules(&temp);
        let original = open_readonly_database(&source);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        let sources = source_registry::checked_generations(&original, deadline).unwrap();
        let history =
            source_listing::checked_schedule_generations(&original, &sources, deadline).unwrap();
        assert_eq!(history.len(), 4);
        let setting = |conn: &Connection| -> (String, u32, String) {
            conn.query_row(
                "SELECT mode,interval_seconds,configured_at FROM replication_schedules",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
        };
        let saved = setting(&original);
        assert_eq!((saved.0.as_str(), saved.1), ("metadata", 120));
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        assert_eq!(setting(&conn), saved);
        let count: u64 = conn
            .query_row("SELECT count(*) FROM replication_schedules", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            source_listing::checked_schedule_generations(&conn, &sources, Instant::now() + TIMEOUT)
                .unwrap(),
            history
        );
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_unconfirmed_schedule_before_identity_change() {
        let temp = Temp::new();
        let source = backup_with_schedules(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "interval",
                "UPDATE replication_schedules SET interval_seconds=1",
            ),
            (
                "time",
                "UPDATE replication_schedules SET configured_at='9999-01-01T00:00:00.000Z'",
            ),
            ("removed", "DELETE FROM replication_schedules"),
            (
                "history",
                "UPDATE history SET reason=replace(reason,':0:60',':1:60')
                 WHERE reason GLOB 'source_schedule:*:0:60'",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    fn backup_with_schedule_attempt(temp: &Temp, version: i64) -> std::path::PathBuf {
        backup_with_schedule_attempt_mode(
            temp,
            version,
            crate::replication::listing::Mode::Metadata,
        )
    }

    fn backup_with_schedule_attempt_mode(
        temp: &Temp,
        version: i64,
        mode: crate::replication::listing::Mode,
    ) -> std::path::PathBuf {
        backup_with_schedule_attempt_and(temp, version, mode, |_| {})
    }

    fn backup_with_schedule_attempt_and(
        temp: &Temp,
        version: i64,
        mode: crate::replication::listing::Mode,
        seed: impl FnOnce(&mut Connection),
    ) -> std::path::PathBuf {
        use crate::replication::listing::{Mode, Scope, Selection};
        use std::num::NonZeroU32;
        let genesis = crate::storage::tests::fixture();
        backup_with_fetch_progress_and(temp, |conn| {
            if mode == Mode::WithPayloads {
                conn.execute_batch(
                    "INSERT INTO replication_listings
                     SELECT source_generation,profile,knowledge,genesis,scope,'with_payloads',
                            snapshot,expires_at,observed_at,record_ids FROM replication_listings
                     WHERE mode='metadata'",
                )
                .unwrap();
            }
            let selection = Selection {
                knowledge: Id {
                    kind: Kind::Knowledge,
                    bytes: genesis.identity().knowledge,
                },
                genesis: genesis.id(),
                scope: Scope::Public,
                mode,
            };
            assert!(
                RecordStore::set_source_schedule(
                    &temp.data(),
                    &SourceName::parse("first").unwrap(),
                    selection,
                    NonZeroU32::new(120),
                )
                .unwrap()
                .unwrap()
                .changed
            );
            source_listing::prepare_attempt_schema_for_test(conn, version).unwrap();
            // 時計逆行を想定し、バックアップ点より後の試行時刻も元のまま保全する。
            conn.execute_batch(
                "INSERT INTO replication_schedule_attempts
                 (source_generation,profile,knowledge,genesis,scope,mode,last_clock,next_attempt,outcome)
                 SELECT source_generation,profile,knowledge,genesis,scope,mode,
                        unixepoch(configured_at)+3600,unixepoch(configured_at)+3660,'running'
                 FROM replication_schedules",
            )
            .unwrap();
            if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
                conn.execute_batch(
                    "UPDATE replication_schedule_attempts
                     SET record_snapshot=(SELECT snapshot FROM replication_listings
                                          WHERE mode=replication_schedule_attempts.mode),
                         next_attempt=last_clock+5,outcome='complete'",
                )
                .unwrap();
            }
            seed(conn);
        })
        .0
    }

    #[test]
    fn restore_preserves_schedule_attempt_time_and_snapshot_across_versions() {
        for version in [
            SOURCE_ATTEMPT_SCHEMA_VERSION,
            SOURCE_RECORD_PHASE_SCHEMA_VERSION,
            SOURCE_PARENT_PHASE_SCHEMA_VERSION,
            SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION,
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
        ] {
            let temp = Temp::new();
            let source = backup_with_schedule_attempt(&temp, version);
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            let saved = |conn: &Connection| -> (i64, i64, String) {
                conn.query_row(
                    "SELECT last_clock,next_attempt,outcome FROM replication_schedule_attempts",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap()
            };
            let destination = temp.root.join("restore");
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
            let conn = open_readonly_database(&destination);
            assert_eq!(saved(&conn), saved(&original));
            check_ordinary_source_rows(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
                let snapshot: String = conn
                    .query_row(
                        "SELECT record_snapshot FROM replication_schedule_attempts",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(snapshot, format!("st1_{}", "a".repeat(52)));
            }
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_rejects_invalid_schedule_attempt_before_identity_change() {
        let temp = Temp::new();
        let source = backup_with_schedule_attempt(&temp, SOURCE_EVALUATION_PHASE_SCHEMA_VERSION);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "zero-delay",
                "UPDATE replication_schedule_attempts SET next_attempt=last_clock",
            ),
            (
                "before-config",
                "UPDATE replication_schedule_attempts SET last_clock=0,next_attempt=5",
            ),
            (
                "bad-running-delay",
                "UPDATE replication_schedule_attempts SET outcome='running',next_attempt=last_clock+6",
            ),
            (
                "bad-failure-delay",
                "UPDATE replication_schedule_attempts
                 SET record_snapshot=NULL,outcome='failed',next_attempt=last_clock+5",
            ),
            (
                "failed-snapshot",
                "UPDATE replication_schedule_attempts
                 SET outcome='failed',next_attempt=last_clock+120",
            ),
            (
                "different-snapshot",
                "UPDATE replication_schedule_attempts
                 SET record_snapshot='st1_b'||substr(record_snapshot,6)",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let original = stored_identity(&conn);
            assert!(
                matches!(
                    mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_preserves_schedule_phase_positions() {
        use crate::replication::listing::Mode;
        for (version, mode, position) in [
            (
                SOURCE_PARENT_PHASE_SCHEMA_VERSION,
                Mode::Metadata,
                "parent_index=0,parent_owned=1,outcome='running'",
            ),
            (
                SOURCE_PARENT_PHASE_SCHEMA_VERSION,
                Mode::Metadata,
                "parent_index=2,parent_blocked=1,outcome='partial'",
            ),
            (
                SOURCE_PARENT_PHASE_SCHEMA_VERSION,
                Mode::Metadata,
                "parent_index=0,parent_owned=1,outcome='partial',next_attempt=last_clock+42",
            ),
            (
                SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION,
                Mode::WithPayloads,
                "payload_index=0,payload_attempts=2,outcome='partial',next_attempt=last_clock+30",
            ),
            (
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                Mode::WithPayloads,
                "payload_index=0,outcome='running',next_attempt=last_clock+120",
            ),
            (
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                Mode::Metadata,
                "evaluation=1",
            ),
            (
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                Mode::WithPayloads,
                "payload_index=2,evaluation=1",
            ),
        ] {
            let temp = Temp::new();
            let source = backup_with_schedule_attempt_mode(&temp, version, mode);
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let destination = temp.root.join("restore");
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(&format!(
                "UPDATE replication_schedule_attempts SET {position}"
            ))
            .unwrap();
            let sources: Vec<i64> = conn
                .prepare("SELECT generation FROM replication_sources")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let before = source_listing::checked_schedule_attempts(
                &conn,
                &sources,
                &[],
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME).unwrap();
            let after = source_listing::checked_schedule_attempts(
                &conn,
                &sources,
                &[],
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            assert!(before == after, "{position}");
            assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_relist_schedule_evidence_is_independent_across_versions() {
        use crate::replication::listing::Mode;
        for (version, position, phase) in [
            (SOURCE_ATTEMPT_SCHEMA_VERSION, "", [None; 7]),
            (SOURCE_RECORD_PHASE_SCHEMA_VERSION, "", [None; 7]),
            (
                SOURCE_PARENT_PHASE_SCHEMA_VERSION,
                "parent_index=0,parent_owned=1,outcome='running'",
                [Some(0), Some(0), Some(1), None, None, None, None],
            ),
            (
                SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION,
                "payload_index=0,payload_attempts=2,outcome='partial',next_attempt=last_clock+30",
                [None, Some(0), None, Some(0), Some(0), Some(2), None],
            ),
            (
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                "payload_index=2,evaluation=1",
                [None, Some(0), None, Some(2), Some(0), Some(0), Some(1)],
            ),
        ] {
            let temp = Temp::new();
            let source = backup_with_schedule_attempt_mode(&temp, version, Mode::WithPayloads);
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            // 正常な定期台帳が別範囲にある場合は保全表に複製しない。
            let absent = temp.root.join("absent");
            prepare_backup_restore(&source, &absent, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(absent.join(DB)).unwrap();
            conn.execute_batch(
                "UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='metadata'",
            )
            .unwrap();
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::RestoreRelistPending)
            ));
            assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 0);
            assert_eq!(table_count(&conn, "replication_schedule_attempts"), 1);
            drop(conn);

            let destination = temp.root.join("restore");
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(
                "UPDATE replication_listings SET record_ids=zeroblob(64) WHERE mode='with_payloads'",
            )
            .unwrap();
            let snapshot = if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
                conn.execute_batch(
                    "UPDATE replication_schedule_attempts SET record_snapshot=(SELECT snapshot
                     FROM replication_listings WHERE mode='with_payloads')",
                )
                .unwrap();
                Some(format!("st1_{}", "a".repeat(52)))
            } else {
                None
            };
            if !position.is_empty() {
                conn.execute_batch(&format!(
                    "UPDATE replication_schedule_attempts SET {position}"
                ))
                .unwrap();
            }
            let times: (i64, i64, String) = conn
                .query_row(
                    "SELECT last_clock,next_attempt,outcome FROM replication_schedule_attempts",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            let sources =
                source_registry::checked_generations(&conn, Instant::now() + TIMEOUT).unwrap();
            let report = source_listing::checked_restore_listings(
                &conn,
                &sources,
                TEST_BACKUP_TIME,
                Instant::now() + TIMEOUT,
            )
            .unwrap();
            let identity = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review_with_capacity(
                    &mut conn,
                    Instant::now() + TIMEOUT,
                    TEST_BACKUP_TIME,
                    |bytes| {
                        let text = times.2.len() + snapshot.as_ref().map_or(0, String::len);
                        assert_eq!(bytes, 4 * (168 + text as u64) + 2 * 4096);
                        Err(StorageError::Capacity)
                    },
                ),
                Err(StorageError::Capacity)
            ));
            assert_eq!(stored_identity(&conn), identity);
            assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
            assert!(
                !conn
                    .prepare("SELECT 1 FROM sqlite_schema WHERE name GLOB 'restore_relist_*'")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::RestoreRelistPending)
            ));
            assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 1);
            let backup = verify::verify_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            recheck_relist_staging(&mut conn, &backup, Instant::now() + TIMEOUT).unwrap();
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            conn.execute_batch(
                "SAVEPOINT evidence_damage;
                 UPDATE restore_relist_schedule_evidence SET next_attempt=next_attempt+1;",
            )
            .unwrap();
            assert!(matches!(
                source_listing::check_relist_staging_evidence(
                    &conn,
                    version,
                    &report,
                    Instant::now() + TIMEOUT,
                ),
                Err(StorageError::Corrupt)
            ));
            conn.execute_batch("ROLLBACK TO evidence_damage; RELEASE evidence_damage")
                .unwrap();
            // 破棄用領域で旧再開台帳を消しても元の値を保存する。
            conn.execute_batch(
                "DELETE FROM replication_schedule_attempts;
                 DROP TABLE restore_relist_candidates;
                 DROP TABLE restore_relist_listing_evidence;
                 DROP TABLE restore_relist_observation_evidence;
                 DROP TABLE restore_relist_page_evidence;
                 DROP TABLE restore_relist_progress_evidence;
                 DROP TABLE restore_relist_frontier_evidence;
                 DROP TABLE restore_relist_attempt_evidence;",
            )
            .unwrap();
            let preserved_times: (i64, i64, String) = conn
                .query_row(
                    "SELECT last_clock,next_attempt,outcome FROM restore_relist_schedule_evidence
                     WHERE mode='with_payloads' AND original_schema_version=?1",
                    [version],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(preserved_times, times);
            assert_eq!(
                conn.query_row(
                    "SELECT record_snapshot FROM restore_relist_schedule_evidence",
                    [],
                    |row| row.get::<_, Option<String>>(0),
                )
                .unwrap(),
                snapshot
            );
            assert_eq!(
                conn.query_row(
                    "SELECT parent_index,parent_blocked,parent_owned,payload_index,payload_blocked,
                            payload_attempts,evaluation FROM restore_relist_schedule_evidence",
                    [],
                    |row| {
                        let mut values = [None; 7];
                        for (index, value) in values.iter_mut().enumerate() {
                            *value = row.get::<_, Option<i64>>(index)?;
                        }
                        Ok(values)
                    },
                )
                .unwrap(),
                phase
            );
            conn.pragma_update(None, "user_version", version).unwrap();
            assert!(matches!(
                check_format(&conn, SqlInspectionBudget::default()),
                Err(StorageError::UnsupportedFormat)
            ));
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    #[test]
    fn restore_relist_checks_schedule_state_before_staging() {
        use crate::replication::listing::Mode;
        let temp = Temp::new();
        let source = backup_with_schedule_attempt_mode(
            &temp,
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            Mode::WithPayloads,
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, listing_damage, attempt_damage, pending) in [
            ("valid-ledger", "record_ids=zeroblob(64)", "", true),
            (
                "unknown-listing-snapshot",
                "snapshot=printf('%056d',0)",
                "",
                true,
            ),
            (
                "invalid-attempt-snapshot",
                "record_ids=zeroblob(64)",
                "record_snapshot=printf('%056d',0)",
                false,
            ),
            (
                "different-valid-snapshot",
                "record_ids=zeroblob(64)",
                "record_snapshot='st1_b'||substr(record_snapshot,6)",
                false,
            ),
            (
                "before-config",
                "record_ids=zeroblob(64)",
                "last_clock=0,next_attempt=30",
                false,
            ),
            (
                "invalid-payload-wait",
                "record_ids=zeroblob(64)",
                "next_attempt=last_clock+31",
                false,
            ),
            (
                "overlapping",
                "record_ids=zeroblob(64)",
                "parent_index=0",
                false,
            ),
            (
                "other-scope",
                "record_ids=zeroblob(64)",
                "payload_index=3",
                false,
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let snapshot: String = conn
                .query_row(
                    "SELECT record_snapshot FROM replication_schedule_attempts",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let mode = if name == "other-scope" {
                "metadata"
            } else {
                "with_payloads"
            };
            conn.execute_batch(&format!(
                "UPDATE replication_listings SET {listing_damage} WHERE mode='{mode}'"
            ))
            .unwrap();
            // 正常操作は一覧変更triggerが段階を初期化する。ここでは破損した
            // バックアップに旧台帳が残った状態を明示して検査する。
            conn.execute(
                "UPDATE replication_schedule_attempts SET record_snapshot=?1,
                 payload_index=0,payload_attempts=2,outcome='partial',next_attempt=last_clock+30",
                [&snapshot],
            )
            .unwrap();
            if !attempt_damage.is_empty() {
                conn.execute_batch(&format!(
                    "UPDATE replication_schedule_attempts SET {attempt_damage}"
                ))
                .unwrap();
            }
            let violations: u32 = conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(violations, 0, "{name}");
            let saved = |db: &Connection| -> (i64, i64, String, String, usize, usize) {
                db.query_row(
                    "SELECT last_clock,next_attempt,outcome,record_snapshot,payload_index,payload_attempts
                     FROM replication_schedule_attempts",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .unwrap()
            };
            let original = saved(&conn);
            let identity = stored_identity(&conn);
            let version = source_registry::schema_version(&conn).unwrap();
            let result =
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME);
            assert_eq!(stored_identity(&conn), identity);
            assert!(!destination.join("lock").exists());
            if pending {
                assert!(
                    matches!(result, Err(StorageError::RestoreRelistPending)),
                    "{name}"
                );
                drop(conn);
                let conn = open_readonly_database(&destination);
                assert_eq!(saved(&conn), original);
                assert_eq!(table_count(&conn, "restore_relist_candidates"), 1);
                assert_eq!(table_count(&conn, "restore_relist_schedule_evidence"), 1);
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM restore_relist_schedule_evidence e
                         JOIN replication_schedule_attempts a
                         USING(source_generation,profile,knowledge,genesis,scope,mode)
                         WHERE e.last_clock=a.last_clock AND e.next_attempt=a.next_attempt
                           AND e.outcome=a.outcome AND e.record_snapshot IS a.record_snapshot
                           AND e.parent_index IS a.parent_index AND e.parent_blocked=a.parent_blocked
                           AND e.parent_owned IS a.parent_owned AND e.payload_index IS a.payload_index
                           AND e.payload_blocked=a.payload_blocked AND e.payload_attempts=a.payload_attempts
                           AND e.evaluation=a.evaluation AND e.original_schema_version=?1",
                        [version],
                        |row| row.get::<_, u32>(0),
                    )
                    .unwrap(),
                    1
                );
                assert_eq!(
                    source_registry::schema_version(&conn).unwrap(),
                    RELIST_STAGING_VERSION
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
                assert!(
                    !conn
                        .prepare("SELECT 1 FROM sqlite_schema WHERE name GLOB 'restore_relist_*'")
                        .unwrap()
                        .exists([])
                        .unwrap()
                );
                assert_eq!(saved(&conn), original);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
            }
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_invalid_schedule_phase_before_identity_change() {
        use crate::replication::listing::Mode;
        for (mode, name, damage) in [
            (Mode::Metadata, "orphan-parent", "parent_blocked=1"),
            (Mode::Metadata, "orphan-payload", "payload_attempts=1"),
            (
                Mode::Metadata,
                "no-snapshot",
                "parent_index=0,record_snapshot=NULL",
            ),
            (
                Mode::Metadata,
                "parent-overrun",
                "parent_index=3,outcome='partial'",
            ),
            (
                Mode::Metadata,
                "owned-at-end",
                "parent_index=2,parent_owned=1,outcome='running'",
            ),
            (Mode::Metadata, "metadata-payload", "payload_index=0"),
            (
                Mode::Metadata,
                "record-interruption-wait",
                "outcome='running',next_attempt=last_clock+60",
            ),
            (
                Mode::Metadata,
                "parent-start-wait",
                "parent_index=0,next_attempt=last_clock+60",
            ),
            (
                Mode::Metadata,
                "parent-partial-wait",
                "parent_index=1,outcome='partial',next_attempt=last_clock+30",
            ),
            (
                Mode::Metadata,
                "evaluation-wait",
                "evaluation=1,next_attempt=last_clock+30",
            ),
            (
                Mode::WithPayloads,
                "overlapping",
                "parent_index=0,payload_index=0",
            ),
            (
                Mode::WithPayloads,
                "retry-delay",
                "payload_index=0,payload_attempts=2,outcome='partial'",
            ),
            (
                Mode::WithPayloads,
                "early-evaluation",
                "payload_index=1,evaluation=1",
            ),
            (
                Mode::WithPayloads,
                "retry-at-end",
                "payload_index=2,payload_attempts=1,outcome='running'",
            ),
            (Mode::WithPayloads, "missing-record", "payload_index=0"),
        ] {
            let temp = Temp::new();
            let source = backup_with_schedule_attempt_mode(
                &temp,
                SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
                mode,
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            if name == "missing-record" {
                conn.execute_batch(
                    "UPDATE replication_listings SET record_ids=zeroblob(32) WHERE mode='with_payloads';
                     UPDATE replication_schedule_attempts SET record_snapshot=(SELECT snapshot
                         FROM replication_listings WHERE mode='with_payloads')",
                )
                .unwrap();
            }
            conn.execute_batch(&format!(
                "UPDATE replication_schedule_attempts SET {damage}"
            ))
            .unwrap();
            let original = stored_identity(&conn);
            assert!(
                matches!(
                    mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                    Err(StorageError::Corrupt)
                ),
                "{name}"
            );
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        }
    }

    fn backup_with_admin_config(temp: &Temp) -> (std::path::PathBuf, AdminConfig, i64) {
        let mut writer = temp.store().begin().unwrap();
        let latest = AdminConfig {
            request_timeout_ms: 5000,
            max_new_records: 100,
            max_diagnostic_records: 500,
            startup_records_per_step: 1,
        };
        writer
            .save_admin_config(AdminConfig {
                max_new_records: 200,
                ..latest
            })
            .unwrap();
        writer.save_admin_config(latest).unwrap();
        let generation = writer.store.generation().unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (source, latest, generation)
    }

    #[test]
    fn restored_admin_config_retains_only_the_checked_latest_generation() {
        let temp = Temp::new();
        let (source, expected, generation) = backup_with_admin_config(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original_namespace = stored_identity(&open_readonly_database(&source)).0;
        let destination = temp.root.join("restore");
        let report =
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                .unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        assert_eq!(admin_config::load(&conn).unwrap(), Some(expected));
        check_format(&conn, SqlInspectionBudget::default()).unwrap();
        let inherited: Vec<i64> = conn
            .prepare("SELECT policy_generation FROM restored_publication_history WHERE restore_generation=?1")
            .unwrap()
            .query_map([report.generation], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(inherited, vec![generation]);
        let old: [u8; 32] = conn
            .query_row(
                "SELECT namespace FROM history WHERE generation=?1",
                [generation],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old, original_namespace);
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);

        conn.execute("UPDATE storage_state SET namespace=randomblob(32)", [])
            .unwrap();
        assert!(matches!(
            admin_config::load(&conn),
            Err(StorageError::Corrupt)
        ));
    }

    #[test]
    fn restore_rejects_mismatched_admin_config_without_advancing_identity() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_admin_config(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute("UPDATE admin_config SET max_new_records=1", [])
            .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), original);
        assert!(
            conn.prepare("SELECT 1 FROM restored_publication_history")
                .is_err()
        );
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_admin_config_without_repair() {
        let temp = Temp::new();
        let (source, expected, _) = backup_with_admin_config(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();

        for (name, rebuilt, damage, structural) in [
            (
                "value",
                false,
                "UPDATE admin_config SET max_new_records=101",
                false,
            ),
            ("missing", true, "DELETE FROM admin_config", false),
            (
                "consistent-value",
                true,
                "UPDATE admin_config SET max_new_records=101;
                 UPDATE history SET reason='admin_config_v1:5000,101,500,1'
                 WHERE generation=(SELECT generation FROM admin_config)",
                false,
            ),
            (
                "changed-index",
                true,
                "DROP INDEX history_admin_config;
                 CREATE INDEX history_admin_config ON history(generation)",
                true,
            ),
            (
                "unknown-trigger",
                false,
                "CREATE TRIGGER unknown_config AFTER UPDATE ON storage_state
                 BEGIN UPDATE admin_config SET max_new_records=101; END",
                true,
            ),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(admin_config::load(&conn).unwrap(), Some(expected));
            conn.execute_batch(damage).unwrap();
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedFormat)),
                    "{name}"
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_admin_config_check_rolls_back_review() {
        let temp = Temp::new();
        let (source, _, _) = backup_with_admin_config(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("rollback");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let deadline = Instant::now() + TIMEOUT;
        assert!(matches!(
            mark_restore_for_review_with_checks(
                &mut conn,
                deadline,
                TEST_BACKUP_TIME,
                |_| Ok(()),
                |tx| check_ordinary_saved_settings(tx, &original, deadline),
                |tx, prepared| {
                    assert!(prepared);
                    tx.execute_batch(
                        "UPDATE admin_config SET max_new_records=101;
                         UPDATE history SET reason='admin_config_v1:5000,101,500,1'
                         WHERE generation=(SELECT generation FROM admin_config)",
                    )?;
                    check_initial_admin_config(tx, deadline)?;
                    check_ordinary_saved_settings(tx, &original, deadline)
                }
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), identity);
        check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
        assert!(!destination.join("lock").exists());
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_pin_history_without_repair() {
        use crate::{cbor::Value, storage::tests::fixture};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let root = fixture();
        let first = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        // 公開試験鍵のみを用い、同一Knowledgeの別Genesisを作る。
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let mut body = root.body().clone();
        let Value::Map(fields) = &mut body else {
            panic!("Genesis body");
        };
        for (name, value) in fields {
            if name == "publisher_public_key" {
                *value = Value::Bytes(key.verifying_key().to_bytes().to_vec());
            }
        }
        let replacement = LocalRecord::sign(body, &key).unwrap();
        let second = replacement.id();
        for record in [&root, &replacement] {
            writer.insert(record).unwrap();
        }
        for target in [Some(first), Some(second), None, Some(second)] {
            assert!(writer.save_pin(knowledge, target, "fixture pin").unwrap());
        }
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();

        for (name, rebuilt, structural) in [
            ("consistent-pin", false, false),
            ("missing-pin", true, false),
            ("changed-index", true, true),
            ("unknown-trigger", false, true),
            ("unknown-child", false, true),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "pin_changes"), 4);
            assert_eq!(pin::load_pin(&conn, knowledge).unwrap(), Some(second));
            match name {
                "consistent-pin" => {
                    let trigger: String = conn
                        .query_row(
                            "SELECT sql FROM main.sqlite_schema
                             WHERE name='pin_changes_no_update'",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                    conn.execute_batch("DROP TRIGGER pin_changes_no_update")
                        .unwrap();
                    assert_eq!(
                        conn.execute(
                            "UPDATE pin_changes SET new_genesis=?1
                             WHERE generation=(SELECT max(generation) FROM pin_changes)",
                            [first.bytes],
                        )
                        .unwrap(),
                        1
                    );
                    conn.execute_batch(&trigger).unwrap();
                    // 局所的に正当な別Genesisの採用も元DBとの比較で拒否する。
                    check_initial_pin_changes(&conn, Instant::now() + TIMEOUT).unwrap();
                }
                "missing-pin" => {
                    let trigger: String = conn
                        .query_row(
                            "SELECT sql FROM main.sqlite_schema
                             WHERE name='pin_changes_no_delete'",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                    conn.execute_batch("DROP TRIGGER pin_changes_no_delete")
                        .unwrap();
                    assert_eq!(
                        conn.execute("DELETE FROM pin_changes WHERE new_genesis IS NULL", [])
                            .unwrap(),
                        1
                    );
                    conn.execute_batch(&trigger).unwrap();
                }
                "changed-index" => conn
                    .execute_batch(
                        "DROP INDEX history_pin_by_knowledge;
                         CREATE INDEX history_pin_by_knowledge ON history(target,generation)",
                    )
                    .unwrap(),
                "unknown-trigger" => conn
                    .execute_batch(
                        "CREATE TRIGGER extra_pin AFTER UPDATE ON storage_state
                         BEGIN DELETE FROM pin_changes; END",
                    )
                    .unwrap(),
                "unknown-child" => conn
                    .execute_batch(
                        "CREATE TABLE extra_pin_child (
                         generation INTEGER REFERENCES pin_changes(generation))",
                    )
                    .unwrap(),
                _ => unreachable!(),
            }
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedFormat)),
                    "{name}"
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);

        let destination = temp.root.join("rollback");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let deadline = Instant::now() + TIMEOUT;
        assert!(matches!(
            mark_restore_for_review_with_checks(
                &mut conn,
                deadline,
                TEST_BACKUP_TIME,
                |_| Ok(()),
                |tx| check_ordinary_saved_settings(tx, &original, deadline),
                |tx, prepared| {
                    assert!(prepared);
                    let trigger: String = tx.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE name='pin_changes_no_update'",
                        [],
                        |r| r.get(0),
                    )?;
                    tx.execute_batch("DROP TRIGGER pin_changes_no_update")?;
                    tx.execute(
                        "UPDATE pin_changes SET new_genesis=?1
                         WHERE generation=(SELECT max(generation) FROM pin_changes)",
                        [first.bytes],
                    )?;
                    tx.execute_batch(&trigger)?;
                    check_initial_pin_changes(tx, deadline)?;
                    check_ordinary_saved_settings(tx, &original, deadline)
                }
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), identity);
        assert_eq!(pin::load_pin(&conn, knowledge).unwrap(), Some(second));
        check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_auto_publication_rules_without_repair() {
        use crate::storage::{evaluation::tests::rev, tests::fixture};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let root = fixture();
        let genesis = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        writer.insert(&root).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        // 規則有効化前の版には遡及適用しない。
        let before = rev(&[], 14, "before rule");
        writer.insert(&before).unwrap();
        for enabled in [true, false, true] {
            assert!(
                writer
                    .save_auto_publication_rule(
                        crate::record::PROFILE,
                        knowledge,
                        genesis,
                        enabled,
                        "fixture rule",
                    )
                    .unwrap()
            );
        }
        writer.save_pin(knowledge, None, "release").unwrap();
        writer.save_pin(knowledge, Some(genesis), "repin").unwrap();
        assert!(
            writer
                .save_auto_publication_rule(
                    crate::record::PROFILE,
                    knowledge,
                    genesis,
                    true,
                    "enable again",
                )
                .unwrap()
        );
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();

        let damage = |conn: &Connection, name: &str| -> Result<()> {
            match name {
                "consistent-missing" | "missing-release" | "invalid-transition" => {
                    let (trigger_name, change) = match name {
                        "consistent-missing" => (
                            "auto_publication_changes_no_delete",
                            "DELETE FROM auto_publication_changes
                             WHERE generation=(SELECT max(generation) FROM auto_publication_changes)",
                        ),
                        "missing-release" => (
                            "auto_publication_changes_no_delete",
                            "DELETE FROM auto_publication_changes
                             WHERE generation IN (
                                 SELECT generation FROM pin_changes WHERE new_genesis IS NULL
                             )",
                        ),
                        _ => (
                            "auto_publication_changes_no_update",
                            "UPDATE auto_publication_changes SET enabled=0
                             WHERE generation=(SELECT max(generation) FROM auto_publication_changes)",
                        ),
                    };
                    let trigger: String = conn.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE name=?1",
                        [trigger_name],
                        |r| r.get(0),
                    )?;
                    if name == "consistent-missing" {
                        // 最後の規則には受信来歴も公開決定も参照しない。
                        // 対応監査の種別も変えると、局所規則検査だけでは欠損を判別できない。
                        assert_eq!(
                            conn.execute(
                                "UPDATE history SET new_state='fixture_other_operation'
                                 WHERE generation=(
                                     SELECT max(generation) FROM auto_publication_changes
                                 )",
                                [],
                            )?,
                            1
                        );
                    }
                    conn.execute_batch(&format!("DROP TRIGGER {trigger_name}"))?;
                    assert_eq!(conn.execute(change, [])?, 1);
                    conn.execute_batch(&trigger)?;
                    if name == "consistent-missing" {
                        check_initial_auto_publication_rules(conn, Instant::now() + TIMEOUT)?;
                    }
                }
                "changed-index" => conn.execute_batch(
                    "DROP INDEX auto_publication_scope;
                     CREATE INDEX auto_publication_scope ON auto_publication_changes(generation)",
                )?,
                "unknown-trigger" => conn.execute_batch(
                    "CREATE TRIGGER extra_rule AFTER UPDATE ON storage_state
                     BEGIN DELETE FROM auto_publication_changes; END",
                )?,
                "unknown-view" => conn.execute_batch(
                    "CREATE VIEW extra_rule_view AS SELECT * FROM auto_publication_changes",
                )?,
                "unknown-child" => conn.execute_batch(
                    "CREATE TABLE extra_rule_child (
                     generation INTEGER REFERENCES auto_publication_changes(generation))",
                )?,
                _ => unreachable!(),
            }
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
            Ok(())
        };

        for (name, rebuilt, structural) in [
            ("consistent-missing", false, false),
            ("missing-release", true, false),
            ("invalid-transition", false, false),
            ("changed-index", true, true),
            ("unknown-trigger", false, true),
            ("unknown-view", true, true),
            ("unknown-child", false, true),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "auto_publication_changes"), 5);
            assert_eq!(table_count(&conn, "publication_changes"), 0);
            assert_eq!(table_count(&conn, "revision_first_receipts"), 1);
            let received: Option<i64> = conn
                .query_row(
                    "SELECT rule_generation FROM revision_first_receipts WHERE record_id=?1",
                    [before.id().bytes],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(received, None);
            damage(&conn, name).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedFormat)),
                    "{name}"
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }

        // namespace更新前と確定前の両方で同じ独立検査により巻戻す。
        for (name, before_review) in [("rollback-before", true), ("rollback-after", false)] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = open_readonly_database(&source);
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx, "consistent-missing")?;
                        }
                        check_ordinary_saved_settings(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx, "consistent-missing")?;
                        check_ordinary_saved_settings(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            assert_eq!(table_count(&conn, "auto_publication_changes"), 5);
            check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            original.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_revision_receipts_without_repair() {
        use crate::storage::{evaluation::tests::rev, tests::fixture};

        let temp = Temp::new();
        let mut writer = temp.store().begin().unwrap();
        let root = fixture();
        let genesis = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        let before = rev(&[], 14, "before");
        let legacy = rev(&[], 14, "legacy");
        let first = rev(&[], 14, "first");
        let isolated = rev(&[], 14, "isolated");
        let dual = rev(&[], 14, "dual");
        let late = rev(&[], 14, "late");
        writer.insert(&root).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        writer.insert(&before).unwrap();
        writer.insert(&legacy).unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, true, "on")
            .unwrap();
        writer.insert(&first).unwrap();
        writer.receive_record(&isolated).unwrap();
        writer.receive_record(&dual).unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, false, "off")
            .unwrap();
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis,
                true,
                "on again",
            )
            .unwrap();
        writer.insert(&dual).unwrap();
        writer.receive_record(&dual).unwrap();
        writer.insert(&late).unwrap();
        writer.finish().unwrap();

        // 旧来歴なしの保存版を試験用領域で作り、NULL行とは区別する。
        let conn = Connection::open(temp.data().join(DB)).unwrap();
        let delete_trigger: String = conn
            .query_row(
                "SELECT sql FROM main.sqlite_schema WHERE name='revision_first_receipts_no_delete'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute_batch("DROP TRIGGER revision_first_receipts_no_delete")
            .unwrap();
        assert_eq!(
            conn.execute(
                "DELETE FROM revision_first_receipts WHERE record_id=?1",
                [legacy.id().bytes],
            )
            .unwrap(),
            1
        );
        conn.execute_batch(&delete_trigger).unwrap();
        conn.close().unwrap();

        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let (first_generation, last_generation, disabled): (i64, i64, i64) = original
            .query_row(
                "SELECT min(generation),max(generation),
                        max(CASE WHEN enabled=0 THEN generation END)
                 FROM auto_publication_changes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        original.close().unwrap();

        let damage = |conn: &Connection, name: &str| -> Result<()> {
            match name {
                "isolated" | "dual" | "disabled" | "normal" => {
                    let (id, generation) = match name {
                        "isolated" => (isolated.id(), last_generation),
                        "dual" => (dual.id(), last_generation),
                        "disabled" => (isolated.id(), disabled),
                        _ => (late.id(), first_generation),
                    };
                    let trigger: String = conn.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE name='revision_first_receipts_no_update'",
                        [],
                        |r| r.get(0),
                    )?;
                    conn.execute_batch("DROP TRIGGER revision_first_receipts_no_update")?;
                    assert_eq!(
                        conn.execute(
                            "UPDATE revision_first_receipts SET rule_generation=?1 WHERE record_id=?2",
                            params![generation, id.bytes],
                        )?,
                        1
                    );
                    conn.execute_batch(&trigger)?;
                }
                "missing-null" => {
                    conn.execute_batch("DROP TRIGGER revision_first_receipts_no_delete")?;
                    assert_eq!(
                        conn.execute(
                            "DELETE FROM revision_first_receipts WHERE record_id=?1",
                            [before.id().bytes],
                        )?,
                        1
                    );
                    conn.execute_batch(&delete_trigger)?;
                }
                "invented-null" | "genesis-receipt" => {
                    let id = if name == "invented-null" {
                        legacy.id()
                    } else {
                        genesis
                    };
                    assert_eq!(
                        conn.execute(
                            "INSERT INTO revision_first_receipts VALUES(?1,NULL)",
                            [id.bytes],
                        )?,
                        1
                    );
                }
                "missing-trigger" => {
                    conn.execute_batch("DROP TRIGGER revision_first_receipts_no_update")?;
                }
                "unknown-view" => conn.execute_batch(
                    "CREATE VIEW extra_received_view AS SELECT * FROM revision_first_receipts",
                )?,
                "unknown-child" => conn.execute_batch(
                    "CREATE TABLE extra_received_child (
                     id BLOB REFERENCES revision_first_receipts(record_id))",
                )?,
                _ => unreachable!(),
            }
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
            if matches!(name, "isolated" | "dual" | "missing-null" | "invented-null") {
                // 局所検査だけでは区別できない来歴も元DBとの全行比較で拒否する。
                check_initial_revision_receipts(conn, Instant::now() + TIMEOUT)?;
            }
            Ok(())
        };

        for (name, rebuilt, structural) in [
            ("isolated", false, false),
            ("dual", true, false),
            ("disabled", false, false),
            ("normal", true, false),
            ("missing-null", false, false),
            ("invented-null", true, false),
            ("genesis-receipt", false, false),
            ("missing-trigger", true, true),
            ("unknown-view", false, true),
            ("unknown-child", false, true),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "revision_first_receipts"), 5);
            assert_eq!(table_count(&conn, "publication_changes"), 0);
            for (record, expected) in [
                (&before, None),
                (&first, Some(first_generation)),
                (&isolated, Some(first_generation)),
                (&dual, Some(first_generation)),
                (&late, Some(last_generation)),
            ] {
                let actual: Option<i64> = conn
                    .query_row(
                        "SELECT rule_generation FROM revision_first_receipts WHERE record_id=?1",
                        [record.id().bytes],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(actual, expected);
            }
            assert!(
                !conn
                    .prepare("SELECT 1 FROM revision_first_receipts WHERE record_id=?1")
                    .unwrap()
                    .exists([legacy.id().bytes])
                    .unwrap()
            );
            damage(&conn, name).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedFormat)),
                    "{name}"
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }

        for (name, before_review) in [("rollback-before", true), ("rollback-after", false)] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = open_readonly_database(&source);
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx, "isolated")?;
                        }
                        check_ordinary_saved_settings(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx, "missing-null")?;
                        check_ordinary_saved_settings(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            original.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    fn prepare_publication_decision_restore_fixture(
        mut writer: RecordWriter,
    ) -> (LocalRecord, LocalRecord) {
        use crate::storage::{evaluation::tests::rev, tests::fixture};

        let root = fixture();
        let genesis = root.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: root.identity().knowledge,
        };
        let revision = rev(&[], 14, "restore decision");
        let pending = rev(&[], 14, "not yet evaluated");
        writer.insert(&root).unwrap();
        writer.save_pin(knowledge, Some(genesis), "pin").unwrap();
        writer
            .save_auto_publication_rule(crate::record::PROFILE, knowledge, genesis, true, "enable")
            .unwrap();
        writer.insert(&revision).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        assert_eq!(
            writer
                .store
                .saved_publication_permission(revision.id())
                .unwrap()
                .unwrap()
                .permission,
            PublicationPermission::Public
        );
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis,
                false,
                "disable",
            )
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::Revoke,
                "explicit publication stop for restore fixture",
            )
            .unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApproveUntrusted,
                "manual approval",
            )
            .unwrap();
        writer.save_pin(knowledge, None, "release").unwrap();
        writer.save_pin(knowledge, Some(genesis), "repin").unwrap();
        writer
            .save_auto_publication_rule(
                crate::record::PROFILE,
                knowledge,
                genesis,
                true,
                "enable again",
            )
            .unwrap();
        // 有効規則のもとで受信した未評価版も、復元時には自動公開しない。
        writer.insert(&pending).unwrap();
        writer.finish().unwrap();
        (revision, pending)
    }

    #[test]
    fn ordinary_restore_rechecks_publication_decisions_without_repair() {
        let temp = Temp::new();
        let (revision, pending) =
            prepare_publication_decision_restore_fixture(temp.store().begin().unwrap());
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let mut statement = original
            .prepare(
                "SELECT decision,rule_generation FROM publication_changes
                 WHERE record_id=?1 ORDER BY generation",
            )
            .unwrap();
        let expected: Vec<(String, Option<i64>)> = statement
            .query_map([revision.id().bytes], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(expected.len(), 3);
        assert_eq!(expected[0].0, "auto_public");
        assert!(expected[0].1.is_some());
        assert_eq!(expected[1], ("revoke".to_owned(), None));
        assert_eq!(expected[2], ("approve_untrusted".to_owned(), None));
        assert_eq!(table_count(&original, "publication_changes"), 3);
        drop(statement);
        original.close().unwrap();

        let damage = |conn: &Connection, name: &str| -> Result<()> {
            match name {
                "consistent-last" | "missing-revoke" | "auto-as-manual" => {
                    let (trigger_name, change) = match name {
                        "consistent-last" => (
                            "publication_changes_no_update",
                            "UPDATE publication_changes SET decision='approve_public'
                             WHERE generation=(SELECT max(generation) FROM publication_changes)",
                        ),
                        "missing-revoke" => (
                            "publication_changes_no_delete",
                            "DELETE FROM publication_changes WHERE decision='revoke'",
                        ),
                        _ => (
                            "publication_changes_no_update",
                            "UPDATE publication_changes SET decision='approve_untrusted',
                             rule_generation=NULL WHERE decision='auto_public'",
                        ),
                    };
                    let trigger: String = conn.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE name=?1",
                        [trigger_name],
                        |r| r.get(0),
                    )?;
                    conn.execute_batch(&format!("DROP TRIGGER {trigger_name}"))?;
                    assert_eq!(conn.execute(change, [])?, 1);
                    conn.execute_batch(&trigger)?;
                }
                "wrong-audit" => {
                    assert_eq!(
                        conn.execute(
                            "UPDATE history SET reason='manual'
                             WHERE generation=(SELECT min(generation) FROM publication_changes)",
                            [],
                        )?,
                        1
                    );
                }
                "changed-index" => conn.execute_batch(
                    "DROP INDEX history_publication_by_record;
                     CREATE INDEX history_publication_by_record ON history(generation)",
                )?,
                "missing-trigger" => {
                    conn.execute_batch("DROP TRIGGER publication_changes_no_delete")?;
                }
                "unknown-view" => conn.execute_batch(
                    "CREATE VIEW extra_decision_view AS SELECT * FROM publication_changes",
                )?,
                "unknown-child" => conn.execute_batch(
                    "CREATE TABLE extra_decision_child (
                     generation INTEGER REFERENCES publication_changes(generation))",
                )?,
                _ => unreachable!(),
            }
            assert!(!conn.prepare("PRAGMA foreign_key_check")?.exists([])?);
            if name == "consistent-last" {
                // 最新手動決定の種別は局所監査だけでは区別できない。
                check_initial_publication_decisions(conn, Instant::now() + TIMEOUT)?;
            }
            Ok(())
        };

        for (name, rebuilt, structural) in [
            ("consistent-last", false, false),
            ("missing-revoke", true, false),
            ("auto-as-manual", false, false),
            ("wrong-audit", true, false),
            ("changed-index", true, true),
            ("missing-trigger", false, true),
            ("unknown-view", true, true),
            ("unknown-child", false, true),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "publication_changes"), 3);
            let mut statement = conn
                .prepare(
                    "SELECT decision,rule_generation FROM publication_changes
                     WHERE record_id=?1 ORDER BY generation",
                )
                .unwrap();
            let actual: Vec<(String, Option<i64>)> = statement
                .query_map([revision.id().bytes], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(actual, expected);
            drop(statement);
            assert!(
                !conn
                    .prepare("SELECT 1 FROM publication_changes WHERE record_id=?1")
                    .unwrap()
                    .exists([pending.id().bytes])
                    .unwrap()
            );
            assert!(
                conn.prepare(
                    "SELECT 1 FROM revision_first_receipts f
                     JOIN auto_publication_changes c ON c.generation=f.rule_generation
                     WHERE f.record_id=?1 AND c.enabled=1",
                )
                .unwrap()
                .exists([pending.id().bytes])
                .unwrap()
            );
            damage(&conn, name).unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(
                    matches!(result, Err(StorageError::UnsupportedFormat)),
                    "{name}"
                );
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)), "{name}");
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }

        for (name, before_review) in [("rollback-before", true), ("rollback-after", false)] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let original = open_readonly_database(&source);
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            let deadline = Instant::now() + TIMEOUT;
            assert!(matches!(
                mark_restore_for_review_with_checks(
                    &mut conn,
                    deadline,
                    TEST_BACKUP_TIME,
                    |_| Ok(()),
                    |tx| {
                        if before_review {
                            damage(tx, "consistent-last")?;
                        }
                        check_ordinary_saved_settings(tx, &original, deadline)
                    },
                    |tx, prepared| {
                        assert!(prepared);
                        damage(tx, "missing-revoke")?;
                        check_ordinary_saved_settings(tx, &original, deadline)
                    }
                ),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), identity);
            check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
            conn.close().unwrap();
            original.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn ordinary_restore_rechecks_saved_settings_before_candidate_commit() {
        let temp = Temp::new();
        register_sources(&temp);
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let expected = AdminConfig {
            request_timeout_ms: 5000,
            max_new_records: 100,
            max_diagnostic_records: 500,
            startup_records_per_step: 1,
        };
        writer.save_admin_config(expected).unwrap();
        let (_, pending) = prepare_publication_decision_restore_fixture(writer);
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        assert_eq!(table_count(&original, "pin_changes"), 3);
        assert_eq!(table_count(&original, "auto_publication_changes"), 3);
        assert_eq!(table_count(&original, "revision_first_receipts"), 2);
        assert_eq!(table_count(&original, "publication_changes"), 3);
        let version = source_registry::schema_version(&original).unwrap();
        for before_review in [true, false] {
            let destination = temp.root.join(format!("settings-copy-{before_review}"));
            prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            let identity = stored_identity(&conn);
            for (trigger, change) in [
                (
                    None,
                    "UPDATE admin_config SET max_new_records=101;
                     UPDATE history SET reason='admin_config_v1:5000,101,500,1'
                     WHERE generation=(SELECT generation FROM admin_config)",
                ),
                (
                    Some("pin_changes_no_delete"),
                    "DELETE FROM pin_changes WHERE new_genesis IS NULL",
                ),
                (
                    Some("auto_publication_changes_no_delete"),
                    "DELETE FROM auto_publication_changes WHERE enabled=0",
                ),
                (
                    Some("revision_first_receipts_no_delete"),
                    "DELETE FROM revision_first_receipts
                     WHERE record_id=?1",
                ),
                (
                    Some("publication_changes_no_update"),
                    "UPDATE publication_changes SET decision='approve_public'
                     WHERE generation=(SELECT max(generation) FROM publication_changes)",
                ),
                (
                    Some("publication_changes_no_delete"),
                    "DELETE FROM publication_changes WHERE decision='revoke'",
                ),
            ] {
                let deadline = Instant::now() + TIMEOUT;
                let damage = |tx: &Transaction<'_>| -> Result<()> {
                    let ddl: Option<String> = trigger
                        .map(|name| {
                            tx.query_row(
                                "SELECT sql FROM sqlite_schema WHERE name=?1",
                                [name],
                                |row| row.get(0),
                            )
                        })
                        .transpose()?;
                    if let Some(name) = trigger {
                        tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                    }
                    match trigger {
                        None => {
                            tx.execute_batch(change)?;
                            check_initial_admin_config(tx, deadline).unwrap();
                        }
                        Some("revision_first_receipts_no_delete") => {
                            assert_eq!(tx.execute(change, [pending.id().bytes])?, 1);
                            check_initial_revision_receipts(tx, deadline).unwrap();
                        }
                        Some("publication_changes_no_update") => {
                            assert_eq!(tx.execute(change, [])?, 1);
                            check_initial_publication_decisions(tx, deadline).unwrap();
                        }
                        _ => assert_eq!(tx.execute(change, [])?, 1),
                    }
                    if let Some(ddl) = ddl {
                        tx.execute_batch(&ddl)?;
                    }
                    assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                    Ok(())
                };
                assert!(
                    matches!(
                        mark_restore_for_review_with_clock(
                            &mut conn,
                            deadline,
                            TEST_BACKUP_TIME,
                            |_| Ok(()),
                            |tx| {
                                if before_review {
                                    damage(tx)?;
                                }
                                check_ordinary_saved_settings(tx, &original, deadline)
                            },
                            |tx, review, _| {
                                assert!(review.is_none());
                                damage(tx)?;
                                check_ordinary_saved_settings(tx, &original, deadline)
                            },
                        ),
                        Err(StorageError::Corrupt)
                    ),
                    "{change}"
                );
                assert_eq!(stored_identity(&conn), identity);
                assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                check_ordinary_saved_settings(&conn, &original, deadline).unwrap();
            }
            conn.close().unwrap();
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("settings-copy-candidate");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        let conn = open_staging_database_for_check(&destination);
        check_ordinary_saved_settings(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(stored_identity(&conn), stored_identity(&original));
        assert_eq!(admin_config::load(&conn).unwrap(), Some(expected));
        assert_eq!(
            source_registry::schema_version(&conn).unwrap(),
            RELIST_STAGING_VERSION
        );
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn ordinary_restore_rechecks_disclosures_before_candidate_commit() {
        use crate::storage::evaluation::tests::rev;

        for retired in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let genesis = save_fixture_publication(
                RecordStore::open(&temp.data(), Limits::default()).unwrap(),
                false,
            );
            // 公開停止は候補行を削除するため、別のRevisionを停止しGenesisを残す。
            let stopped = rev(&[], 14, "restore disclosure stop");
            let mut writer = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            writer.insert(&stopped).unwrap();
            writer.revalidate(EvaluationLimits::default()).unwrap();
            assert!(
                writer
                    .save_manual_publication_change(
                        stopped.id(),
                        ManualPublicationChange::ApprovePublic,
                        "fixture publication",
                    )
                    .unwrap()
            );
            assert!(
                writer
                    .save_manual_publication_change(
                        stopped.id(),
                        ManualPublicationChange::Revoke,
                        "fixture revocation",
                    )
                    .unwrap()
            );
            writer.finish().unwrap();
            if retired {
                // 実際の公開停止履歴を既存の退役処理で保全する試験用の元領域。
                let mut conn = Connection::open(temp.data().join(DB)).unwrap();
                conn.pragma_update(None, "foreign_keys", true).unwrap();
                let tx = conn.transaction().unwrap();
                let deadline = Instant::now() + TIMEOUT;
                let (scopes, _) = disclosures::prepare(&tx, deadline).unwrap();
                disclosures::apply(&tx, scopes, deadline).unwrap();
                tx.commit().unwrap();
                conn.close().unwrap();
            }
            let source = backup_registered_sources_with_listing_damage(
                &temp,
                "UPDATE replication_listings SET record_ids=zeroblob(64)",
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            assert_eq!(table_count(&original, "disclosure_records"), 1);
            assert!(
                original
                    .prepare(
                        "SELECT 1 FROM disclosure_records WHERE record_id=?1 AND genesis=?1
                         AND (visible_scope IS NULL)=?2",
                    )
                    .unwrap()
                    .exists(params![genesis.bytes, retired])
                    .unwrap()
            );
            assert_eq!(table_count(&original, "disclosure_generations"), 2);
            let history_table = if retired {
                "retired_disclosure_history"
            } else {
                "disclosure_history"
            };
            assert!(
                original
                    .prepare(&format!(
                        "SELECT 1 FROM {history_table} WHERE record_id=?1 AND visible=0"
                    ))
                    .unwrap()
                    .exists([stopped.id().bytes])
                    .unwrap()
            );
            let version = source_registry::schema_version(&original).unwrap();
            let history_update = format!("{history_table}_no_update");
            let history_delete = format!("{history_table}_no_delete");
            let change_rules = format!("UPDATE {history_table} SET rules='changed'");
            let delete_removals = format!("DELETE FROM {history_table} WHERE visible=0");
            let mut changes = vec![
                (None, "UPDATE disclosure_records SET genesis=zeroblob(32)"),
                (
                    None,
                    "UPDATE disclosure_generations SET generation=generation+1",
                ),
                (Some(history_update.as_str()), change_rules.as_str()),
                (Some(history_delete.as_str()), delete_removals.as_str()),
            ];
            if retired {
                changes.push((
                    Some("retired_disclosure_generations_no_update"),
                    "UPDATE retired_disclosure_generations SET generation=generation+1",
                ));
            }
            for before_review in [true, false] {
                let destination = temp.root.join(format!("disclosure-copy-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                conn.pragma_update(None, "foreign_keys", true).unwrap();
                let identity = stored_identity(&conn);
                for &(trigger, change) in &changes {
                    let deadline = Instant::now() + TIMEOUT;
                    let damage = |tx: &Transaction<'_>| -> Result<()> {
                        let ddl: Option<String> = trigger
                            .map(|name| {
                                tx.query_row(
                                    "SELECT sql FROM main.sqlite_schema WHERE name=?1",
                                    [name],
                                    |row| row.get(0),
                                )
                            })
                            .transpose()?;
                        if let Some(name) = trigger {
                            tx.execute_batch(&format!("DROP TRIGGER {name}"))?;
                        }
                        assert!(tx.execute(change, [])? > 0);
                        if let Some(ddl) = ddl {
                            tx.execute_batch(&ddl)?;
                        }
                        assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                        disclosures::check_archive_layout(tx, retired)?;
                        Ok(())
                    };
                    assert!(
                        matches!(
                            mark_restore_for_review_with_clock(
                                &mut conn,
                                deadline,
                                TEST_BACKUP_TIME,
                                |_| Ok(()),
                                |tx| {
                                    if before_review {
                                        damage(tx)?;
                                    }
                                    disclosures::check_saved_copy(tx, &original, deadline)
                                },
                                |tx, review, _| {
                                    assert!(review.is_none());
                                    damage(tx)?;
                                    disclosures::check_saved_copy(tx, &original, deadline)
                                },
                            ),
                            Err(StorageError::Corrupt)
                        ),
                        "{change}"
                    );
                    assert_eq!(stored_identity(&conn), identity);
                    assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                    disclosures::check_saved_copy(&conn, &original, deadline).unwrap();
                }
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("disclosure-copy-candidate");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            let conn = open_staging_database_for_check(&destination);
            disclosures::check_saved_copy(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            assert_eq!(stored_identity(&conn), stored_identity(&original));
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            conn.close().unwrap();
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    #[test]
    fn ordinary_restore_rechecks_disclosure_index_rows_before_candidate_commit() {
        use crate::storage::{evaluation::tests::rev, search_index::digest};

        for missing_cache in [false, true] {
            let temp = Temp::new();
            register_sources(&temp);
            let mut writer = RecordStore::open(&temp.data(), Limits::default())
                .unwrap()
                .begin()
                .unwrap();
            let root = crate::storage::tests::fixture();
            let genesis = root.id();
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: root.identity().knowledge,
            };
            let ancestor = rev(&[], 14, "restore ancestor");
            let head = rev(&[ancestor.id()], 14, "Ｓtraße 資料");
            for record in [&root, &ancestor, &head] {
                writer.insert(record).unwrap();
            }
            writer.revalidate(EvaluationLimits::default()).unwrap();
            writer
                .save_pin(knowledge, Some(genesis), "fixture pin")
                .unwrap();
            for id in [genesis, ancestor.id(), head.id()] {
                writer
                    .save_manual_publication_change(
                        id,
                        ManualPublicationChange::ApprovePublic,
                        "fixture publication",
                    )
                    .unwrap();
            }
            assert_eq!(writer.rebuild_metadata_search_index().unwrap(), 2);
            writer.finish().unwrap();
            if missing_cache {
                // 検索索引を持たない版も署名済みRecordから検索できる。
                let conn = Connection::open(temp.data().join(DB)).unwrap();
                assert_eq!(
                    conn.execute(
                        "DELETE FROM metadata_search_index WHERE record_id=?1",
                        [ancestor.id().bytes],
                    )
                    .unwrap(),
                    1
                );
                conn.close().unwrap();
            }
            let source = backup_registered_sources_with_listing_damage(
                &temp,
                "UPDATE replication_listings SET record_ids=zeroblob(64)",
            );
            let source_bytes = stdfs::read(source.join(DB)).unwrap();
            let original = open_readonly_database(&source);
            assert_eq!(table_count(&original, "disclosure_heads"), 1);
            assert!(
                original
                    .prepare("SELECT 1 FROM disclosure_heads WHERE record_id=?1")
                    .unwrap()
                    .exists([head.id().bytes])
                    .unwrap()
            );
            assert_eq!(
                table_count(&original, "metadata_search_index"),
                if missing_cache { 1 } else { 2 }
            );
            let version = source_registry::schema_version(&original).unwrap();
            for before_review in [true, false] {
                let destination = temp.root.join(format!("index-copy-{before_review}"));
                prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
                let mut conn = Connection::open(destination.join(DB)).unwrap();
                conn.pragma_update(None, "foreign_keys", true).unwrap();
                let identity = stored_identity(&conn);
                for change in [
                    "DELETE FROM disclosure_heads",
                    "UPDATE disclosure_heads SET record_id=?1",
                    "INSERT INTO disclosure_heads
                     SELECT knowledge_id,scope_genesis,?1 FROM disclosure_heads",
                    "DELETE FROM metadata_search_index WHERE record_id=?2",
                    "UPDATE metadata_search_index SET generation=generation+1 WHERE record_id=?2",
                    "UPDATE metadata_search_index SET rules='old' WHERE record_id=?2",
                    "UPDATE metadata_search_index SET values_json='[]',digest=?3 WHERE record_id=?2",
                    "INSERT INTO metadata_search_index
                     SELECT ?1,visible_scope,namespace,generation,rules,values_json,digest
                     FROM metadata_search_index WHERE record_id=?2",
                ] {
                    if !missing_cache && change.starts_with("INSERT INTO metadata_search_index") {
                        continue;
                    }
                    let deadline = Instant::now() + TIMEOUT;
                    let damage = |tx: &Transaction<'_>| -> Result<()> {
                        let mut statement = tx.prepare(change)?;
                        let count = match statement.parameter_count() {
                            0 => statement.execute([])?,
                            1 => statement.execute([ancestor.id().bytes])?,
                            2 => {
                                statement.execute(params![ancestor.id().bytes, head.id().bytes])?
                            }
                            3 => statement.execute(params![
                                ancestor.id().bytes,
                                head.id().bytes,
                                digest(head.id(), "[]")
                            ])?,
                            _ => unreachable!(),
                        };
                        assert_eq!(count, 1);
                        assert!(!tx.prepare("PRAGMA foreign_key_check")?.exists([])?);
                        Ok(())
                    };
                    assert!(
                        matches!(
                            mark_restore_for_review_with_clock(
                                &mut conn,
                                deadline,
                                TEST_BACKUP_TIME,
                                |_| Ok(()),
                                |tx| {
                                    if before_review {
                                        damage(tx)?;
                                    }
                                    disclosures::check_saved_copy(tx, &original, deadline)
                                },
                                |tx, review, _| {
                                    assert!(review.is_none());
                                    damage(tx)?;
                                    disclosures::check_saved_copy(tx, &original, deadline)
                                },
                            ),
                            Err(StorageError::Corrupt)
                        ),
                        "{change}"
                    );
                    assert_eq!(stored_identity(&conn), identity);
                    assert_eq!(source_registry::schema_version(&conn).unwrap(), version);
                    disclosures::check_saved_copy(&conn, &original, deadline).unwrap();
                }
                conn.close().unwrap();
                assert!(!destination.join("lock").exists());
            }
            let destination = temp.root.join("index-copy-candidate");
            assert!(matches!(
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
                Err(StorageError::RestoreRelistPending)
            ));
            let conn = open_staging_database_for_check(&destination);
            disclosures::check_saved_copy(&conn, &original, Instant::now() + TIMEOUT).unwrap();
            assert_eq!(stored_identity(&conn), stored_identity(&original));
            assert_eq!(
                source_registry::schema_version(&conn).unwrap(),
                RELIST_STAGING_VERSION
            );
            conn.close().unwrap();
            original.close().unwrap();
            assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
            assert!(!destination.join("lock").exists());
        }
    }

    fn backup_with_quarantine_retention(
        temp: &Temp,
        present: bool,
        release_pin: bool,
    ) -> (std::path::PathBuf, Id, Id, TemporaryBlob) {
        use crate::storage::evaluation::tests::{bytes, rev};
        let mut writer = temp.store().begin().unwrap();
        let genesis = crate::storage::tests::fixture();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: genesis.identity().knowledge,
        };
        let revision = rev(&[], 14, "restore retention");
        writer.insert(&genesis).unwrap();
        writer
            .save_pin(knowledge, Some(genesis.id()), "fixture pin")
            .unwrap();
        writer.receive_record(&revision).unwrap();
        let body = if present { bytes() } else { b"other".to_vec() };
        let hold = writer
            .stage_blob(
                crate::id::blob_id(&body),
                body.as_slice(),
                60,
                TemporaryLimits::default(),
            )
            .unwrap();
        assert_eq!(
            writer
                .admit_quarantined_revision(revision.id(), Some(14))
                .unwrap(),
            Some(true)
        );
        if release_pin {
            writer.save_pin(knowledge, None, "fixture release").unwrap();
        }
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (source, revision.id(), genesis.id(), hold)
    }

    #[test]
    fn restored_quarantine_retention_preserves_hold_deadline_and_managed_audit() {
        let temp = Temp::new();
        let (source, revision, genesis, hold) =
            backup_with_quarantine_retention(&temp, true, false);
        let original = open_readonly_database(&source);
        let read_managed = |conn: &Connection| -> ([u8; 32], i64) {
            conn.query_row(
                "SELECT managed_genesis,managed_generation FROM quarantine_records WHERE id=?1",
                [revision.bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        let managed = read_managed(&original);
        assert_eq!(managed.0, genesis.bytes);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        let report = rebuild_backup_restore_for_review(
            &source,
            &destination,
            1,
            MAX_BYTES,
            TIMEOUT,
            EvaluationLimits::default(),
        )
        .unwrap();
        let conn = Connection::open(destination.join(DB)).unwrap();
        check_format(&conn, SqlInspectionBudget::default()).unwrap();
        assert_eq!(read_managed(&conn), managed);
        let times: (i64, i64, i64) = conn
            .query_row(
                "SELECT created_at,expires_at,generation FROM temporary_blob_holds WHERE hold_id=?1",
                [hold.hold_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((times.0, times.1), (hold.created_at, hold.expires_at));
        for generation in [managed.1, times.2] {
            let inherited: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM restored_publication_history p
                     JOIN history h ON h.generation=p.restore_generation
                     WHERE p.policy_generation=?1 AND h.namespace=?2)",
                    params![generation, report.namespace],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(inherited);
        }
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);

        conn.execute("UPDATE storage_state SET namespace=randomblob(32)", [])
            .unwrap();
        assert!(matches!(
            blobs::validate_holds(&conn, SqlInspectionBudget::default()),
            Err(StorageError::Corrupt)
        ));
    }

    #[test]
    fn restored_reservation_uses_current_pin_at_late_payload_arrival() {
        use crate::storage::evaluation::tests::bytes;
        for released in [false, true] {
            let temp = Temp::new();
            let (source, revision, genesis, _) =
                backup_with_quarantine_retention(&temp, false, released);
            let destination = temp.root.join("restore");
            prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT)
                .unwrap();
            // 隔離試験だけで新しい本文を保存する内部writerを組み立てる。
            // 復元CLIや通常起動・明示再開への接続は行わない。
            let dir = directory(&destination).unwrap();
            fs::mkdirat(&dir, "staging", Mode::RWXU).unwrap();
            let guard = dir.try_clone().unwrap();
            fs::flock(&guard, FlockOperation::NonBlockingLockExclusive).unwrap();
            let conn = connection(&dir, false).unwrap();
            configure(&conn).unwrap();
            let mut writer = RecordWriter::new(RecordStore {
                conn,
                lock: Arc::new(DataLock(guard)),
                dir,
                limits: Limits::default(),
                blob_recovery: BlobRecovery::default(),
                records_checked: false,
            });
            let body = bytes();
            writer
                .put_blob(crate::id::blob_id(&body), body.as_slice())
                .unwrap();
            let managed: Option<[u8; 32]> = writer
                .store
                .conn
                .query_row(
                    "SELECT managed_genesis FROM quarantine_records WHERE id=?1",
                    [revision.bytes],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(managed, (!released).then_some(genesis.bytes));
            blobs::validate_holds(&writer.store.conn, SqlInspectionBudget::default()).unwrap();
            assert_eq!(
                state(&writer.store.conn).unwrap(),
                StartupState::NeedsReview
            );
            assert!(!destination.join("lock").exists());
        }
    }

    fn backup_with_evidence_and_quarantine(temp: &Temp) -> (std::path::PathBuf, Id, Id, Id) {
        use crate::storage::evaluation::tests::{bytes, rev};
        let mut writer = temp.store().begin().unwrap();
        writer.insert(&crate::storage::tests::fixture()).unwrap();
        let bad = rev(&[], 15, "restore evidence");
        let child = rev(&[bad.id()], 14, "restore child");
        let quarantined = rev(&[], 14, "restore quarantine");
        writer.insert(&bad).unwrap();
        writer.insert(&child).unwrap();
        writer.receive_record(&quarantined).unwrap();
        let body = bytes();
        writer
            .put_blob(crate::id::blob_id(&body), body.as_slice())
            .unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();
        let source = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &source,
            BackupBudget {
                blobs: 1,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (source, bad.id(), child.id(), quarantined.id())
    }

    #[test]
    fn restored_evidence_and_quarantine_keep_original_rows_and_invalid_descendants() {
        let temp = Temp::new();
        let (source, bad, child, quarantined) = backup_with_evidence_and_quarantine(&temp);
        let original = open_readonly_database(&source);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let evidence = |conn: &Connection| -> (Vec<u8>, i64, String, String, i64, String) {
            conn.query_row(
                "SELECT blob_id,actual_length,reason,rules,generation,at FROM known_invalid
                 WHERE record_id=?1",
                [bad.bytes],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap()
        };
        let quarantine = |conn: &Connection| -> (Vec<u8>, i64) {
            conn.query_row(
                "SELECT bytes,adopted FROM quarantine_records WHERE id=?1",
                [quarantined.bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };
        let destination = temp.root.join("restore");
        rebuild_backup_restore_for_review(
            &source,
            &destination,
            1,
            MAX_BYTES,
            TIMEOUT,
            EvaluationLimits::default(),
        )
        .unwrap();
        let conn = open_readonly_database(&destination);
        assert_eq!(evidence(&conn), evidence(&original));
        assert_eq!(quarantine(&conn), quarantine(&original));
        for (id, reason) in [(bad, "declared_length_mismatch"), (child, "invalid_parent")] {
            let actual: (String, String) = conn
                .query_row(
                    "SELECT validation,reason FROM evaluations WHERE record_id=?1",
                    [id.bytes],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(actual, ("invalid".into(), reason.into()));
        }
        let normal: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM records WHERE id=?1)",
                [quarantined.bytes],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!normal);
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_damaged_quarantine_and_evidence_before_changing_identity() {
        let temp = Temp::new();
        let (source, _, _, _) = backup_with_evidence_and_quarantine(&temp);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        for (name, damage) in [
            (
                "bytes",
                "UPDATE quarantine_records SET bytes=zeroblob(length(bytes))",
            ),
            (
                "length",
                "UPDATE quarantine_records SET declared_length=declared_length+1",
            ),
            (
                "evidence",
                "DROP TRIGGER evidence_no_update;
                 UPDATE known_invalid SET generation=(SELECT generation+1 FROM storage_state)",
            ),
        ] {
            let destination = temp.root.join(name);
            prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
            let mut conn = Connection::open(destination.join(DB)).unwrap();
            conn.execute_batch(damage).unwrap();
            let original = stored_identity(&conn);
            assert!(matches!(
                mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
                Err(StorageError::Corrupt)
            ));
            assert_eq!(stored_identity(&conn), original);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn restore_rejects_invalid_hold_audit_before_changing_identity() {
        let temp = Temp::new();
        let (source, _, _, _) = backup_with_quarantine_retention(&temp, true, false);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE history SET reason='changed' WHERE new_state='blob_staged_local_only'",
            [],
        )
        .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), original);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn failed_restore_audit_rolls_back_the_new_identity_and_review_state() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch(
            "CREATE TEMP TRIGGER refuse_restore BEFORE INSERT ON history
          WHEN NEW.reason='restore_pending_review' BEGIN SELECT RAISE(ABORT,'injected'); END;",
        )
        .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::Sql(_)),
        ));
        assert_eq!(stored_identity(&conn), original);
        let absent: bool = conn
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM history WHERE generation>?1)",
                [original.1],
                |row| row.get(0),
            )
            .unwrap();
        assert!(absent);
        assert!(
            conn.prepare("SELECT 1 FROM restore_disclosure_namespaces")
                .is_err()
        );
        assert!(
            conn.prepare("SELECT 1 FROM retired_disclosure_generations")
                .is_err()
        );
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_review_rejects_unexpected_persistent_state_triggers() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER extra_state_action AFTER UPDATE ON storage_state
             BEGIN DELETE FROM history; END;",
        )
        .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::UnsupportedFormat),
        ));
        assert_eq!(stored_identity(&conn), original);
        assert!(!destination.join("lock").exists());
    }

    fn save_fixture_publication(store: RecordStore, revoke: bool) -> Id {
        let mut writer = store.begin().unwrap();
        let record = crate::storage::tests::fixture();
        let id = record.id();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        writer.insert(&record).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer
            .save_manual_publication_change(
                id,
                ManualPublicationChange::ApproveUntrusted,
                "fixture untrusted approval",
            )
            .unwrap();
        writer.save_pin(knowledge, Some(id), "fixture pin").unwrap();
        writer
            .save_manual_publication_change(
                id,
                ManualPublicationChange::ApprovePublic,
                "fixture approval",
            )
            .unwrap();
        if revoke {
            writer
                .save_manual_publication_change(
                    id,
                    ManualPublicationChange::Revoke,
                    "fixture revocation",
                )
                .unwrap();
        }
        writer.finish().unwrap();
        id
    }

    fn backup_with_publication(temp: &Temp, revoke: bool) -> (std::path::PathBuf, Id) {
        let id = save_fixture_publication(temp.store(), revoke);
        let path = temp.root.join("backup");
        RecordStore::begin_stopped_backup(
            &temp.data(),
            Limits::default(),
            &path,
            BackupBudget {
                blobs: 0,
                bytes: MAX_BYTES,
                snapshot_time: TIMEOUT,
            },
        )
        .unwrap()
        .copy_all_and_complete(TIMEOUT)
        .unwrap();
        (path, id)
    }

    #[test]
    fn ordinary_restore_rechecks_inheritance_without_repair() {
        let temp = Temp::new();
        let (source, _) = backup_with_publication(&temp, true);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let original = open_readonly_database(&source);
        let (_, old_generation, _) = stored_identity(&original);
        let restore_generation = old_generation + 1;
        original.close().unwrap();

        for (name, rebuilt, structural) in [
            ("missing-link", false, false),
            ("missing-link-rebuilt", true, false),
            ("extra-trigger", true, true),
        ] {
            let destination = temp.root.join(name);
            let report = if rebuilt {
                rebuild_backup_restore_for_review(
                    &source,
                    &destination,
                    0,
                    MAX_BYTES,
                    TIMEOUT,
                    EvaluationLimits::default(),
                )
                .unwrap()
            } else {
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap()
            };
            if rebuilt {
                assert!(report.generation > restore_generation);
            } else {
                assert_eq!(report.generation, restore_generation);
            }
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_eq!(table_count(&conn, "restored_publication_history"), 2);
            if structural {
                conn.execute_batch(
                    "CREATE TRIGGER extra_inheritance_trigger AFTER INSERT ON records
                     BEGIN DELETE FROM restored_publication_history; END;",
                )
                .unwrap();
            } else {
                conn.execute_batch("DROP TRIGGER restored_publication_history_no_delete")
                    .unwrap();
                assert_eq!(
                    conn.execute(
                        "DELETE FROM restored_publication_history
                         WHERE restore_generation=?1",
                        [restore_generation],
                    )
                    .unwrap(),
                    2
                );
                conn.execute_batch(publication_history::INHERITANCE_SCHEMA[2])
                    .unwrap();
            }
            assert!(
                !conn
                    .prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            let original = open_readonly_database(&source);
            let result =
                check_reviewed_ordinary_inheritance(&conn, &original, Instant::now() + TIMEOUT);
            if structural {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            original.close().unwrap();
            conn.close().unwrap();
            let damaged = stdfs::read(destination.join(DB)).unwrap();
            let verified = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
            let target = directory(&destination).unwrap();
            fs::flock(&target, FlockOperation::NonBlockingLockExclusive).unwrap();
            let result = check_reopened_ordinary_review(
                &target,
                &destination,
                &verified,
                rebuilt,
                (report.namespace, report.generation),
                report.progress_checked_at.as_deref(),
            );
            if structural {
                assert!(matches!(result, Err(StorageError::UnsupportedFormat)));
            } else {
                assert!(matches!(result, Err(StorageError::Corrupt)));
            }
            assert_eq!(stdfs::read(destination.join(DB)).unwrap(), damaged);
            assert_eq!(blobs::entries(&target, &mut 2).unwrap(), ["blobs", DB]);
            assert!(!destination.join("lock").exists());
        }
        let destination = temp.root.join("rollback");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        let identity = stored_identity(&conn);
        let deadline = Instant::now() + TIMEOUT;
        assert!(matches!(
            mark_restore_for_review_with_checks(
                &mut conn,
                deadline,
                TEST_BACKUP_TIME,
                |_| Ok(()),
                |tx| check_ordinary_inheritance_copy(tx, &original, deadline),
                |tx, prepared| {
                    assert!(prepared);
                    tx.execute_batch("DROP TRIGGER restored_publication_history_no_delete")?;
                    tx.execute("DELETE FROM restored_publication_history", [])?;
                    tx.execute_batch(publication_history::INHERITANCE_SCHEMA[2])?;
                    check_reviewed_relist_inheritance(tx, &original, deadline)
                }
            ),
            Err(StorageError::Corrupt)
        ));
        assert_eq!(stored_identity(&conn), identity);
        check_ordinary_inheritance_copy(&conn, &original, deadline).unwrap();
        conn.close().unwrap();
        original.close().unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_review_requires_no_unneeded_inheritance_table() {
        let temp = Temp::new();
        let (source, _) = completed_backup(&temp);
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 1, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let conn = Connection::open(destination.join(DB)).unwrap();
        let check =
            || check_reviewed_relist_inheritance(&conn, &original, Instant::now() + TIMEOUT);
        check().unwrap();
        assert!(
            conn.prepare("SELECT 1 FROM restored_publication_history")
                .is_err()
        );
        conn.execute_batch(
            "CREATE VIEW extra_inheritance_view AS SELECT * FROM restored_publication_history",
        )
        .unwrap();
        assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
        conn.execute_batch("DROP VIEW extra_inheritance_view")
            .unwrap();
        check().unwrap();
        conn.execute_batch(publication_history::INHERITANCE_SCHEMA[0])
            .unwrap();
        assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
        for definition in &publication_history::INHERITANCE_SCHEMA[1..] {
            conn.execute_batch(definition).unwrap();
        }
        // 構造が正しくても不要な表は認めない。
        assert!(matches!(check(), Err(StorageError::Corrupt)));
    }

    #[test]
    fn restore_relist_review_rechecks_old_and_new_inheritance_links() {
        let temp = Temp::new();
        let (source, _) = backup_with_publication(&temp, true);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        check_reviewed_relist_inheritance(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(table_count(&conn, "restored_publication_history"), 2);

        // 既に継承済みの設定を再度引き継ぐ。元リンクと新リンクを区別する。
        let snapshot_path = temp.root.join("second-source.sqlite");
        conn.execute("VACUUM INTO ?1", [snapshot_path.to_str().unwrap()])
            .unwrap();
        let second_original =
            Connection::open_with_flags(snapshot_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let tx = conn.transaction().unwrap();
        let deadline = Instant::now() + TIMEOUT;
        check_ordinary_inheritance_copy(&tx, &second_original, deadline).unwrap();
        tx.execute_batch(
            "SAVEPOINT before_inheritance;
             DROP TRIGGER restored_publication_history_no_delete;
             DELETE FROM restored_publication_history",
        )
        .unwrap();
        tx.execute_batch(publication_history::INHERITANCE_SCHEMA[2])
            .unwrap();
        assert!(matches!(
            check_ordinary_inheritance_copy(&tx, &second_original, deadline),
            Err(StorageError::Corrupt)
        ));
        tx.execute_batch("ROLLBACK TO before_inheritance; RELEASE before_inheritance")
            .unwrap();
        let layout_changes = [
            "DROP TRIGGER restored_publication_history_no_update",
            "DROP TRIGGER restored_publication_history_no_delete",
            "ALTER TABLE restored_publication_history ADD COLUMN extra TEXT",
            "DROP TRIGGER restored_publication_history_no_update;
             CREATE TRIGGER restored_publication_history_no_update
             BEFORE UPDATE ON restored_publication_history BEGIN SELECT 1; END;",
            "CREATE INDEX extra_inheritance_index ON restored_publication_history(restore_generation)",
            "CREATE VIEW extra_inheritance_view AS SELECT * FROM restored_publication_history",
            "CREATE TRIGGER extra_inheritance_trigger AFTER INSERT ON records
             BEGIN DELETE FROM restored_publication_history; END;",
            "CREATE TABLE extra_inheritance_child (
                 policy_generation INTEGER,restore_generation INTEGER,
                 FOREIGN KEY(policy_generation,restore_generation)
                 REFERENCES restored_publication_history(policy_generation,restore_generation)
             )",
        ];
        for change in layout_changes {
            tx.execute_batch("SAVEPOINT inheritance_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(
                prepare_restore_review_in_transaction(
                    &tx,
                    deadline,
                    TEST_BACKUP_TIME,
                    None,
                    None::<fn(u64) -> Result<()>>,
                ),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.execute_batch("ROLLBACK TO inheritance_layout; RELEASE inheritance_layout")
                .unwrap();
        }
        prepare_restore_review_in_transaction(
            &tx,
            deadline,
            TEST_BACKUP_TIME,
            None,
            None::<fn(u64) -> Result<()>>,
        )
        .unwrap()
        .unwrap();
        let check = || {
            check_reviewed_relist_inheritance(&tx, &second_original, deadline)?;
            check_reviewed_ordinary_inheritance(&tx, &second_original, deadline)
        };
        check().unwrap();
        assert_eq!(table_count(&tx, "restored_publication_history"), 4);
        for change in layout_changes {
            tx.execute_batch("SAVEPOINT inheritance_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
            tx.execute_batch("ROLLBACK TO inheritance_layout; RELEASE inheritance_layout")
                .unwrap();
            check().unwrap();
        }
        for change in [
            "UPDATE restored_publication_history SET policy_generation=policy_generation",
            "DELETE FROM restored_publication_history",
        ] {
            let error = tx.execute_batch(change).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("immutable_restored_publication_history")
            );
            check().unwrap();
        }
        for change in [
            "DROP TRIGGER restored_publication_history_no_delete;
             DELETE FROM restored_publication_history
             WHERE restore_generation=(SELECT generation FROM storage_state)",
            "INSERT INTO restored_publication_history
             SELECT generation-1,generation FROM storage_state",
            "DROP TRIGGER restored_publication_history_no_update;
             UPDATE restored_publication_history
             SET policy_generation=(SELECT generation-1 FROM storage_state)
             WHERE restore_generation=(SELECT generation FROM storage_state)
               AND policy_generation=(SELECT min(policy_generation) FROM restored_publication_history)",
            "INSERT INTO restored_publication_history
             SELECT h.generation,s.generation-1 FROM history h,storage_state s
             WHERE h.generation<s.generation-1 AND NOT EXISTS(
                 SELECT 1 FROM restored_publication_history p
                 WHERE p.policy_generation=h.generation)
             ORDER BY h.generation LIMIT 1",
            "DROP TABLE restored_publication_history",
        ] {
            tx.execute_batch("SAVEPOINT changed_inheritance_review")
                .unwrap();
            // 構造を戻してから行の独立照合を確認する。
            let trigger_sql: Option<String> = change
                .strip_prefix("DROP TRIGGER ")
                .and_then(|rest| rest.split(';').next())
                .map(|name| {
                    tx.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                        [name],
                        |row| row.get(0),
                    )
                    .unwrap()
                });
            tx.execute_batch(change).unwrap();
            if let Some(sql) = trigger_sql {
                tx.execute_batch(&sql).unwrap();
            }
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch(
                "ROLLBACK TO changed_inheritance_review; RELEASE changed_inheritance_review",
            )
            .unwrap();
            check().unwrap();
        }
        // 現世代の設定とリンクが完全でも、旧リンクの欠損は局所検査だけでは
        // 判定できない。元DBとの全行比較を引き続き要求する。
        tx.execute_batch(
            "SAVEPOINT missing_previous_links;
             DROP TRIGGER restored_publication_history_no_delete",
        )
        .unwrap();
        assert_eq!(
            tx.execute(
                "DELETE FROM restored_publication_history
                 WHERE restore_generation<>(SELECT generation FROM storage_state)",
                [],
            )
            .unwrap(),
            2
        );
        tx.execute_batch(publication_history::INHERITANCE_SCHEMA[2])
            .unwrap();
        assert!(check_initial_relist_inheritance(&tx, deadline).is_ok());
        assert!(matches!(check(), Err(StorageError::Corrupt)));
        tx.execute_batch("ROLLBACK TO missing_previous_links; RELEASE missing_previous_links")
            .unwrap();
        check().unwrap();
        tx.rollback().unwrap();
        check_reviewed_relist_inheritance(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_inheritance_checks_current_links_locally() {
        let temp = Temp::new();
        register_sources(&temp);
        save_fixture_publication(
            RecordStore::open(&temp.data(), Limits::default()).unwrap(),
            true,
        );
        let mut writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer
            .save_admin_config(AdminConfig {
                request_timeout_ms: 5000,
                max_new_records: 100,
                max_diagnostic_records: 500,
                startup_records_per_step: 1,
            })
            .unwrap();
        writer.finish().unwrap();
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || check_initial_relist_inheritance(&tx, Instant::now() + TIMEOUT);
        let initial = local().unwrap();
        assert!(initial.present);
        // pin・停止履歴・同期元二件・管理受理設定一件の最新監査。
        assert_eq!(initial.policies.len(), 5);
        assert_eq!(table_count(&tx, "restored_publication_history"), 5);
        for change in [
            "INSERT INTO restored_publication_history
             SELECT min(h.generation),s.generation FROM history h,storage_state s",
            "INSERT INTO restored_publication_history
             SELECT min(h.generation),s.generation-1 FROM history h,storage_state s",
            "UPDATE history SET reason='changed'
             WHERE generation=(SELECT generation FROM storage_state)",
            "UPDATE history SET namespace=(SELECT namespace FROM storage_state)
             WHERE generation=(SELECT generation FROM admin_config)",
        ] {
            tx.execute_batch("SAVEPOINT damaged_inheritance").unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_inheritance; RELEASE damaged_inheritance")
                .unwrap();
            local().unwrap();
        }
        for policy in initial.policies {
            tx.execute_batch(
                "SAVEPOINT missing_link; DROP TRIGGER restored_publication_history_no_delete",
            )
            .unwrap();
            assert_eq!(
                tx.execute(
                    "DELETE FROM restored_publication_history WHERE policy_generation=?1",
                    [policy],
                )
                .unwrap(),
                1
            );
            tx.execute_batch(publication_history::INHERITANCE_SCHEMA[2])
                .unwrap();
            assert!(matches!(local(), Err(StorageError::Corrupt)));
            tx.execute_batch("ROLLBACK TO missing_link; RELEASE missing_link")
                .unwrap();
            local().unwrap();
        }
        tx.execute_batch(
            "SAVEPOINT missing_trigger; DROP TRIGGER restored_publication_history_no_update",
        )
        .unwrap();
        assert!(matches!(local(), Err(StorageError::UnsupportedFormat)));
        tx.execute_batch("ROLLBACK TO missing_trigger; RELEASE missing_trigger")
            .unwrap();
        assert!(matches!(
            check_initial_relist_inheritance(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));
        assert!(matches!(
            check_format(&tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_initial_disclosure_checks_local_archive_and_suppression() {
        let temp = Temp::new();
        register_sources(&temp);
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        save_fixture_publication(store, true);
        let source = backup_registered_sources_with_listing_damage(
            &temp,
            "UPDATE replication_listings SET record_ids=zeroblob(64)",
        );
        let original_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        assert!(matches!(
            prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT),
            Err(StorageError::RestoreRelistPending)
        ));
        persist_relist_staging_detachment(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        persist_detached_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT)
            .unwrap();
        let saved = stdfs::read(destination.join(DB)).unwrap();
        let backup = verify::check_backup(&source, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = verify::open_database(&backup.database).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        configure(&conn).unwrap();
        let tx = conn.transaction().unwrap();
        let local = || {
            sql_inspection::run(&tx, SqlInspectionBudget::default(), || {
                disclosures::check_initial_reviewed(&tx, Instant::now() + TIMEOUT)
            })
        };
        local().unwrap();
        assert_eq!(table_count(&tx, "disclosure_generations"), 2);
        assert_eq!(table_count(&tx, "retired_disclosure_generations"), 2);
        assert!(table_count(&tx, "retired_disclosure_history") > 0);
        for change in [
            "UPDATE disclosure_generations SET generation=2",
            "UPDATE disclosure_generations SET namespace=(
                 SELECT namespace FROM retired_disclosure_generations LIMIT 1)
             WHERE scope_genesis=X''",
            "UPDATE disclosure_generations SET knowledge_id=zeroblob(32)
             WHERE scope_genesis=X''",
            "DELETE FROM disclosure_generations WHERE scope_genesis=X''",
            "INSERT INTO disclosure_generations VALUES(zeroblob(32),X'',randomblob(32),1)",
            "INSERT INTO retired_disclosure_generations
             VALUES(zeroblob(32),zeroblob(32),X'',1)",
            "INSERT INTO retired_disclosure_history
             SELECT h.namespace,r.generation+1,h.record_id,h.genesis,h.visible,h.payload,
                    h.reason,h.rules FROM retired_disclosure_history h
             JOIN retired_disclosure_generations r USING(namespace) LIMIT 1",
            "INSERT INTO disclosure_history
             SELECT g.namespace,1,h.record_id,h.genesis,h.visible,h.payload,h.reason,h.rules
             FROM retired_disclosure_history h
             JOIN retired_disclosure_generations r USING(namespace)
             JOIN disclosure_generations g USING(knowledge_id,scope_genesis) LIMIT 1",
            "UPDATE evaluation_state SET dirty=0",
            "CREATE TABLE restore_disclosure_namespaces(unexpected INTEGER)",
        ] {
            tx.execute_batch("SAVEPOINT damaged_disclosure").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_disclosure; RELEASE damaged_disclosure")
                .unwrap();
            local().unwrap();
        }
        // 公開取消しにより現行の開示対象行は存在しない。各派生状態の異常系
        // だけ、旧履歴の実在Recordから非開示の行を一件作り、書込み件数も確認する。
        assert_eq!(table_count(&tx, "disclosure_records"), 0);
        for change in [
            "INSERT INTO disclosure_heads
             SELECT g.knowledge_id,g.scope_genesis,r.record_id
             FROM disclosure_generations g JOIN disclosure_records r USING(knowledge_id) LIMIT 1",
            "INSERT INTO metadata_search_index
             SELECT r.record_id,g.scope_genesis,g.namespace,1,'lngnb-validation-1','{}',zeroblob(32)
             FROM disclosure_generations g JOIN disclosure_records r USING(knowledge_id) LIMIT 1",
            "UPDATE disclosure_records SET visible_scope=X''",
        ] {
            tx.execute_batch("SAVEPOINT damaged_projection").unwrap();
            assert_eq!(
                tx.execute(
                    "INSERT INTO disclosure_records(record_id,knowledge_id,genesis)
                     SELECT h.record_id,r.knowledge_id,h.genesis
                     FROM retired_disclosure_history h
                     JOIN retired_disclosure_generations r USING(namespace) LIMIT 1",
                    [],
                )
                .unwrap(),
                1
            );
            local().unwrap();
            assert_eq!(tx.execute(change, []).unwrap(), 1, "{change}");
            assert!(
                !tx.prepare("PRAGMA foreign_key_check")
                    .unwrap()
                    .exists([])
                    .unwrap()
            );
            assert!(matches!(local(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch("ROLLBACK TO damaged_projection; RELEASE damaged_projection")
                .unwrap();
            assert_eq!(table_count(&tx, "disclosure_records"), 0);
            local().unwrap();
        }
        tx.execute_batch(
            "SAVEPOINT damaged_archive_layout; DROP TRIGGER retired_disclosure_history_no_update",
        )
        .unwrap();
        assert!(matches!(local(), Err(StorageError::UnsupportedFormat)));
        tx.execute_batch("ROLLBACK TO damaged_archive_layout; RELEASE damaged_archive_layout")
            .unwrap();
        assert!(matches!(
            disclosures::check_initial_reviewed(&tx, Instant::now()),
            Err(StorageError::BudgetExceeded)
        ));

        let history_trigger: String = tx
            .query_row(
                "SELECT sql FROM main.sqlite_schema
                 WHERE name='retired_disclosure_history_no_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        tx.execute_batch(
            "SAVEPOINT damaged_scope; DROP TRIGGER retired_disclosure_history_no_update",
        )
        .unwrap();
        assert!(
            tx.execute(
                "UPDATE retired_disclosure_history SET genesis=zeroblob(32)
                 WHERE namespace IN (SELECT namespace FROM retired_disclosure_generations
                                     WHERE length(scope_genesis)=32)",
                [],
            )
            .unwrap()
                > 0
        );
        tx.execute_batch(&history_trigger).unwrap();
        assert!(matches!(local(), Err(StorageError::Corrupt)));
        tx.execute_batch("ROLLBACK TO damaged_scope; RELEASE damaged_scope")
            .unwrap();
        local().unwrap();

        // 局所の範囲・世代関係は正常でも、退役した旧値の全件保全は元DBで確認する。
        let trigger: String = tx
            .query_row(
                "SELECT sql FROM main.sqlite_schema
                 WHERE name='retired_disclosure_generations_no_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        tx.execute_batch(
            "DROP TRIGGER retired_disclosure_generations_no_update;
             UPDATE retired_disclosure_generations SET generation=generation+1",
        )
        .unwrap();
        tx.execute_batch(&trigger).unwrap();
        local().unwrap();
        assert!(matches!(
            disclosures::check_reviewed(&tx, &original, backup.deadline),
            Err(StorageError::Corrupt)
        ));
        assert!(matches!(
            check_format(&tx, SqlInspectionBudget::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        tx.rollback().unwrap();
        conn.close().unwrap();
        assert_eq!(stdfs::read(destination.join(DB)).unwrap(), saved);
        verify_reviewed_relist_normal_layout(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), original_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn restore_relist_review_rechecks_current_and_already_retired_disclosures() {
        let temp = Temp::new();
        let (source, _) = backup_with_publication(&temp, true);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let original = open_readonly_database(&source);
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        disclosures::check_reviewed(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(table_count(&conn, "retired_disclosure_generations"), 2);
        assert!(table_count(&conn, "retired_disclosure_history") > 0);

        // 次の更新では、既退役行と今回退役する現系列の両方を比較する。
        let snapshot_path = temp.root.join("second-source.sqlite");
        conn.execute("VACUUM INTO ?1", [snapshot_path.to_str().unwrap()])
            .unwrap();
        let second_original =
            Connection::open_with_flags(snapshot_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let tx = conn.transaction().unwrap();
        let deadline = Instant::now() + TIMEOUT;
        let layout_changes = [
            "DROP TRIGGER retired_disclosure_history_no_update",
            "DROP TRIGGER retired_disclosure_generations_no_delete",
            "ALTER TABLE retired_disclosure_history ADD COLUMN extra TEXT",
            "DROP TRIGGER retired_disclosure_history_no_delete;
             CREATE TRIGGER retired_disclosure_history_no_delete
             BEFORE DELETE ON retired_disclosure_history BEGIN SELECT 1; END;",
            "CREATE INDEX extra_archive_index ON retired_disclosure_generations(generation)",
            "CREATE VIEW extra_archive_view AS SELECT * FROM retired_disclosure_history",
            "CREATE TRIGGER extra_archive_trigger AFTER INSERT ON records
             BEGIN DELETE FROM retired_disclosure_history; END;",
            "CREATE TABLE extra_archive_child (
                 namespace BLOB REFERENCES retired_disclosure_generations(namespace)
             )",
        ];
        for change in layout_changes {
            tx.execute_batch("SAVEPOINT archive_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(
                disclosures::prepare(&tx, deadline),
                Err(StorageError::UnsupportedFormat)
            ));
            tx.execute_batch("ROLLBACK TO archive_layout; RELEASE archive_layout")
                .unwrap();
        }
        let (scopes, _) = disclosures::prepare(&tx, deadline).unwrap();
        disclosures::apply(&tx, scopes, deadline).unwrap();
        let check = || disclosures::check_reviewed(&tx, &second_original, deadline);
        for change in layout_changes {
            tx.execute_batch("SAVEPOINT archive_layout").unwrap();
            tx.execute_batch(change).unwrap();
            assert!(matches!(check(), Err(StorageError::UnsupportedFormat)));
            tx.execute_batch("ROLLBACK TO archive_layout; RELEASE archive_layout")
                .unwrap();
            check().unwrap();
        }
        check().unwrap();
        assert_eq!(table_count(&tx, "retired_disclosure_generations"), 4);
        for change in [
            "UPDATE retired_disclosure_generations SET generation=generation",
            "DELETE FROM retired_disclosure_generations",
            "UPDATE retired_disclosure_history SET rules=rules",
            "DELETE FROM retired_disclosure_history",
        ] {
            let error = tx.execute_batch(change).unwrap_err();
            assert!(error.to_string().contains("immutable_disclosure_history"));
            check().unwrap();
        }
        for change in [
            "UPDATE disclosure_generations SET generation=2",
            "UPDATE disclosure_generations SET namespace=(
                 SELECT namespace FROM retired_disclosure_generations LIMIT 1)
             WHERE scope_genesis=X''",
            "UPDATE disclosure_generations SET knowledge_id=zeroblob(32)
             WHERE scope_genesis=X''",
            "DELETE FROM disclosure_generations WHERE scope_genesis=X''",
            "DROP TRIGGER retired_disclosure_history_no_update;
             UPDATE retired_disclosure_history SET rules='changed'",
            "DROP TRIGGER retired_disclosure_history_no_delete;
             DELETE FROM retired_disclosure_history WHERE visible=0",
            "DROP TRIGGER retired_disclosure_generations_no_update;
             UPDATE retired_disclosure_generations SET generation=generation+1",
            "INSERT INTO retired_disclosure_generations
             VALUES(zeroblob(32),zeroblob(32),X'',1)",
            "UPDATE evaluation_state SET dirty=0",
        ] {
            tx.execute_batch("SAVEPOINT changed_disclosure_review")
                .unwrap();
            // 行の検査は不変triggerを復元してから行い、構造検査だけで
            // 拒否されたことを行の照合成功と取り違えない。
            let trigger_sql: Option<String> = change
                .strip_prefix("DROP TRIGGER ")
                .and_then(|rest| rest.split(';').next())
                .map(|name| {
                    tx.query_row(
                        "SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                        [name],
                        |row| row.get(0),
                    )
                    .unwrap()
                });
            tx.execute_batch(change).unwrap();
            if let Some(sql) = trigger_sql {
                tx.execute_batch(&sql).unwrap();
            }
            assert!(matches!(check(), Err(StorageError::Corrupt)), "{change}");
            tx.execute_batch(
                "ROLLBACK TO changed_disclosure_review; RELEASE changed_disclosure_review",
            )
            .unwrap();
            check().unwrap();
        }
        tx.rollback().unwrap();
        disclosures::check_reviewed(&conn, &original, Instant::now() + TIMEOUT).unwrap();
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn fresh_disclosure_namespaces_replace_current_series_and_keep_historical_revocation() {
        let temp = Temp::new();
        let (source, id) = backup_with_publication(&temp, true);
        let source_bytes = stdfs::read(source.join(DB)).unwrap();
        let conn = open_readonly_database(&source);
        let read_mapping = |conn: &Connection, sql: &str| -> Vec<([u8; 32], [u8; 32])> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let original = read_mapping(
            &conn,
            "SELECT namespace,namespace FROM disclosure_generations ORDER BY scope_genesis",
        );
        assert_eq!(original.len(), 2);
        let mut issued = original.iter().map(|(old, _)| *old).collect::<Vec<_>>();
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: crate::storage::tests::fixture().identity().knowledge,
        };
        let old_public_namespace = original[0].0;
        let visible_generation: i64 = conn.query_row(
            "SELECT max(generation) FROM disclosure_history WHERE namespace=?1 AND record_id=?2 AND visible=1",
            params![old_public_namespace,id.bytes], |row| row.get(0),
        ).unwrap();
        let old_namespace = data_encoding::BASE32_NOPAD
            .encode(&old_public_namespace)
            .to_ascii_lowercase();
        let history_reference = |generation| {
            EvaluationReference::parse(&format!(
                "lngnb-eval:1:ns1_{old_namespace}:{knowledge}:public:{id}:{generation}"
            ))
            .unwrap()
        };
        let visible_reference = history_reference(visible_generation);
        let revoked_reference = history_reference(visible_generation + 1);
        let expected = visible_reference.lookup_in(&conn, id).unwrap().unwrap();
        assert!(revoked_reference.lookup_in(&conn, id).unwrap().is_none());
        for name in ["first", "second"] {
            let destination = temp.root.join(name);
            let report =
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap();
            assert_eq!(report.disclosure_scopes, 2);
            let conn = open_readonly_database(&destination);
            let mappings = read_mapping(
                &conn,
                "SELECT r.namespace,g.namespace FROM retired_disclosure_generations r
                 JOIN disclosure_generations g USING(knowledge_id,scope_genesis)
                 WHERE g.generation=1 ORDER BY scope_genesis",
            );
            assert_eq!(mappings.len(), original.len());
            for ((source_namespace, fresh_namespace), (old, _)) in
                mappings.into_iter().zip(&original)
            {
                assert_eq!(source_namespace, *old);
                assert!(!issued.contains(&fresh_namespace));
                issued.push(fresh_namespace);
            }
            let preserved: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM retired_disclosure_history WHERE namespace=?1 AND record_id=?2 AND visible=0)
                  AND (SELECT decision FROM publication_changes WHERE record_id=?2 ORDER BY generation DESC LIMIT 1)='revoke'",
                params![original[0].0, id.bytes], |r| r.get(0),
            ).unwrap();
            assert!(preserved);
            assert_eq!(
                visible_reference.lookup_in(&conn, id).unwrap(),
                Some(expected.clone())
            );
            assert!(revoked_reference.lookup_in(&conn, id).unwrap().is_none());
            let clean_projections: bool = conn
                .query_row(
                    "SELECT NOT EXISTS(SELECT 1 FROM disclosure_history)
                   AND NOT EXISTS(SELECT 1 FROM metadata_search_index)
                   AND NOT EXISTS(SELECT 1 FROM disclosure_heads)
                   AND NOT EXISTS(SELECT 1 FROM disclosure_records WHERE visible_scope IS NOT NULL)
                   AND dirty=1 FROM evaluation_state WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(clean_projections);
            assert!(!destination.join("lock").exists());
        }
        assert_eq!(stdfs::read(source.join(DB)).unwrap(), source_bytes);
    }

    #[test]
    fn checked_pin_approval_and_revocation_have_authority_in_the_restored_namespace() {
        for revoked in [false, true] {
            let temp = Temp::new();
            let (source, id) = backup_with_publication(&temp, revoked);
            let knowledge = Id {
                kind: Kind::Knowledge,
                bytes: crate::storage::tests::fixture().identity().knowledge,
            };
            let source_db = open_readonly_database(&source);
            let permission = publication::load_permission(&source_db, id)
                .unwrap()
                .unwrap();
            assert_eq!(permission.explicitly_stopped, revoked);
            assert_eq!(pin::load_pin(&source_db, knowledge).unwrap(), Some(id));
            let source_namespace = stored_identity(&source_db).0;
            let destination = temp.root.join("restore");
            let report =
                prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT)
                    .unwrap();
            let conn = Connection::open(destination.join(DB)).unwrap();
            assert_ne!(report.namespace, source_namespace);
            assert_eq!(pin::load_pin(&conn, knowledge).unwrap(), Some(id));
            assert_eq!(
                publication::load_permission(&conn, id).unwrap(),
                Some(permission)
            );
            let rebound: i64 = conn
                .query_row(
                    "SELECT count(*) FROM restored_publication_history p
                 JOIN history h ON h.generation=p.policy_generation
                 WHERE p.restore_generation=?1 AND h.namespace=?2",
                    params![report.generation, source_namespace],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(rebound, 2);
            assert!(!destination.join("lock").exists());

            // 別namespaceからは、この復元の照合結果を現在の操作とみなさない。
            conn.execute("UPDATE storage_state SET namespace=randomblob(32)", [])
                .unwrap();
            assert!(matches!(
                pin::load_pin(&conn, knowledge),
                Err(StorageError::Corrupt)
            ));
            assert!(matches!(
                publication::load_permission(&conn, id),
                Err(StorageError::Corrupt)
            ));
        }
    }

    #[test]
    fn exhausted_rebuild_never_publishes_old_visibility() {
        let temp = Temp::new();
        let (source, _) = backup_with_publication(&temp, false);
        let destination = temp.root.join("restore");
        let limits = EvaluationLimits {
            records: 0,
            ..EvaluationLimits::default()
        };
        assert!(matches!(
            rebuild_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT, limits),
            Err(StorageError::RestoreReviewCommittedUnverified(error))
                if matches!(*error, StorageError::BudgetExceeded)
        ));
        let conn = open_readonly_database(&destination);
        assert!(conn.query_row(
            "SELECT dirty=1 AND NOT EXISTS(SELECT 1 FROM disclosure_records WHERE visible_scope IS NOT NULL)
             FROM evaluation_state WHERE singleton=1",
            [], |row| row.get::<_, bool>(0),
        ).unwrap());
        assert_eq!(state(&conn).unwrap(), StartupState::NeedsReview);
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn copied_visibility_is_cleared_even_when_the_saved_approval_is_retained() {
        let temp = Temp::new();
        let (source, id) = backup_with_publication(&temp, false);
        let visible = |conn: &Connection| -> bool {
            conn.query_row(
                "SELECT visible_scope IS X'' FROM disclosure_records WHERE record_id=?1",
                [&id.bytes],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert!(visible(&open_readonly_database(&source)));
        let destination = temp.root.join("restore");
        prepare_backup_restore_for_review(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let conn = open_readonly_database(&destination);
        assert!(!visible(&conn));
        let decision: String = conn.query_row(
            "SELECT decision FROM publication_changes WHERE record_id=?1 ORDER BY generation DESC LIMIT 1",
            [&id.bytes], |row| row.get(0),
        ).unwrap();
        assert_eq!(decision, "approve_public");
        assert!(!destination.join("lock").exists());
    }

    #[test]
    fn inconsistent_publication_rules_leave_the_restore_transaction_unchanged() {
        let temp = Temp::new();
        let (source, _) = backup_with_publication(&temp, true);
        let destination = temp.root.join("restore");
        prepare_backup_restore(&source, &destination, 0, MAX_BYTES, TIMEOUT).unwrap();
        let mut conn = Connection::open(destination.join(DB)).unwrap();
        conn.execute(
            "UPDATE history SET rules='unexpected' WHERE new_state='publication_saved_local_only'",
            [],
        )
        .unwrap();
        let original = stored_identity(&conn);
        assert!(matches!(
            mark_restore_for_review(&mut conn, Instant::now() + TIMEOUT, TEST_BACKUP_TIME),
            Err(StorageError::UnsupportedFormat),
        ));
        assert_eq!(stored_identity(&conn), original);
        assert!(
            conn.prepare("SELECT 1 FROM restore_disclosure_namespaces")
                .is_err()
        );
        assert!(!destination.join("lock").exists());
    }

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
            transfer(&backup, &destination),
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
            transfer(&backup, &destination),
            Err(StorageError::Corrupt)
        ));
        assert!(destination.join(DB).is_file());
        assert!(!destination.join("lock").exists());
        assert!(RecordStore::open(&destination, Limits::default()).is_err());
        assert_eq!(stdfs::read(file).unwrap(), vec![0; size]);
    }
}
