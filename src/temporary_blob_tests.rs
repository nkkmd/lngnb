//! R23/R24/R26/R27/R28/R30: 期限付き内部台帳。公開試験鍵のみ、実運用へ流用しない。
use super::*;
use crate::{
    id,
    storage::{
        evaluation::tests::{bytes, rev},
        tests::{Temp, fixture},
    },
};
use std::{
    io::{BufRead, Cursor, Read},
    process::{Command, Stdio},
};
fn stage(w: &mut RecordWriter, data: &[u8], ttl: u64) -> TemporaryBlob {
    w.stage_blob(
        id::blob_id(data),
        Cursor::new(data),
        ttl,
        TemporaryLimits::default(),
    )
    .unwrap()
}
fn count(s: &RecordStore, table: &str) -> i64 {
    s.conn
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}
#[test]
fn temporary_promise_is_durable_without_becoming_manual_retention() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let held = stage(&mut w, &bytes(), 86400);
    assert_eq!(held.expires_at - held.created_at, 86400);
    assert_eq!(held.byte_length, 14);
    assert_eq!(count(&w.store, "manual_blob_holds"), 0);
    let snapshot = w.blob_protection(ProtectionBudget::default()).unwrap();
    let b = &snapshot.blobs[0];
    assert!(!b.manual_retention_recorded);
    assert_eq!(b.temporary_holds, vec![held.hold_id]);
    assert_eq!(b.recorded_length, Some(14));
    w.finish().unwrap();
    let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
    assert_eq!(s.startup_state().unwrap(), StartupState::Clean);
    assert_eq!(count(&s, "temporary_blob_holds"), 1);
    let mut b = Vec::new();
    s.blob(held.id)
        .unwrap()
        .unwrap()
        .read_to_end(&mut b)
        .unwrap();
    assert_eq!(b, bytes());
}
#[test]
fn late_blob_adopts_waiting_revisions_without_changing_any_receipt_results() {
    use crate::storage::QuarantinePayload;

    let payload = bytes();
    let blob = id::blob_id(&payload);
    let exact = rev(&[], 14, "late Blob exact");
    let mismatch = rev(&[], 15, "late Blob evidence");
    for blob_first in [false, true] {
        let temp = Temp::new();
        let limits = Limits {
            max_blob_bytes: 14,
            ..Limits::default()
        };
        let mut writer = RecordStore::initialize(&temp.data(), limits)
            .unwrap()
            .begin()
            .unwrap();
        let submit_blob = |writer: &mut RecordWriter| {
            writer
                .receive_blob_submission(
                    blob,
                    payload.as_slice(),
                    60,
                    TemporaryLimits {
                        bytes: 14,
                        holds: 1,
                    },
                    None,
                    DEFAULT_MAX_RECEIPTS,
                )
                .unwrap()
        };
        let early = blob_first.then(|| submit_blob(&mut writer));
        for revision in [&exact, &mismatch] {
            match &early {
                Some((_, ticket)) => {
                    writer
                        .receive_record_submission(revision, Some((&ticket.id, &ticket.secret)))
                        .unwrap();
                }
                None => {
                    writer.receive_record(revision).unwrap();
                    assert_eq!(
                        writer.store.quarantine_payload(revision.id()).unwrap(),
                        None
                    );
                }
            }
        }
        let (hold, ticket) = early.unwrap_or_else(|| submit_blob(&mut writer));
        let check = |writer: &RecordWriter| {
            assert_eq!(
                writer.store.quarantine_payload(exact.id()).unwrap(),
                Some(QuarantinePayload::Retained)
            );
            assert_eq!(
                writer.store.quarantine_payload(mismatch.id()).unwrap(),
                Some(QuarantinePayload::LengthMismatch {
                    declared: 15,
                    actual: 14
                })
            );
            let usage: u64 = writer
                .store
                .conn
                .query_row(
                    "SELECT sum(byte_length) FROM quarantine_blob_usage",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(usage, 14);
            assert_eq!(count(&writer.store, "manual_blob_holds"), 0);
            assert!(writer.store.record(exact.id()).unwrap().is_none());
        };
        check(&writer);
        let receipt = writer
            .receipt_status(&ticket.id, &ticket.secret)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.linked_retention, blob_first.then_some("retained"));
        assert!(receipt.persisted);
        writer.finish().unwrap();
        let writer = RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        check(&writer);
        let receipt = writer
            .receipt_status(&ticket.id, &ticket.secret)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.linked_retention, blob_first.then_some("retained"));
        assert_eq!(
            receipt.expires_at,
            Some(writer.receipt_expiration_utc(hold.expires_at).unwrap())
        );
        writer.finish().unwrap();
    }
}

#[test]
fn late_blob_capacity_refusal_leaves_waiting_revisions_unchanged() {
    let temp = Temp::new();
    let mut writer = temp.store().begin().unwrap();
    let revision = rev(&[], 14, "late Blob at capacity");
    let ticket = writer.receive_record(&revision).unwrap();
    assert!(matches!(
        writer.receive_blob_submission(
            id::blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits {
                bytes: 13,
                holds: 1
            },
            None,
            DEFAULT_MAX_RECEIPTS,
        ),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(
        writer.store.quarantine_payload(revision.id()).unwrap(),
        None
    );
    assert_eq!(count(&writer.store, "submission_receipts"), 1);
    assert!(
        writer
            .receipt_status(&ticket.id, &ticket.secret)
            .unwrap()
            .unwrap()
            .persisted
    );
    writer.finish().unwrap();
}

#[test]
fn adoption_failure_rolls_back_late_blob_receipt_and_holds() {
    let temp = Temp::new();
    let mut writer = temp.store().begin().unwrap();
    let revision = rev(&[], 14, "late Blob failed adoption");
    writer.receive_record(&revision).unwrap();
    writer
        .store
        .conn
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_late_blob BEFORE UPDATE OF adopted ON quarantine_records
         BEGIN SELECT RAISE(ABORT,'test late adoption failure'); END;",
        )
        .unwrap();
    assert!(matches!(
        writer.receive_open_blob(
            id::blob_id(&bytes()),
            bytes().as_slice(),
            60,
            TemporaryLimits::default(),
            OpenBlobBudget::new([127, 0, 0, 1].into()),
            DEFAULT_MAX_RECEIPTS,
        ),
        Err(StorageError::Sql(_))
    ));
    assert_eq!(
        writer.store.quarantine_payload(revision.id()).unwrap(),
        None
    );
    assert_eq!(count(&writer.store, "submission_receipts"), 1);
    for table in ["blobs", "temporary_blob_holds", "open_blob_charges"] {
        assert_eq!(count(&writer.store, table), 0);
    }
    assert!(writer.finish().is_err());
}

#[test]
fn repost_reuses_physical_bytes_and_preserves_every_promised_deadline() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, b"", 86400);
    let b = stage(&mut w, b"", 1);
    assert_ne!(a.hold_id, b.hold_id);
    assert_eq!(count(&w.store, "blobs"), 1);
    assert_eq!(count(&w.store, "temporary_blob_holds"), 2);
    let expires: i64 = w
        .store
        .conn
        .query_row(
            "SELECT expires_at FROM temporary_blob_holds WHERE hold_id=?1",
            [&a.hold_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(expires, a.expires_at);
    assert!(
        w.store
            .conn
            .execute(
                "UPDATE temporary_blob_holds SET expires_at=expires_at-1",
                []
            )
            .is_err()
    );
    assert!(
        w.store
            .conn
            .execute("DELETE FROM temporary_blob_holds", [])
            .is_err()
    );
    assert!(w.store.conn.execute("DELETE FROM blobs", []).is_err());
    w.finish().unwrap();
}
#[test]
fn explicit_retention_promotes_existing_temporary_blob_without_erasing_promises() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, &bytes(), 1);
    let saved = w.put_blob(a.id, Cursor::new(bytes())).unwrap();
    assert!(saved.newly_retained);
    assert!(
        !w.put_blob(a.id, Cursor::new(bytes()))
            .unwrap()
            .newly_retained
    );
    let p = w.blob_protection(ProtectionBudget::default()).unwrap();
    assert!(p.blobs[0].manual_retention_recorded);
    assert_eq!(p.blobs[0].temporary_holds, vec![a.hold_id]);
    let b = stage(&mut w, &bytes(), 10);
    assert_ne!(a.hold_id, b.hold_id);
    assert_eq!(count(&w.store, "manual_blob_holds"), 1);
    w.finish().unwrap();
}
#[test]
fn record_references_and_invalid_evidence_protect_temporary_body_in_both_orders() {
    for first in [true, false] {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let bad = rev(&[], 15, "temporary bad");
        if first {
            stage(&mut w, &bytes(), 1);
        }
        w.insert(&fixture()).unwrap();
        w.insert(&bad).unwrap();
        if !first {
            stage(&mut w, &bytes(), 1);
        }
        w.revalidate(EvaluationLimits::default()).unwrap();
        let p = w.blob_protection(ProtectionBudget::default()).unwrap();
        let b = &p.blobs[0];
        assert!(!b.manual_retention_recorded);
        assert_eq!(b.referencing_records, vec![bad.id()]);
        assert_eq!(b.known_invalid_records, vec![bad.id()]);
        assert_eq!(count(&w.store, "known_invalid"), 1);
        w.finish().unwrap();
        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        assert_eq!(s.startup_state().unwrap(), StartupState::Clean);
    }
}
#[test]
fn elapsed_deadline_alone_never_deletes_or_drops_protection() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, &bytes(), 1);
    // 固定した過去の有効な約束を注入する。期限整理はまだ提供しない。
    w.store.conn.execute_batch("DROP TRIGGER temporary_no_update; UPDATE temporary_blob_holds SET created_at=1,expires_at=2; UPDATE history SET reason='temporary_local_blob_promise:'||(SELECT lower(hex(hold_id)) FROM temporary_blob_holds)||':1:2' WHERE new_state='blob_staged_local_only';").unwrap();
    let p = w.blob_protection(ProtectionBudget::default()).unwrap();
    assert_eq!(p.blobs[0].temporary_holds, vec![a.hold_id]);
    assert!(w.blob(a.id).unwrap().is_some());
    w.finish().unwrap();
    let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
    assert_eq!(count(&s, "temporary_blob_holds"), 1);
    assert!(s.blob(a.id).unwrap().is_some());
}
struct NeverRead;
impl Read for NeverRead {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("preflight must reject")
    }
}
#[test]
fn quota_ttl_and_kind_reject_before_reading_or_changing_state() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let generation = w.store.generation().unwrap();
    for limits in [
        TemporaryLimits { bytes: 0, holds: 1 },
        TemporaryLimits {
            bytes: u64::MAX,
            holds: 0,
        },
    ] {
        assert!(matches!(
            w.stage_blob(id::blob_id(b""), NeverRead, 1, limits),
            Err(StorageError::BudgetExceeded)
        ));
    }
    for ttl in [0, u64::MAX] {
        assert!(matches!(
            w.stage_blob(id::blob_id(b""), NeverRead, ttl, TemporaryLimits::default()),
            Err(StorageError::BudgetExceeded)
        ));
    }
    assert!(matches!(
        w.stage_blob(fixture().id(), NeverRead, 1, TemporaryLimits::default()),
        Err(StorageError::InvalidBlobId)
    ));
    assert_eq!(w.store.generation().unwrap(), generation);
    assert_eq!(count(&w.store, "blobs"), 0);
    w.finish().unwrap();
}
#[test]
fn temporary_quota_counts_unique_bodies_and_each_live_promise() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    w.store.limits.max_blob_bytes = 14;
    let limits = TemporaryLimits {
        bytes: 14,
        holds: 2,
    };
    let id = id::blob_id(&bytes());
    w.stage_blob(id, Cursor::new(bytes()), 60, limits).unwrap();
    w.stage_blob(id, Cursor::new(bytes()), 60, limits).unwrap();
    assert!(matches!(
        w.stage_blob(id, NeverRead, 60, limits),
        Err(StorageError::BudgetExceeded)
    ));
    let adjusted = TemporaryLimits { holds: 3, ..limits };
    assert!(matches!(
        w.stage_blob(id::blob_id(b"x"), NeverRead, 60, adjusted),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(count(&w.store, "blobs"), 1);
    assert_eq!(count(&w.store, "temporary_blob_holds"), 2);
    w.finish().unwrap();
}
#[test]
fn expired_promise_releases_only_its_slot_and_preserves_receipt_across_restart() {
    use crate::storage::{CleanupBudget, CleanupDecision};

    let temp = Temp::new();
    let store_limits = Limits {
        max_blob_bytes: 3,
        ..Limits::default()
    };
    let limits = TemporaryLimits { bytes: 3, holds: 1 };
    let bytes = b"abc";
    let blob = id::blob_id(bytes);
    let mut writer = RecordStore::initialize(&temp.data(), store_limits)
        .unwrap()
        .begin()
        .unwrap();
    let submit = |writer: &mut RecordWriter, ttl| {
        writer
            .receive_open_blob(
                blob,
                bytes.as_slice(),
                ttl,
                limits,
                OpenBlobBudget::new([127, 0, 0, 1].into()),
                DEFAULT_MAX_RECEIPTS,
            )
            .unwrap()
    };
    let (first, receipt) = submit(&mut writer, 1);
    let quota_at = |writer: &RecordWriter, now| {
        temporary_budget(
            &writer.store.conn,
            blob,
            3,
            limits,
            now,
            store_limits.sql_inspection,
        )
    };
    assert!(matches!(
        quota_at(&writer, first.expires_at - 1),
        Err(StorageError::BudgetExceeded)
    ));
    quota_at(&writer, first.expires_at).unwrap();
    assert!(matches!(
        temporary_budget(
            &writer.store.conn,
            blob,
            3,
            TemporaryLimits { holds: 2, ..limits },
            first.created_at - 1,
            store_limits.sql_inspection
        ),
        Err(StorageError::BudgetExceeded)
    ));
    writer.finish().unwrap();

    // 実運用経路の受付は実時計を使う。上の境界確認は固定時点で行う。
    std::thread::sleep(std::time::Duration::from_secs(1));
    let mut writer = RecordStore::open(&temp.data(), store_limits)
        .unwrap()
        .begin()
        .unwrap();
    let before = writer
        .receipt_status(&receipt.id, &receipt.secret)
        .unwrap()
        .unwrap();
    assert!(matches!(
        writer.stage_blob(id::blob_id(b"new"), NeverRead, 60, limits),
        Err(StorageError::BudgetExceeded)
    ));
    let (second, new_receipt) = submit(&mut writer, 60);
    assert_ne!(first.hold_id, second.hold_id);
    assert_ne!(receipt.id, new_receipt.id);
    assert!(matches!(
        quota_at(&writer, second.created_at),
        Err(StorageError::BudgetExceeded)
    ));
    let after = writer
        .receipt_status(&receipt.id, &receipt.secret)
        .unwrap()
        .unwrap();
    assert!(before.expired && before.persisted);
    assert_eq!(after.object_id, blob);
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.expired, before.expired);
    assert_eq!(after.persisted, before.persisted);
    assert_eq!(after.linked_retention, before.linked_retention);
    assert_eq!(count(&writer.store, "temporary_blob_holds"), 2);
    assert_eq!(count(&writer.store, "open_blob_charges"), 2);
    assert_eq!(count(&writer.store, "blobs"), 1);
    assert_eq!(
        writer
            .plan_blob_cleanup(
                blob,
                CleanupBudget {
                    protection: ProtectionBudget {
                        temporary_holds: 1,
                        ..ProtectionBudget::default()
                    },
                    ..CleanupBudget::default()
                }
            )
            .unwrap(),
        CleanupDecision::Protected
    );
    writer.finish().unwrap();
}

#[test]
fn protected_collection_budget_cannot_return_a_partial_temporary_set() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    stage(&mut w, b"", 1);
    assert!(matches!(
        w.blob_protection(ProtectionBudget {
            temporary_holds: 0,
            ..ProtectionBudget::default()
        }),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(
        w.blob_protection(ProtectionBudget {
            temporary_holds: 1,
            ..ProtectionBudget::default()
        })
        .unwrap()
        .blobs
        .len(),
        1
    );
    w.finish().unwrap();
}
#[test]
fn sql_failure_rolls_back_body_promise_generation_and_history_together() {
    for table in ["blobs", "temporary_blob_holds", "history"] {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let gen_before = w.store.generation().unwrap();
        w.store.conn.execute_batch(&format!("CREATE TRIGGER reject_temporary BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'test'); END;")).unwrap();
        assert!(
            w.stage_blob(
                id::blob_id(&bytes()),
                Cursor::new(bytes()),
                1,
                TemporaryLimits::default()
            )
            .is_err()
        );
        assert_eq!(w.store.generation().unwrap(), gen_before);
        assert_eq!(count(&w.store, "blobs"), 0);
        assert_eq!(count(&w.store, "temporary_blob_holds"), 0);
        assert!(matches!(w.finish(), Err(StorageError::UnresolvedFailure)));
        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        assert_eq!(s.startup_state().unwrap(), StartupState::NeedsReview);
        assert_eq!(s.blob_recovery().orphaned.len(), 1);
    }
}
#[test]
fn fault_before_and_after_commit_reports_uncertainty_without_faking_success() {
    for point in [BlobFault::BeforeCommit, BlobFault::AfterCommit] {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        w.blob_fault = Some(point);
        assert!(
            w.stage_blob(
                id::blob_id(&bytes()),
                Cursor::new(bytes()),
                1,
                TemporaryLimits::default()
            )
            .is_err()
        );
        let expected = if point == BlobFault::AfterCommit {
            1
        } else {
            0
        };
        assert_eq!(count(&w.store, "temporary_blob_holds"), expected);
        assert_eq!(count(&w.store, "blobs"), expected);
        assert!(matches!(w.finish(), Err(StorageError::UnresolvedFailure)));
        let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
        assert_eq!(s.startup_state().unwrap(), StartupState::NeedsReview);
    }
}
#[test]
fn missing_body_does_not_erase_promise_or_become_record_signature_failure() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, &bytes(), 86400);
    w.finish().unwrap();
    std::fs::remove_file(t.data().join("blobs").join(hex(&a.id.bytes))).unwrap();
    let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
    assert_eq!(s.blob_recovery().missing, vec![a.id]);
    assert_eq!(s.startup_state().unwrap(), StartupState::NeedsReview);
    assert_eq!(
        s.blob_protection(ProtectionBudget::default())
            .unwrap()
            .blobs[0]
            .temporary_holds,
        vec![a.hold_id]
    );
}
#[test]
fn clock_rollback_rejects_new_promise_and_keeps_old_one() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, &bytes(), 1);
    w.store.conn.execute_batch("DROP TRIGGER temporary_no_update; UPDATE temporary_blob_holds SET created_at=253402300790,expires_at=253402300799; UPDATE history SET reason='temporary_local_blob_promise:'||(SELECT lower(hex(hold_id)) FROM temporary_blob_holds)||':253402300790:253402300799' WHERE new_state='blob_staged_local_only';").unwrap();
    let generation = w.store.generation().unwrap();
    assert!(matches!(
        w.stage_blob(a.id, NeverRead, 1, TemporaryLimits::default()),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(w.store.generation().unwrap(), generation);
    w.finish().unwrap();

    let mut w = RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    // 先行検査を通過した後に時計が巻き戻った場合も、確定境界で拒否する。
    let payload = b"interrupted promise";
    let target = id::blob_id(payload);
    let generation = w.store.generation().unwrap();
    assert!(matches!(
        w.put_with_hold(
            target,
            payload.as_slice(),
            Hold::Temporary {
                open: None,
                receipt: None,
                ttl: 1,
                limits: TemporaryLimits::default(),
                id: [9; 32],
            }
        ),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(w.store.generation().unwrap(), generation);
    assert_eq!(count(&w.store, "temporary_blob_holds"), 1);
    assert!(w.store.blob(a.id).unwrap().is_some());
    assert!(w.store.blob(target).unwrap().is_none());
    assert!(matches!(w.finish(), Err(StorageError::UnresolvedFailure)));
}
#[test]
fn old_schemas_are_rejected_without_mutation_or_automatic_migration() {
    for version in 1..PRE_REGISTRY_SCHEMA_VERSION {
        let t = Temp::new();
        drop(t.store());
        let c = Connection::open(t.data().join(DB)).unwrap();
        c.pragma_update(None, "user_version", version).unwrap();
        drop(c);
        let before = std::fs::read(t.data().join(DB)).unwrap();
        assert!(matches!(
            RecordStore::open(&t.data(), Limits::default()),
            Err(StorageError::UnsupportedFormat)
        ));
        assert_eq!(std::fs::read(t.data().join(DB)).unwrap(), before);
    }
}
#[test]
fn lost_promise_is_corruption_and_never_implicitly_manual_retention() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    stage(&mut w, &bytes(), 1);
    w.finish().unwrap();
    let c = Connection::open(t.data().join(DB)).unwrap();
    c.execute_batch("DROP TRIGGER temporary_no_delete; DELETE FROM temporary_blob_holds;")
        .unwrap();
    drop(c);
    assert!(matches!(
        RecordStore::open(&t.data(), Limits::default()),
        Err(StorageError::Corrupt)
    ));
}
#[test]
fn kill_after_file_placement_keeps_manual_wait_and_never_invents_a_promise() {
    if let Some(p) = std::env::var_os("LNGNB_TEMPORARY_KILL") {
        let mut w = RecordStore::open(Path::new(&p), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        w.blob_fault = Some(BlobFault::PauseAfterPlace);
        stage(&mut w, &bytes(), 1);
        panic!("must be killed");
    }
    let t = Temp::new();
    drop(t.store());
    let mut child=Command::new(std::env::current_exe().unwrap()).args(["--exact","storage::blobs::temporary_tests::kill_after_file_placement_keeps_manual_wait_and_never_invents_a_promise","--nocapture"]).env("LNGNB_TEMPORARY_KILL",t.data()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line.contains("LNGNB_BLOB_PLACED") {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
    assert_eq!(s.startup_state().unwrap(), StartupState::NeedsReview);
    assert_eq!(count(&s, "temporary_blob_holds"), 0);
    assert_eq!(s.blob_recovery().orphaned.len(), 1);
}

#[test]
fn missing_promise_on_manually_retained_body_is_still_detected_from_history() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let a = stage(&mut w, &bytes(), 1);
    w.put_blob(a.id, Cursor::new(bytes())).unwrap();
    w.finish().unwrap();
    let c = Connection::open(t.data().join(DB)).unwrap();
    c.execute_batch("DROP TRIGGER temporary_no_delete; DELETE FROM temporary_blob_holds;")
        .unwrap();
    drop(c);
    assert!(matches!(
        RecordStore::open(&t.data(), Limits::default()),
        Err(StorageError::Corrupt)
    ));
}
#[test]
fn normal_local_startup_checks_temporary_body_and_abnormal_start_never_clears_wait() {
    for clean in [true, false] {
        let t = Temp::new();
        let mut w = t.store().begin().unwrap();
        let a = stage(&mut w, &bytes(), 1);
        if clean {
            w.finish().unwrap();
        } else {
            drop(w);
        }
        let mut startup = LocalStartup::open(&t.data(), Limits::default()).unwrap();
        loop {
            if startup
                .step(EvaluationLimits::default(), LocalStartupBudget::default())
                .unwrap()
                .checks_complete()
            {
                break;
            }
        }
        assert_eq!(startup.needs_review(), !clean);
        if clean {
            let mut w = startup.into_writer().unwrap();
            assert!(w.blob(a.id).unwrap().is_some());
            w.finish().unwrap();
        } else {
            assert!(matches!(
                startup.into_writer(),
                Err(StorageError::NeedsReview)
            ));
        }
    }
}
#[test]
fn temporary_upload_does_not_adopt_an_unregistered_existing_file() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let data = bytes();
    let id = id::blob_id(&data);
    let path = t.data().join("blobs").join(hex(&id.bytes));
    std::fs::write(&path, &data).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        w.stage_blob(id, Cursor::new(&data), 1, TemporaryLimits::default()),
        Err(StorageError::Corrupt)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), data);
    assert_eq!(count(&w.store, "temporary_blob_holds"), 0);
    assert!(matches!(w.finish(), Err(StorageError::UnresolvedFailure)));
}

#[test]
fn temporary_capacity_sql_budget_is_not_a_capacity_or_corruption_result() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    for _ in 0..512 {
        stage(&mut w, b"ledger capacity", 1);
    }
    let budget = SqlInspectionBudget {
        callbacks: 1,
        ..SqlInspectionBudget::default()
    };
    let before = w.store.generation().unwrap();
    assert!(matches!(
        temporary_budget(
            &w.store.conn,
            id::blob_id(b"new capacity"),
            12,
            TemporaryLimits::default(),
            unix_now().unwrap(),
            budget
        ),
        Err(StorageError::BudgetExceeded)
    ));
    assert_eq!(w.store.generation().unwrap(), before);
    temporary_budget(
        &w.store.conn,
        id::blob_id(b"new capacity"),
        12,
        TemporaryLimits::default(),
        unix_now().unwrap(),
        SqlInspectionBudget::default(),
    )
    .unwrap();
    w.finish().unwrap();
}
#[test]
fn capacity_sql_interruption_after_file_placement_keeps_orphan_and_manual_hold() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    for _ in 0..512 {
        stage(&mut w, b"ledger capacity", 1);
    }
    let target = id::blob_id(b"placed but not committed");
    let before = w.store.generation().unwrap();
    let holds = count(&w.store, "temporary_blob_holds");
    w.store.limits.sql_inspection = SqlInspectionBudget {
        callbacks: 1,
        ..SqlInspectionBudget::default()
    };
    // stageの読取り先行検査の後に使う共通確定経路を直接試験する。
    assert!(matches!(
        w.put_with_hold(
            target,
            Cursor::new(b"placed but not committed"),
            Hold::Temporary {
                receipt: None,
                open: None,
                ttl: 1,
                limits: TemporaryLimits::default(),
                id: [77; 32]
            }
        ),
        Err(StorageError::BudgetExceeded)
    ));
    assert!(w.failed);
    assert_eq!(w.store.generation().unwrap(), before);
    assert_eq!(count(&w.store, "temporary_blob_holds"), holds);
    assert!(w.store.blob(target).unwrap().is_none());
    let file = t.data().join("blobs").join(hex(&target.bytes));
    assert_eq!(std::fs::read(&file).unwrap(), b"placed but not committed");
    assert!(matches!(w.finish(), Err(StorageError::UnresolvedFailure)));
    let s = RecordStore::open(&t.data(), Limits::default()).unwrap();
    assert_eq!(s.startup_state().unwrap(), StartupState::NeedsReview);
    assert!(s.blob_recovery().orphaned.contains(&target));
    assert!(s.blob(target).unwrap().is_none());
    assert!(file.exists());
}

#[test]
fn open_budget_counts_each_committed_promise_across_restarts() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let put = |w: &mut RecordWriter, source: &str, data: &[u8]| {
        let mut budget = OpenBlobBudget::new(source.parse().unwrap());
        budget.bytes = 6;
        w.stage_open_blob(
            id::blob_id(data),
            data,
            1,
            TemporaryLimits::default(),
            budget,
        )
    };
    put(&mut w, "127.0.0.1", b"abc").unwrap();
    put(&mut w, "::ffff:127.0.0.1", b"abc").unwrap();
    w.finish().unwrap();
    let mut w = RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    assert!(matches!(
        put(&mut w, "127.0.0.1", b"x"),
        Err(StorageError::BudgetExceeded)
    ));
    put(&mut w, "127.0.0.2", b"abc").unwrap();
    assert_eq!(count(&w.store, "blobs"), 1);
    assert_eq!(count(&w.store, "temporary_blob_holds"), 3);
    assert_eq!(count(&w.store, "open_blob_charges"), 3);
    w.finish().unwrap();
}

#[test]
fn open_budget_expires_independently_of_the_hold_and_rolls_back_with_it() {
    let t = Temp::new();
    let mut w = t.store().begin().unwrap();
    let mut budget = OpenBlobBudget::new([127, 0, 0, 1].into());
    budget.bytes = 3;
    let put = |w: &mut RecordWriter| {
        w.stage_open_blob(
            id::blob_id(b"abc"),
            &b"abc"[..],
            172800,
            TemporaryLimits::default(),
            budget,
        )
    };
    put(&mut w).unwrap();
    w.open_clock.1 -= std::time::Duration::from_secs(86400);
    put(&mut w).unwrap();
    assert_eq!(count(&w.store, "temporary_blob_holds"), 2);
    w.open_clock.1 -= std::time::Duration::from_secs(86400);
    w.store.conn.execute_batch("CREATE TEMP TRIGGER refuse_charge BEFORE INSERT ON open_blob_charges BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(put(&mut w).is_err());
    assert_eq!(count(&w.store, "temporary_blob_holds"), 2);
    assert_eq!(count(&w.store, "open_blob_charges"), 2);
    assert!(w.finish().is_err());
}

#[test]
fn blob_receipts_bind_individual_promises_and_survive_reopen() {
    use data_encoding::BASE32_NOPAD;
    use sha2::{Digest, Sha256};
    let temp = Temp::new();
    let mut w = temp.store().begin().unwrap();
    let budget = OpenBlobBudget::new([127, 0, 0, 1].into());
    let mut accepted = Vec::new();
    for ttl in [30, 60] {
        accepted.push(
            w.receive_open_blob(
                id::blob_id(b"abc"),
                &b"abc"[..],
                ttl,
                TemporaryLimits::default(),
                budget,
                DEFAULT_MAX_RECEIPTS,
            )
            .unwrap(),
        );
    }
    assert_ne!(accepted[0].1.id, accepted[1].1.id);
    assert_ne!(accepted[0].1.secret.as_str(), accepted[1].1.secret.as_str());
    w.receive_record(&fixture()).unwrap();
    assert!(matches!(
        w.receive_open_blob(
            id::blob_id(b"abc"),
            &b"abc"[..],
            30,
            TemporaryLimits::default(),
            budget,
            3
        ),
        Err(StorageError::Capacity)
    ));
    w.finish().unwrap();
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(count(&store, "blobs"), 1);
    assert_eq!(count(&store, "open_blob_charges"), 2);
    for (held, receipt) in accepted {
        let decode = |s: &str| {
            BASE32_NOPAD
                .decode(s.to_ascii_uppercase().as_bytes())
                .unwrap()
        };
        let id = decode(receipt.id.strip_prefix("ri1_").unwrap());
        let secret = decode(receipt.secret.strip_prefix("rs1_").unwrap());
        let digest = Sha256::new()
            .chain_update(b"lngnb:receipt-secret:1\0")
            .chain_update(secret)
            .finalize();
        let verified: bool = store.conn.query_row("SELECT hold_id=?2 AND verifier=?3 AND received_at=?4 AND record_id IS NULL FROM submission_receipts WHERE id=?1", params![id,held.hold_id,&digest[..],held.created_at], |r| r.get(0)).unwrap();
        assert!(verified);
    }
}

#[test]
fn blob_receipt_save_failure_rolls_back_charge_and_promise() {
    let temp = Temp::new();
    let mut w = temp.store().begin().unwrap();
    w.store.conn.execute_batch("CREATE TEMP TRIGGER refuse BEFORE INSERT ON submission_receipts BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(
        w.receive_open_blob(
            id::blob_id(b"abc"),
            &b"abc"[..],
            30,
            TemporaryLimits::default(),
            OpenBlobBudget::new([127, 0, 0, 1].into()),
            DEFAULT_MAX_RECEIPTS,
        )
        .is_err()
    );
    for table in [
        "blobs",
        "temporary_blob_holds",
        "submission_receipts",
        "open_blob_charges",
    ] {
        assert_eq!(count(&w.store, table), 0);
    }
    assert!(w.finish().is_err());
}

#[test]
fn interrupted_open_upload_cleans_staging_and_allows_retry() {
    struct BrokenBody;
    impl Read for BrokenBody {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }

    let temp = Temp::new();
    let mut w = temp.store().begin().unwrap();
    let data = b"complete body";
    let id = id::blob_id(data);
    let budget = OpenBlobBudget::new([127, 0, 0, 1].into());
    let interrupted = (&data[..3]).chain(BrokenBody);
    let result = w.receive_open_blob(
        id,
        interrupted,
        30,
        TemporaryLimits::default(),
        budget,
        DEFAULT_MAX_RECEIPTS,
    );
    assert!(
        matches!(result, Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset)
    );
    let observation: String = w
        .store
        .conn
        .query_row(
            "SELECT reason FROM blob_failures WHERE id=?1",
            [id.bytes],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(observation, "transfer_failed");
    assert_eq!(w.bytes, 3);
    assert_eq!(w.reserved, 0);
    assert_eq!(
        std::fs::read_dir(temp.data().join("staging"))
            .unwrap()
            .count(),
        0
    );
    for table in [
        "blobs",
        "temporary_blob_holds",
        "submission_receipts",
        "open_blob_charges",
    ] {
        assert_eq!(count(&w.store, table), 0);
    }
    w.receive_open_blob(
        id,
        &data[..],
        30,
        TemporaryLimits::default(),
        budget,
        DEFAULT_MAX_RECEIPTS,
    )
    .unwrap();
    w.finish().unwrap();
}

#[test]
fn open_put_refresh_keeps_dirty_state_until_the_full_evaluation_fits() {
    let tmp = Temp::new();
    let mut writer = tmp.store().begin().unwrap();
    writer.insert(&fixture()).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    let dirty = |w: &RecordWriter| {
        w.store
            .conn
            .query_row(
                "SELECT dirty FROM evaluation_state WHERE singleton=1",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    };
    assert!(!dirty(&writer));
    let data = b"new private blob";
    writer
        .receive_open_blob(
            id::blob_id(data),
            data.as_slice(),
            30,
            TemporaryLimits::default(),
            OpenBlobBudget::new([127, 0, 0, 1].into()),
            DEFAULT_MAX_RECEIPTS,
        )
        .unwrap();
    assert!(dirty(&writer));
    assert!(matches!(
        writer.refresh_after_blob_put(EvaluationLimits {
            records: 0,
            ..Default::default()
        }),
        Err(StorageError::BudgetExceeded)
    ));
    assert!(dirty(&writer));
    writer
        .refresh_after_blob_put(EvaluationLimits::default())
        .unwrap();
    assert!(!dirty(&writer));
    writer.finish().unwrap();
}
