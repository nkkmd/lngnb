//! 同じ確定一覧と停止中の一次保存を、書込みや通信なしで照合する。

use super::*;
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

pub struct Coverage {
    pub missing_records: usize,
    pub scope_mismatches: usize,
    pub payloads: Option<PayloadCoverage>,
    pub blob_scan_limited: bool,
    pub validation: Option<ValidationCoverage>,
    validation_scan_limited: bool,
}

impl Coverage {
    pub fn records_complete(&self) -> bool {
        self.missing_records == 0 && self.scope_mismatches == 0
    }

    pub fn validation_complete(&self) -> Option<bool> {
        (!self.validation_scan_limited).then(|| {
            self.records_complete()
                && self
                    .validation
                    .as_ref()
                    .is_some_and(|value| value.pending == 0)
        })
    }
}

pub struct PayloadCoverage {
    pub complete: bool,
    pub missing: Option<usize>,
    pub length_mismatches: usize,
}

#[derive(Clone, Copy, Default)]
pub struct ValidationCoverage {
    pub valid: usize,
    pub invalid: usize,
    pub pending: usize,
}

type Payload = ([u8; 32], u64);

pub(super) enum ExaminedRecord {
    Missing,
    ScopeMismatch,
    Present {
        parents: Vec<[u8; 32]>,
        payload: Option<Payload>,
    },
}

pub(super) struct RecordScan<'a> {
    conn: &'a Connection,
    selection: Selection,
    remaining: u64,
    genesis: Option<LocalRecord>,
}

impl<'a> RecordScan<'a> {
    pub(super) fn new(
        conn: &'a Connection,
        selection: Selection,
        mut remaining: u64,
        empty: bool,
    ) -> Result<Self> {
        let genesis = if empty {
            None
        } else {
            read_record(conn, selection.genesis, &mut remaining)?
        };
        Ok(Self {
            conn,
            selection,
            remaining,
            genesis,
        })
    }

    pub(super) fn examine(&mut self, bytes: [u8; 32]) -> Result<ExaminedRecord> {
        let id = Id {
            kind: Kind::Record,
            bytes,
        };
        let local;
        let (record, kind) = if id == self.selection.genesis {
            (self.genesis.as_ref(), RecordKind::Genesis)
        } else {
            local = read_record(self.conn, id, &mut self.remaining)?;
            (local.as_ref(), RecordKind::Revision)
        };
        let Some(record) = record else {
            return Ok(ExaminedRecord::Missing);
        };
        if check_parent(record, self.selection, kind, None).is_err() {
            return Ok(ExaminedRecord::ScopeMismatch);
        }
        let mut parents = Vec::new();
        if kind == RecordKind::Revision {
            // 発行鍵不一致が確定したRevisionからは親探索を拡大しない。
            if self
                .genesis
                .as_ref()
                .is_none_or(|origin| record.check_genesis(origin).is_ok())
            {
                parents = record.parents().map_err(|_| StorageError::Corrupt)?;
            }
            parents.push(self.selection.genesis.bytes);
        }
        let payload = record.payload().map_err(|_| StorageError::Corrupt)?;
        Ok(ExaminedRecord::Present { parents, payload })
    }
}

pub(super) fn scan(
    conn: &Connection,
    directory: &OwnedFd,
    selection: Selection,
    listed: &[[u8; 32]],
    limits: Limits,
    deadline: Instant,
) -> Result<Coverage> {
    let max_ids = usize::try_from(limits.scan_records)
        .unwrap_or(usize::MAX)
        .min(listing::MAX_IDS);
    if listed.len() > max_ids {
        return Err(StorageError::BudgetExceeded);
    }
    let mut pending: VecDeque<_> = listed.iter().copied().collect();
    let mut seen: HashSet<_> = listed.iter().copied().collect();
    let evaluate: bool = conn.query_row(
        "SELECT dirty=0 FROM evaluation_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let mut validation = (evaluate || listed.is_empty()).then(ValidationCoverage::default);
    let mut rows =
        conn.prepare_cached("SELECT validation,reason FROM evaluations WHERE record_id=?1")?;
    let mut missing_records = 0;
    let mut scope_mismatches = 0;
    let mut unknown_payloads = false;
    let mut payloads = Vec::new();
    let mut evidence = Vec::new();
    let mut records = RecordScan::new(conn, selection, limits.scan_bytes, listed.is_empty())?;
    let payload_mode = selection.mode == listing::Mode::WithPayloads;
    while let Some(record_id) = pending.pop_front() {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let listed_payload = payload_mode
            && record_id != selection.genesis.bytes
            && listed.binary_search(&record_id).is_ok();
        let (parents, payload) = match records.examine(record_id)? {
            ExaminedRecord::Missing => {
                missing_records += 1;
                unknown_payloads |= listed_payload;
                continue;
            }
            ExaminedRecord::ScopeMismatch => {
                scope_mismatches += 1;
                unknown_payloads |= listed_payload;
                continue;
            }
            ExaminedRecord::Present { parents, payload } => (parents, payload),
        };
        if listed_payload {
            payloads.extend(payload);
        }
        if let Some(counts) = &mut validation {
            let result: Option<(String, Option<String>)> = rows
                .query_row([record_id], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            match result
                .as_ref()
                .map(|(state, reason)| (state.as_str(), reason.as_deref()))
            {
                Some(("valid", _)) => counts.valid += 1,
                Some(("invalid", Some("declared_length_mismatch"))) => {
                    evidence.push(payload.ok_or(StorageError::Corrupt)?);
                }
                Some(("invalid", _)) => counts.invalid += 1,
                Some(("pending", _)) | None => counts.pending += 1,
                _ => return Err(StorageError::Corrupt),
            }
        }
        for parent in parents {
            queue(&mut seen, &mut pending, parent, max_ids)?;
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }

    let mut checks = BlobChecks {
        conn,
        directory,
        deadline,
        remaining: limits.scan_blob_bytes,
        lengths: HashMap::new(),
    };
    let (payloads, payload_scan_limited) = if payload_mode {
        match checks.payloads(payloads, unknown_payloads) {
            Ok(report) => (Some(report), false),
            Err(StorageError::BudgetExceeded) => (None, true),
            Err(err) => return Err(err),
        }
    } else {
        (None, false)
    };
    let checked_validation = validation
        .map(|mut counts| {
            for (id, declared) in evidence {
                match checks.length(id)? {
                    Some(actual) if actual != declared => counts.invalid += 1,
                    _ => counts.pending += 1,
                }
            }
            Ok(counts)
        })
        .transpose();
    let (validation, validation_scan_limited) = match checked_validation {
        Ok(result) => (result, false),
        Err(StorageError::BudgetExceeded) => (None, true),
        Err(err) => return Err(err),
    };
    Ok(Coverage {
        missing_records,
        scope_mismatches,
        payloads,
        blob_scan_limited: payload_scan_limited || validation_scan_limited,
        validation,
        validation_scan_limited,
    })
}

fn queue(
    seen: &mut HashSet<[u8; 32]>,
    pending: &mut VecDeque<[u8; 32]>,
    id: [u8; 32],
    max_ids: usize,
) -> Result<()> {
    if seen.insert(id) {
        if seen.len() > max_ids {
            return Err(StorageError::BudgetExceeded);
        }
        pending.push_back(id);
    }
    Ok(())
}

fn read_record(conn: &Connection, id: Id, remaining: &mut u64) -> Result<Option<LocalRecord>> {
    let record = RecordStore::read_record_with_byte_budget(conn, id, *remaining)?;
    if let Some(record) = &record {
        *remaining -= record.bytes().len() as u64;
    }
    Ok(record)
}

struct BlobChecks<'a> {
    conn: &'a Connection,
    directory: &'a OwnedFd,
    deadline: Instant,
    remaining: u64,
    lengths: HashMap<[u8; 32], Option<u64>>,
}

impl BlobChecks<'_> {
    fn length(&mut self, bytes: [u8; 32]) -> Result<Option<u64>> {
        if let Some(length) = self.lengths.get(&bytes) {
            return Ok(*length);
        }
        if Instant::now() >= self.deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let id = Id {
            kind: Kind::Blob,
            bytes,
        };
        let verified = RecordStore::verified_blob_until(
            self.conn,
            self.directory,
            self.remaining,
            id,
            Some(self.deadline),
        )?;
        let length = verified.map(|(_, length)| {
            self.remaining -= length;
            length
        });
        self.lengths.insert(bytes, length);
        Ok(length)
    }

    fn payloads(&mut self, declarations: Vec<Payload>, unknown: bool) -> Result<PayloadCoverage> {
        let mut missing = HashSet::new();
        let mut mismatches = HashSet::new();
        for (id, declared) in declarations {
            match self.length(id)? {
                None => {
                    missing.insert(id);
                }
                Some(actual) if actual != declared => {
                    mismatches.insert(id);
                }
                Some(_) => (),
            }
        }
        Ok(PayloadCoverage {
            complete: !unknown && missing.is_empty() && mismatches.is_empty(),
            missing: (!unknown).then_some(missing.len()),
            length_mismatches: mismatches.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        id::blob_id,
        storage::{evaluation::tests as samples, tests::Temp, tests::fixture},
    };

    #[test]
    fn metadata_evidence_budget_leaves_validation_unobserved() {
        let temp = Temp::new();
        let genesis = fixture();
        let body = samples::bytes();
        let revision = samples::rev(&[], body.len() as u64 + 1, "mismatch");
        let selection = Selection {
            knowledge: revision.revision_references().unwrap().knowledge_id,
            genesis: genesis.id(),
            scope: listing::Scope::Public,
            mode: listing::Mode::Metadata,
        };
        let mut writer = temp.store().begin().unwrap();
        writer.insert(&genesis).unwrap();
        writer.insert(&revision).unwrap();
        writer.put_blob(blob_id(&body), &body[..]).unwrap();
        writer.revalidate(EvaluationLimits::default()).unwrap();
        writer.finish().unwrap();

        let read = |mode, limit| {
            RecordStore::read_stopped_snapshot_with_directory(&temp.data(), |conn, directory| {
                scan(
                    conn,
                    directory,
                    Selection { mode, ..selection },
                    &[revision.id().bytes],
                    limit,
                    Instant::now() + Timeouts::default().total,
                )
            })
            .unwrap()
        };
        let limited_budget = Limits {
            scan_blob_bytes: body.len() as u64 - 1,
            ..Limits::default()
        };
        for mode in [listing::Mode::Metadata, listing::Mode::WithPayloads] {
            let limited = read(mode, limited_budget);
            assert!(limited.records_complete());
            assert!(limited.blob_scan_limited);
            assert_eq!(limited.validation_complete(), None);
            assert!(limited.validation.is_none());
            assert!(limited.payloads.is_none());
        }

        let complete = read(listing::Mode::Metadata, Limits::default());
        assert!(complete.records_complete());
        assert!(!complete.blob_scan_limited);
        assert_eq!(complete.validation_complete(), Some(true));
        let validation = complete.validation.unwrap();
        assert_eq!(
            (validation.valid, validation.invalid, validation.pending),
            (1, 1, 0)
        );
    }
}
