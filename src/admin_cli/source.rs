use super::{AppError, Command, Error};
use lngnb::id::{Id, Kind};
use lngnb::replication::{info, listing, record as remote_record, transport};
use lngnb::storage::{
    DEFAULT_FRESHNESS_SECONDS, ListedRecordError, ListedRecordOutcome, ListingOutcome,
    ListingRunError, MAX_RECORD_COVERAGE_STEP_IDS, MAX_RECORD_QUEUE_LIMIT, NextListedRecordOutcome,
    ParentStep, PayloadCoverageProgress, RecordCoverageProgress, RecordStore,
    ScheduledListingError, ScheduledListingOutcome, SourceName, SourceRegistration,
    ValidationCoverageProgress,
};
use std::{
    ffi::OsString,
    io::Write,
    net::IpAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Register(SourceRegistration),
    Show(SourceName),
    Queue(SourceName, listing::Selection, usize),
    RecordCoverageStep(SourceName, listing::Selection, usize),
    PayloadCoverageStep(SourceName, listing::Selection, usize),
    PublicPayloadStep(SourceName, listing::Selection, usize),
    PublicRecordStep(SourceName, listing::Selection, usize),
    ValidationCoverageStep(SourceName, listing::Selection, usize),
    Status(SourceName, listing::Selection, u64),
    LiveStatus(SourceName, listing::Selection, u64),
    FreshnessDisclosure(SourceName, listing::Selection, bool),
    Schedule(SourceName, listing::Selection, ScheduleAction),
    ScheduledListing {
        name: SourceName,
        selection: listing::Selection,
        ca: Option<PathBuf>,
        page_size: usize,
        continuous: bool,
    },
    Contact {
        name: SourceName,
        ca: Option<PathBuf>,
        operation: Operation,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ScheduleAction {
    Show,
    Set(Option<NonZeroU32>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Probe,
    Info,
    FetchRecord(listing::Selection, Option<Id>),
    FetchBlob(listing::Selection, Id),
    ParentStep(listing::Selection, Id),
    FetchParent {
        selection: listing::Selection,
        child: Id,
        parent: Id,
    },
    Records {
        selection: listing::Selection,
        page_size: usize,
        save: bool,
    },
}

pub(super) fn parse(command: &str, args: &[OsString]) -> Result<Command, AppError> {
    let usage = || AppError::Usage("admin source-* の領域・登録名・対象範囲を確認してください");
    let register = command == "source-register";
    let save = command == "source-save-listing";
    let records = save || command == "source-records";
    let fetch = command == "source-fetch-record";
    let next = command == "source-fetch-next";
    let parent = command == "source-fetch-parent";
    let parent_step = command == "source-parent-step";
    let blob = command == "source-fetch-blob";
    let queue = command == "source-record-queue";
    let coverage = command == "source-record-coverage-step";
    let payload_coverage = command == "source-payload-coverage-step";
    let public_payload = command == "source-public-payload-step";
    let validation_coverage = command == "source-validation-coverage-step";
    let public_record = command == "source-public-record-step";
    let coverage_step =
        coverage || payload_coverage || public_payload || public_record || validation_coverage;
    let live_status = command == "source-status-live";
    let status = live_status || command == "source-status";
    let schedule_enable = command == "source-schedule-enable";
    let continuous = command == "source-schedule-run";
    let schedule_step = continuous || command == "source-schedule-step";
    let schedule =
        schedule_enable || matches!(command, "source-schedule-show" | "source-schedule-disable");
    let allow_freshness = command == "source-freshness-allow";
    let freshness_disclosure = allow_freshness || command == "source-freshness-revoke";
    let contact = records
        || schedule_step
        || fetch
        || next
        || parent
        || parent_step
        || blob
        || matches!(command, "source-probe" | "source-info");
    let selected = records
        || fetch
        || next
        || parent
        || parent_step
        || blob
        || queue
        || status
        || freshness_disclosure
        || schedule
        || schedule_step
        || coverage_step;
    let pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() || pairs.len() > 35 {
        return Err(usage());
    }
    let (mut data, mut name, mut url) = (None, None, None);
    let mut ca = None;
    let mut record_id = None;
    let mut parent_id = None;
    let mut queue_limit = None;
    let mut freshness = None;
    let mut interval = None;
    let (mut knowledge, mut genesis, mut scope, mut mode, mut page_size) =
        (None, None, None, None, None);
    let (mut internal, mut loopback) = (Vec::new(), Vec::new());
    for pair in pairs {
        let value = &pair[1];
        match pair[0].to_str() {
            Some("--data-dir") if data.is_none() && !value.is_empty() => {
                data = Some(PathBuf::from(value))
            }
            Some("--name") if name.is_none() => {
                name = Some(
                    value
                        .to_str()
                        .and_then(SourceName::parse)
                        .ok_or_else(usage)?,
                )
            }
            Some("--url") if register && url.is_none() => {
                url = Some(value.to_str().ok_or_else(usage)?)
            }
            Some("--ca-file") if contact && ca.is_none() && !value.is_empty() => {
                ca = Some(PathBuf::from(value))
            }
            Some("--knowledge-id") if selected && knowledge.is_none() => {
                knowledge = Some(
                    Id::parse(Kind::Knowledge, value.to_str().ok_or_else(usage)?)
                        .map_err(|_| usage())?,
                );
            }
            Some("--genesis-id") if selected && genesis.is_none() => {
                genesis = Some(
                    Id::parse(Kind::Record, value.to_str().ok_or_else(usage)?)
                        .map_err(|_| usage())?,
                );
            }
            Some("--record-id")
                if (fetch || parent || parent_step || blob) && record_id.is_none() =>
            {
                record_id = Some(
                    Id::parse(Kind::Record, value.to_str().ok_or_else(usage)?)
                        .map_err(|_| usage())?,
                );
            }
            Some("--parent-id") if parent && parent_id.is_none() => {
                parent_id = Some(
                    Id::parse(Kind::Record, value.to_str().ok_or_else(usage)?)
                        .map_err(|_| usage())?,
                );
            }
            Some("--scope") if selected && scope.is_none() => {
                scope = Some(
                    value
                        .to_str()
                        .and_then(listing::Scope::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some("--mode") if selected && mode.is_none() => {
                mode = Some(
                    value
                        .to_str()
                        .and_then(listing::Mode::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some("--page-size") if (records || schedule_step) && page_size.is_none() => {
                page_size = Some(
                    value
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| (1..=listing::MAX_PAGE_SIZE).contains(n))
                        .ok_or_else(usage)?,
                );
            }
            Some("--limit") if (queue || coverage_step) && queue_limit.is_none() => {
                let maximum = if coverage_step {
                    MAX_RECORD_COVERAGE_STEP_IDS
                } else {
                    MAX_RECORD_QUEUE_LIMIT
                };
                queue_limit = Some(
                    value
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| (1..=maximum).contains(n))
                        .ok_or_else(usage)?,
                );
            }
            Some("--interval-seconds") if schedule_enable && interval.is_none() => {
                interval = Some(
                    value
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<NonZeroU32>().ok())
                        .ok_or_else(usage)?,
                );
            }
            Some("--freshness-seconds") if status && freshness.is_none() => {
                freshness = Some(
                    value
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|&seconds| seconds > 0)
                        .ok_or_else(usage)?,
                );
            }
            Some("--allow-internal-ip") if register => internal.push(
                value
                    .to_str()
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or_else(usage)?,
            ),
            Some("--allow-loopback-ip") if register => loopback.push(
                value
                    .to_str()
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or_else(usage)?,
            ),
            _ => return Err(usage()),
        }
    }
    let name = name.ok_or_else(usage)?;
    let selection = || -> Result<listing::Selection, AppError> {
        Ok(listing::Selection {
            knowledge: knowledge.ok_or_else(usage)?,
            genesis: genesis.ok_or_else(usage)?,
            scope: scope.unwrap_or(listing::Scope::Public),
            mode: mode.unwrap_or(if blob || payload_coverage || public_payload {
                listing::Mode::WithPayloads
            } else {
                listing::Mode::Metadata
            }),
        })
    };
    let action = if register {
        Action::Register(
            SourceRegistration::check(name, url.ok_or_else(usage)?, &internal, &loopback)
                .ok_or_else(usage)?,
        )
    } else if queue {
        Action::Queue(name, selection()?, queue_limit.unwrap_or(100))
    } else if coverage {
        Action::RecordCoverageStep(
            name,
            selection()?,
            queue_limit.unwrap_or(MAX_RECORD_COVERAGE_STEP_IDS),
        )
    } else if payload_coverage {
        Action::PayloadCoverageStep(
            name,
            selection()?,
            queue_limit.unwrap_or(MAX_RECORD_COVERAGE_STEP_IDS),
        )
    } else if public_record {
        Action::PublicRecordStep(
            name,
            selection()?,
            queue_limit.unwrap_or(MAX_RECORD_COVERAGE_STEP_IDS),
        )
    } else if public_payload {
        let selected = selection()?;
        if selected.mode != listing::Mode::WithPayloads {
            return Err(usage());
        }
        Action::PublicPayloadStep(
            name,
            selected,
            queue_limit.unwrap_or(MAX_RECORD_COVERAGE_STEP_IDS),
        )
    } else if validation_coverage {
        Action::ValidationCoverageStep(
            name,
            selection()?,
            queue_limit.unwrap_or(MAX_RECORD_COVERAGE_STEP_IDS),
        )
    } else if schedule_step {
        if scope.is_none() || mode.is_none() {
            return Err(usage());
        }
        Action::ScheduledListing {
            name,
            selection: selection()?,
            ca,
            page_size: page_size.unwrap_or(100),
            continuous,
        }
    } else if schedule {
        if scope.is_none() || mode.is_none() {
            return Err(usage());
        }
        let operation = match command {
            "source-schedule-enable" => ScheduleAction::Set(Some(interval.ok_or_else(usage)?)),
            "source-schedule-disable" => ScheduleAction::Set(None),
            _ => ScheduleAction::Show,
        };
        Action::Schedule(name, selection()?, operation)
    } else if freshness_disclosure {
        if scope.is_none() || mode.is_none() {
            return Err(usage());
        }
        Action::FreshnessDisclosure(name, selection()?, allow_freshness)
    } else if live_status {
        Action::LiveStatus(
            name,
            selection()?,
            freshness.unwrap_or(DEFAULT_FRESHNESS_SECONDS),
        )
    } else if status {
        Action::Status(
            name,
            selection()?,
            freshness.unwrap_or(DEFAULT_FRESHNESS_SECONDS),
        )
    } else if contact {
        Action::Contact {
            name,
            ca,
            operation: match command {
                "source-info" => Operation::Info,
                "source-records" | "source-save-listing" => Operation::Records {
                    selection: selection()?,
                    page_size: page_size.unwrap_or(100),
                    save,
                },
                "source-fetch-record" => {
                    Operation::FetchRecord(selection()?, Some(record_id.ok_or_else(usage)?))
                }
                "source-fetch-next" => Operation::FetchRecord(selection()?, None),
                "source-fetch-blob" => {
                    Operation::FetchBlob(selection()?, record_id.ok_or_else(usage)?)
                }
                "source-parent-step" => {
                    Operation::ParentStep(selection()?, record_id.ok_or_else(usage)?)
                }
                "source-fetch-parent" => Operation::FetchParent {
                    selection: selection()?,
                    child: record_id.ok_or_else(usage)?,
                    parent: parent_id.ok_or_else(usage)?,
                },
                _ => Operation::Probe,
            },
        }
    } else {
        Action::Show(name)
    };
    Ok(Command {
        data: data.ok_or_else(usage)?,
        action: super::Action::Source(action),
        https: None,
    })
}

pub(super) fn run(path: &Path, action: Action, output: &mut impl Write) -> Result<(), Error> {
    let (source, outcome) = match action {
        Action::Register(source) => {
            let created = source.register_stopped(path).map_err(Error::Source)?;
            (source, if created { "registered" } else { "unchanged" })
        }
        Action::Show(name) => (
            SourceRegistration::read_stopped(path, &name)
                .map_err(Error::Source)?
                .ok_or(Error::SourceMissing)?,
            "saved",
        ),
        Action::Queue(name, selection, limit) => {
            let queue = RecordStore::read_source_record_queue(path, &name, selection, limit)
                .map_err(Error::Source)?
                .ok_or(Error::SourceRecordNoListing)?;
            let missing: Vec<_> = queue.missing_ids.iter().map(ToString::to_string).collect();
            let missing_count = queue.listed_count - queue.locally_present_count;
            let waiting: Vec<_> = queue
                .waiting_records
                .iter()
                .map(|record| {
                    serde_json::json!({
                        "record_id": record.id.to_string(),
                        "attempts": record.attempts,
                        "last_attempt_unix": record.last_attempt_unix,
                        "next_attempt_unix": record.next_attempt_unix,
                        "reason": record.reason,
                    })
                })
                .collect();
            let report = serde_json::json!({
                "outcome": "record_queue",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "listed_count": queue.listed_count,
                "locally_present_count": queue.locally_present_count,
                "missing_count": missing_count,
                "more_missing": missing_count > missing.len(),
                "missing_record_ids": missing,
                "waiting_count": queue.waiting_count,
                "more_waiting": queue.waiting_count > waiting.len(),
                "waiting_records": waiting,
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::RecordCoverageStep(name, selection, limit) => {
            let progress =
                RecordStore::run_source_record_coverage_step(path, &name, selection, limit)
                    .map_err(fetch_error)?
                    .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome": "record_coverage_step",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "record_coverage": record_coverage_json(&progress),
                "records_complete": progress.records_complete(),
                "missing_records": progress.finished.then_some(progress.missing_records),
                "scope_mismatches": progress.finished.then_some(progress.scope_mismatches),
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::PayloadCoverageStep(name, selection, limit) => {
            let progress =
                RecordStore::run_source_payload_coverage_step(path, &name, selection, limit)
                    .map_err(fetch_error)?
                    .ok_or(Error::SourceMissing)?;
            let payloads = progress.result.as_ref();
            let report = serde_json::json!({
                "outcome": "payload_coverage_step",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "payload_coverage": payload_coverage_json(&progress),
                "payloads_complete": payloads.map(|value| value.complete),
                "missing_payloads": payloads.and_then(|value| value.missing),
                "payload_length_mismatches": payloads.map(|value| value.length_mismatches),
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::PublicRecordStep(name, selection, limit) => {
            let progress =
                RecordStore::run_source_public_record_step(path, &name, selection, limit)
                    .map_err(fetch_error)?
                    .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome": "public_record_step",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "listed_count": progress.listed_count,
                "listed_processed": progress.listed_processed,
                "coverage": progress.outcome,
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::PublicPayloadStep(name, selection, limit) => {
            let (position, listed_count) =
                RecordStore::run_source_public_payload_step(path, &name, selection, limit)
                    .map_err(fetch_error)?
                    .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome": if position.is_some() { "public_payload_step" } else { "uses_inline_coverage" },
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "processed_count": position,
                "listed_count": listed_count,
                "scan_finished": position.map(|count| count == listed_count),
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::ValidationCoverageStep(name, selection, limit) => {
            let progress =
                RecordStore::run_source_validation_coverage_step(path, &name, selection, limit)
                    .map_err(fetch_error)?
                    .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome":"validation_coverage_step",
                "name":name.as_str(),
                "knowledge_id":selection.knowledge.to_string(),
                "genesis_record_id":selection.genesis.to_string(),
                "scope":selection.scope.as_str(),
                "mode":selection.mode.as_str(),
                "validation_coverage":validation_coverage_json(&progress),
                "validation_complete":progress.complete,
                "validation":progress.counts.map(|counts| serde_json::json!({
                    "valid":counts.valid,"invalid":counts.invalid,"pending":counts.pending,
                })),
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::ScheduledListing {
            name,
            selection,
            ca,
            page_size,
            continuous,
        } => {
            return run_schedule(
                path,
                &name,
                selection,
                ca.as_deref(),
                page_size,
                continuous,
                output,
            );
        }
        Action::Schedule(name, selection, operation) => {
            let status = match operation {
                ScheduleAction::Show => RecordStore::read_source_schedule(path, &name, selection),
                ScheduleAction::Set(interval) => {
                    RecordStore::set_source_schedule(path, &name, selection, interval)
                }
            }
            .map_err(Error::Source)?
            .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome": "source_schedule",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "enabled": status.schedule.is_some(),
                "interval_seconds": status.schedule.as_ref().map(|value| value.interval_seconds.get()),
                "configured_at": status.schedule.as_ref().map(|value| &value.configured_at),
                "changed": status.changed,
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::FreshnessDisclosure(name, selection, allowed) => {
            let changed =
                RecordStore::set_source_freshness_disclosure(path, &name, selection, allowed)
                    .map_err(Error::Source)?
                    .ok_or(Error::SourceMissing)?;
            let report = serde_json::json!({
                "outcome":"source_freshness_disclosure",
                "changed":changed,
                "allowed":allowed,
                "name":name.as_str(),
                "knowledge_id":selection.knowledge.to_string(),
                "genesis_record_id":selection.genesis.to_string(),
                "scope":selection.scope.as_str(),
                "mode":selection.mode.as_str(),
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::LiveStatus(name, selection, threshold) => {
            let report = lngnb::storage::admin_transport::client::source_status(
                path,
                &name,
                selection,
                threshold,
                std::time::Duration::from_secs(30),
            )
            .map_err(|_| Error::Status)?
            .ok_or(Error::SourceMissing)?;
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::Status(name, selection, threshold) => {
            let status =
                RecordStore::read_source_discovery_status(path, &name, selection, threshold)
                    .map_err(Error::Source)?
                    .ok_or(Error::SourceMissing)?;
            let coverage = status.coverage.as_ref();
            let saved_records = status
                .record_coverage
                .as_ref()
                .filter(|progress| progress.finished);
            let payloads = coverage
                .and_then(|value| value.payloads.as_ref())
                .or_else(|| {
                    status
                        .payload_coverage
                        .as_ref()
                        .and_then(|progress| progress.result.as_ref())
                });
            let saved_validation = status.validation_coverage.as_ref();
            let validation = coverage.and_then(|value| value.validation.as_ref()).or_else(|| saved_validation.and_then(|progress|progress.counts.as_ref())).map(|counts| {
                serde_json::json!({"valid":counts.valid,"invalid":counts.invalid,"pending":counts.pending})
            });
            let payloads_complete = if selection.mode == listing::Mode::Metadata {
                serde_json::json!("not_requested")
            } else {
                serde_json::json!(payloads.map(|value| value.complete))
            };
            let report = serde_json::json!({
                "outcome": "source_status",
                "name": name.as_str(),
                "knowledge_id": selection.knowledge.to_string(),
                "genesis_record_id": selection.genesis.to_string(),
                "scope": selection.scope.as_str(),
                "mode": selection.mode.as_str(),
                "listing_complete": status.listed_count.is_some(),
                "listed_count": status.listed_count,
                "coverage_status": status.coverage_status,
                "record_coverage": status.record_coverage.as_ref().map(record_coverage_json),
                "payload_coverage": status.payload_coverage.as_ref().map(payload_coverage_json),
                "validation_coverage":saved_validation.map(validation_coverage_json),
                "records_complete": coverage.map(|value| value.records_complete())
                    .or_else(|| saved_records.and_then(RecordCoverageProgress::records_complete)),
                "missing_records": coverage.map(|value| value.missing_records)
                    .or_else(|| saved_records.map(|value| value.missing_records)),
                "scope_mismatches": coverage.map(|value| value.scope_mismatches)
                    .or_else(|| saved_records.map(|value| value.scope_mismatches)),
                "payloads_complete": payloads_complete,
                "missing_payloads": payloads.and_then(|value| value.missing),
                "payload_length_mismatches": payloads.map(|value| value.length_mismatches),
                "validation_complete": coverage.and_then(|value| value.validation_complete())
                    .or_else(||saved_validation.and_then(|progress|progress.complete)),
                "validation": validation,
                "freshness": {
                    "last_success_at": status.last_success_at,
                    "last_attempt_at": status.last_attempt_at,
                    "last_attempt_result": status.last_attempt_result,
                    "reason": status.last_attempt_reason,
                    "assessment": status.assessment,
                    "age_seconds": status.age_seconds,
                    "threshold_seconds": threshold,
                },
            });
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
        Action::Contact {
            name,
            ca,
            operation,
        } => {
            let mut store = if matches!(
                operation,
                Operation::Records { save: true, .. }
                    | Operation::FetchRecord(..)
                    | Operation::FetchParent { .. }
                    | Operation::ParentStep(..)
                    | Operation::FetchBlob(..)
            ) {
                Some(RecordStore::open(path, Default::default()).map_err(Error::Source)?)
            } else {
                None
            };
            let source = match &store {
                Some(store) => store.source_for_listing(&name),
                None => SourceRegistration::read_stopped(path, &name),
            }
            .map_err(Error::Source)?
            .ok_or(Error::SourceMissing)?;
            let endpoint = source.endpoint();
            let report = match operation {
                Operation::Info => {
                    let limits = info::fetch(endpoint, ca.as_deref(), Default::default())
                        .map_err(Error::SourceInfo)?;
                    serde_json::json!({
                        "outcome": "compatible",
                        "name": source.name().as_str(),
                        "api_version": info::API_VERSION,
                        "record_profile": lngnb::record::PROFILE,
                        "validation_rules": info::VALIDATION_RULES,
                        "limits": {
                            "max_record_bytes": limits.max_record_bytes.to_string(),
                            "max_blob_bytes": limits.max_blob_bytes.to_string(),
                            "max_page_size": limits.max_page_size,
                            "snapshot_ttl_seconds": limits.snapshot_ttl_seconds,
                        },
                    })
                }
                Operation::Records {
                    selection,
                    page_size,
                    ..
                } => {
                    let mut report = serde_json::json!({
                        "name": source.name().as_str(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                    });
                    let ids = if let Some(store) = &mut store {
                        let start = std::time::Instant::now();
                        match store.run_source_listing(&source, ca.as_deref(), selection, page_size)
                        {
                            Ok(ListingOutcome::Complete(ids)) => {
                                report["outcome"] = "listing_saved".into();
                                report["listing_complete"] = true.into();
                                Some(ids)
                            }
                            Ok(ListingOutcome::Partial { count, expires_at }) => {
                                report["outcome"] = "listing_partial".into();
                                report["listing_complete"] = false.into();
                                report["record_id_count"] = count.into();
                                report["snapshot_expires_at"] = expires_at.into();
                                report["elapsed_ms"] = (start.elapsed().as_millis() as u64).into();
                                None
                            }
                            Err(ListingRunError::Storage(error)) => {
                                return Err(Error::Source(error));
                            }
                            Err(ListingRunError::Remote(error)) => {
                                return Err(Error::SourceListing(error));
                            }
                        }
                    } else {
                        report["outcome"] = "inspected".into();
                        Some(
                            listing::fetch(
                                endpoint,
                                ca.as_deref(),
                                Default::default(),
                                selection,
                                page_size,
                            )
                            .map_err(Error::SourceListing)?,
                        )
                    };
                    if let Some(ids) = ids {
                        report["record_ids"] = serde_json::json!(
                            ids.iter().map(ToString::to_string).collect::<Vec<_>>()
                        );
                    }
                    report
                }
                Operation::FetchRecord(selection, id) => {
                    let store = store.take().expect("fetch uses stopped storage");
                    let result = match id {
                        Some(id) => store
                            .fetch_listed_record(&source, ca.as_deref(), selection, id)
                            .map(|outcome| NextListedRecordOutcome::Fetched(id, outcome)),
                        None => store.fetch_next_listed_record(&source, ca.as_deref(), selection),
                    }
                    .map_err(fetch_error)?;
                    let mut report = serde_json::json!({
                        "outcome": "no_missing_listed_records",
                        "name": source.name().as_str(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                    });
                    match result {
                        NextListedRecordOutcome::Fetched(id, outcome) => {
                            report["record_id"] = id.to_string().into();
                            report["outcome"] = match outcome {
                                ListedRecordOutcome::Stored => "record_stored",
                                ListedRecordOutcome::AlreadyStored => "record_already_stored",
                            }
                            .into();
                        }
                        NextListedRecordOutcome::Waiting(count) => {
                            report["outcome"] = "waiting_listed_records".into();
                            report["waiting_count"] = count.into();
                        }
                        NextListedRecordOutcome::Empty => {}
                    }
                    report
                }
                Operation::FetchParent {
                    selection,
                    child,
                    parent,
                } => {
                    let outcome = store
                        .take()
                        .expect("fetch uses stopped storage")
                        .fetch_listed_record_parent(
                            &source,
                            ca.as_deref(),
                            selection,
                            child,
                            parent,
                        )
                        .map_err(fetch_error)?;
                    serde_json::json!({
                        "outcome": match outcome {
                            ListedRecordOutcome::Stored => "parent_stored",
                            ListedRecordOutcome::AlreadyStored => "parent_already_stored",
                        },
                        "name": source.name().as_str(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                        "record_id": child.to_string(),
                        "parent_record_id": parent.to_string(),
                    })
                }
                Operation::FetchBlob(selection, revision) => {
                    let blob = store
                        .take()
                        .expect("fetch uses stopped storage")
                        .fetch_listed_blob(&source, ca.as_deref(), selection, revision)
                        .map_err(fetch_error)?;
                    serde_json::json!({
                        "outcome": if blob.newly_retained { "blob_stored" } else { "blob_already_stored" },
                        "name": source.name().as_str(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                        "record_id": revision.to_string(),
                        "blob_id": blob.id.to_string(),
                        "byte_length": blob.byte_length.to_string(),
                    })
                }
                Operation::ParentStep(selection, root) => {
                    let step = store
                        .take()
                        .expect("parent search uses stopped storage")
                        .run_source_parent_step(&source, ca.as_deref(), selection, root)
                        .map_err(fetch_error)?;
                    let mut report = serde_json::json!({
                        "name": source.name().as_str(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                        "root_record_id": root.to_string(),
                    });
                    report["outcome"] = match step {
                        ParentStep::Stored { id, depth } => {
                            report["parent_record_id"] = id.to_string().into();
                            report["depth"] = depth.into();
                            "parent_stored"
                        }
                        ParentStep::Partial { depth } => {
                            report["next_depth"] = depth.into();
                            "parent_search_partial"
                        }
                        ParentStep::Waiting {
                            id,
                            depth,
                            reason,
                            next_attempt_unix,
                        } => {
                            report["parent_record_id"] = id.to_string().into();
                            report["depth"] = depth.into();
                            report["reason"] = reason.into();
                            report["next_attempt_unix"] = next_attempt_unix.into();
                            "parent_search_waiting"
                        }
                        ParentStep::Drained => "parent_search_drained",
                        ParentStep::Rejected => "parent_search_rejected",
                    }
                    .into();
                    report
                }
                Operation::Probe => {
                    let connection =
                        transport::connect(endpoint, ca.as_deref(), Default::default())
                            .map_err(|_| Error::SourceConnection)?;
                    let peer = connection.peer_addr();
                    drop(connection);
                    serde_json::json!({
                        "outcome": "connected",
                        "name": source.name().as_str(),
                        "peer": peer.to_string(),
                        "tls": endpoint.uses_tls(),
                    })
                }
            };
            return writeln!(output, "{report}")
                .and_then(|()| output.flush())
                .map_err(|_| Error::SourceOutput);
        }
    };
    let allowed_ips: Vec<_> = source.permitted_ips().map(|ip| ip.to_string()).collect();
    let report = serde_json::json!({
        "outcome": outcome,
        "name": source.name().as_str(),
        "url": source.url(),
        "allowed_ips": allowed_ips,
    });
    writeln!(output, "{report}")
        .and_then(|()| output.flush())
        .map_err(|_| Error::SourceOutput)
}

fn validation_coverage_json(progress: &ValidationCoverageProgress) -> serde_json::Value {
    serde_json::json!({"listed_cursor":progress.listed_cursor,"assessment":progress.assessment})
}

fn payload_coverage_json(progress: &PayloadCoverageProgress) -> serde_json::Value {
    serde_json::json!({
        "listed_cursor": progress.listed_cursor,
        "finished": progress.finished,
        "assessment": progress.assessment,
    })
}

fn record_coverage_json(progress: &RecordCoverageProgress) -> serde_json::Value {
    serde_json::json!({
        "listed_cursor": progress.listed_cursor,
        "checked_records": progress.checked_records,
        "finished": progress.finished,
    })
}

fn run_schedule(
    path: &Path,
    name: &SourceName,
    selection: listing::Selection,
    ca: Option<&Path>,
    page_size: usize,
    continuous: bool,
    output: &mut impl Write,
) -> Result<(), Error> {
    let signals = continuous
        .then(crate::admin_server::Signals::install)
        .transpose()
        .map_err(Error::Server)?;
    let stopped = || {
        signals
            .as_ref()
            .is_some_and(|signals| signals.stop.load(Ordering::Relaxed))
    };
    let scope = serde_json::json!({
        "name": name.as_str(),
        "knowledge_id": selection.knowledge.to_string(),
        "genesis_record_id": selection.genesis.to_string(),
        "scope": selection.scope.as_str(),
        "mode": selection.mode.as_str(),
    });
    while !stopped() {
        let store = RecordStore::open(path, Default::default()).map_err(Error::Source)?;
        let result = store
            .run_scheduled_listing(name, ca, selection, page_size)
            .map_err(|error| match error {
                ScheduledListingError::Listing(ListingRunError::Storage(error)) => {
                    Error::Source(error)
                }
                ScheduledListingError::Listing(ListingRunError::Remote(error)) => {
                    Error::SourceListing(error)
                }
                ScheduledListingError::Record(error) => fetch_error(error),
            })
            .and_then(|value| value.ok_or(Error::SourceMissing));
        let mut report = scope.clone();
        let delay = match result {
            Ok(outcome) => {
                let delay = match &outcome {
                    ScheduledListingOutcome::Disabled | ScheduledListingOutcome::TimeUncertain => {
                        None
                    }
                    ScheduledListingOutcome::NotDue { next_attempt } => {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let wait = (*next_attempt as u64).saturating_sub(now);
                        Some(Duration::from_secs(wait.clamp(1, 30)))
                    }
                    _ => Some(Duration::from_secs(5)),
                };
                schedule_report(outcome, &mut report);
                delay
            }
            Err(
                error @ (Error::SourceListing(_)
                | Error::SourceRecordHttp(_)
                | Error::SourceRecordInvalid(_)
                | Error::SourceRecordScope
                | Error::SourceBlobHttp(_)
                | Error::SourceBlobLength),
            ) if continuous => {
                report["outcome"] = "schedule_remote_error".into();
                report["error"] = error.to_string().into();
                Some(Duration::from_secs(5))
            }
            Err(error) => return Err(error),
        };
        writeln!(output, "{report}")
            .and_then(|()| output.flush())
            .map_err(|_| Error::SourceOutput)?;
        let Some(delay) = delay.filter(|_| continuous) else {
            break;
        };
        // 次の判定までは領域の排他を保持しない。
        let deadline = Instant::now() + delay;
        while !stopped() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
    Ok(())
}

fn schedule_report(result: ScheduledListingOutcome, report: &mut serde_json::Value) {
    let outcome = match result {
        ScheduledListingOutcome::Disabled => "schedule_disabled",
        ScheduledListingOutcome::NotDue { next_attempt } => {
            report["next_attempt_unix"] = next_attempt.into();
            "schedule_not_due"
        }
        ScheduledListingOutcome::TimeUncertain => "time_uncertain",
        ScheduledListingOutcome::RecordFetched(id, outcome) => {
            report["record_id"] = id.to_string().into();
            match outcome {
                ListedRecordOutcome::Stored => "record_stored",
                ListedRecordOutcome::AlreadyStored => "record_already_stored",
            }
        }
        ScheduledListingOutcome::RecordsWaiting(count) => {
            report["waiting_count"] = count.into();
            "records_waiting"
        }
        ScheduledListingOutcome::ListedRecordsComplete => "listed_records_complete",
        ScheduledListingOutcome::Parent(step) => match step {
            ParentStep::Stored { id, depth } => {
                report["record_id"] = id.to_string().into();
                report["depth"] = depth.into();
                "parent_stored"
            }
            ParentStep::Waiting {
                id,
                depth,
                reason,
                next_attempt_unix,
            } => {
                report["record_id"] = id.to_string().into();
                report["depth"] = depth.into();
                report["reason"] = reason.into();
                report["next_attempt_unix"] = next_attempt_unix.into();
                "parent_search_waiting"
            }
            ParentStep::Partial { depth } => {
                report["depth"] = depth.into();
                "parent_search_partial"
            }
            ParentStep::Drained => "parent_search_drained",
            ParentStep::Rejected => "parent_search_rejected",
        },
        ScheduledListingOutcome::ParentsComplete => "parent_search_complete",
        ScheduledListingOutcome::ParentsBlocked => "parent_search_blocked",
        ScheduledListingOutcome::Payload(stored) => {
            report["blob_id"] = stored.id.to_string().into();
            report["byte_length"] = stored.byte_length.into();
            if stored.newly_retained {
                "payload_stored"
            } else {
                "payload_already_stored"
            }
        }
        ScheduledListingOutcome::PayloadBlocked(revision) => {
            report["record_id"] = revision.to_string().into();
            "payload_unavailable"
        }
        ScheduledListingOutcome::PayloadsComplete => "payloads_complete",
        ScheduledListingOutcome::PayloadsBlocked => "payloads_blocked",
        ScheduledListingOutcome::EvaluationPending => "evaluation_pending",
        ScheduledListingOutcome::EvaluationCommitted => "evaluation_committed",
        ScheduledListingOutcome::Validation(progress) => {
            report["validation_coverage"] = validation_coverage_json(&progress);
            report["validation_complete"] = serde_json::json!(progress.complete);
            if let Some(counts) = progress.counts {
                report["validation_counts"] = serde_json::json!({
                    "valid": counts.valid,
                    "invalid": counts.invalid,
                    "pending": counts.pending,
                });
            }
            match progress.complete {
                Some(true) => "validation_complete",
                Some(false) => "validation_incomplete",
                None if progress.assessment == "partial" => "validation_partial",
                None => "validation_unassessed",
            }
        }
        ScheduledListingOutcome::Listing(ListingOutcome::Complete(ids)) => {
            report["listing_complete"] = true.into();
            report["record_id_count"] = ids.len().into();
            "listing_saved"
        }
        ScheduledListingOutcome::Listing(ListingOutcome::Partial { count, expires_at }) => {
            report["listing_complete"] = false.into();
            report["record_id_count"] = count.into();
            report["snapshot_expires_at"] = expires_at.into();
            "listing_partial"
        }
    };
    report["outcome"] = outcome.into();
}

fn fetch_error(error: ListedRecordError) -> Error {
    match error {
        ListedRecordError::NotListed => Error::SourceRecordNotListed,
        ListedRecordError::NoListing => Error::SourceRecordNoListing,
        ListedRecordError::ChildNotStored => Error::SourceChildNotStored,
        ListedRecordError::NotRequiredParent => Error::SourceNotRequiredParent,
        ListedRecordError::BlobNeedsPayloadMode => Error::SourceBlobNeedsPayloadMode,
        ListedRecordError::BlobNeedsRevision => Error::SourceBlobNeedsRevision,
        ListedRecordError::BlobLength => Error::SourceBlobLength,
        ListedRecordError::BlobRemote(error) => Error::SourceBlobHttp(error),
        ListedRecordError::Storage(error) => Error::Source(error),
        ListedRecordError::Remote(remote_record::Error::Remote(error)) => {
            Error::SourceRecordHttp(error)
        }
        ListedRecordError::Remote(remote_record::Error::Record(error)) => {
            Error::SourceRecordInvalid(error)
        }
        ListedRecordError::Remote(remote_record::Error::ScopeMismatch) => Error::SourceRecordScope,
    }
}
