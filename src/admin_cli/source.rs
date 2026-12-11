use super::{AppError, Command, Error};
use lngnb::id::{Id, Kind};
use lngnb::replication::{info, listing, record as remote_record, transport};
use lngnb::storage::{
    ListedRecordError, ListedRecordOutcome, ListingOutcome, ListingRunError, RecordStore,
    SourceName, SourceRegistration,
};
use std::{
    ffi::OsString,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Register(SourceRegistration),
    Show(SourceName),
    Contact {
        name: SourceName,
        ca: Option<PathBuf>,
        operation: Operation,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Probe,
    Info,
    FetchRecord(listing::Selection, Id),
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
    let selected = records || fetch;
    let contact = selected || matches!(command, "source-probe" | "source-info");
    let pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() || pairs.len() > 35 {
        return Err(usage());
    }
    let (mut data, mut name, mut url) = (None, None, None);
    let mut ca = None;
    let mut record_id = None;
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
            Some("--record-id") if fetch && record_id.is_none() => {
                record_id = Some(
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
            Some("--page-size") if records && page_size.is_none() => {
                page_size = Some(
                    value
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| (1..=listing::MAX_PAGE_SIZE).contains(n))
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
            mode: mode.unwrap_or(listing::Mode::Metadata),
        })
    };
    let action = if register {
        Action::Register(
            SourceRegistration::check(name, url.ok_or_else(usage)?, &internal, &loopback)
                .ok_or_else(usage)?,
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
                    Operation::FetchRecord(selection()?, record_id.ok_or_else(usage)?)
                }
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
        Action::Contact {
            name,
            ca,
            operation,
        } => {
            let mut store = if matches!(
                operation,
                Operation::Records { save: true, .. } | Operation::FetchRecord(..)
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
                    let result = store
                        .take()
                        .expect("fetch uses stopped storage")
                        .fetch_listed_record(&source, ca.as_deref(), selection, id)
                        .map_err(|error| match error {
                            ListedRecordError::NotListed => Error::SourceRecordNotListed,
                            ListedRecordError::Storage(error) => Error::Source(error),
                            ListedRecordError::Remote(remote_record::Error::Remote(error)) => {
                                Error::SourceRecordHttp(error)
                            }
                            ListedRecordError::Remote(remote_record::Error::Record(error)) => {
                                Error::SourceRecordInvalid(error)
                            }
                            ListedRecordError::Remote(remote_record::Error::ScopeMismatch) => {
                                Error::SourceRecordScope
                            }
                        })?;
                    let outcome = match result {
                        ListedRecordOutcome::Stored => "record_stored",
                        ListedRecordOutcome::AlreadyStored => "record_already_stored",
                    };
                    serde_json::json!({
                        "outcome": outcome,
                        "name": source.name().as_str(),
                        "record_id": id.to_string(),
                        "knowledge_id": selection.knowledge.to_string(),
                        "genesis_record_id": selection.genesis.to_string(),
                        "scope": selection.scope.as_str(),
                        "mode": selection.mode.as_str(),
                    })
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
