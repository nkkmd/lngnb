use super::{AppError, Command, Error};
use lngnb::replication::{info, transport};
use lngnb::storage::{SourceName, SourceRegistration};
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
        check_info: bool,
    },
}

pub(super) fn parse(command: &str, args: &[OsString]) -> Result<Command, AppError> {
    let usage = || {
        AppError::Usage(
            "admin source-register/source-show/source-probe/source-info の領域・登録名・接続条件を確認してください",
        )
    };
    let register = command == "source-register";
    let contact = matches!(command, "source-probe" | "source-info");
    let pairs = args.chunks_exact(2);
    if !pairs.remainder().is_empty() || pairs.len() > 35 {
        return Err(usage());
    }
    let (mut data, mut name, mut url) = (None, None, None);
    let mut ca = None;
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
    let action = if register {
        Action::Register(
            SourceRegistration::check(name, url.ok_or_else(usage)?, &internal, &loopback)
                .ok_or_else(usage)?,
        )
    } else if contact {
        Action::Contact {
            name,
            ca,
            check_info: command == "source-info",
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
            check_info,
        } => {
            let source = SourceRegistration::read_stopped(path, &name)
                .map_err(Error::Source)?
                .ok_or(Error::SourceMissing)?;
            let endpoint = source.endpoint();
            if check_info {
                let limits = info::fetch(endpoint, ca.as_deref(), Default::default())
                    .map_err(Error::SourceInfo)?;
                let report = serde_json::json!({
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
                });
                return writeln!(output, "{report}")
                    .and_then(|()| output.flush())
                    .map_err(|_| Error::SourceOutput);
            }
            let connection = transport::connect(endpoint, ca.as_deref(), Default::default())
                .map_err(|_| Error::SourceConnection)?;
            let peer = connection.peer_addr();
            drop(connection);
            let report = serde_json::json!({
                "outcome": "connected",
                "name": source.name().as_str(),
                "peer": peer.to_string(),
                "tls": endpoint.uses_tls(),
            });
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
