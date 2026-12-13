//! 管理socketの接続診断と前面の管理受理側。公開リレーではない。
use super::{
    AppError,
    admin_server::{Config, HttpsOptions, Overrides},
};
use lngnb::storage::{
    admin_transport::client,
    management::{SubmissionTokenChange, SubmissionTokenOutcome, prune_submission_receipts},
};
use std::{ffi::OsString, fmt, io::Write, path::PathBuf, time::Duration};

mod source;

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    data: PathBuf,
    action: Action,
    https: Option<HttpsOptions>,
}
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Probe,
    Status,
    Evaluate,
    EvaluationHistory(lngnb::storage::EvaluationReference, lngnb::id::Id),
    ShowConfig,
    SocketInventory,
    PruneReceipts,
    BlobCleanup(BlobCleanup),
    SubmissionToken(SubmissionTokenChange),
    Source(source::Action),
    Serve(Overrides),
    SaveConfig(Config),
    ChangeConfig(Config),
}
#[derive(Debug, PartialEq, Eq)]
enum BlobCleanup {
    Plan(lngnb::id::Id),
    Execute([u8; 32]),
    Status,
    Recover([u8; 32], String),
}
pub fn parse(args: &[OsString]) -> Result<Command, AppError> {
    let usage = || {
        AppError::Usage(
            "admin probe/status/evaluate/evaluation-history/serve/config-save/config-show/config-change/socket-inventory/receipt-prune の操作・明示領域・設定値を確認してください",
        )
    };
    let [action, rest @ ..] = args else {
        return Err(usage());
    };
    if let Some(
        action @ ("source-register"
        | "source-show"
        | "source-probe"
        | "source-info"
        | "source-records"
        | "source-save-listing"
        | "source-fetch-record"
        | "source-record-queue"
        | "source-record-coverage-step"
        | "source-payload-coverage-step"
        | "source-public-payload-step"
        | "source-public-record-step"
        | "source-validation-coverage-step"
        | "source-fetch-next"
        | "source-fetch-parent"
        | "source-parent-step"
        | "source-fetch-blob"
        | "source-status"
        | "source-status-live"
        | "source-schedule-step"
        | "source-schedule-run"
        | "source-schedule-enable"
        | "source-schedule-show"
        | "source-schedule-disable"
        | "source-freshness-allow"
        | "source-freshness-revoke"),
    ) = action.to_str()
    {
        return source::parse(action, rest);
    }
    if matches!(
        action.to_str(),
        Some("token-issue" | "token-reissue" | "token-revoke")
    ) {
        return parse_submission_token(action, rest);
    }
    if let Some(
        action @ ("blob-cleanup-plan"
        | "blob-cleanup-execute"
        | "blob-cleanup-status"
        | "blob-cleanup-recover"),
    ) = action.to_str()
    {
        return parse_blob_cleanup(action, rest);
    }
    if action != "probe"
        && action != "status"
        && action != "evaluate"
        && action != "evaluation-history"
        && action != "serve"
        && action != "config-save"
        && action != "config-show"
        && action != "config-change"
        && action != "socket-inventory"
        && action != "receipt-prune"
    {
        return Err(usage());
    }
    let accepts_config = action == "serve" || action == "config-save" || action == "config-change";
    let mut data = None;
    let mut reference = None;
    let mut record = None;
    let mut dev_http_listen = None;
    let mut http_queue = None;
    let mut http_concurrency = None;
    let mut get_per_second = None;
    let mut get_per_source_per_second = None;
    let mut https_listen = None;
    let mut https_cert = None;
    let mut https_key = None;
    let mut https_host = None;
    let mut blob_put_mode = None;
    let mut record_put = false;
    let mut public_base_url = None;
    let mut cors_origins = lngnb::fixed_record_http::CorsOrigins::default();
    let mut trusted_proxies = lngnb::fixed_record_http::TrustedProxySources::default();
    let mut timeout = None;
    let mut records = None;
    let mut diagnostic_records = None;
    let mut startup_records = None;
    let mut startup_record_bytes = None;
    let mut startup_blob_bytes = None;
    let mut startup_blob_targets = None;
    let mut startup_record_edges = None;
    let mut startup_evaluation_records = None;
    let mut sql_inspection_callbacks = None;
    let mut sql_inspection_timeout_ms = None;
    let mut startup_inspection_timeout_ms = None;
    let mut startup_record_input_timeout_ms = None;
    let mut startup_blob_input_timeout_ms = None;
    let mut startup_evaluation_timeout_ms = None;
    for pair in rest.chunks(2) {
        let [option, value] = pair else {
            return Err(usage());
        };
        if value.is_empty() {
            return Err(usage());
        }
        match option.to_str() {
            Some("--evaluation-ref") if action == "evaluation-history" && reference.is_none() => {
                reference = Some(
                    lngnb::storage::EvaluationReference::parse(value.to_str().ok_or_else(usage)?)
                        .ok_or_else(usage)?,
                );
            }
            Some("--record-id") if action == "evaluation-history" && record.is_none() => {
                record = Some(
                    lngnb::id::Id::parse(
                        lngnb::id::Kind::Record,
                        value.to_str().ok_or_else(usage)?,
                    )
                    .map_err(|_| usage())?,
                );
            }
            Some("--data-dir") if data.is_none() => data = Some(PathBuf::from(value)),
            Some("--http-concurrency") if action == "serve" && http_concurrency.is_none() => {
                let limit = number(value)
                    .filter(|n| {
                        (1..=lngnb::fixed_record_http::DEFAULT_ACTIVE_LIMIT as u64).contains(n)
                    })
                    .ok_or_else(usage)?;
                http_concurrency = Some(limit as usize);
            }
            Some("--http-queue") if action == "serve" && http_queue.is_none() => {
                let limit = number(value)
                    .filter(|n| (1..=128).contains(n))
                    .ok_or_else(usage)?;
                http_queue = Some(limit as usize);
            }
            Some("--get-per-second") if action == "serve" && get_per_second.is_none() => {
                get_per_second = Some(get_rate(value).ok_or_else(usage)?);
            }
            Some("--get-per-source-per-second")
                if action == "serve" && get_per_source_per_second.is_none() =>
            {
                get_per_source_per_second = Some(get_rate(value).ok_or_else(usage)?);
            }
            Some("--dev-http-listen") if action == "serve" && dev_http_listen.is_none() => {
                dev_http_listen = Some(
                    value
                        .to_str()
                        .and_then(|value| value.parse::<std::net::SocketAddr>().ok())
                        .filter(|address| address.ip().is_loopback())
                        .ok_or_else(usage)?,
                );
            }
            Some("--https-listen") if action == "serve" && https_listen.is_none() => {
                https_listen = Some(
                    value
                        .to_str()
                        .and_then(|value| value.parse::<std::net::SocketAddr>().ok())
                        .ok_or_else(usage)?,
                );
            }
            Some("--https-cert") if action == "serve" && https_cert.is_none() => {
                https_cert = Some(PathBuf::from(value));
            }
            Some("--https-allow-origin") if action == "serve" => {
                if !value
                    .to_str()
                    .is_some_and(|origin| cors_origins.insert(origin))
                {
                    return Err(usage());
                }
            }
            Some("--trusted-proxy-ip") if action == "serve" => {
                let ip = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(usage)?;
                if !trusted_proxies.insert(ip) {
                    return Err(usage());
                }
            }
            Some("--public-base-url") if action == "serve" && public_base_url.is_none() => {
                public_base_url = Some(
                    value
                        .to_str()
                        .and_then(lngnb::citation::PublicBaseUrl::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some(flag @ ("--https-blob-put" | "--https-put"))
                if action == "serve" && blob_put_mode.is_none() =>
            {
                record_put = flag == "--https-put";
                use lngnb::fixed_record_http::BlobPutMode;
                blob_put_mode = Some(match value.to_str() {
                    Some("open") => BlobPutMode::Open,
                    Some("restricted") => BlobPutMode::Restricted,
                    _ => return Err(usage()),
                });
            }
            Some("--https-host") if action == "serve" && https_host.is_none() => {
                https_host = Some(
                    value
                        .to_str()
                        .and_then(lngnb::fixed_record_http::HttpsHost::parse)
                        .ok_or_else(usage)?,
                );
            }
            Some("--https-key") if action == "serve" && https_key.is_none() => {
                https_key = Some(PathBuf::from(value));
            }
            Some("--request-timeout-ms") if accepts_config && timeout.is_none() => {
                timeout = Some(number(value).ok_or_else(usage)?);
            }
            Some("--max-new-records") if accepts_config && records.is_none() => {
                records = Some(number(value).ok_or_else(usage)?);
            }
            Some("--max-diagnostic-records") if accepts_config && diagnostic_records.is_none() => {
                diagnostic_records = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-records-per-step") if accepts_config && startup_records.is_none() => {
                startup_records = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-record-bytes-per-step")
                if action == "serve" && startup_record_bytes.is_none() =>
            {
                startup_record_bytes = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-blob-bytes-per-step")
                if action == "serve" && startup_blob_bytes.is_none() =>
            {
                startup_blob_bytes = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-blob-targets-per-step")
                if action == "serve" && startup_blob_targets.is_none() =>
            {
                startup_blob_targets = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-record-edges-per-step")
                if action == "serve" && startup_record_edges.is_none() =>
            {
                startup_record_edges = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-evaluation-records-per-step")
                if action == "serve" && startup_evaluation_records.is_none() =>
            {
                startup_evaluation_records = Some(number(value).ok_or_else(usage)?);
            }
            Some("--sql-inspection-callbacks")
                if action == "serve" && sql_inspection_callbacks.is_none() =>
            {
                sql_inspection_callbacks = Some(number(value).ok_or_else(usage)?);
            }
            Some("--sql-inspection-timeout-ms")
                if action == "serve" && sql_inspection_timeout_ms.is_none() =>
            {
                sql_inspection_timeout_ms = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-inspection-timeout-ms")
                if action == "serve" && startup_inspection_timeout_ms.is_none() =>
            {
                startup_inspection_timeout_ms = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-record-input-timeout-ms")
                if action == "serve" && startup_record_input_timeout_ms.is_none() =>
            {
                startup_record_input_timeout_ms = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-blob-input-timeout-ms")
                if action == "serve" && startup_blob_input_timeout_ms.is_none() =>
            {
                startup_blob_input_timeout_ms = Some(number(value).ok_or_else(usage)?);
            }
            Some("--startup-evaluation-timeout-ms")
                if action == "serve" && startup_evaluation_timeout_ms.is_none() =>
            {
                startup_evaluation_timeout_ms = Some(number(value).ok_or_else(usage)?);
            }
            _ => return Err(usage()),
        }
    }
    if (action == "config-save" || action == "config-change")
        && (timeout.is_none()
            || records.is_none()
            || diagnostic_records.is_none()
            || startup_records.is_none())
    {
        return Err(usage());
    }
    let action = if action == "probe" {
        Action::Probe
    } else if action == "evaluation-history" {
        Action::EvaluationHistory(reference.ok_or_else(usage)?, record.ok_or_else(usage)?)
    } else if action == "evaluate" {
        Action::Evaluate
    } else if action == "status" {
        Action::Status
    } else if action == "receipt-prune" {
        Action::PruneReceipts
    } else if action == "socket-inventory" {
        Action::SocketInventory
    } else if action == "config-show" {
        Action::ShowConfig
    } else {
        let config = Config::checked(timeout, records)
            .and_then(|c| c.with_diagnostic_records(diagnostic_records))
            .and_then(|c| c.with_startup_records(startup_records))
            .and_then(|c| c.with_startup_record_bytes(startup_record_bytes))
            .and_then(|c| c.with_startup_blob_bytes(startup_blob_bytes))
            .and_then(|c| c.with_startup_blob_targets(startup_blob_targets))
            .and_then(|c| c.with_startup_record_edges(startup_record_edges))
            .and_then(|c| c.with_startup_evaluation_records(startup_evaluation_records))
            .and_then(|c| c.with_sql_inspection_callbacks(sql_inspection_callbacks))
            .and_then(|c| c.with_sql_inspection_timeout(sql_inspection_timeout_ms))
            .and_then(|c| c.with_startup_inspection_timeout(startup_inspection_timeout_ms))
            .and_then(|c| c.with_startup_record_input_timeout(startup_record_input_timeout_ms))
            .and_then(|c| c.with_startup_blob_input_timeout(startup_blob_input_timeout_ms))
            .and_then(|c| c.with_startup_evaluation_timeout(startup_evaluation_timeout_ms))
            .ok_or_else(usage)?;
        if action == "config-save" {
            Action::SaveConfig(config)
        } else if action == "config-change" {
            Action::ChangeConfig(config)
        } else {
            Action::Serve(Overrides {
                dev_http_listen,
                http_queue,
                http_concurrency,
                get_per_second,
                get_per_source_per_second,
                timeout_ms: timeout,
                max_new_records: records,
                max_diagnostic_records: diagnostic_records,
                startup_records_per_step: startup_records,
                startup_record_bytes_per_step: startup_record_bytes,
                startup_blob_bytes_per_step: startup_blob_bytes,
                startup_blob_targets_per_step: startup_blob_targets,
                startup_record_edges_per_step: startup_record_edges,
                startup_evaluation_records_per_step: startup_evaluation_records,
                sql_inspection_callbacks,
                sql_inspection_timeout_ms,
                startup_inspection_timeout_ms,
                startup_record_input_timeout_ms,
                startup_blob_input_timeout_ms,
                startup_evaluation_timeout_ms,
            })
        }
    };
    if !trusted_proxies.is_empty() && public_base_url.is_none() {
        return Err(usage());
    }
    if let Some(base) = &public_base_url {
        let host =
            lngnb::fixed_record_http::HttpsHost::parse(base.authority()).ok_or_else(usage)?;
        if https_host
            .as_ref()
            .is_some_and(|explicit| *explicit != host)
        {
            return Err(usage());
        }
        https_host = Some(host);
    }
    let https = match (https_listen, https_cert, https_key, https_host) {
        (None, None, None, None) if blob_put_mode.is_none() && cors_origins.is_empty() => None,
        (Some(address), Some(cert), Some(key), host)
            if address.ip().is_loopback() || host.is_some() =>
        {
            Some(HttpsOptions {
                address,
                blob_put_mode,
                record_put,
                cert,
                key,
                host,
                public_base_url,
                trusted_proxies,
                cors_origins,
            })
        }
        _ => return Err(usage()),
    };
    Ok(Command {
        https,
        data: data.ok_or_else(usage)?,
        action,
    })
}
fn parse_blob_cleanup(action: &str, rest: &[OsString]) -> Result<Command, AppError> {
    let usage = || {
        AppError::Usage(
            "admin blob-cleanup-plan/execute/status/recover の領域・対象・確認理由を指定してください",
        )
    };
    let mut data = None;
    let mut blob = None;
    let mut operation_id = None;
    let mut reason = None;
    for pair in rest.chunks(2) {
        let [option, value] = pair else {
            return Err(usage());
        };
        match option.to_str() {
            Some("--data-dir") if data.is_none() && !value.is_empty() => {
                data = Some(PathBuf::from(value));
            }
            Some("--blob-id") if action == "blob-cleanup-plan" && blob.is_none() => {
                blob = Some(
                    lngnb::id::Id::parse(lngnb::id::Kind::Blob, value.to_str().ok_or_else(usage)?)
                        .map_err(|_| usage())?,
                );
            }
            Some(option)
                if operation_id.is_none()
                    && matches!(
                        (action, option),
                        ("blob-cleanup-execute", "--plan-id")
                            | ("blob-cleanup-recover", "--run-id")
                    ) =>
            {
                operation_id = Some(hex_identifier(value).ok_or_else(usage)?);
            }
            Some("--reason") if action == "blob-cleanup-recover" && reason.is_none() => {
                reason = Some(
                    value
                        .to_str()
                        .filter(|text| !text.trim().is_empty() && text.len() <= 4096)
                        .ok_or_else(usage)?
                        .to_owned(),
                );
            }
            _ => return Err(usage()),
        }
    }
    let operation = match action {
        "blob-cleanup-plan" => BlobCleanup::Plan(blob.ok_or_else(usage)?),
        "blob-cleanup-execute" => BlobCleanup::Execute(operation_id.ok_or_else(usage)?),
        "blob-cleanup-status" => BlobCleanup::Status,
        "blob-cleanup-recover" => {
            BlobCleanup::Recover(operation_id.ok_or_else(usage)?, reason.ok_or_else(usage)?)
        }
        _ => return Err(usage()),
    };
    Ok(Command {
        data: data.ok_or_else(usage)?,
        action: Action::BlobCleanup(operation),
        https: None,
    })
}

fn hex_identifier(value: &OsString) -> Option<[u8; 32]> {
    let value = value.to_str().filter(|value| value.len() == 64)?;
    data_encoding::HEXLOWER
        .decode(value.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

fn parse_submission_token(action: &OsString, rest: &[OsString]) -> Result<Command, AppError> {
    let usage = || {
        AppError::Usage(
            "admin token-issue/token-reissue/token-revoke の領域・期限・対象を確認してください",
        )
    };
    let mut data = None;
    let mut expiry = None;
    let mut verifier = None;
    let mut knowledge = std::collections::BTreeSet::new();
    let mut all = false;
    for pair in rest.chunks(2) {
        let [option, value] = pair else {
            return Err(usage());
        };
        match option.to_str() {
            Some("--data-dir") if data.is_none() && !value.is_empty() => {
                data = Some(PathBuf::from(value));
            }
            Some("--expires-at") if action != "token-revoke" && expiry.is_none() => {
                expiry = Some(if value == "never" {
                    None
                } else {
                    Some(
                        number(value)
                            .filter(|seconds| *seconds > 0)
                            .ok_or_else(usage)?,
                    )
                });
            }
            Some("--token-id") if action != "token-issue" && verifier.is_none() => {
                verifier = Some(hex_identifier(value).ok_or_else(usage)?);
            }
            Some("--scope")
                if action == "token-issue" && !all && value == "all" && knowledge.is_empty() =>
            {
                all = true;
            }
            Some("--knowledge-id") if action == "token-issue" && !all => {
                let id = lngnb::id::Id::parse(
                    lngnb::id::Kind::Knowledge,
                    value.to_str().ok_or_else(usage)?,
                )
                .map_err(|_| usage())?;
                if !knowledge.insert(id.bytes) {
                    return Err(usage());
                }
            }
            _ => return Err(usage()),
        }
    }
    let change = match action.to_str() {
        Some("token-issue") if all || !knowledge.is_empty() => SubmissionTokenChange::Issue {
            expires_at: expiry.ok_or_else(usage)?,
            knowledge: (!all).then(|| knowledge.into_iter().collect()),
        },
        Some("token-reissue") => SubmissionTokenChange::Reissue {
            previous: verifier.ok_or_else(usage)?,
            expires_at: expiry.ok_or_else(usage)?,
        },
        Some("token-revoke") => SubmissionTokenChange::Revoke(verifier.ok_or_else(usage)?),
        _ => return Err(usage()),
    };
    Ok(Command {
        data: data.ok_or_else(usage)?,
        action: Action::SubmissionToken(change),
        https: None,
    })
}

fn get_rate(value: &OsString) -> Option<u16> {
    let rate = u16::try_from(number(value)?).ok()?;
    (1..=lngnb::storage::MAX_GET_RATE)
        .contains(&rate)
        .then_some(rate)
}

fn number(value: &OsString) -> Option<u64> {
    let s = value.to_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
#[derive(Debug)]
pub enum Error {
    Connection,
    Output,
    Status,
    StatusOutput,
    Evaluation,
    EvaluationOutput,
    HistoryRead,
    HistoryOutput,
    Server(super::admin_server::Error),
    ConfigUnconfirmed,
    ConfigOutput,
    ConfigRead,
    ConfigReadOutput,
    SocketInventory,
    SocketInventoryOutput,
    ChangeConnection,
    ChangeUnknown,
    ChangeOutput,
    TokenUnconfirmed,
    TokenOutput,
    TokenUnknown,
    ReceiptPrune(lngnb::storage::StorageError),
    ReceiptPruneOutput,
    BlobCleanup(lngnb::storage::StorageError),
    BlobCleanupUnknown,
    BlobCleanupOutput,
    Source(lngnb::storage::StorageError),
    SourceMissing,
    SourceConnection,
    SourceInfo(lngnb::replication::info::Error),
    SourceListing(lngnb::replication::info::Error),
    SourceRecordNotListed,
    SourceRecordNoListing,
    SourceChildNotStored,
    SourceNotRequiredParent,
    SourceBlobNeedsPayloadMode,
    SourceBlobNeedsRevision,
    SourceBlobLength,
    SourceBlobHttp(lngnb::replication::info::Error),
    SourceRecordHttp(lngnb::replication::info::Error),
    SourceRecordInvalid(lngnb::Error),
    SourceRecordScope,
    SourceOutput,
}
impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Server(e) => e.exit_code(),
            Self::ConfigUnconfirmed | Self::ChangeUnknown | Self::TokenUnconfirmed => 3,
            Self::Source(
                lngnb::storage::StorageError::Sql(_) | lngnb::storage::StorageError::Io(_),
            ) => 3,
            Self::ReceiptPrune(
                lngnb::storage::StorageError::Sql(_)
                | lngnb::storage::StorageError::Io(_)
                | lngnb::storage::StorageError::Corrupt
                | lngnb::storage::StorageError::UnresolvedFailure,
            ) => 3,
            Self::BlobCleanup(
                lngnb::storage::StorageError::Sql(_)
                | lngnb::storage::StorageError::Io(_)
                | lngnb::storage::StorageError::Corrupt
                | lngnb::storage::StorageError::UnresolvedFailure
                | lngnb::storage::StorageError::ProtectionChanged
                | lngnb::storage::StorageError::BudgetExceeded
                | lngnb::storage::StorageError::Capacity,
            ) => 3,
            _ => 1,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::Server(e) = self {
            return e.fmt(f);
        }
        f.write_str(match self {
            Self::SocketInventory => "固定管理socket名の観測を完了できません。領域と残存物を保全してください。接続・整理・修復・再開は行いません。",
            Self::SocketInventoryOutput => "固定管理socket名の観測後、結果出力に失敗しました。不使用・削除可否は判定せず、手動確認待ちは解除していません。",
            Self::ChangeConnection => "設定変更の送信前に接続・認証を確認できません。自動再送・直接DB保存・旧endpointへの接続は行いません。領域とsocketを保全して確認してください。",
            Self::ChangeUnknown => "設定変更の送信開始後、保存・適用を確認できません（確定不明）。保存済みの可能性があります。領域とsocketを保全し、再送・直接DB保存・socket削除・手動待ち解除をせず確認してください。",
            Self::TokenUnconfirmed => "投稿トークン操作の正常終了を確認できません。保存済みの可能性があります。領域を保全し、再実行の前に状態を確認してください。",
            Self::TokenOutput => "投稿トークンの変更は保存済みですが、結果出力に失敗しました。出力の取扱いと保存済みの変更を確認してください。",
            Self::ReceiptPrune(error) => {
                return write!(f, "期限切れ受付票の整理を確認できません（{error}）。保存状態を確認してください。");
            }
            Self::ReceiptPruneOutput => "期限切れ受付票の整理と正常終了は確認できましたが、結果の出力に失敗しました。",
            Self::BlobCleanup(error) => {
                return write!(f, "Blob整理操作の完了を確認できません（{error}）。再実行前に blob-cleanup-status と保存状態を確認してください。");
            }
            Self::BlobCleanupUnknown => "指定された整理予定または未完了の整理実行が見つかりません。",
            Self::BlobCleanupOutput => "Blob整理操作の結果出力に失敗しました。再実行前に保存状態を確認してください。",
            Self::Source(error) => return write!(f, "同期元の操作を確認できません（{error}）。保存状態は source-show で確認できます。"),
            Self::SourceMissing => "指定した名前の同期元は登録されていません。",
            Self::SourceConnection => "登録済み同期元への接続を確認できません。接続許可、証明書、待受けを確認してください。",
            Self::SourceInfo(error) => match error {
                lngnb::replication::info::Error::Transport(_) => "同期元の接続または応答の読取りに失敗しました。",
                lngnb::replication::info::Error::HttpStatus(status) => return write!(f, "同期元の情報取得に失敗しました（HTTP {status}）。"),
                lngnb::replication::info::Error::Malformed => "同期元の情報応答が仕様に適合しません。",
                lngnb::replication::info::Error::Incompatible => "同期元が対応するAPI・プロファイル・検証規則・一覧取得の条件を満たしていません。",
                lngnb::replication::info::Error::PolicyLimit => "同期元の情報応答が読取り上限を超えています（policy_limit）。",
            },
            Self::SourceListing(error) => match error {
                lngnb::replication::info::Error::Transport(_) => "同期元の接続または一覧応答の読取りに失敗しました。",
                lngnb::replication::info::Error::HttpStatus(409) => "同期元の一覧snapshotが無効です（HTTP 409）。",
                lngnb::replication::info::Error::HttpStatus(status) => return write!(f, "同期元の一覧取得に失敗しました（HTTP {status}）。"),
                lngnb::replication::info::Error::Malformed => "同期元の一覧または情報応答が仕様に適合しません。",
                lngnb::replication::info::Error::Incompatible => "同期元が一覧取得の互換性条件を満たしていません。",
                lngnb::replication::info::Error::PolicyLimit => "一覧の取得・照合が上限に達しました（policy_limit）。",
            },
            Self::SourceRecordNoListing => "指定した同期元と範囲の確定一覧が見つかりません。",
            Self::SourceRecordNotListed => "指定範囲の確定一覧にこのRecord IDがありません。",
            Self::SourceChildNotStored => "確定一覧にある子Recordの検査可能な保存版がありません。",
            Self::SourceNotRequiredParent => "指定した親IDは子Revisionの署名済み親またはGenesis参照ではありません。",
            Self::SourceBlobNeedsPayloadMode => "Blob取得には with_payloads の同期範囲を指定してください。",
            Self::SourceBlobNeedsRevision => "Blob取得には署名済みのRevisionを指定してください。",
            Self::SourceBlobLength => "Blobの実長がRevisionの署名済み宣言長と一致しません。",
            Self::SourceBlobHttp(error) => match error {
                lngnb::replication::info::Error::Transport(_) => "同期元への接続またはBlob応答の読取りに失敗しました。",
                lngnb::replication::info::Error::HttpStatus(status) => return write!(f, "同期元からBlobを取得できません（HTTP {status}）。"),
                lngnb::replication::info::Error::Malformed => "同期元のBlobまたは情報応答が仕様に適合しません。",
                lngnb::replication::info::Error::Incompatible => "同期元がBlob取得の互換性条件を満たしていません。",
                lngnb::replication::info::Error::PolicyLimit => "Blob応答が取得上限に達しました（policy_limit）。",
            },
            Self::SourceRecordHttp(error) => match error {
                lngnb::replication::info::Error::Transport(_) => "同期元への接続またはRecord応答の読取りに失敗しました。",
                lngnb::replication::info::Error::HttpStatus(status) => return write!(f, "同期元からRecordを取得できません（HTTP {status}）。"),
                lngnb::replication::info::Error::Malformed => "同期元のRecordまたは情報応答が仕様に適合しません。",
                lngnb::replication::info::Error::Incompatible => "同期元がRecord取得の互換性条件を満たしていません。",
                lngnb::replication::info::Error::PolicyLimit => "Record応答が上限に達しました（policy_limit）。",
            },
            Self::SourceRecordInvalid(error) => return write!(f, "受信したRecordの局所検査に失敗しました（{error}）。"),
            Self::SourceRecordScope => "RecordのKnowledge・Genesis・種別が指定した取得範囲と一致しません。",
            Self::SourceOutput => "同期元の操作結果の出力に失敗しました。",
            Self::TokenUnknown => "指定の投稿トークンは未知または失効済みです。",
            Self::ChangeOutput => "設定の保存・次操作への適用を確認後、結果出力に失敗しました。起動分割件数は次回起動用です。再送せず確認してください。正常停止・復旧完了の判定ではありません。",
            Self::ConfigRead => "保存設定を取得・照合できません。領域を保全して確認してください。設定の補完・修復・起動・IPC接続・手動待ち解除は行いません。",
            Self::ConfigReadOutput => "保存設定の照合後、結果出力に失敗しました。設定や手動確認待ちは変更していません。起動時適用・公開・復旧完了の判定ではありません。",
            Self::ConfigUnconfirmed => "設定保存操作の正常終了を確認できません。旧値または新値の保存済み・未確定の可能性があります。領域を保全し、再実行・再初期化・手動待ち解除をせず確認してください。",
            Self::ConfigOutput => "設定保存とローカル保存sessionの正常終了後、結果出力に失敗しました。保存値は起動へ適用していません。再保存せず確認してください。",
            Self::Evaluation => "保存・評価診断を取得・照合できません。部分件数・健全性は不明です。受理側が保全停止した可能性があるため領域とsocketを保持して確認してください。自動再送・直接DB読込み・残存物整理・再開は行いません。",
            Self::HistoryRead => "指定世代の評価来歴を照合できません。停止中の保存領域、評価参照とRecord IDを確認してください。",
            Self::HistoryOutput => "評価来歴の出力に失敗しました。",
            Self::EvaluationOutput => "保存・評価診断の照合後、結果出力に失敗しました。診断は評価確定・公開・正常停止・復旧完了ではありません。",
            Self::Status => "管理受理側の実行時診断を取得・照合できません。保存要求・再送・直接DB読込み・socket削除は行っていません。診断endpointがない旧受理側へは保存経路で再接続しません。",
            Self::StatusOutput => "管理受理側の実行時診断を照合後、結果出力に失敗しました。保存要求は送っていません。公開・正常停止・復旧完了の判定ではありません。",
            Self::Connection => "管理socketへの認証付き接続を確認できません。初期化・削除・再送・直接保存は行っていません。",
            Self::Server(_) => unreachable!(),
            Self::Output => "接続先の権限・UID照合後、診断出力に失敗しました。保存要求は送っていません。",
        })
    }
}
impl std::error::Error for Error {}
pub fn run(command: Command, output: &mut impl Write) -> Result<(), Error> {
    if let Action::Source(action) = command.action {
        return source::run(&command.data, action, output);
    }
    if let Action::SubmissionToken(change) = command.action {
        return submission_token_report(&command.data, change, output);
    }
    if let Action::EvaluationHistory(reference, record) = &command.action {
        let store = lngnb::storage::RecordStore::open(&command.data, Default::default())
            .map_err(|_| Error::HistoryRead)?;
        let row = reference
            .lookup(&store, *record)
            .map_err(|_| Error::HistoryRead)?
            .ok_or(Error::HistoryRead)?;
        writeln!(output, "{row}")
            .and_then(|()| output.flush())
            .map_err(|_| Error::HistoryOutput)?;
        return Ok(());
    }
    if let Action::BlobCleanup(operation) = &command.action {
        return blob_cleanup_report(&command.data, operation, output);
    }
    if command.action == Action::PruneReceipts {
        let count = prune_submission_receipts(&command.data).map_err(Error::ReceiptPrune)?;
        return writeln!(output, "pruned_receipts: {count}")
            .and_then(|()| output.flush())
            .map_err(|_| Error::ReceiptPruneOutput);
    }
    if command.action == Action::SocketInventory {
        return super::admin_socket_cli::run(&command.data, output);
    }
    if let Action::ChangeConfig(config) = command.action {
        let request = lngnb::storage::management::ConfigRequest::check(config.saved_values())
            .map_err(|_| Error::ChangeConnection)?;
        let saved = client::change_config(&command.data, request, Duration::from_secs(30))
            .map_err(|error| match error {
                client::Error::OutcomeUnknown => Error::ChangeUnknown,
                _ => Error::ChangeConnection,
            })?;
        return changed_config_report(saved, output);
    }
    if command.action == Action::ShowConfig {
        let saved = lngnb::storage::RecordStore::read_saved_admin_config(&command.data)
            .map_err(|_| Error::ConfigRead)?;
        return saved_config_report(saved, output);
    }
    if let Action::SaveConfig(config) = command.action {
        return save_config(&command.data, config, output);
    }
    if let Action::Serve(config) = command.action {
        return super::admin_server::run(&command.data, config, command.https, output)
            .map_err(Error::Server);
    }
    if command.action == Action::Evaluate {
        let diagnostic = client::evaluate(&command.data, Duration::from_secs(30))
            .map_err(|_| Error::Evaluation)?;
        return evaluation_report(diagnostic, output);
    }
    if command.action == Action::Status {
        let status =
            client::status(&command.data, Duration::from_secs(30)).map_err(|_| Error::Status)?;
        return status_report(status, output);
    }
    client::probe(&command.data, Duration::from_secs(30)).map_err(|_| Error::Connection)?;
    report(output)
}
fn submission_token_report(
    path: &std::path::Path,
    change: SubmissionTokenChange,
    output: &mut impl Write,
) -> Result<(), Error> {
    match change
        .apply_stopped(path)
        .map_err(|_| Error::TokenUnconfirmed)?
    {
        SubmissionTokenOutcome::Issued { bearer, verifier } => writeln!(
            output,
            "token_id: {}",
            data_encoding::HEXLOWER.encode(&verifier)
        )
        .and_then(|()| writeln!(output, "submission_token: {}", bearer.as_str())),
        SubmissionTokenOutcome::Revoked => writeln!(output, "revoked: true"),
        SubmissionTokenOutcome::UnknownOrRevoked => return Err(Error::TokenUnknown),
    }
    .and_then(|()| output.flush())
    .map_err(|_| Error::TokenOutput)
}

fn blob_cleanup_report(
    path: &std::path::Path,
    operation: &BlobCleanup,
    output: &mut impl Write,
) -> Result<(), Error> {
    use data_encoding::HEXLOWER;
    use lngnb::storage::{CleanupDecision, CleanupOutcome, management};

    let text = match operation {
        BlobCleanup::Plan(blob) => {
            match management::plan_blob_cleanup_stopped(path, *blob).map_err(Error::BlobCleanup)? {
                CleanupDecision::Unregistered => "decision: unregistered\n".to_owned(),
                CleanupDecision::Protected => "decision: protected\n".to_owned(),
                CleanupDecision::Planned(plan) => format!(
                    "decision: planned\nblob_id: {}\nplan_id: {}\nbyte_length: {}\n",
                    plan.blob_id,
                    HEXLOWER.encode(&plan.plan_id),
                    plan.byte_length
                ),
            }
        }
        BlobCleanup::Status => {
            match management::pending_blob_cleanup_stopped(path).map_err(Error::BlobCleanup)? {
                Some(run) => format!(
                    "pending: true\nblob_id: {}\nplan_id: {}\nrun_id: {}\n",
                    run.blob_id,
                    HEXLOWER.encode(&run.plan_id),
                    HEXLOWER.encode(&run.run_id)
                ),
                None => "pending: false\n".to_owned(),
            }
        }
        BlobCleanup::Execute(_) | BlobCleanup::Recover(_, _) => {
            let result = match operation {
                BlobCleanup::Execute(id) => management::execute_blob_cleanup_stopped(path, *id),
                BlobCleanup::Recover(id, reason) => {
                    management::recover_blob_cleanup_stopped(path, *id, reason)
                }
                _ => unreachable!(),
            };
            let run = result
                .map_err(Error::BlobCleanup)?
                .ok_or(Error::BlobCleanupUnknown)?;
            let outcome = match run.outcome {
                Some(CleanupOutcome::Removed) => "removed",
                Some(CleanupOutcome::RecoveryRemoved) => "recovery_removed",
                Some(CleanupOutcome::RecoveryAbsent) => "recovery_absent",
                None => return Err(Error::BlobCleanup(lngnb::storage::StorageError::Corrupt)),
            };
            format!(
                "outcome: {outcome}\nblob_id: {}\nrun_id: {}\n",
                run.blob_id,
                HEXLOWER.encode(&run.run_id)
            )
        }
    };
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::BlobCleanupOutput)
}

fn changed_config_report(
    config: lngnb::storage::AdminConfig,
    output: &mut impl Write,
) -> Result<(), Error> {
    let text = format!(
        "管理受理側4項目の設定保存・次操作への適用を確認しました。\nrequest_timeout_ms: {}\nmax_new_records: {}\nmax_diagnostic_records: {}\nstartup_records_per_step: {}\n起動分割件数は次回起動用です。sessionの消費済み件数・bytesと非保存予算は変更していません。正常停止・全資料検査・公開・復旧完了の判定ではありません。\n",
        config.request_timeout_ms,
        config.max_new_records,
        config.max_diagnostic_records,
        config.startup_records_per_step
    );
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::ChangeOutput)
}

fn saved_config_report(
    saved: Option<lngnb::storage::AdminConfig>,
    output: &mut impl Write,
) -> Result<(), Error> {
    let mut text =
        "停止中の管理受理側の保存設定（現在の起動時適用値ではありません）。\n".to_owned();
    if let Some(config) = saved {
        text.push_str(&format!(
            "saved: true\nrequest_timeout_ms: {}\nmax_new_records: {}\nmax_diagnostic_records: {}\nstartup_records_per_step: {}\n",
            config.request_timeout_ms,
            config.max_new_records,
            config.max_diagnostic_records,
            config.startup_records_per_step
        ));
    } else {
        text.push_str("saved: false\n未保存です。既定値では補完していません。\n");
    }
    text.push_str("設定・履歴・起動検査cursor・手動確認待ちは変更していません。起動・全資料検査・公開・復旧確認の操作ではありません。\n");
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::ConfigReadOutput)
}
fn save_config(
    path: &std::path::Path,
    config: Config,
    output: &mut impl Write,
) -> Result<(), Error> {
    lngnb::storage::management::ConfigRequest::check(config.saved_values())
        .and_then(|request| request.save_stopped(path))
        .map_err(|_| Error::ConfigUnconfirmed)?;
    config_report(config, output)
}
fn config_report(config: Config, output: &mut impl Write) -> Result<(), Error> {
    let config = config.saved_values();
    let text = format!(
        "管理受理側4項目の設定保存とローカル保存sessionの正常終了を確認しました。\nrequest_timeout_ms: {}\nmax_new_records: {}\nmax_diagnostic_records: {}\nstartup_records_per_step: {}\n保存値は起動へ適用していません。公開・復旧完了の判定ではありません。\n",
        config.request_timeout_ms,
        config.max_new_records,
        config.max_diagnostic_records,
        config.startup_records_per_step
    );
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::ConfigOutput)
}

fn report(output: &mut impl Write) -> Result<(), Error> {
    output
        .write_all("管理socketへの接続と接続先の権限・UIDを照合しました。\n保存要求は送っていません。相手の受理準備・プロトコル対応・保存状態・公開可否・正常停止・復旧完了の判定ではありません。\n".as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::Output)
}

fn status_report(
    status: lngnb::storage::admin_transport::RuntimeStatus,
    output: &mut impl Write,
) -> Result<(), Error> {
    let text = format!(
        "管理受理側の実行時診断（全資料の健全性・公開・正常停止・復旧完了の判定ではありません）。\ngeneration: {}\nsession_new_records: {}\nsession_stored_bytes: {}\nmax_new_records: {}\nmax_stored_bytes: {}\nrequest_timeout_ms: {}\navailable_bytes: {}\nreserved_floor_bytes: {}\ncapacity_warning: {}\n保存要求は送っていません。件数はこの保存sessionの新規挿入だけで、保存済み総件数ではありません。手動確認待ちは解除しません。\n",
        status.generation,
        status.new_records,
        status.stored_bytes,
        status.max_new_records,
        status.max_stored_bytes,
        status.request_timeout_ms,
        status.available_bytes,
        status.reserved_floor_bytes,
        status.capacity_warning
    );
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::StatusOutput)
}

fn evaluation_report(
    status: lngnb::storage::admin_transport::EvaluationStatus,
    output: &mut impl Write,
) -> Result<(), Error> {
    let text = format!(
        "管理受理側の保存・評価診断（公開・正常停止・復旧完了の判定ではありません）。\ndiagnostic_generation: {}\nrecords: {}\ndiagnostic_valid: {}\ndiagnostic_pending: {}\ndiagnostic_invalid: {}\npayload_verified: {}\npayload_missing: {}\npayload_unavailable: {}\n診断は保存済み評価へ反映していません。保存要求は送らず、手動確認待ちは解除しません。pin・公開・同期・重要履歴全体の診断は未実装です。\n",
        status.generation,
        status.records,
        status.valid,
        status.pending,
        status.invalid,
        status.payload_verified,
        status.payload_missing,
        status.payload_unavailable
    );
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|_| Error::EvaluationOutput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_sources_require_a_public_https_base_and_literal_ips() {
        let args = [
            "serve",
            "--data-dir",
            "data",
            "--https-listen",
            "127.0.0.1:8443",
            "--https-cert",
            "cert.pem",
            "--https-key",
            "key.pem",
            "--trusted-proxy-ip",
        ];
        let parse_args = |extra: &[&str]| {
            parse(
                &args
                    .iter()
                    .chain(extra)
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
            )
        };
        assert!(parse_args(&["127.0.0.1"]).is_err());
        assert!(
            parse_args(&["127.0.0.0/8", "--public-base-url", "https://relay.example"]).is_err()
        );
        assert!(
            parse_args(&[
                "proxy.example",
                "--public-base-url",
                "https://relay.example"
            ])
            .is_err()
        );
        let command = parse_args(&[
            "127.0.0.1",
            "--trusted-proxy-ip",
            "::1",
            "--public-base-url",
            "https://relay.example",
        ])
        .unwrap();
        assert_eq!(command.https.unwrap().trusted_proxies.len(), 2);
    }

    #[test]
    fn public_get_limits_accept_only_bounded_serve_values() {
        let parse_args =
            |args: &[&str]| parse(&args.iter().map(OsString::from).collect::<Vec<_>>());
        let options = parse_args(&[
            "serve",
            "--data-dir",
            "data",
            "--http-queue",
            "128",
            "--http-concurrency",
            "32",
            "--get-per-second",
            "200",
            "--get-per-source-per-second",
            "30",
        ])
        .unwrap();
        let Action::Serve(options) = options.action else {
            panic!("serve");
        };
        assert_eq!(options.http_queue, Some(128));
        assert_eq!(options.http_concurrency, Some(32));
        for invalid in ["0", "33", "unlimited"] {
            assert!(
                parse_args(&["serve", "--data-dir", "data", "--http-concurrency", invalid])
                    .is_err()
            );
        }
        assert!(parse_args(&["status", "--data-dir", "data", "--http-concurrency", "1"]).is_err());
        assert_eq!(options.get_per_second, Some(200));
        assert_eq!(options.get_per_source_per_second, Some(30));
        for value in ["0", "129", "unlimited"] {
            assert!(parse_args(&["serve", "--data-dir", "data", "--http-queue", value]).is_err());
        }
        for setting in ["--get-per-second", "--get-per-source-per-second"] {
            for value in ["0", "4097", "unlimited"] {
                assert!(parse_args(&["serve", "--data-dir", "data", setting, value]).is_err());
            }
            assert!(parse_args(&["status", "--data-dir", "data", setting, "100"]).is_err());
            assert!(
                parse_args(&[
                    "serve",
                    "--data-dir",
                    "data",
                    setting,
                    "100",
                    setting,
                    "200"
                ])
                .is_err()
            );
        }
    }

    #[test]
    fn public_base_sets_https_host_and_rejects_inconsistent_options() {
        let args = [
            "serve",
            "--data-dir",
            "data",
            "--https-listen",
            "0.0.0.0:8443",
            "--https-cert",
            "cert.pem",
            "--https-key",
            "key.pem",
            "--public-base-url",
            "https://Relay.example/library",
        ];
        let parse_args = |extra: &[&str]| {
            parse(
                &args
                    .iter()
                    .chain(extra)
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
            )
        };
        use lngnb::fixed_record_http::BlobPutMode;
        for (mode, expected) in [
            ("open", BlobPutMode::Open),
            ("restricted", BlobPutMode::Restricted),
        ] {
            for (flag, record_put) in [("--https-blob-put", false), ("--https-put", true)] {
                let options = parse_args(&[flag, mode]).unwrap().https.unwrap();
                assert_eq!(options.blob_put_mode, Some(expected));
                assert_eq!(options.record_put, record_put);
            }
        }
        assert!(
            parse_args(&["--https-blob-put", "open", "--https-blob-put", "restricted"]).is_err()
        );
        assert!(parse_args(&["--https-put", "open", "--https-blob-put", "restricted"]).is_err());
        assert!(parse_args(&["--https-blob-put", "unknown"]).is_err());
        let options = parse_args(&[
            "--https-allow-origin",
            "https://client.example",
            "--https-allow-origin",
            "http://localhost:8080",
        ])
        .unwrap()
        .https
        .unwrap();
        assert!(!options.cors_origins.is_empty());
        assert_eq!(options.blob_put_mode, None);
        assert!(parse_args(&["--https-allow-origin", "https://*.example"]).is_err());
        assert!(
            parse_args(&[
                "--https-allow-origin",
                "https://client.example",
                "--https-allow-origin",
                "https://client.example",
            ])
            .is_err()
        );
        assert!(
            parse(
                &[
                    "serve",
                    "--data-dir",
                    "data",
                    "--https-allow-origin",
                    "https://client.example",
                ]
                .map(OsString::from)
            )
            .is_err()
        );
        let options = parse_args(&[]).unwrap().https.unwrap();
        assert_eq!(options.blob_put_mode, None);
        assert_eq!(
            options.host,
            lngnb::fixed_record_http::HttpsHost::parse("relay.example:443")
        );
        assert_eq!(
            options.public_base_url.unwrap().api_base_url(),
            "https://Relay.example/library/v1"
        );
        assert!(parse_args(&["--https-host", "relay.example:443"]).is_ok());
        assert!(parse_args(&["--https-host", "relay.example:8443"]).is_err());
        assert!(parse_args(&["--public-base-url", "https://relay.example"]).is_err());
        for args in [
            [
                "serve",
                "--data-dir",
                "data",
                "--public-base-url",
                "https://relay.example",
            ],
            [
                "serve",
                "--data-dir",
                "data",
                "--public-base-url",
                "http://relay.example",
            ],
        ] {
            assert!(parse(&args.map(OsString::from)).is_err());
        }
    }

    #[test]
    fn probe_requires_one_explicit_path_without_echoing_arguments() {
        assert_eq!(
            parse(&["probe".into(), "--data-dir".into(), "資料 space".into()])
                .unwrap()
                .data,
            PathBuf::from("資料 space")
        );
        assert_eq!(
            parse(&["serve".into(), "--data-dir".into(), "data".into()])
                .unwrap()
                .action,
            Action::Serve(Overrides::default())
        );
        for args in [
            vec!["serve", "--data-dir", "a", "--data-dir", "b"],
            vec![],
            vec!["probe"],
            vec!["probe", "--data-dir", ""],
            vec!["private", "--data-dir", "a"],
            vec!["probe", "--data-dir", "a", "--data-dir", "b"],
            vec!["probe", "--token", "private"],
        ] {
            let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
            let e = parse(&args).unwrap_err();
            assert_eq!(e.exit_code(), 2);
            assert!(!e.to_string().contains("private"));
        }
    }

    #[test]
    fn probe_report_limits_claims_and_rejects_write_and_flush_failure() {
        let mut output = Vec::new();
        report(&mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("保存要求は送っていません"));
        assert!(text.contains("受理準備・プロトコル対応・保存状態"));
        struct Sink(bool);
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Ok(b.len())
                } else {
                    Err(std::io::Error::other("private"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("private"))
            }
        }
        for flush in [false, true] {
            let e = report(&mut Sink(flush)).unwrap_err();
            assert!(matches!(e, Error::Output));
            assert_eq!(e.exit_code(), 1);
            assert!(!e.to_string().contains("private"));
        }
    }

    #[test]
    fn runtime_options_are_canonical_bounded_unique_and_serve_only() {
        let good: Vec<OsString> = [
            "serve",
            "--max-new-records",
            "1",
            "--data-dir",
            "資料 space",
            "--request-timeout-ms",
            "500",
            "--max-diagnostic-records",
            "7",
            "--startup-records-per-step",
            "3",
            "--startup-record-bytes-per-step",
            "1024",
            "--startup-blob-bytes-per-step",
            "2048",
            "--startup-blob-targets-per-step",
            "2",
            "--startup-record-edges-per-step",
            "3",
            "--startup-evaluation-records-per-step",
            "4",
            "--sql-inspection-callbacks",
            "50000",
            "--sql-inspection-timeout-ms",
            "30000",
            "--startup-inspection-timeout-ms",
            "20000",
            "--startup-record-input-timeout-ms",
            "25000",
            "--startup-blob-input-timeout-ms",
            "15000",
            "--startup-evaluation-timeout-ms",
            "35000",
        ]
        .map(Into::into)
        .to_vec();
        let command = parse(&good).unwrap();
        assert_eq!(command.data, PathBuf::from("資料 space"));
        assert_eq!(
            command.action,
            Action::Serve(Overrides {
                dev_http_listen: None,
                http_queue: None,
                http_concurrency: None,
                get_per_second: None,
                get_per_source_per_second: None,
                timeout_ms: Some(500),
                max_new_records: Some(1),
                max_diagnostic_records: Some(7),
                startup_records_per_step: Some(3),
                startup_record_bytes_per_step: Some(1024),
                startup_blob_bytes_per_step: Some(2048),
                startup_blob_targets_per_step: Some(2),
                startup_record_edges_per_step: Some(3),
                startup_evaluation_records_per_step: Some(4),
                sql_inspection_callbacks: Some(50_000),
                sql_inspection_timeout_ms: Some(30_000),
                startup_inspection_timeout_ms: Some(20_000),
                startup_record_input_timeout_ms: Some(25_000),
                startup_blob_input_timeout_ms: Some(15_000),
                startup_evaluation_timeout_ms: Some(35_000),
            })
        );
        for (option, max) in [
            ("--request-timeout-ms", "30001"),
            ("--max-new-records", "10001"),
            ("--max-diagnostic-records", "10001"),
            ("--startup-records-per-step", "10001"),
            ("--startup-record-bytes-per-step", "67108865"),
            ("--startup-blob-bytes-per-step", "67108865"),
            ("--startup-blob-targets-per-step", "10001"),
            ("--startup-record-edges-per-step", "100001"),
            ("--startup-evaluation-records-per-step", "33"),
            ("--sql-inspection-callbacks", "100001"),
            ("--sql-inspection-timeout-ms", "60001"),
            ("--startup-inspection-timeout-ms", "60001"),
            ("--startup-record-input-timeout-ms", "60001"),
            ("--startup-blob-input-timeout-ms", "60001"),
            ("--startup-evaluation-timeout-ms", "60001"),
        ] {
            for bad in [
                "0",
                max,
                "01",
                "+1",
                "-1",
                "1.0",
                " 1",
                "１",
                "18446744073709551616",
                "private",
            ] {
                let args: Vec<OsString> = ["serve", "--data-dir", "data", option, bad]
                    .map(Into::into)
                    .to_vec();
                let error = parse(&args).unwrap_err();
                assert_eq!(error.exit_code(), 2);
                assert!(!error.to_string().contains("private"));
            }
            for args in [
                vec!["serve", "--data-dir", "data", option],
                vec!["serve", "--data-dir", "data", option, "1", option, "2"],
                vec!["probe", "--data-dir", "data", option, "1"],
                vec!["status", "--data-dir", "data", option, "1"],
                vec!["evaluate", "--data-dir", "data", option, "1"],
                vec!["config-show", "--data-dir", "data", option, "1"],
            ] {
                let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
                assert_eq!(parse(&args).unwrap_err().exit_code(), 2);
            }
        }
    }
    #[test]
    fn status_is_explicit_and_output_failure_is_not_storage_uncertainty() {
        assert_eq!(
            parse(&["status".into(), "--data-dir".into(), "data".into()])
                .unwrap()
                .action,
            Action::Status
        );
        for option in [
            "--request-timeout-ms",
            "--max-new-records",
            "--max-diagnostic-records",
            "--startup-records-per-step",
        ] {
            let args: Vec<OsString> = ["status", "--data-dir", "data", option, "1"]
                .map(Into::into)
                .to_vec();
            assert_eq!(parse(&args).unwrap_err().exit_code(), 2);
        }
        let status = lngnb::storage::admin_transport::RuntimeStatus {
            generation: 1,
            new_records: 0,
            stored_bytes: 0,
            max_new_records: 1,
            max_stored_bytes: 1,
            available_bytes: 1,
            reserved_floor_bytes: 1,
            request_timeout_ms: 1,
            capacity_warning: false,
        };
        let mut out = Vec::new();
        status_report(status, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("保存済み総件数ではありません")
        );
        let mut closed = std::io::Cursor::new(&mut [0u8; 0][..]);
        let error = status_report(status, &mut closed).unwrap_err();
        assert!(matches!(error, Error::StatusOutput));
        assert_eq!(error.exit_code(), 1);
        assert_eq!(Error::Status.exit_code(), 1);
    }
}

#[cfg(test)]
mod evaluation_tests {
    use super::*;
    #[test]
    fn evaluation_is_explicit_and_output_failure_does_not_claim_storage_uncertainty() {
        assert_eq!(
            parse(&["evaluate".into(), "--data-dir".into(), "data".into()])
                .unwrap()
                .action,
            Action::Evaluate
        );
        for args in [
            vec!["evaluate"],
            vec!["evaluate", "--data-dir", ""],
            vec![
                "evaluate",
                "--data-dir",
                "data",
                "--request-timeout-ms",
                "1",
            ],
            vec!["evaluate", "--data-dir", "data", "--max-new-records", "1"],
            vec![
                "evaluate",
                "--data-dir",
                "data",
                "--max-diagnostic-records",
                "1",
            ],
            vec![
                "evaluate",
                "--data-dir",
                "data",
                "--startup-records-per-step",
                "1",
            ],
        ] {
            let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
            assert_eq!(parse(&args).unwrap_err().exit_code(), 2);
        }
        let snapshot = lngnb::storage::admin_transport::EvaluationStatus {
            generation: 1,
            records: 1,
            valid: 0,
            pending: 1,
            invalid: 0,
            payload_verified: 0,
            payload_missing: 1,
            payload_unavailable: 0,
        };
        let mut output = Vec::new();
        evaluation_report(snapshot, &mut output).unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("保存済み評価へ反映していません")
        );
        let mut closed = std::io::Cursor::new(&mut [0u8; 0][..]);
        assert_eq!(
            evaluation_report(snapshot, &mut closed)
                .unwrap_err()
                .exit_code(),
            1
        );
        assert_eq!(Error::Evaluation.exit_code(), 1);
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn socket_inventory_requires_only_one_explicit_path() {
        let good: Vec<OsString> = ["socket-inventory", "--data-dir", "資料 space"]
            .map(Into::into)
            .to_vec();
        assert_eq!(parse(&good).unwrap().action, Action::SocketInventory);
        for invalid in [
            vec!["socket-inventory"],
            vec!["socket-inventory", "--data-dir"],
            vec!["socket-inventory", "--data-dir", ""],
        ] {
            let invalid: Vec<_> = invalid.into_iter().map(OsString::from).collect();
            assert_eq!(parse(&invalid).unwrap_err().exit_code(), 2);
        }
        for option in [
            "--data-dir",
            "--request-timeout-ms",
            "--socket",
            "--delete",
            "--unknown",
        ] {
            let mut invalid = good.clone();
            invalid.extend([option.into(), "PRIVATE INPUT".into()]);
            let error = parse(&invalid).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(!error.to_string().contains("PRIVATE INPUT"));
        }
    }

    #[test]
    fn config_show_requires_only_one_explicit_path_without_runtime_options() {
        let args: Vec<OsString> = ["config-show", "--data-dir", "資料 space"]
            .map(Into::into)
            .to_vec();
        assert_eq!(parse(&args).unwrap().action, Action::ShowConfig);
        for extra in [
            vec!["--request-timeout-ms", "1"],
            vec!["--max-new-records", "1"],
            vec!["--max-diagnostic-records", "1"],
            vec!["--startup-records-per-step", "1"],
            vec!["--data-dir", "private"],
            vec!["--unknown", "private"],
        ] {
            let mut invalid = args.clone();
            invalid.extend(extra.into_iter().map(OsString::from));
            let error = parse(&invalid).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(!error.to_string().contains("private"));
        }
        assert_eq!(parse(&["config-show".into()]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn config_show_reports_unsaved_without_defaults_and_rejects_output_failure() {
        let mut output = Vec::new();
        saved_config_report(None, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("saved: false"));
        assert!(!text.contains("request_timeout_ms:"));
        assert!(text.contains("現在の起動時適用値ではありません"));
        struct Sink(bool);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Ok(bytes.len())
                } else {
                    Err(std::io::Error::other("private"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("private"))
            }
        }
        for flush in [false, true] {
            let error =
                saved_config_report(Some(Config::default().saved_values()), &mut Sink(flush))
                    .unwrap_err();
            assert!(matches!(error, Error::ConfigReadOutput));
            assert_eq!(error.exit_code(), 1);
            assert!(!error.to_string().contains("private"));
        }
        assert_eq!(Error::ConfigRead.exit_code(), 1);
        assert!(std::error::Error::source(&Error::ConfigRead).is_none());
    }

    #[test]
    fn saving_requires_all_four_explicit_canonical_unique_values() {
        let good: Vec<OsString> = [
            "config-save",
            "--data-dir",
            "data",
            "--request-timeout-ms",
            "500",
            "--max-new-records",
            "7",
            "--max-diagnostic-records",
            "8",
            "--startup-records-per-step",
            "1",
        ]
        .map(Into::into)
        .to_vec();
        assert!(matches!(
            parse(&good).unwrap().action,
            Action::SaveConfig(_)
        ));
        let mut extra = good.clone();
        extra.extend(["--startup-record-bytes-per-step".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-blob-bytes-per-step".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-blob-targets-per-step".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-record-edges-per-step".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-evaluation-records-per-step".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--sql-inspection-callbacks".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--sql-inspection-timeout-ms".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-inspection-timeout-ms".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-record-input-timeout-ms".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-blob-input-timeout-ms".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        let mut extra = good.clone();
        extra.extend(["--startup-evaluation-timeout-ms".into(), "1".into()]);
        assert_eq!(parse(&extra).unwrap_err().exit_code(), 2);
        for option in [3, 5, 7, 9] {
            let mut missing = good.clone();
            missing.drain(option..option + 2);
            assert_eq!(parse(&missing).unwrap_err().exit_code(), 2);
            let mut duplicate = good.clone();
            duplicate.extend_from_slice(&good[option..option + 2]);
            assert_eq!(parse(&duplicate).unwrap_err().exit_code(), 2);
            for bad in ["0", "30001", "01", "+1", "1.0", "１", "private"] {
                let mut invalid = good.clone();
                invalid[option + 1] = bad.into();
                let error = parse(&invalid).unwrap_err();
                assert_eq!(error.exit_code(), 2);
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    #[test]
    fn saved_report_distinguishes_output_failure_from_unconfirmed_storage() {
        let mut output = Vec::new();
        config_report(Config::default(), &mut output).unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("保存値は起動へ適用していません")
        );
        struct Sink(bool);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Ok(bytes.len())
                } else {
                    Err(std::io::Error::other("private"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("private"))
            }
        }
        for flush in [false, true] {
            let error = config_report(Config::default(), &mut Sink(flush)).unwrap_err();
            assert_eq!(error.exit_code(), 1);
            assert!(!error.to_string().contains("private"));
        }
        assert_eq!(Error::ConfigUnconfirmed.exit_code(), 3);
        assert!(
            Error::ConfigUnconfirmed
                .to_string()
                .contains("旧値または新値")
        );
    }
}

#[cfg(test)]
mod change_tests {
    use super::*;

    #[test]
    fn live_change_requires_all_values_and_rejects_startup_only_options() {
        let good: Vec<OsString> = [
            "config-change",
            "--data-dir",
            "data",
            "--request-timeout-ms",
            "5000",
            "--max-new-records",
            "7",
            "--max-diagnostic-records",
            "8",
            "--startup-records-per-step",
            "1",
        ]
        .map(Into::into)
        .to_vec();
        assert!(matches!(
            parse(&good).unwrap().action,
            Action::ChangeConfig(_)
        ));
        for option in [3, 5, 7, 9] {
            let mut missing = good.clone();
            missing.drain(option..option + 2);
            assert_eq!(parse(&missing).unwrap_err().exit_code(), 2);
            let mut duplicate = good.clone();
            duplicate.extend_from_slice(&good[option..option + 2]);
            assert_eq!(parse(&duplicate).unwrap_err().exit_code(), 2);
            for bad in ["0", "30001", "01", "+1", "１", "private"] {
                let mut invalid = good.clone();
                invalid[option + 1] = bad.into();
                assert_eq!(parse(&invalid).unwrap_err().exit_code(), 2);
            }
        }
        for option in [
            "--startup-record-bytes-per-step",
            "--startup-blob-bytes-per-step",
            "--startup-blob-targets-per-step",
            "--startup-record-edges-per-step",
            "--startup-evaluation-records-per-step",
            "--sql-inspection-callbacks",
            "--sql-inspection-timeout-ms",
            "--startup-inspection-timeout-ms",
            "--startup-record-input-timeout-ms",
            "--startup-blob-input-timeout-ms",
            "--startup-evaluation-timeout-ms",
        ] {
            let mut invalid = good.clone();
            invalid.extend([option.into(), "1".into()]);
            assert_eq!(parse(&invalid).unwrap_err().exit_code(), 2);
        }
    }

    #[test]
    fn live_change_reports_confirmed_output_failure_separately_from_unknown_outcome() {
        struct Sink(bool);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 {
                    Ok(bytes.len())
                } else {
                    Err(std::io::Error::other("private"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("private"))
            }
        }
        let config = Config::default().saved_values();
        let mut output = Vec::new();
        changed_config_report(config, &mut output).unwrap();
        assert!(String::from_utf8(output).unwrap().contains("次回起動用"));
        for flush in [false, true] {
            let error = changed_config_report(config, &mut Sink(flush)).unwrap_err();
            assert!(matches!(error, Error::ChangeOutput));
            assert_eq!(error.exit_code(), 1);
            assert!(!error.to_string().contains("private"));
        }
        assert_eq!(Error::ChangeUnknown.exit_code(), 3);
        assert_eq!(Error::ChangeConnection.exit_code(), 1);
        assert!(std::error::Error::source(&Error::ChangeUnknown).is_none());
    }
}
