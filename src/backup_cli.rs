//! A9.4: 正常停止中の保存領域から別の場所へのバックアップ。
use super::AppError;
use lngnb::storage::{BackupBudget, Limits, RecordStore, StorageError};
use std::{ffi::OsString, fmt, io::Write, path::PathBuf, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    data_dir: PathBuf,
    destination: PathBuf,
    max_blobs: usize,
    max_bytes: u64,
    snapshot_time: Duration,
    transfer_time: Duration,
}

pub fn parse(args: &[OsString]) -> Result<Command, AppError> {
    let usage = || {
        AppError::Usage(
            "data backup に --data-dir PATH と --destination PATH を指定してください。予算指定は重複のない整数を使ってください",
        )
    };
    let mut data_dir = None;
    let mut destination = None;
    let mut max_blobs = None;
    let mut max_bytes = None;
    let mut snapshot_ms = None;
    let mut transfer_ms = None;

    let mut pairs = args.chunks_exact(2);
    for pair in &mut pairs {
        let [flag, value] = pair else {
            return Err(usage());
        };
        let number = || {
            value
                .to_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(usage)
        };
        match flag.to_str() {
            Some("--data-dir") if data_dir.is_none() && !value.is_empty() => {
                data_dir = Some(PathBuf::from(value));
            }
            Some("--destination") if destination.is_none() && !value.is_empty() => {
                destination = Some(PathBuf::from(value));
            }
            Some("--max-blobs") if max_blobs.is_none() => {
                max_blobs = Some(usize::try_from(number()?).map_err(|_| usage())?);
            }
            Some("--max-bytes") if max_bytes.is_none() => max_bytes = Some(number()?),
            Some("--snapshot-timeout-ms") if snapshot_ms.is_none() => snapshot_ms = Some(number()?),
            Some("--transfer-timeout-ms") if transfer_ms.is_none() => transfer_ms = Some(number()?),
            _ => return Err(usage()),
        }
    }
    if !pairs.remainder().is_empty() || [max_bytes, snapshot_ms, transfer_ms].contains(&Some(0)) {
        return Err(usage());
    }

    Ok(Command {
        data_dir: data_dir.ok_or_else(usage)?,
        destination: destination.ok_or_else(usage)?,
        max_blobs: max_blobs.unwrap_or(10_000),
        max_bytes: max_bytes.unwrap_or(1 << 30),
        snapshot_time: Duration::from_millis(snapshot_ms.unwrap_or(30_000)),
        transfer_time: Duration::from_millis(transfer_ms.unwrap_or(300_000)),
    })
}

#[derive(Debug)]
pub enum Error {
    Backup(StorageError),
    Output,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backup(error) => write!(f, "{error}。バックアップの完成を確認できません。出力先に途中のファイルが残る場合があります。"),
            Self::Output => f.write_str("バックアップは確定しましたが、結果の出力に失敗しました。出力先を確認してください。"),
        }
    }
}

pub fn run(command: Command, output: &mut impl Write) -> Result<(), Error> {
    let snapshot = RecordStore::begin_stopped_backup(
        &command.data_dir,
        Limits::default(),
        &command.destination,
        BackupBudget {
            blobs: command.max_blobs,
            bytes: command.max_bytes,
            snapshot_time: command.snapshot_time,
        },
    )
    .map_err(Error::Backup)?;

    let count = snapshot.blobs().len();
    snapshot
        .copy_all_and_complete(command.transfer_time)
        .map_err(Error::Backup)?;
    writeln!(output, "バックアップを確定しました。\nblobs: {count}")
        .and_then(|()| output.flush())
        .map_err(|_| Error::Output)
}
