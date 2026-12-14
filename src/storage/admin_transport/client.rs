//! 同一データ領域の管理socketへ完成Record一件だけを送る内部クライアント。
//! DB/lockは開かず、応答不明時の自動再送・ローカル保存への降格をしない。
use super::{MAGIC, MAX_TIMEOUT, PollFlags, Receipt, authorized, ready, send_all, transfer};
use crate::{
    record::LocalRecord,
    storage::{anchored, check_area, directory},
};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use std::{
    fmt,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Policy,
    Endpoint,
    Connect,
    Unauthorized,
    OutcomeUnknown,
    StatusUnavailable,
    BackupRefused,
    BackupBusy,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Policy => "admin_client_policy",
            Self::Endpoint => "admin_client_unsafe_endpoint",
            Self::Connect => "admin_client_connect_failed",
            Self::Unauthorized => "admin_client_server_unauthorized",
            Self::StatusUnavailable => "admin_client_status_unavailable",
            Self::OutcomeUnknown => "admin_client_commit_unknown",
            Self::BackupRefused => "admin_backup_refused",
            Self::BackupBusy => "admin_backup_busy",
        })
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

fn authenticate_server(fd: &impl std::os::fd::AsFd, owner: u32) -> Result<()> {
    let peer = net::sockopt::get_socket_peercred(fd).map_err(|_| Error::Unauthorized)?;
    if !authorized(owner, peer.uid.as_raw()) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn endpoint(dir: &rustix::fd::OwnedFd, owner: u32, name: &str) -> Result<(u64, u64)> {
    check_area(dir).map_err(|_| Error::Endpoint)?;
    let parent = std::fs::metadata(anchored(dir, ".")).map_err(|_| Error::Endpoint)?;
    let meta = std::fs::symlink_metadata(anchored(dir, name)).map_err(|_| Error::Endpoint)?;
    if parent.uid() != owner
        || !meta.file_type().is_socket()
        || meta.uid() != owner
        || meta.mode() & 0o7777 != 0o600
        || (name != super::NAME && meta.nlink() != 1)
    {
        return Err(Error::Endpoint);
    }
    Ok((meta.dev(), meta.ino()))
}

/// socketの権限・同一性と接続先kernel UIDだけを検査する。要求bytesは送らない。
/// 相手の受理準備・プロトコル対応・保存状態を確認するものではない。
/// DB/lockを開かず、失敗時も再送・初期化・残存socket削除をしない。
pub fn probe(path: &Path, timeout: Duration) -> Result<()> {
    let (stream, _) = connect(path, timeout)?;
    drop(stream);
    Ok(())
}

fn connect(path: &Path, timeout: Duration) -> Result<(UnixStream, Instant)> {
    connect_to(path, super::NAME, timeout)
}
fn connect_to(path: &Path, name: &str, timeout: Duration) -> Result<(UnixStream, Instant)> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(Error::Policy);
    }
    let deadline = Instant::now() + timeout;
    let dir = directory(path).map_err(|_| Error::Endpoint)?;
    let owner = std::fs::metadata(anchored(&dir, "."))
        .map_err(|_| Error::Endpoint)?
        .uid();
    let identity = endpoint(&dir, owner, name)?;
    let address = SocketAddrUnix::new(anchored(&dir, name)).map_err(|_| Error::Endpoint)?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| Error::Connect)?;
    match net::connect_unix(&fd, &address) {
        Ok(()) => (),
        Err(rustix::io::Errno::INPROGRESS) => {
            ready(&fd, PollFlags::OUT, deadline).map_err(|_| Error::Connect)?;
            net::sockopt::get_socket_error(&fd)
                .map_err(|_| Error::Connect)?
                .map_err(|_| Error::Connect)?;
        }
        // UDS backlog満杯のEAGAIN等は待ち続けず、未送信として拒否する。
        Err(_) => return Err(Error::Connect),
    }
    authenticate_server(&fd, owner)?;
    if endpoint(&dir, owner, name)? != identity {
        return Err(Error::Endpoint);
    }
    Ok((UnixStream::from(fd), deadline))
}

/// 診断専用socketだけへ接続し、要求bytesを送らず固定応答を照合する。
/// 古い受理側で診断endpointがない場合もRecord endpointへ降格しない。
pub fn status(path: &Path, timeout: Duration) -> Result<super::RuntimeStatus> {
    let (mut stream, deadline) = connect_to(path, super::status::NAME, timeout)?;
    let mut header = [0; 8];
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::StatusUnavailable)?;
    if header[..4] != super::status::MAGIC
        || header[4..] != (super::status::SIZE as u32).to_be_bytes()
    {
        return Err(Error::StatusUnavailable);
    }
    let mut bytes = [0; super::status::SIZE];
    transfer(&mut stream, &mut bytes, deadline).map_err(|_| Error::StatusUnavailable)?;
    super::RuntimeStatus::check(&bytes).ok_or(Error::StatusUnavailable)
}

/// 選択範囲の一覧観測を、認証済みの稼働中診断socketだけから取得する。
pub fn source_status(
    path: &Path,
    name: &crate::storage::SourceName,
    selection: crate::replication::listing::Selection,
    seconds: u64,
    timeout: Duration,
) -> Result<Option<serde_json::Value>> {
    use super::source_status::{MAGIC, MAX_REPLY, NAME, SIZE, encode};
    let expected = encode(name, selection, seconds).ok_or(Error::Policy)?;
    let (mut stream, deadline) = connect_to(path, NAME, timeout)?;
    let mut header = [0; 8];
    header[..4].copy_from_slice(&MAGIC);
    header[4..].copy_from_slice(&(SIZE as u32).to_be_bytes());
    send_all(&mut stream, &header, deadline).map_err(|_| Error::StatusUnavailable)?;
    send_all(&mut stream, &expected, deadline).map_err(|_| Error::StatusUnavailable)?;
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::StatusUnavailable)?;
    let len = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
    if header[..4] != MAGIC || !(SIZE..=SIZE + MAX_REPLY).contains(&len) {
        return Err(Error::StatusUnavailable);
    }
    let mut echo = [0; SIZE];
    transfer(&mut stream, &mut echo, deadline).map_err(|_| Error::StatusUnavailable)?;
    if echo != expected {
        return Err(Error::StatusUnavailable);
    }
    if len == SIZE {
        return Ok(None);
    }
    let mut bytes = vec![0; len - SIZE];
    transfer(&mut stream, &mut bytes, deadline).map_err(|_| Error::StatusUnavailable)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::StatusUnavailable)?;
    if value["outcome"] != "source_status_live"
        || value["name"] != name.as_str()
        || value["knowledge_id"] != selection.knowledge.to_string()
        || value["genesis_record_id"] != selection.genesis.to_string()
        || value["scope"] != selection.scope.as_str()
        || value["mode"] != selection.mode.as_str()
        || value["freshness"]["threshold_seconds"] != seconds
    {
        return Err(Error::StatusUnavailable);
    }
    Ok(Some(value))
}

/// 評価専用endpointから要求0bytesで診断を取得。旧endpointへ降格しない。
pub fn evaluate(path: &Path, timeout: Duration) -> Result<super::EvaluationStatus> {
    let (mut stream, deadline) = connect_to(path, super::evaluation::NAME, timeout)?;
    let mut header = [0; 8];
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::StatusUnavailable)?;
    if header[..4] != super::evaluation::MAGIC
        || header[4..] != (super::evaluation::SIZE as u32).to_be_bytes()
    {
        return Err(Error::StatusUnavailable);
    }
    let mut bytes = [0; super::evaluation::SIZE];
    transfer(&mut stream, &mut bytes, deadline).map_err(|_| Error::StatusUnavailable)?;
    super::EvaluationStatus::check(&bytes).ok_or(Error::StatusUnavailable)
}

/// 設定専用socketへ検査済み4項目だけを送る。DB/旧endpointへ降格しない。
/// 送信開始後の通信失敗・不正応答・値の不一致はすべて確定不明。自動再送なし。
/// 成功は保存と次操作への反映。startup_records_per_stepは次回起動用。
pub fn change_config(
    path: &Path,
    request: crate::storage::management::ConfigRequest,
    timeout: Duration,
) -> Result<crate::storage::AdminConfig> {
    use super::configuration::{MAGIC, NAME, SIZE, bytes};
    let expected = request.values();
    let (mut stream, deadline) = connect_to(path, NAME, timeout)?;
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&(SIZE as u32).to_be_bytes());
    send_all(&mut stream, &header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    send_all(&mut stream, &bytes(expected), deadline).map_err(|_| Error::OutcomeUnknown)?;
    let mut header = [0; 8];
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if header[..4] != MAGIC || header[4..] != ((SIZE + 1) as u32).to_be_bytes() {
        return Err(Error::OutcomeUnknown);
    }
    let mut reply = [0; SIZE + 1];
    transfer(&mut stream, &mut reply, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if reply[0] != 3 || reply[1..] != bytes(expected) {
        return Err(Error::OutcomeUnknown);
    }
    Ok(expected)
}

/// 接続先のkernel UIDが領域所有者/rootであることを、送信前に照合する。
/// timeoutは接続から応答全体まで一つの単調deadline（最大30秒）。
/// 書込み開始後の失敗・不正応答・ID不一致は保守的にcommit不明として返す。
pub fn submit(path: &Path, record: &LocalRecord, timeout: Duration) -> Result<Receipt> {
    let (mut stream, deadline) = connect(path, timeout)?;
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&(record.bytes().len() as u32).to_be_bytes());
    send_all(&mut stream, &header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    send_all(&mut stream, record.bytes(), deadline).map_err(|_| Error::OutcomeUnknown)?;
    let mut reply_header = [0; 8];
    transfer(&mut stream, &mut reply_header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    // 応答は固定34 bytes。相手指定長で確保せず、未知版/過大/短長を拒否する。
    if reply_header[..4] != MAGIC || reply_header[4..] != 34u32.to_be_bytes() {
        return Err(Error::OutcomeUnknown);
    }
    let mut reply = [0; 34];
    transfer(&mut stream, &mut reply, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if reply[0] != 1 || reply[1] > 1 || reply[2..] != record.id().bytes {
        return Err(Error::OutcomeUnknown);
    }
    Ok(Receipt {
        record_id: record.id(),
        inserted: reply[1] == 1,
    })
}

/// 認証済み管理socketへ明示した一件の公開取消しを送る。応答不明時の自動再送は行わない。
pub fn revoke_publication(
    path: &Path,
    id: crate::id::Id,
    reason: &str,
    timeout: Duration,
) -> Result<bool> {
    change_publication(
        path,
        id,
        reason,
        super::ManualPublicationChange::Revoke,
        timeout,
    )
}

/// 認証済み管理socketで公開区分を一件変更し、確定応答を照合する。
pub fn change_publication(
    path: &Path,
    id: crate::id::Id,
    reason: &str,
    change: super::ManualPublicationChange,
    timeout: Duration,
) -> Result<bool> {
    let (tag, _) = super::publication_wire(change);
    if id.kind != crate::id::Kind::Record || reason.len() > 1024 || reason.trim().is_empty() {
        return Err(Error::Policy);
    }
    let (mut stream, deadline) = connect(path, timeout)?;
    let mut request = MAGIC.to_vec();
    request.extend_from_slice(&((tag.len() + id.bytes.len() + reason.len()) as u32).to_be_bytes());
    request.extend_from_slice(tag);
    request.extend_from_slice(&id.bytes);
    request.extend_from_slice(reason.as_bytes());
    send_all(&mut stream, &request, deadline).map_err(|_| Error::OutcomeUnknown)?;
    let mut header = [0; 8];
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if header[..4] != MAGIC || header[4..] != 34u32.to_be_bytes() {
        return Err(Error::OutcomeUnknown);
    }
    let mut reply = [0; 34];
    transfer(&mut stream, &mut reply, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if reply == super::publication_reply(id, true, change) {
        Ok(true)
    } else if reply == super::publication_reply(id, false, change) {
        Ok(false)
    } else {
        Err(Error::OutcomeUnknown)
    }
}

/// Noneは対象Genesisが利用できないことを示す。
pub fn change_pin(
    path: &Path,
    knowledge: crate::id::Id,
    genesis: Option<crate::id::Id>,
    reason: &str,
    timeout: Duration,
) -> Result<Option<bool>> {
    use crate::id::Kind;
    if knowledge.kind != Kind::Knowledge
        || genesis.is_some_and(|id| id.kind != Kind::Record)
        || reason.len() > 1024
        || reason.trim().is_empty()
    {
        return Err(Error::Policy);
    }
    let mut target = [0; 65];
    target[0] = u8::from(genesis.is_some());
    target[1..33].copy_from_slice(&knowledge.bytes);
    if let Some(genesis) = genesis {
        target[33..].copy_from_slice(&genesis.bytes);
    }
    let (mut stream, deadline) = connect(path, timeout)?;
    let mut request = MAGIC.to_vec();
    request.extend_from_slice(
        &((super::PIN_TAG.len() + target.len() + reason.len()) as u32).to_be_bytes(),
    );
    request.extend_from_slice(super::PIN_TAG);
    request.extend_from_slice(&target);
    request.extend_from_slice(reason.as_bytes());
    send_all(&mut stream, &request, deadline).map_err(|_| Error::OutcomeUnknown)?;
    let mut header = [0; 8];
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if header[..4] != MAGIC || header[4..] != 67u32.to_be_bytes() {
        return Err(Error::OutcomeUnknown);
    }
    let mut reply = [0; 67];
    transfer(&mut stream, &mut reply, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if reply[0] != 7 || reply[2..] != target {
        return Err(Error::OutcomeUnknown);
    }
    match reply[1] {
        0 => Ok(Some(false)),
        1 => Ok(Some(true)),
        2 => Ok(None),
        _ => Err(Error::OutcomeUnknown),
    }
}

/// 稼働中の専用endpointへ一件だけ要求し、完成応答まで待つ。
pub fn backup(
    data: &Path,
    destination: &Path,
    budget: crate::storage::BackupBudget,
    transfer_time: Duration,
) -> Result<u64> {
    use super::backup::{MAGIC, NAME, REPLY_SIZE, Reply, encode};

    let request = encode(destination, budget, transfer_time).ok_or(Error::Policy)?;
    let (mut stream, deadline) = connect_to(data, NAME, MAX_TIMEOUT)?;
    let mut header = [0; 8];
    header[..4].copy_from_slice(&MAGIC);
    header[4..].copy_from_slice(&(request.len() as u32).to_be_bytes());
    send_all(&mut stream, &header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    send_all(&mut stream, &request, deadline).map_err(|_| Error::OutcomeUnknown)?;
    let deadline = deadline + budget.snapshot_time + transfer_time + MAX_TIMEOUT;
    transfer(&mut stream, &mut header, deadline).map_err(|_| Error::OutcomeUnknown)?;
    if header[..4] != MAGIC || header[4..] != (REPLY_SIZE as u32).to_be_bytes() {
        return Err(Error::OutcomeUnknown);
    }
    let mut reply = [0; REPLY_SIZE];
    transfer(&mut stream, &mut reply, deadline).map_err(|_| Error::OutcomeUnknown)?;
    match Reply::check(reply, budget.blobs) {
        Some(Reply::Complete(count)) => Ok(count),
        Some(Reply::Refused) => Err(Error::BackupRefused),
        Some(Reply::Busy) => Err(Error::BackupBusy),
        None => Err(Error::OutcomeUnknown),
    }
}

#[cfg(test)]
mod tests;
