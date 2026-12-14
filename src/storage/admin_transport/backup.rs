//! A9.4: 認証済みの管理接続から稼働中のコピー点を作る。
use super::*;
use crate::storage::BackupBudget;
use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path, thread};

pub(super) const NAME: &str = "admin-backup.sock";
pub(super) const MAGIC: [u8; 4] = *b"LNB\x01";
const BUDGET_BYTES: usize = 32;
const MAX_PATH: usize = 4095;
pub(super) const REPLY_SIZE: usize = 9;

pub const LIVE_BACKUP_BLOBS: usize = 10_000;
pub const LIVE_BACKUP_BYTES: u64 = 1 << 30;
pub const LIVE_BACKUP_SNAPSHOT_MS: u64 = 30_000;
pub const LIVE_BACKUP_TRANSFER_MS: u64 = 300_000;

pub(super) fn encode(
    path: &Path,
    budget: BackupBudget,
    transfer_time: Duration,
) -> Option<Vec<u8>> {
    let path = path.as_os_str().as_bytes();
    let values = [
        budget.blobs as u64,
        budget.bytes,
        u64::try_from(budget.snapshot_time.as_millis()).ok()?,
        u64::try_from(transfer_time.as_millis()).ok()?,
    ];
    let mut bytes = Vec::with_capacity(BUDGET_BYTES + path.len().min(MAX_PATH));
    for value in values {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    if path.len() > MAX_PATH {
        return None;
    }
    bytes.extend_from_slice(path);
    decode(&bytes)?;
    Some(bytes)
}

fn decode(bytes: &[u8]) -> Option<(&Path, BackupBudget, Duration)> {
    if bytes.len() <= BUDGET_BYTES || bytes.len() > BUDGET_BYTES + MAX_PATH {
        return None;
    }
    let value = |i: usize| u64::from_be_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    let (blobs, bytes_limit, snapshot_ms, transfer_ms) = (value(0), value(1), value(2), value(3));
    let path_bytes = &bytes[BUDGET_BYTES..];
    let path = Path::new(OsStr::from_bytes(path_bytes));
    if !path.is_absolute()
        || path_bytes.contains(&0)
        || path.file_name().is_none()
        || blobs > LIVE_BACKUP_BLOBS as u64
        || !(1..=LIVE_BACKUP_BYTES).contains(&bytes_limit)
        || !(1..=LIVE_BACKUP_SNAPSHOT_MS).contains(&snapshot_ms)
        || !(1..=LIVE_BACKUP_TRANSFER_MS).contains(&transfer_ms)
    {
        return None;
    }
    Some((
        path,
        BackupBudget {
            blobs: blobs as usize,
            bytes: bytes_limit,
            snapshot_time: Duration::from_millis(snapshot_ms),
        },
        Duration::from_millis(transfer_ms),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reply {
    Complete(u64),
    Refused,
    Busy,
}

impl Reply {
    fn bytes(self) -> [u8; REPLY_SIZE] {
        let mut bytes = [0; REPLY_SIZE];
        match self {
            Self::Complete(count) => bytes[1..].copy_from_slice(&count.to_be_bytes()),
            Self::Refused => bytes[0] = 1,
            Self::Busy => bytes[0] = 2,
        }
        bytes
    }

    pub(super) fn check(bytes: [u8; REPLY_SIZE], max_blobs: usize) -> Option<Self> {
        let count = u64::from_be_bytes(bytes[1..].try_into().ok()?);
        match bytes[0] {
            0 if count <= max_blobs as u64 => Some(Self::Complete(count)),
            1 if count == 0 => Some(Self::Refused),
            2 if count == 0 => Some(Self::Busy),
            _ => None,
        }
    }
}

fn read_request(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>> {
    let mut header = [0; 8];
    transfer(stream, &mut header, deadline)?;
    let len = u32::from_be_bytes(header[4..].try_into().unwrap()) as usize;
    if header[..4] != MAGIC || !(BUDGET_BYTES + 1..=BUDGET_BYTES + MAX_PATH).contains(&len) {
        return Err(Error::InvalidFrame);
    }
    let mut request = vec![0; len];
    transfer(stream, &mut request, deadline)?;
    Ok(request)
}

fn send_reply(stream: &mut UnixStream, reply: Reply, timeout: Duration) {
    let mut bytes = [0; 8 + REPLY_SIZE];
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4..8].copy_from_slice(&(REPLY_SIZE as u32).to_be_bytes());
    bytes[8..].copy_from_slice(&reply.bytes());
    // 応答喪失はバックアップを取り消さず、writerの状態も変更しない。
    let _ = send_all(stream, &bytes, Instant::now() + timeout);
}

impl Listener {
    pub fn enable_backup(&mut self) -> Result<()> {
        self.check_endpoint()?;
        match &self.access {
            Access::Write(writer) if !writer.failed => (),
            Access::Write(_) => return Err(Error::SessionFailed),
            Access::Inspect(_) => return Err(Error::WrongMode),
        }
        if self.backup.is_some() {
            return Err(Error::EndpointExists);
        }
        self.backup = Some(status::Endpoint::bind(
            self.access.store(),
            self.owner,
            NAME,
        )?);
        Ok(())
    }

    pub fn serve_backup_if_pending(&mut self) -> Result<()> {
        self.check_endpoint()?;
        if self
            .backup_worker
            .as_ref()
            .is_some_and(thread::JoinHandle::is_finished)
        {
            self.wait_for_backup()?;
        }
        let endpoint = self.backup.as_ref().ok_or(Error::WrongMode)?;
        endpoint.check(self.access.store(), self.owner)?;
        let Some(mut stream) = endpoint.accept()? else {
            return Ok(());
        };
        // 保存領域所有者であっても、異なるUIDの受理側に任意の出力先を書かせない。
        if authenticate(&stream, self.owner) != Ok(rustix::process::geteuid().as_raw()) {
            return Ok(());
        }
        endpoint.check(self.access.store(), self.owner)?;
        if stream.set_nonblocking(true).is_err() {
            return Ok(());
        }
        let timeout = self.timeout;
        let deadline = Instant::now() + timeout;
        let Ok(request) = read_request(&mut stream, deadline) else {
            return Ok(());
        };
        let Some((path, budget, transfer_time)) = decode(&request) else {
            send_reply(&mut stream, Reply::Refused, timeout);
            return Ok(());
        };
        if self.backup_worker.is_some() {
            send_reply(&mut stream, Reply::Busy, timeout);
            return Ok(());
        }
        let Access::Write(writer) = &mut self.access else {
            return Err(Error::WrongMode);
        };
        let Ok(mut response_stream) = stream.try_clone() else {
            send_reply(&mut stream, Reply::Refused, timeout);
            return Ok(());
        };
        let snapshot = match writer.begin_backup(path, budget) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let reply = if matches!(error, StorageError::Busy) {
                    Reply::Busy
                } else {
                    Reply::Refused
                };
                send_reply(&mut stream, reply, timeout);
                return Ok(());
            }
        };
        // 別スレッドはコピー点・holdと出力だけを所有し、writerは次の要求へ戻す。
        let worker = thread::Builder::new()
            .name("lngnb-backup".into())
            .spawn(move || {
                let count = snapshot.blobs().len() as u64;
                let reply = match snapshot.copy_all_and_complete(transfer_time) {
                    Ok(()) => Reply::Complete(count),
                    Err(_) => Reply::Refused,
                };
                send_reply(&mut response_stream, reply, timeout);
            });
        match worker {
            Ok(worker) => self.backup_worker = Some(worker),
            Err(_) => send_reply(&mut stream, Reply::Refused, timeout),
        }
        Ok(())
    }

    pub(super) fn wait_for_backup(&mut self) -> Result<()> {
        if let Some(worker) = self.backup_worker.take() {
            worker.join().map_err(|_| Error::SessionFailed)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_backup_wire_checks_budgets_path_and_reply() {
        let budget = BackupBudget {
            blobs: 0,
            bytes: LIVE_BACKUP_BYTES,
            snapshot_time: Duration::from_millis(LIVE_BACKUP_SNAPSHOT_MS),
        };
        let time = Duration::from_millis(LIVE_BACKUP_TRANSFER_MS);
        let path = Path::new("/backup/新規");
        let mut bytes = encode(path, budget, time).unwrap();
        let (decoded_path, decoded_budget, decoded_time) = decode(&bytes).unwrap();
        assert_eq!(decoded_path, path);
        assert_eq!(decoded_budget.blobs, 0);
        assert_eq!(decoded_budget.bytes, budget.bytes);
        assert_eq!(decoded_budget.snapshot_time, budget.snapshot_time);
        assert_eq!(decoded_time, time);
        bytes[BUDGET_BYTES] = b'a';
        assert!(decode(&bytes).is_none());
        assert!(encode(path, budget, time + Duration::from_millis(1)).is_none());
        assert!(encode(Path::new(OsStr::from_bytes(b"/a\0b")), budget, time).is_none());
        for reply in [Reply::Complete(0), Reply::Busy, Reply::Refused] {
            assert_eq!(Reply::check(reply.bytes(), 0), Some(reply));
        }
        assert_eq!(Reply::check(Reply::Complete(1).bytes(), 0), None);
    }
}
