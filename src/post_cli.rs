//! A8.4のHTTPS投稿と手動再開。受付の秘密はローカルの状態fileへだけ保存する。
pub(crate) mod https;

use crate::AppError;
use lngnb::{
    authoring_input,
    citation::PublicBaseUrl,
    id::{Id, blob_id},
    record::LocalRecord,
};
use rustix::fs::{self, CWD, FlockOperation, Mode, OFlags};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fmt,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAX_BLOB: u64 = 16 * 1024 * 1024;
const MAX_STATE: u64 = 8192;

#[derive(Debug)]
pub enum Error {
    Input,
    State,
    Network,
    Rejected(u16),
    Receipt,
    NotRetained,
    Output,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input => f.write_str("署名済みRevision、本文、または投稿資格ファイルが不正です"),
            Self::State => f.write_str("投稿の再開状態を安全に読み書きできません"),
            Self::Network => f.write_str("HTTPS通信に失敗しました。再開状態を保持しています"),
            Self::Rejected(status) => write!(f, "投稿先がHTTP {status}を返しました"),
            Self::Receipt => f.write_str("投稿先の受付応答を確認できません"),
            Self::NotRetained => f.write_str("本文の保持は未確認です。再開状態を保持しています"),
            Self::Output => f.write_str("結果の出力に失敗しました"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    url: PublicBaseUrl,
    dir: PathBuf,
    record: PathBuf,
    blob: PathBuf,
    ca: Option<PathBuf>,
    token: Option<PathBuf>,
}

pub fn parse(args: &[OsString]) -> Result<Command, AppError> {
    let usage = || AppError::Usage("record post の引数が不正です");
    let mut values = args.chunks_exact(2);
    if !values.remainder().is_empty() {
        return Err(usage());
    }
    let (mut url, mut dir, mut record, mut blob, mut ca, mut token) =
        (None, None, None, None, None, None);
    for pair in &mut values {
        let value = &pair[1];
        if value.is_empty() {
            return Err(usage());
        }
        let target = match pair[0].to_str() {
            Some("--url") if url.is_none() => {
                url = value.to_str().and_then(PublicBaseUrl::parse);
                if url.is_none() {
                    return Err(usage());
                }
                continue;
            }
            Some("--state-dir") => &mut dir,
            Some("--record") => &mut record,
            Some("--blob") => &mut blob,
            Some("--ca-file") => &mut ca,
            Some("--token-file") => &mut token,
            _ => return Err(usage()),
        };
        if target.replace(PathBuf::from(value)).is_some() {
            return Err(usage());
        }
    }
    Ok(Command {
        url: url.ok_or_else(usage)?,
        dir: dir.ok_or_else(usage)?,
        record: record.ok_or_else(usage)?,
        blob: blob.ok_or_else(usage)?,
        ca,
        token,
    })
}

fn read_private(fd: rustix::fd::OwnedFd, limit: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|_| Error::State)?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(Error::State);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::State)?;
    if bytes.len() as u64 > limit {
        return Err(Error::State);
    }
    Ok(bytes)
}

const READ_PRIVATE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

fn credential(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 52
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
            && s.ends_with(['a', 'q'])
    })
}

struct Ticket {
    id: String,
    secret: Zeroizing<String>,
}

impl Ticket {
    fn decode(value: &Value) -> Option<Self> {
        let id = value["receipt_id"].as_str()?;
        let secret = value["receipt_secret"].as_str()?;
        if !credential(id, "ri1_") || !credential(secret, "rs1_") {
            return None;
        }
        Some(Self {
            id: id.to_owned(),
            secret: Zeroizing::new(secret.to_owned()),
        })
    }
}

struct Journal {
    dir: File,
    state: Value,
}

impl Journal {
    fn open(path: &Path, base: &str, record: Id, blob: Id) -> Result<Self, Error> {
        let name = path.file_name().ok_or(Error::State)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = fs::openat(
            CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::State)?;
        match fs::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => (),
            Err(_) => return Err(Error::State),
        }
        let dir = File::from(
            fs::openat(
                &parent,
                name,
                READ_PRIVATE | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .map_err(|_| Error::State)?,
        );
        let metadata = dir.metadata().map_err(|_| Error::State)?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(Error::State);
        }
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive).map_err(|_| Error::State)?;
        let record = record.to_string();
        let blob = blob.to_string();
        let state = match fs::openat(&dir, "post.json", READ_PRIVATE, Mode::empty()) {
            Ok(fd) => {
                serde_json::from_slice(&read_private(fd, MAX_STATE)?).map_err(|_| Error::State)?
            }
            Err(rustix::io::Errno::NOENT) => {
                let journal = Self {
                    dir,
                    state: json!({"version": 1, "base": base, "record": record, "blob": blob}),
                };
                journal.save()?;
                fs::fsync(&parent).map_err(|_| Error::State)?;
                return Ok(journal);
            }
            Err(_) => return Err(Error::State),
        };
        let journal = Self { dir, state };
        let state = &journal.state;
        if state["version"] != 1
            || state["base"] != base
            || state["record"] != record
            || state["blob"] != blob
            || (!state["blob_ticket"].is_null() && Ticket::decode(&state["blob_ticket"]).is_none())
            || (!state["record_ticket"].is_null()
                && (state["blob_ticket"].is_null()
                    || Ticket::decode(&state["record_ticket"]).is_none()))
        {
            return Err(Error::State);
        }
        // 前回のrename後に親の同期が失敗した場合も、利用前に再確定する。
        journal.dir.sync_all().map_err(|_| Error::State)?;
        fs::fsync(&parent).map_err(|_| Error::State)?;
        Ok(journal)
    }

    fn save(&self) -> Result<(), Error> {
        let name = format!(
            ".post-{}",
            Id::random_knowledge().map_err(|_| Error::State)?
        );
        let fd = fs::openat(
            &self.dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| Error::State)?;
        let file = File::from(fd);
        let result = (|| {
            serde_json::to_writer(&file, &self.state).map_err(|_| Error::State)?;
            file.sync_all().map_err(|_| Error::State)?;
            fs::renameat(&self.dir, name.as_str(), &self.dir, "post.json")
                .map_err(|_| Error::State)?;
            self.dir.sync_all().map_err(|_| Error::State)
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&self.dir, name.as_str(), fs::AtFlags::empty());
        }
        result
    }
}

fn receipt(response: https::Response, object: Id, kind: &str, status: u16) -> Result<Value, Error> {
    if response.status != status {
        return Err(Error::Rejected(response.status));
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|_| Error::Receipt)?;
    if value["api_version"] != "lngnb-http-1"
        || value["object_kind"] != kind
        || value["object_id"] != object.to_string()
    {
        return Err(Error::Receipt);
    }
    Ok(value)
}

fn submitted(response: https::Response, id: Id, kind: &str, stage: &str) -> Result<Value, Error> {
    let result = receipt(response, id, kind, 202)?;
    if Ticket::decode(&result).is_none() || result["stage"] != stage || result["persisted"] != true
    {
        return Err(Error::Receipt);
    }
    // 書き出すのは確認済みの資格だけ。サーバー指定のURLは使用しない。
    Ok(json!({"receipt_id": result["receipt_id"], "receipt_secret": result["receipt_secret"]}))
}

enum Retention {
    Temporary,
    Retained,
    Expired,
}

fn blob_status(client: &https::Client, blob: Id, ticket: &Ticket) -> Result<Retention, Error> {
    let response = client.get_receipt(&ticket.id, &ticket.secret)?;
    let value = receipt(response, blob, "blob", 200)?;
    if value["receipt_id"] != ticket.id || !value["receipt_secret"].is_null() {
        return Err(Error::Receipt);
    }
    match (
        value["stage"].as_str(),
        value["retention"].as_str(),
        value["persisted"].as_bool(),
    ) {
        (Some("checked"), Some("retained"), Some(true)) => Ok(Retention::Retained),
        (Some("staged"), Some("temporary"), Some(true)) => Ok(Retention::Temporary),
        (Some("expired"), Some("temporary" | "missing"), Some(_)) => Ok(Retention::Expired),
        (Some("checked"), Some("evidence"), Some(true)) => Err(Error::NotRetained),
        _ => Err(Error::Receipt),
    }
}

pub fn run(command: Command, output: &mut impl Write) -> Result<(), Error> {
    let bytes = authoring_input::read_record_file(&command.record).map_err(|_| Error::Input)?;
    let record = LocalRecord::check(&bytes, None).map_err(|_| Error::Input)?;
    let (blob, length) = record
        .revision_payload()
        .map_err(|_| Error::Input)?
        .filter(|(_, length)| *length <= MAX_BLOB)
        .ok_or(Error::Input)?;
    let body = authoring_input::read_post_blob(&command.blob, length as usize)
        .map_err(|_| Error::Input)?;
    if body.len() as u64 != length || blob_id(&body) != blob {
        return Err(Error::Input);
    }
    let knowledge = record
        .revision_references()
        .map_err(|_| Error::Input)?
        .knowledge_id;
    let token = command
        .token
        .as_ref()
        .map(|path| {
            let fd =
                fs::openat(CWD, path, READ_PRIVATE, Mode::empty()).map_err(|_| Error::Input)?;
            let bytes = read_private(fd, 128).map_err(|_| Error::Input)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| Error::Input)?;
            let text = text.strip_suffix('\n').unwrap_or(text);
            credential(text, "pt1_")
                .then(|| Zeroizing::new(text.to_owned()))
                .ok_or(Error::Input)
        })
        .transpose()?;
    let mut journal = Journal::open(&command.dir, &command.url.api_base_url(), record.id(), blob)?;
    let client = https::Client::new(command.url, command.ca.as_deref())?;
    let mut blob_ticket = Ticket::decode(&journal.state["blob_ticket"]);
    if let Some(ticket) = &blob_ticket {
        match blob_status(&client, blob, ticket)? {
            Retention::Expired => blob_ticket = None,
            Retention::Retained if !journal.state["record_ticket"].is_null() => {
                return report(output, record.id(), blob);
            }
            _ => (),
        }
    }
    let auth = token.as_ref().map(|value| value.as_str());
    let ticket = if let Some(ticket) = blob_ticket {
        ticket
    } else {
        let response = client.put_blob(blob, knowledge, auth, &body)?;
        journal.state["blob_ticket"] = submitted(response, blob, "blob", "staged")?;
        journal.state["record_ticket"] = Value::Null;
        journal.save()?;
        Ticket::decode(&journal.state["blob_ticket"]).ok_or(Error::State)?
    };
    if journal.state["record_ticket"].is_null() {
        let response = client.put_record(auth, &ticket, record.bytes())?;
        journal.state["record_ticket"] = submitted(response, record.id(), "record", "received")?;
        journal.save()?;
    }
    match blob_status(&client, blob, &ticket)? {
        Retention::Retained => report(output, record.id(), blob),
        _ => Err(Error::NotRetained),
    }
}

fn report(output: &mut impl Write, record: Id, blob: Id) -> Result<(), Error> {
    writeln!(output, "record={record}\nblob={blob}\nretention=retained")
        .and_then(|()| output.flush())
        .map_err(|_| Error::Output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lngnb::id::record_id;

    #[test]
    fn journal_rejects_changed_submission_and_insecure_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "lngnb-post-test-{}",
            Id::random_knowledge().unwrap()
        ));
        let record = record_id(b"revision");
        let blob = blob_id(b"payload");
        let base = "https://relay.test/v1";
        let journal = Journal::open(&dir, base, record, blob).unwrap();
        assert!(Journal::open(&dir, base, record, blob).is_err());
        drop(journal);
        assert!(Journal::open(&dir, "https://other.test/v1", record, blob).is_err());
        assert!(Journal::open(&dir, base, record_id(b"different"), blob).is_err());
        assert!(Journal::open(&dir, base, record, blob_id(b"different")).is_err());
        assert!(Journal::open(&dir, base, record, blob).is_ok());
        std::fs::set_permissions(
            dir.join("post.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Journal::open(&dir, base, record, blob).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
