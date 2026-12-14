//! 完成署名Recordを実IPCへ送るCLI結合。A13公開fixtureのみ。
#![cfg(target_os = "linux")]
use lngnb::{
    record::LocalRecord,
    storage::{Limits, RecordStore, admin_transport::Listener},
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::Duration,
};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "lngnb-record-cli-{}",
            lngnb::id::Id::random_knowledge().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn input(&self) -> PathBuf {
        self.0.join("record.cbor")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> LocalRecord {
    named_fixture("genesis")
}
fn fixture_data() -> serde_json::Value {
    let spec = include_str!("../docs/specification-v1.0.0.md");
    let json = spec
        .split("## 付録A13 Record・IDの固定計算例")
        .nth(1)
        .unwrap()
        .split("```json\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    serde_json::from_str(json).unwrap()
}
fn named_fixture(kind: &str) -> LocalRecord {
    let f = fixture_data();
    let hex = f[kind]["envelope_cbor_hex"].as_str().unwrap();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    LocalRecord::check(&bytes, None).unwrap()
}
fn cli(data: &Path, record: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["record", "submit", "--data-dir"])
        .arg(data)
        .arg("--record")
        .arg(record)
        .output()
        .unwrap()
}
#[test]
fn submit_cli_preserves_inputs_verifies_commits_and_handles_same_record_again() {
    let temp = Temp::new();
    let record = fixture();
    fs::write(temp.input(), record.bytes()).unwrap();
    let before = fs::read(temp.input()).unwrap();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut listener = Listener::bind_writer(
        store.begin().unwrap(),
        lngnb::cbor::MAX_RECORD,
        Duration::from_secs(5),
    )
    .unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..2 {
            listener.accept().unwrap().store_record().unwrap();
        }
        listener.close_writer().unwrap().finish().unwrap();
    });
    for inserted in [true, false] {
        let out = cli(&temp.data(), &temp.input());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(&record.id().to_string()));
        assert!(text.contains(&format!("inserted: {inserted}")));
        assert!(text.contains("公開・正常停止・復旧完了の判定ではありません"));
    }
    worker.join().unwrap();
    assert_eq!(fs::read(temp.input()).unwrap(), before);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(record.id()).unwrap().unwrap().bytes(),
        record.bytes()
    );
}

#[test]
fn invalid_unsafe_and_oversized_files_never_create_storage_or_echo_contents() {
    let temp = Temp::new();
    for bytes in [
        b"private test input".to_vec(),
        vec![0; lngnb::cbor::MAX_RECORD + 1],
    ] {
        fs::write(temp.input(), &bytes).unwrap();
        let out = cli(&temp.data(), &temp.input());
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private test input"));
        assert_eq!(fs::read(temp.input()).unwrap(), bytes);
        assert!(!temp.data().exists());
    }
    fs::write(temp.input(), fixture().bytes()).unwrap();
    let link = temp.0.join("link");
    symlink(temp.input(), &link).unwrap();
    assert_eq!(cli(&temp.data(), &link).status.code(), Some(1));
    let hard = temp.0.join("hard");
    fs::hard_link(temp.input(), &hard).unwrap();
    assert_eq!(cli(&temp.data(), &temp.input()).status.code(), Some(1));
    fs::remove_file(&hard).unwrap();
    let out = cli(&temp.data(), &temp.input());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!temp.data().exists());
}

#[test]
fn malformed_reply_returns_unknown_outcome_without_direct_storage_fallback() {
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::net::UnixListener,
    };
    let temp = Temp::new();
    let record = fixture();
    fs::write(temp.input(), record.bytes()).unwrap();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let endpoint = temp.data().join("admin.sock");
    let dir = fs::File::open(temp.data()).unwrap();
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join("admin.sock");
    let listener = UnixListener::bind(&anchored).unwrap();
    fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0; 8];
        stream.read_exact(&mut header).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(header[4..].try_into().unwrap()) as usize];
        stream.read_exact(&mut bytes).unwrap();
        stream
            .write_all(&[b'L', b'N', b'A', 1, 255, 255, 255, 255])
            .unwrap();
    });
    let out = cli(&temp.data(), &temp.input());
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("保存済みの可能性"));
    worker.join().unwrap();
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert!(store.record(record.id()).unwrap().is_none());
    assert_eq!(fs::read(temp.input()).unwrap(), record.bytes());
}

fn probe_cli(data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "probe", "--data-dir"])
        .arg(data)
        .output()
        .unwrap()
}

#[test]
fn probe_cli_sends_no_request_and_preserves_manual_wait() {
    let temp = Temp::new();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    drop(store.begin().unwrap());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    let before = store.startup_state().unwrap();
    let mut listener =
        Listener::bind(store, lngnb::cbor::MAX_RECORD, Duration::from_secs(5)).unwrap();
    let out = probe_cli(&temp.data());
    assert!(out.status.success(), "{:?}", out.stderr);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("保存要求は送っていません"));
    assert!(text.contains("受理準備・プロトコル対応・保存状態"));
    let mut connection = listener.accept().unwrap();
    assert!(connection.receive().is_err());
    assert_eq!(connection.store().startup_state().unwrap(), before);
    drop(connection);
    let store = listener.close().unwrap();
    assert_eq!(store.startup_state().unwrap(), before);
    assert!(store.record(fixture().id()).unwrap().is_none());
}

#[test]
fn probe_cli_missing_and_unsafe_targets_are_preserved_without_fallback() {
    let temp = Temp::new();
    let out = probe_cli(&temp.data());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!temp.data().exists());
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let path = temp.data().join("admin.sock");
    fs::write(&path, b"preserve").unwrap();
    let out = probe_cli(&temp.data());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read(path).unwrap(), b"preserve");
}

struct Server {
    child: std::process::Child,
    log: PathBuf,
    errors: PathBuf,
}
impl Server {
    fn start(temp: &Temp) -> Self {
        Self::configured(temp, &[])
    }
    fn spawn(temp: &Temp, options: &[&str]) -> Self {
        Self::spawn_admin(temp, "serve", options)
    }
    fn spawn_admin(temp: &Temp, action: &str, options: &[&str]) -> Self {
        let log = temp.0.join("server-output");
        let errors = temp.0.join("server-errors");
        let child = Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", action, "--data-dir"])
            .arg(temp.data())
            .args(options)
            .stdout(fs::File::create(&log).unwrap())
            .stderr(fs::File::create(&errors).unwrap())
            .spawn()
            .unwrap();
        Self { child, log, errors }
    }
    fn configured(temp: &Temp, options: &[&str]) -> Self {
        let mut server = Self::spawn(temp, options);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if fs::read_to_string(&server.log).unwrap().contains('\n') {
                return server;
            }
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "{:?}",
                fs::read_to_string(&server.errors)
            );
            assert!(
                std::time::Instant::now() < deadline,
                "server did not become ready"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn signal(&mut self, signal: &str) {
        assert!(
            Command::new("kill")
                .arg(signal)
                .arg(self.child.id().to_string())
                .status()
                .unwrap()
                .success()
        );
    }
    fn wait(&mut self) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(std::time::Instant::now() < deadline, "server did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[test]
fn live_backup_cli_finalizes_a_copy_and_keeps_serving_after_rejection() {
    use sha2::{Digest, Sha256};

    let temp = Temp::new();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    let body = b"retained live backup input";
    let id = lngnb::id::blob_id(body);
    writer.put_blob(id, &body[..]).unwrap();
    writer.finish().unwrap();
    let destination = temp.0.join("backup-live");
    let backup = |destination: &Path, options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "backup", "--data-dir"])
            .arg(temp.data())
            .arg("--destination")
            .arg(destination)
            .args(options)
            .output()
            .unwrap()
    };
    // 専用endpointがないときは、停止中操作やRecord受理へ切り替えない。
    assert_eq!(backup(&destination, &[]).status.code(), Some(1));
    assert!(!destination.exists());
    let mut server = Server::start(&temp);
    assert!(temp.data().join("admin-backup.sock").exists());
    assert_eq!(
        backup(&destination, &["--max-blobs", "0"]).status.code(),
        Some(1)
    );
    assert!(!destination.exists());
    let result = backup(&destination, &[]);
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(String::from_utf8_lossy(&result.stdout).contains("blobs: 1"));

    let manifest = fs::read(destination.join("manifest.cbor")).unwrap();
    let marker = fs::read(destination.join("COMPLETE")).unwrap();
    assert_eq!(
        marker,
        format!("{:x}\n", Sha256::digest(manifest)).as_bytes()
    );
    let name = data_encoding::HEXLOWER.encode(&id.bytes);
    assert_eq!(
        fs::read(destination.join("blobs").join(name)).unwrap(),
        body
    );
    assert_eq!(backup(&destination, &[]).status.code(), Some(1));
    assert_eq!(fs::read(destination.join("COMPLETE")).unwrap(), marker);

    fs::write(temp.input(), fixture().bytes()).unwrap();
    let received = cli(&temp.data(), &temp.input());
    assert!(received.status.success(), "{:?}", received.stderr);
    let copied = rusqlite::Connection::open_with_flags(
        destination.join("database.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let copied_records: i64 = copied
        .query_row("SELECT count(*) FROM records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(copied_records, 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(!temp.data().join("admin-backup.sock").exists());
    assert_eq!(
        RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .startup_state()
            .unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

fn send_raw(data: &Path, bytes: &[u8]) -> std::os::unix::net::UnixStream {
    use std::{io::Write, os::fd::AsRawFd, os::unix::net::UnixStream};
    let dir = fs::File::open(data).unwrap();
    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join("admin.sock");
    let mut stream = UnixStream::connect(path).unwrap();
    stream.write_all(bytes).unwrap();
    stream
}
fn raw_record() -> Vec<u8> {
    let record = fixture();
    let mut bytes = b"LNA\x01".to_vec();
    bytes.extend_from_slice(&(record.bytes().len() as u32).to_be_bytes());
    bytes.extend_from_slice(record.bytes());
    bytes
}
fn assert_review(temp: &Temp, stored: bool) {
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
    assert_eq!(store.record(fixture().id()).unwrap().is_some(), stored);
}

#[test]
fn foreground_server_probes_submits_stops_and_restarts_without_losing_records() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    fs::write(temp.input(), fixture().bytes()).unwrap();
    let mut server = Server::start(&temp);
    assert!(probe_cli(&temp.data()).status.success());
    for _ in 0..2 {
        assert!(cli(&temp.data(), &temp.input()).status.success());
    }
    assert!(RecordStore::open(&temp.data(), Limits::default()).is_err());
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(
        fs::read_to_string(&server.log)
            .unwrap()
            .contains("正常終了しました")
    );
    assert!(!temp.data().join("admin.sock").exists());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    assert!(store.record(fixture().id()).unwrap().is_some());
    drop(store);
    let mut server = Server::start(&temp);
    server.signal("-INT");
    assert!(server.wait().success());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    assert!(store.record(fixture().id()).unwrap().is_some());
}

#[test]
fn foreground_server_serves_loopback_http_and_admin_ipc() {
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Instant;

    let temp = Temp::new();
    let genesis = fixture();
    let payload = vec![0x5a; 300 * 1024];
    let blob = lngnb::id::blob_id(&payload);
    let revision = parent_revision(&[], &payload);
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    writer.insert(&genesis).unwrap();
    writer.insert(&revision).unwrap();
    writer.put_blob(blob, payload.as_slice()).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    for record in [&genesis, &revision] {
        writer
            .save_manual_publication_change(
                record.id(),
                ManualPublicationChange::ApproveUntrusted,
                "test",
            )
            .unwrap();
    }
    writer.finish().unwrap();
    let mut server = Server::configured(&temp, &["--dev-http-listen", "127.0.0.1:0"]);
    let deadline = Instant::now() + Duration::from_secs(5);
    let address: SocketAddr = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("開発用HTTP待受け http://"))
        {
            break address.parse().unwrap();
        }
        assert!(Instant::now() < deadline, "HTTP did not become ready");
        thread::sleep(Duration::from_millis(10));
    };
    let mut http = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    http.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    http.write_all(
        format!(
            "GET /v1/records/{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
            fixture().id()
        )
        .as_bytes(),
    )
    .unwrap();
    let mut response = Vec::new();
    http.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 404 "));
    let mut http = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    http.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        http,
        "GET /v1/blobs/{blob}?scope=untrusted&genesis_id={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        genesis.id(),
    )
    .unwrap();
    response.clear();
    http.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let header_end = response
        .windows(4)
        .position(|chunk| chunk == b"\r\n\r\n")
        .unwrap()
        + 4;
    assert_eq!(&response[header_end..], payload.as_slice());
    assert!(probe_cli(&temp.data()).status.success());

    server.signal("-TERM");
    assert!(server.wait().success());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

fn generate_https_certificate(cert: &Path, key: &Path) {
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-out",
        ])
        .arg(cert)
        .arg("-keyout")
        .arg(key)
        .output()
        .unwrap();
    assert!(generated.status.success());
    fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
}

fn connect_https_socket(address: std::net::SocketAddr) -> std::net::TcpStream {
    use std::net::TcpStream;

    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    socket
}

fn verified_https_client(
    cert: &Path,
    address: std::net::SocketAddr,
) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
    use std::io::BufReader;
    use std::sync::Arc;

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut BufReader::new(fs::File::open(cert).unwrap())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls =
        rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    rustls::StreamOwned::new(tls, connect_https_socket(address))
}

#[test]
fn foreground_https_post_cli_resumes_from_private_blob_receipt() {
    use lngnb::id::{Id, Kind};

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);
    let fixture = fixture_data();
    let record = named_fixture("revision");
    let blob = temp.0.join("post.blob");
    fs::write(
        &blob,
        data_encoding::HEXLOWER
            .decode(fixture["blob_hex"].as_str().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    fs::write(temp.input(), record.bytes()).unwrap();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    let (token, _) = writer
        .issue_submission_token(None, Some(&[knowledge.bytes]))
        .unwrap();
    writer.finish().unwrap();
    let token_path = temp.0.join("submission-token");
    fs::write(&token_path, token.as_bytes()).unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut server = Server::configured(
        &temp,
        &[
            "--https-listen",
            "127.0.0.1:0",
            "--https-cert",
            cert.to_str().unwrap(),
            "--https-key",
            key.to_str().unwrap(),
            "--https-put",
            "restricted",
        ],
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let origin = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
        {
            let address: std::net::SocketAddr = address.parse().unwrap();
            break format!("https://localhost:{}", address.port());
        }
        assert!(
            std::time::Instant::now() < deadline,
            "HTTPS did not become ready"
        );
        thread::sleep(Duration::from_millis(10));
    };
    let state = temp.0.join("post");
    let path = state.join("post.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["record", "post", "--url", &origin, "--state-dir"])
            .arg(&state)
            .arg("--record")
            .arg(temp.input())
            .arg("--blob")
            .arg(&blob)
            .arg("--ca-file")
            .arg(&cert)
            .arg("--token-file")
            .arg(&token_path)
            .output()
            .unwrap()
    };
    let assert_complete = |output: Output| {
        assert!(
            output.status.success(),
            "{:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("retention=retained"));
        assert!(!stdout.contains("pt1_") && !stdout.contains("rs1_"));
    };
    let load = || serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap();
    assert_complete(run());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let complete = load();
    // Revision送信がサーバーで確定した直後に、クライアントが応答を失った状態。
    let mut interrupted = complete.clone();
    interrupted["record_ticket"] = serde_json::Value::Null;
    fs::write(&path, serde_json::to_vec(&interrupted).unwrap()).unwrap();
    assert_complete(run());
    let resumed = load();
    assert_eq!(resumed["blob_ticket"], complete["blob_ticket"]);
    assert_ne!(resumed["record_ticket"], complete["record_ticket"]);
    assert_complete(run());
    assert!(load() == resumed);
    server.signal("-TERM");
    assert!(server.wait().success());
    let db = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let (record_count, blob_count): (i64, i64) = db
        .query_row(
            "SELECT count(record_id),count(hold_id) FROM submission_receipts",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((record_count, blob_count), (2, 1));
}

#[test]
fn foreground_https_record_put_keeps_submission_private_and_checks_signed_scope() {
    use lngnb::id::{Id, Kind};
    use lngnb::storage::{SubmissionRateLimits, SubmissionSource};
    use std::io::{Read, Write};

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);
    let genesis = fixture();
    let revision = named_fixture("revision");
    let knowledge = Id::parse(
        Kind::Knowledge,
        fixture_data()["knowledge_id"].as_str().unwrap(),
    )
    .unwrap();
    let other = Id::random_knowledge().unwrap();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    let (allowed, _) = writer
        .issue_submission_token(None, Some(&[knowledge.bytes]))
        .unwrap();
    let (denied, _) = writer
        .issue_submission_token(None, Some(&[other.bytes]))
        .unwrap();
    let (limited, verifier) = writer.issue_submission_token(None, None).unwrap();
    let limits = SubmissionRateLimits::default();
    for _ in 0..limits.restricted_per_token {
        assert!(
            writer
                .reserve_submission_attempt(SubmissionSource::Restricted(verifier), &limits)
                .unwrap()
        );
    }
    writer.finish().unwrap();

    let origin = "https://client.example";
    let origin_header = format!("Origin: {origin}\r\n");
    let allow_origin = format!("Access-Control-Allow-Origin: {origin}\r\n");
    let start = |mode: &str| {
        let opts = [
            "--https-listen",
            "127.0.0.1:0",
            "--https-cert",
            cert.to_str().unwrap(),
            "--https-key",
            key.to_str().unwrap(),
            "--https-put",
            mode,
            "--https-allow-origin",
            origin,
        ];
        let server = Server::configured(&temp, &opts);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let address = loop {
            let log = fs::read_to_string(&server.log).unwrap();
            if let Some(address) = log
                .lines()
                .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
            {
                break address.parse().unwrap();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "HTTPS did not become ready"
            );
            thread::sleep(Duration::from_millis(10));
        };
        (server, address)
    };
    let request = |address, head: &str, bytes: &[u8]| {
        let mut client = verified_https_client(&cert, address);
        client.write_all(head.as_bytes()).unwrap();
        if !bytes.is_empty() {
            client.write_all(bytes).unwrap();
        }
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    };
    let put = |address, extra: &str, count: usize, bytes: &[u8]| {
        request(
            address,
            &format!(
                "PUT /v1/records HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/cbor\r\nContent-Length: {count}\r\n{extra}\r\n"
            ),
            bytes,
        )
    };
    let authorization = |bearer: &str| format!("Authorization: Bearer {bearer}\r\n");
    let check_receipt = |address, response: &str, record: &LocalRecord| {
        assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
        assert!(response.contains("Cache-Control: no-store\r\n"));
        let (_, json) = response.split_once("\r\n\r\n").unwrap();
        let receipt: serde_json::Value = serde_json::from_str(json).unwrap();
        let id = receipt["receipt_id"].as_str().unwrap();
        let secret = receipt["receipt_secret"].as_str().unwrap();
        assert_eq!(receipt["object_kind"], "record");
        assert_eq!(receipt["object_id"], record.id().to_string());
        assert_eq!(receipt["persisted"], true);
        assert_eq!(receipt["stage"], "received");
        assert!(receipt["expires_at"].is_null());
        assert_eq!(receipt["status_url"], format!("receipts/{id}"));
        let response = request(
            address,
            &format!(
                "GET /v1/receipts/{id} HTTP/1.1\r\nHost: localhost\r\n{}\r\n",
                authorization(secret),
            ),
            &[],
        );
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(!response.contains(secret));
        (id.to_owned(), secret.to_owned())
    };
    let (mut server, address) = start("restricted");
    let preflight = |origin: &str, method: &str, headers: &str| {
        request(
            address,
            &format!(
                "OPTIONS /v1/records HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: {method}\r\nAccess-Control-Request-Headers: {headers}\r\n\r\n"
            ),
            &[],
        )
    };
    let permitted = preflight(
        origin,
        "PUT",
        "authorization, content-type, lngnb-blob-receipt",
    );
    assert!(permitted.starts_with("HTTP/1.1 200 "));
    assert!(permitted.contains(&allow_origin));
    assert!(permitted.contains("Access-Control-Allow-Methods: PUT\r\n"));
    assert!(
        permitted.contains("authorization, content-type, lngnb-knowledge-id, lngnb-blob-receipt")
    );
    assert!(!permitted.contains("Access-Control-Allow-Credentials"));
    for denied in [
        preflight("null", "PUT", "content-type"),
        preflight("https://other.example", "PUT", "content-type"),
        preflight(origin, "DELETE", "content-type"),
        preflight(origin, "PUT", "x-unknown"),
    ] {
        assert!(denied.starts_with("HTTP/1.1 403 "));
        assert!(!denied.contains("Access-Control-Allow-Origin"));
    }
    let no_bearer = put(address, &origin_header, genesis.bytes().len(), &[]);
    assert!(no_bearer.starts_with("HTTP/1.1 401 "));
    assert!(no_bearer.contains(&allow_origin));
    assert!(put(address, "", genesis.bytes().len(), &[]).starts_with("HTTP/1.1 401 "));
    assert!(
        put(
            address,
            &authorization(&limited),
            genesis.bytes().len(),
            &[]
        )
        .starts_with("HTTP/1.1 429 ")
    );
    let forged_scope = format!("{}LNGNB-Knowledge-ID: {other}\r\n", authorization(&denied));
    assert!(
        put(
            address,
            &forged_scope,
            genesis.bytes().len(),
            genesis.bytes()
        )
        .starts_with("HTTP/1.1 403 ")
    );
    let credential = authorization(&allowed);
    assert!(
        put(address, &credential, lngnb::cbor::MAX_RECORD + 1, &[]).starts_with("HTTP/1.1 413 ")
    );
    assert!(put(address, &credential, 1, &[0xff]).starts_with("HTTP/1.1 400 "));
    let accepted = put(
        address,
        &format!("{credential}{origin_header}"),
        genesis.bytes().len(),
        genesis.bytes(),
    );
    assert!(accepted.contains(&allow_origin));
    let ticket = check_receipt(address, &accepted, &genesis);
    let receipt = request(
        address,
        &format!(
            "GET /v1/receipts/{} HTTP/1.1\r\nHost: localhost\r\n{origin_header}{}\r\n",
            ticket.0,
            authorization(&ticket.1)
        ),
        &[],
    );
    assert!(receipt.starts_with("HTTP/1.1 200 "));
    assert!(receipt.contains(&allow_origin));
    let denied = put(
        address,
        &format!("{origin_header}{origin_header}{credential}"),
        genesis.bytes().len(),
        &[],
    );
    assert!(denied.starts_with("HTTP/1.1 403 "));
    assert!(!denied.contains("Access-Control-Allow-Origin"));
    assert!(
        request(
            address,
            &format!(
                "GET /v1/records/{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                genesis.id(),
            ),
            &[]
        )
        .starts_with("HTTP/1.1 404 ")
    );
    server.signal("-TERM");
    assert!(server.wait().success());
    for path in [&server.log, &server.errors] {
        let log = fs::read_to_string(path).unwrap();
        assert!(!log.contains(&ticket.1) && !log.contains(allowed.as_str()));
    }

    let (mut server, address) = start("open");
    let retry = check_receipt(
        address,
        &put(address, "", genesis.bytes().len(), genesis.bytes()),
        &genesis,
    );
    assert_ne!(retry.0, ticket.0);
    assert_ne!(retry.1, ticket.1);
    check_receipt(
        address,
        &put(address, "", revision.bytes().len(), revision.bytes()),
        &revision,
    );
    let vector = fixture_data();
    let blob = vector["blob_id"].as_str().unwrap();
    let bytes = data_encoding::HEXLOWER
        .decode(vector["blob_hex"].as_str().unwrap().as_bytes())
        .unwrap();
    let blob_put = request(
        address,
        &format!(
            "PUT /v1/blobs/{blob} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{origin_header}\r\n",
            bytes.len()
        ),
        &bytes,
    );
    assert!(blob_put.starts_with("HTTP/1.1 202 "));
    assert!(blob_put.contains(&allow_origin));
    let (_, json) = blob_put.split_once("\r\n\r\n").unwrap();
    let blob_ticket: serde_json::Value = serde_json::from_str(json).unwrap();
    let blob_receipt = blob_ticket["receipt_id"].as_str().unwrap();
    let blob_secret = blob_ticket["receipt_secret"].as_str().unwrap();
    let header = format!("LNGNB-Blob-Receipt: {blob_receipt}.{blob_secret}\r\n");
    let wrong = format!("LNGNB-Blob-Receipt: {blob_receipt}.{}\r\n", ticket.1);
    let get_blob_receipt = format!(
        "GET /v1/receipts/{blob_receipt} HTTP/1.1\r\nHost: localhost\r\n{}\r\n",
        authorization(blob_secret),
    );
    let before = request(address, &get_blob_receipt, &[]);
    assert!(before.starts_with("HTTP/1.1 200 "));
    assert!(before.contains("\"retention\":\"temporary\""));
    let unlinked = parent_revision(&[revision.id()], &bytes);
    check_receipt(
        address,
        &put(address, "", unlinked.bytes().len(), unlinked.bytes()),
        &unlinked,
    );
    let db = rusqlite::Connection::open_with_flags(
        temp.data().join("database.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        let adopted: bool = db
            .query_row(
                "SELECT adopted FROM quarantine_records WHERE id=?1",
                [unlinked.id().bytes],
                |row| row.get(0),
            )
            .unwrap();
        if adopted {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "existing Blob was not adopted"
        );
        thread::sleep(Duration::from_millis(20));
    }
    drop(db);
    assert_eq!(request(address, &get_blob_receipt, &[]), before);
    let forbidden = put(address, &wrong, revision.bytes().len(), revision.bytes());
    assert!(forbidden.starts_with("HTTP/1.1 403 "));
    assert_eq!(
        forbidden,
        put(address, &header, genesis.bytes().len(), genesis.bytes())
    );
    let linked = put(address, &header, revision.bytes().len(), revision.bytes());
    assert!(!linked.contains(blob_secret));
    check_receipt(address, &linked, &revision);
    let after = request(address, &get_blob_receipt, &[]);
    assert!(after.starts_with("HTTP/1.1 200 "));
    let status = |reply: &str| -> serde_json::Value {
        serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    assert_eq!(status(&after)["stage"], "checked");
    assert_eq!(status(&after)["retention"], "retained");
    assert_eq!(status(&after)["expires_at"], status(&before)["expires_at"]);
    server.signal("-TERM");
    assert!(server.wait().success());
    for path in [&server.log, &server.errors] {
        assert!(!fs::read_to_string(path).unwrap().contains(blob_secret));
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert!(store.record(genesis.id()).unwrap().is_none());
    assert_eq!(
        store.quarantine_payload(revision.id()).unwrap(),
        Some(lngnb::storage::QuarantinePayload::Retained)
    );
    assert!(store.record(revision.id()).unwrap().is_none());
}

#[test]
fn document_open_checks_all_fixed_ids_over_https() {
    use lngnb::id::{Id, Kind, record_id};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let revision = parent_revision(&[], b"body");
    let refs = revision.revision_references().unwrap();
    let knowledge = refs.knowledge_id;
    let genesis = refs.genesis_record_id;
    let revision_id = revision.id();
    let wrong_knowledge = Id {
        kind: Kind::Knowledge,
        bytes: [0; 32],
    };
    let unknown = record_id(b"not retained");
    let reference =
        |knowledge, genesis, revision| format!("lngnb:1:{knowledge}:{genesis}:{revision}");
    let tls = Arc::new(lngnb::server_tls::load_server_config(&cert, &key).unwrap());
    let run = |knowledge, genesis, revision_id, status, body: &[u8]| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("https://localhost:{}/library", addr.port());
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(5);
                let socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "CLI did not connect");
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("{e}"),
                    }
                };
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let connection = rustls::ServerConnection::new(Arc::clone(&tls)).unwrap();
                let mut stream = rustls::StreamOwned::new(connection, socket);
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(
                    line,
                    format!("GET /library/v1/records/{revision_id}?genesis_id={genesis} HTTP/1.1\r\n")
                );
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    assert!(!line.starts_with("Authorization:"));
                    if line == "\r\n" { break; }
                }
                write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
                stream.flush().unwrap();
            });
            let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args([
                    "document",
                    "open",
                    "--url",
                    &base,
                    "--reference",
                    &reference(knowledge, genesis, revision_id),
                    "--ca-file",
                ])
                .arg(&cert)
                .output()
                .unwrap();
            server.join().unwrap();
            out
        })
    };
    let successful = run(knowledge, genesis, revision_id, 200, revision.bytes());
    assert!(successful.status.success(), "{:?}", successful.stderr);
    assert_eq!(successful.stdout, revision.bytes());

    let unavailable = run(knowledge, genesis, unknown, 404, &[]);
    assert_eq!(unavailable.status.code(), Some(1));
    assert!(unavailable.stdout.is_empty());
    for out in [
        run(wrong_knowledge, genesis, revision_id, 200, revision.bytes()),
        run(knowledge, unknown, revision_id, 200, revision.bytes()),
        run(knowledge, genesis, unknown, 200, revision.bytes()),
        run(knowledge, genesis, genesis, 200, fixture().bytes()),
    ] {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, unavailable.stderr);
    }

    let malformed = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args([
            "document",
            "open",
            "--url",
            "https://localhost",
            "--reference",
            "lngnb:1:short",
        ])
        .output()
        .unwrap();
    assert_eq!(malformed.status.code(), Some(2));
    assert!(malformed.stdout.is_empty());
}

#[test]
fn foreground_https_cites_public_fixed_revision_with_configured_base() {
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let genesis = fixture();
    let revision = parent_revision(&[], b"body");
    let knowledge = revision.revision_references().unwrap().knowledge_id;
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    writer.insert(&genesis).unwrap();
    writer.insert(&revision).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    writer
        .save_pin(knowledge, Some(genesis.id()), "pin")
        .unwrap();
    for record in [&genesis, &revision] {
        writer
            .save_manual_publication_change(
                record.id(),
                ManualPublicationChange::ApprovePublic,
                "test",
            )
            .unwrap();
    }
    writer.finish().unwrap();

    let mut server = Server::configured(
        &temp,
        &[
            "--https-listen",
            "127.0.0.1:0",
            "--public-base-url",
            "https://localhost:443/library",
            "--https-cert",
            cert.to_str().unwrap(),
            "--https-key",
            key.to_str().unwrap(),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let address: SocketAddr = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
        {
            break address.parse().unwrap();
        }
        assert!(Instant::now() < deadline, "HTTPS did not become ready");
        thread::sleep(Duration::from_millis(10));
    };
    let mut client = verified_https_client(&cert, address);
    write!(
        client,
        "GET /view/{knowledge}/{}/{} HTTP/1.1\r\nHost: localhost\r\nForwarded: host=unrelated.example\r\nX-Forwarded-Host: unrelated.example\r\n\r\n",
        genesis.id(),
        revision.id()
    ).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert!(response.contains(&format!(
        "lngnb:1:{knowledge}:{}:{}",
        genesis.id(),
        revision.id()
    )));
    assert!(response.contains(&format!(
        "https://localhost:443/library/view/{knowledge}/{}/{}",
        genesis.id(),
        revision.id()
    )));
    assert!(!response.contains("unrelated.example"));
    server.signal("-TERM");
    assert!(server.wait().success());
}

#[test]
fn replication_https_rehosts_fixed_versions_and_citations_after_source_stops() {
    use lngnb::{
        cbor::Value,
        citation::FixedReference,
        id::{Id, Kind, blob_id},
        record::citation_extension::{CitationEntry, add_to_metadata},
    };
    use std::{
        io::{Read, Write},
        net::SocketAddr,
        time::Instant,
    };

    let upstream = Temp::new();
    let downstream = Temp::new();
    let reversed = Temp::new();
    let cert = upstream.0.join("server.crt");
    let key = upstream.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let genesis = fixture();
    let genesis_id = genesis.id();
    let parent_bytes = b"checked parent payload";
    let child_bytes = b"checked child payload";
    let parent = parent_revision(&[], parent_bytes);
    let parent_id = parent.id();
    let knowledge = parent.revision_references().unwrap().knowledge_id;
    let mut child = parent_revision(&[parent_id], child_bytes).body().clone();
    let Value::Map(fields) = &mut child else {
        panic!("body map")
    };
    let metadata = &mut fields
        .iter_mut()
        .find(|(name, _)| name == "metadata")
        .unwrap()
        .1;
    add_to_metadata(
        metadata,
        vec![CitationEntry {
            target: FixedReference::new(knowledge, genesis_id, parent_id).unwrap(),
            intent: Some("reference".into()),
        }],
    )
    .unwrap();
    let child = fixture_sign(child);
    let child_id = child.id();

    let citing_bytes = b"independent citing document";
    let citing_knowledge = Id {
        kind: Kind::Knowledge,
        bytes: [42; 32],
    };
    let seed: [u8; 32] = data_encoding::HEXLOWER
        .decode(fixture_data()["seed_hex"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    // A13公開試験seed。運用の署名には使用しない。
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut citing_genesis_body = genesis.body().clone();
    let Value::Map(fields) = &mut citing_genesis_body else {
        panic!("Genesis body")
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == "knowledge_id")
        .unwrap()
        .1 = Value::Bytes(citing_knowledge.bytes.to_vec());
    let citing_genesis = LocalRecord::sign(citing_genesis_body, &signer).unwrap();
    let mut citing_body = blob_revision(citing_bytes).body().clone();
    let Value::Map(fields) = &mut citing_body else {
        panic!("Revision body")
    };
    for (key, id) in [
        ("knowledge_id", citing_knowledge),
        ("genesis_record_id", citing_genesis.id()),
    ] {
        fields.iter_mut().find(|(name, _)| name == key).unwrap().1 =
            Value::Bytes(id.bytes.to_vec());
    }
    let metadata = &mut fields
        .iter_mut()
        .find(|(name, _)| name == "metadata")
        .unwrap()
        .1;
    add_to_metadata(
        metadata,
        vec![CitationEntry {
            target: FixedReference::new(knowledge, genesis_id, parent_id).unwrap(),
            intent: None,
        }],
    )
    .unwrap();
    let citing = LocalRecord::sign(citing_body, &signer).unwrap();
    let citing_id = citing.id();
    let scheduled_reference = FixedReference::new(citing_knowledge, citing_genesis.id(), citing_id)
        .unwrap()
        .to_string();
    let reference = FixedReference::new(knowledge, genesis_id, child_id)
        .unwrap()
        .to_string();
    let (knowledge, genesis_arg) = (knowledge.to_string(), genesis_id.to_string());
    let selection = ["--knowledge-id", &knowledge, "--genesis-id", &genesis_arg];
    let (citing_knowledge, citing_genesis_arg) = (
        citing_knowledge.to_string(),
        citing_genesis.id().to_string(),
    );
    let citing_selection = [
        "--knowledge-id",
        &citing_knowledge,
        "--genesis-id",
        &citing_genesis_arg,
    ];

    let invoke = |temp: &Temp, group: &str, action: &str, arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args([group, action, "--data-dir"])
            .arg(temp.data())
            .args(arguments)
            .output()
            .unwrap()
    };
    let good = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let source = |temp, action, arguments: &[&str]| {
        let mut args = vec!["--name", "upstream"];
        args.extend_from_slice(arguments);
        let response = invoke(temp, "admin", action, &args);
        assert!(
            response.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&response.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&response.stdout).unwrap()
    };
    let publish = |temp, record: Id| {
        good(invoke(
            temp,
            "record",
            "approve-publication",
            &[
                "--record-id",
                &record.to_string(),
                "--mode",
                "public",
                "--reason",
                "test",
            ],
        ));
    };
    let pin = |temp, selection: &[&str]| {
        let mut args = selection.to_vec();
        args.extend(["--reason", "test"]);
        good(invoke(temp, "record", "pin", &args));
    };
    let serve = |temp| {
        let server = Server::configured(
            temp,
            &[
                "--https-listen",
                "127.0.0.1:0",
                "--https-cert",
                cert.to_str().unwrap(),
                "--https-key",
                key.to_str().unwrap(),
            ],
        );
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let log = fs::read_to_string(&server.log).unwrap();
            if let Some(address) = log
                .lines()
                .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
            {
                return (server, address.parse::<SocketAddr>().unwrap());
            }
            assert!(Instant::now() < until, "HTTPS did not become ready");
            thread::sleep(Duration::from_millis(10));
        }
    };
    let url = |address: SocketAddr| format!("https://localhost:{}", address.port());
    let mut scope = selection.to_vec();
    scope.extend([
        "--mode",
        "with_payloads",
        "--ca-file",
        cert.to_str().unwrap(),
    ]);
    let mut citing_scope = citing_selection.to_vec();
    citing_scope.extend([
        "--mode",
        "with_payloads",
        "--ca-file",
        cert.to_str().unwrap(),
    ]);
    let fetch_for = |temp, action, id: Id, scope: &[&str]| {
        let mut args = scope.to_vec();
        let record = id.to_string();
        args.extend(["--record-id", &record]);
        source(temp, action, &args)
    };
    let fetch = |temp, action, id| fetch_for(temp, action, id, &scope);
    let fetch_citing = |temp, action, id| fetch_for(temp, action, id, &citing_scope);

    // 送信元のfixtureだけを初期投入し、公開設定と複製は通常のCLI・HTTPSで操作する。
    let mut writer = RecordStore::initialize(&upstream.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    for record in [&genesis, &parent, &child, &citing_genesis, &citing] {
        writer.insert(record).unwrap();
    }
    for bytes in [
        parent_bytes.as_slice(),
        child_bytes.as_slice(),
        citing_bytes.as_slice(),
    ] {
        writer.put_blob(blob_id(bytes), bytes).unwrap();
    }
    writer.finish().unwrap();
    let mut manager = Server::start(&upstream);
    pin(&upstream, &selection);
    pin(&upstream, &citing_selection);
    publish(&upstream, genesis_id);
    publish(&upstream, child_id);
    publish(&upstream, citing_genesis.id());
    publish(&upstream, citing_id);
    manager.signal("-TERM");
    assert!(manager.wait().success());
    let (mut origin, address) = serve(&upstream);
    for temp in [&downstream, &reversed] {
        good(invoke(temp, "data", "init", &[]));
        source(
            temp,
            "source-register",
            &["--url", &url(address), "--allow-loopback-ip", "127.0.0.1"],
        );
    }
    let transfer_citing = |temp| {
        source(temp, "source-save-listing", &citing_scope);
        for id in [citing_genesis.id(), citing_id] {
            fetch_citing(temp, "source-fetch-record", id);
        }
        assert_eq!(
            fetch_citing(temp, "source-fetch-blob", citing_id)["outcome"],
            "blob_stored"
        );
    };
    transfer_citing(&reversed);
    let before_parent = source(&downstream, "source-save-listing", &scope);
    assert!(
        !before_parent["record_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| *id == parent_id.to_string())
    );
    fetch(&downstream, "source-fetch-record", genesis_id);
    fetch(&downstream, "source-fetch-record", child_id);
    publish(&upstream, parent_id);
    assert_eq!(
        fetch(&downstream, "source-parent-step", child_id)["outcome"],
        "parent_stored"
    );
    assert_eq!(
        fetch(&downstream, "source-parent-step", child_id)["outcome"],
        "parent_search_drained"
    );

    for temp in [&downstream, &reversed] {
        source(temp, "source-save-listing", &scope);
    }
    for id in [genesis_id, parent_id, child_id] {
        fetch(&reversed, "source-fetch-record", id);
    }
    for (temp, order) in [
        (&downstream, [child_id, parent_id]),
        (&reversed, [parent_id, child_id]),
    ] {
        for record in order {
            assert_eq!(
                fetch(temp, "source-fetch-blob", record)["outcome"],
                "blob_stored"
            );
        }
    }
    let status_args = [&selection[..], &["--mode", "with_payloads"]].concat();
    let retained = source(&downstream, "source-status", &status_args);
    assert_eq!(retained["records_complete"], true);
    assert_eq!(retained["payloads_complete"], true);
    assert_eq!(retained["missing_payloads"], 0);
    assert_eq!(retained["validation_complete"], false);

    let scheduled = [
        &citing_selection[..],
        &["--scope", "public", "--mode", "with_payloads"],
    ]
    .concat();
    let enable = [&scheduled[..], &["--interval-seconds", "3600"]].concat();
    source(&downstream, "source-schedule-enable", &enable);
    let worker_args = [
        &scheduled[..],
        &["--name", "upstream", "--ca-file", cert.to_str().unwrap()],
    ]
    .concat();
    let await_outcome = |worker: &mut Server, expected: &str| {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let log = fs::read_to_string(&worker.log).unwrap();
            if let Some(report) = log
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find(|report| report["outcome"] == expected)
            {
                return report;
            }
            assert!(
                worker.child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "waiting for {expected}: {log} {}",
                fs::read_to_string(&worker.errors).unwrap()
            );
            thread::sleep(Duration::from_millis(50));
        }
    };
    let mut first = Server::spawn_admin(&downstream, "source-schedule-run", &worker_args);
    assert_eq!(
        await_outcome(&mut first, "listing_saved")["record_id_count"],
        2
    );
    first.signal("-TERM");
    assert!(first.wait().success());

    let mut resumed = Server::spawn_admin(&downstream, "source-schedule-run", &worker_args);
    let checked = await_outcome(&mut resumed, "validation_complete");
    assert_eq!(checked["validation_counts"]["valid"], 2);
    resumed.signal("-TERM");
    assert!(resumed.wait().success());
    let reports = fs::read_to_string(&resumed.log).unwrap();
    let outcomes: Vec<_> = reports
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|report| report["outcome"].as_str().unwrap().to_owned())
        .collect();
    assert!(!outcomes.iter().any(|outcome| outcome == "listing_saved"));
    assert!(outcomes.iter().any(|outcome| outcome == "payload_stored"));
    let status = source(&downstream, "source-status", &scheduled);
    for field in [
        "listing_complete",
        "records_complete",
        "payloads_complete",
        "validation_complete",
    ] {
        assert_eq!(status[field], true, "{field}");
    }
    source(&downstream, "source-schedule-disable", &scheduled);
    origin.signal("-TERM");
    assert!(origin.wait().success());

    let request = |address, path: &str| {
        let mut client = verified_https_client(&cert, address);
        write!(client, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{path}: {}",
            String::from_utf8_lossy(response.split(|&byte| byte == b'\r').next().unwrap())
        );
        let body = response
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap()
            + 4;
        response.split_off(body)
    };
    let links = |address, record, direction| {
        serde_json::from_slice::<serde_json::Value>(&request(
            address,
            &format!(
                "/v1/records/{record}/{direction}?knowledge_id={knowledge}&genesis_id={genesis_id}"
            ),
        ))
        .unwrap()
    };

    for temp in [&downstream, &reversed] {
        let mut manager = Server::start(temp);
        pin(temp, &selection);
        pin(temp, &citing_selection);
        publish(temp, genesis_id);
        publish(temp, child_id);
        publish(temp, citing_genesis.id());
        publish(temp, citing_id);
        manager.signal("-TERM");
        assert!(manager.wait().success());
        let (mut serving, address) = serve(temp);
        for (fixed, bytes) in [
            (&reference, child.bytes()),
            (&scheduled_reference, citing.bytes()),
        ] {
            let opened = good(
                Command::new(env!("CARGO_BIN_EXE_lngnb"))
                    .args([
                        "document",
                        "open",
                        "--url",
                        &url(address),
                        "--reference",
                        fixed,
                        "--ca-file",
                        cert.to_str().unwrap(),
                    ])
                    .output()
                    .unwrap(),
            );
            assert_eq!(opened, bytes);
        }
        assert_eq!(
            request(
                address,
                &format!(
                    "/v1/blobs/{}?genesis_id={citing_genesis_arg}",
                    blob_id(citing_bytes)
                )
            ),
            citing_bytes
        );
        assert_eq!(
            request(
                address,
                &format!("/v1/blobs/{}?genesis_id={genesis_id}", blob_id(child_bytes))
            ),
            child_bytes
        );
        assert_eq!(links(address, child_id, "citations")["count"], "0");
        publish(temp, parent_id);
        assert_eq!(
            links(address, child_id, "citations")["items"][0]["revision_record_id"],
            parent_id.to_string()
        );
        let cited_by = links(address, parent_id, "cited-by");
        assert_eq!(cited_by["count"], "1");
        assert_eq!(
            cited_by["items"][0]["revision_record_id"],
            citing_id.to_string()
        );
        serving.signal("-TERM");
        assert!(serving.wait().success());

        assert_eq!(
            fetch_citing(temp, "source-fetch-record", citing_id)["outcome"],
            "record_already_stored"
        );
        assert_eq!(
            fetch_citing(temp, "source-fetch-blob", citing_id)["outcome"],
            "blob_already_stored"
        );
        let complete = source(temp, "source-status", &status_args);
        assert_eq!(complete["records_complete"], true);
        assert_eq!(complete["payloads_complete"], true);
        assert_eq!(complete["validation_complete"], true);
        let (mut restarted, address) = serve(temp);
        let live = source(temp, "source-status-live", &status_args);
        assert_eq!(live["listing_complete"], complete["listing_complete"]);
        assert_eq!(live["listed_count"], complete["listed_count"]);
        assert_eq!(
            live["freshness"]["last_success_at"],
            complete["freshness"]["last_success_at"]
        );
        assert_eq!(live["freshness"]["last_attempt_result"], "success");
        for field in [
            "records_complete",
            "payloads_complete",
            "validation_complete",
            "validation",
            "missing_records",
            "missing_payloads",
        ] {
            assert_eq!(live[field], complete[field], "{field}");
        }
        assert_eq!(live["coverage_unavailable"], false);
        let public: serde_json::Value = serde_json::from_slice(&request(
            address,
            &format!("/v1/knowledge/{knowledge}/resolve"),
        ))
        .unwrap();
        assert_eq!(public["completeness"]["scopes"], serde_json::json!([]));
        assert_eq!(public["freshness"]["sources"], serde_json::json!([]));

        let dir = fs::File::open(temp.data()).unwrap();
        let path = PathBuf::from(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&dir)
        ))
        .join("admin-source-status.sock");
        let mut malformed = std::os::unix::net::UnixStream::connect(path).unwrap();
        malformed.write_all(b"LNS\x01\0\0\0\0").unwrap();
        drop(malformed);
        assert_eq!(
            source(temp, "source-status-live", &status_args)["listed_count"],
            complete["listed_count"]
        );
        let after = links(address, parent_id, "cited-by");
        assert_eq!(after["count"], cited_by["count"]);
        assert_eq!(after["items"], cited_by["items"]);
        restarted.signal("-TERM");
        assert!(restarted.wait().success());
        assert!(!temp.data().join("admin-source-status.sock").exists());
    }

    let opted = [&status_args[..], &["--scope", "public"]].concat();
    let status = source(&downstream, "source-status", &status_args);
    assert_eq!(
        source(&downstream, "source-freshness-allow", &opted)["changed"],
        true
    );
    let public_records = source(&downstream, "source-public-record-step", &opted);
    assert_eq!(public_records["coverage"], "complete");
    assert_eq!(
        public_records["listed_processed"],
        public_records["listed_count"]
    );
    let public_payload = source(&downstream, "source-public-payload-step", &opted);
    assert_eq!(public_payload["outcome"], "uses_inline_coverage");
    assert!(public_payload["processed_count"].is_null());
    assert!(public_payload["scan_finished"].is_null());

    let resolve = |address| {
        serde_json::from_slice::<serde_json::Value>(&request(
            address,
            &format!("/v1/knowledge/{knowledge}/resolve"),
        ))
        .unwrap()
    };
    let (mut opted_in, address) = serve(&downstream);
    let exposed = resolve(address);
    let sources = exposed["freshness"]["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(
        sources[0]["last_success_at"],
        status["freshness"]["last_success_at"]
    );
    assert_eq!(sources[0]["last_attempt_result"], "success");
    assert_eq!(sources[0]["mode"], "with_payloads");
    assert_eq!(sources[0]["scope"], "public");
    assert_eq!(sources[0]["knowledge_id"], knowledge);
    assert_eq!(sources[0]["genesis_record_id"], genesis_arg);
    assert!(
        sources[0]["source_ref"]
            .as_str()
            .unwrap()
            .starts_with("sr1_")
    );
    assert!(!sources[0].to_string().contains("upstream"));
    let observed_scope = &exposed["completeness"]["scopes"][0];
    assert_eq!(observed_scope["source_ref"], sources[0]["source_ref"]);
    assert_eq!(observed_scope["listing_complete"], true);
    assert_eq!(observed_scope["records_complete"], true);
    assert_eq!(observed_scope["validation_complete"], true);
    assert_eq!(observed_scope["payloads_complete"], true);
    assert_eq!(observed_scope["missing_records"], "0");
    assert_eq!(observed_scope["missing_payloads"], "0");
    let verification: serde_json::Value = serde_json::from_slice(&request(
        address,
        &format!("/v1/records/{child_id}/verification?genesis_id={genesis_id}"),
    ))
    .unwrap();
    assert_eq!(verification["local_state"], exposed["local_state"]);
    opted_in.signal("-TERM");
    assert!(opted_in.wait().success());

    assert_eq!(
        source(&downstream, "source-freshness-revoke", &opted)["changed"],
        true
    );
    let (mut revoked, address) = serve(&downstream);
    let hidden = resolve(address);
    assert_eq!(hidden["freshness"]["sources"], serde_json::json!([]));
    assert_eq!(hidden["completeness"]["scopes"], serde_json::json!([]));
    assert_eq!(hidden["resolution"], exposed["resolution"]);
    assert_ne!(hidden["local_state"], exposed["local_state"]);
    revoked.signal("-TERM");
    assert!(revoked.wait().success());
}

#[test]
fn foreground_https_serves_verified_record_after_failed_connections() {
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange};
    use std::io::{Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpStream};
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let record = fixture();
    let id = record.id();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    writer.insert(&record).unwrap();
    let record_ticket = writer.receive_record(&record).unwrap();
    let payload = vec![0x5a; 40_000];
    let blob = lngnb::id::blob_id(&payload);
    let first = parent_revision(&[], &payload);
    let shared = parent_revision(&[first.id()], &payload);
    for revision in [&first, &shared] {
        writer.insert(revision).unwrap();
        writer
            .save_manual_publication_change(
                revision.id(),
                ManualPublicationChange::ApproveUntrusted,
                "test",
            )
            .unwrap();
    }
    writer.put_blob(blob, payload.as_slice()).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    writer
        .save_manual_publication_change(id, ManualPublicationChange::ApproveUntrusted, "test")
        .unwrap();
    writer.finish().unwrap();

    let https_args = [
        "--https-listen",
        "127.0.0.1:0",
        "--public-base-url",
        "https://localhost/library",
        "--trusted-proxy-ip",
        "127.0.0.1",
        "--https-cert",
        cert.to_str().unwrap(),
        "--https-key",
        key.to_str().unwrap(),
    ];
    let initial_args = [
        "--dev-http-listen",
        "127.0.0.1:0",
        "--https-blob-put",
        "open",
    ];
    let mut server = Server::configured(&temp, &[&initial_args[..], &https_args].concat());
    let deadline = Instant::now() + Duration::from_secs(5);
    let (address, http): (SocketAddr, SocketAddr) = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        let https = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"));
        let http = log
            .lines()
            .find_map(|line| line.strip_prefix("開発用HTTP待受け http://"));
        if let (Some(https), Some(http)) = (https, http) {
            break (https.parse().unwrap(), http.parse().unwrap());
        }
        assert!(Instant::now() < deadline, "HTTPS did not become ready");
        thread::sleep(Duration::from_millis(10));
    };
    let request = format!(
        "GET /v1/records/{id}?scope=untrusted&genesis_id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );

    let info = |address, method: &str, target: &str| {
        let mut client = verified_https_client(&cert, address);
        write!(
            client,
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    };
    let open_info = info(address, "GET", "/v1/info");
    assert!(open_info.starts_with("HTTP/1.1 200 "));
    let (_, json) = open_info.split_once("\r\n\r\n").unwrap();
    let public_info: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(
        public_info,
        serde_json::json!({
            "api_version": "lngnb-http-1",
            "record_profiles": ["lngnb-library-core-1"],
            "validation_rules": "lngnb-validation-1",
            "features": ["fixed_reference", "pull_listing", "catalog", "metadata_search", "citation_index", "staged_upload", "receipt_status"],
            "limits": {
                "max_record_bytes": "2097152", "max_blob_bytes": "16777216",
                "max_page_size": 500, "snapshot_ttl_seconds": 600
            }
        })
    );
    assert!(info(address, "GET", "/v1/info?unknown=1").starts_with("HTTP/1.1 400 "));
    assert!(info(address, "POST", "/v1/info").starts_with("HTTP/1.1 405 "));
    let catalog = info(
        address,
        "GET",
        &format!("/v1/catalog?scope=untrusted&genesis_id={id}"),
    );
    assert!(catalog.starts_with("HTTP/1.1 200 "));
    let (_, json) = catalog.split_once("\r\n\r\n").unwrap();
    let catalog: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(catalog["items"].as_array().unwrap().len(), 1);
    assert_eq!(catalog["items"][0]["revision_id"], shared.id().to_string());
    assert_eq!(catalog["items"][0]["payload_status"], "verified");
    let knowledge = shared.revision_references().unwrap().knowledge_id;
    let search = info(
        address,
        "GET",
        &format!("/v1/search?scope=untrusted&genesis_id={id}&knowledge_id={knowledge}"),
    );
    assert!(search.starts_with("HTTP/1.1 200 "));
    let (_, json) = search.split_once("\r\n\r\n").unwrap();
    let search: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(search["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        search["items"][0]["matched_revision_id"],
        shared.id().to_string()
    );

    let put_body = b"stage me";
    let put_id = lngnb::id::blob_id(put_body);
    let put = |extra: &str, data: &[u8]| {
        let mut client = verified_https_client(&cert, address);
        write!(client,"PUT /v1/blobs/{put_id} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{extra}\r\n",data.len()).unwrap();
        client.write_all(data).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    };
    assert!(put("Origin: null\r\n", put_body).starts_with("HTTP/1.1 403 "));
    let mut default_cors = verified_https_client(&cert, address);
    default_cors.write_all(
        b"OPTIONS /v1/records HTTP/1.1\r\nHost: localhost\r\nOrigin: https://client.example\r\nAccess-Control-Request-Method: GET\r\n\r\n",
    ).unwrap();
    let mut default_cors_response = String::new();
    default_cors
        .read_to_string(&mut default_cors_response)
        .unwrap();
    assert!(default_cors_response.starts_with("HTTP/1.1 405 "));
    assert!(!default_cors_response.contains("Access-Control-Allow-Origin"));
    assert!(put("", b"wrong").starts_with("HTTP/1.1 400 "));
    let accepted = put("", put_body);
    assert!(accepted.starts_with("HTTP/1.1 202 "));
    let (_, body) = accepted.split_once("\r\n\r\n").unwrap();
    let receipt: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(receipt["persisted"], true);
    assert_eq!(receipt["stage"], "staged");
    assert_eq!(receipt["object_id"], put_id.to_string());
    assert!(
        receipt["receipt_secret"]
            .as_str()
            .unwrap()
            .starts_with("rs1_")
    );
    assert!(receipt["expires_at"].as_str().unwrap().ends_with(".000Z"));
    assert_eq!(
        receipt["status_url"],
        format!("../receipts/{}", receipt["receipt_id"].as_str().unwrap())
    );
    let second = put("", put_body);
    assert!(second.starts_with("HTTP/1.1 202 "));
    let second: serde_json::Value =
        serde_json::from_str(second.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_ne!(receipt["receipt_id"], second["receipt_id"]);
    assert!(receipt["receipt_secret"] != second["receipt_secret"]);

    let receipt_target = |ticket: &serde_json::Value| {
        let relative = ticket["status_url"].as_str().unwrap();
        // PUTの /v1/blobs/{id} に対して ../ を解決する。
        format!("/v1/{}", relative.strip_prefix("../").unwrap())
    };
    let get_receipt = |address, target: &str, secret: Option<&str>| {
        let mut client = verified_https_client(&cert, address);
        write!(client, "GET {target} HTTP/1.1\r\nHost: localhost\r\n").unwrap();
        if let Some(secret) = secret {
            write!(client, "Authorization: Bearer {secret}\r\n").unwrap();
        }
        client.write_all(b"\r\n").unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    };
    let target = receipt_target(&receipt);
    let target2 = receipt_target(&second);
    let secret = receipt["receipt_secret"].as_str().unwrap();
    let secret2 = second["receipt_secret"].as_str().unwrap();
    let unavailable = get_receipt(address, &target, None);
    assert!(unavailable.starts_with("HTTP/1.1 404 "));
    assert_eq!(unavailable, get_receipt(address, &target, Some(secret2)));
    assert_eq!(unavailable, get_receipt(address, &target2, Some(secret)));
    assert_eq!(
        unavailable,
        get_receipt(
            address,
            &format!("/v1/receipts/ri1_{}", "a".repeat(52)),
            Some(secret)
        )
    );
    let record_target = format!("/v1/receipts/{}", record_ticket.id);
    assert_eq!(
        unavailable,
        get_receipt(address, &record_target, Some(secret))
    );
    assert_eq!(
        unavailable,
        get_receipt(address, &target, Some(record_ticket.secret.as_str()))
    );
    let record_status = get_receipt(address, &record_target, Some(record_ticket.secret.as_str()));
    assert!(record_status.starts_with("HTTP/1.1 200 "));
    assert!(record_status.contains("Cache-Control: no-store\r\n"));
    assert!(!record_status.contains(record_ticket.secret.as_str()));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(record_status.split_once("\r\n\r\n").unwrap().1)
            .unwrap(),
        serde_json::json!({
            "api_version": "lngnb-http-1",
            "receipt_id": record_ticket.id,
            "object_kind": "record",
            "object_id": id.to_string(),
            "stage": "received",
            "persisted": true,
            "expires_at": null,
            "status_url": format!("../receipts/{}", record_ticket.id),
            "retention": "retained",
            "record_validation": null,
            "publication": null,
            "reasons": [],
        })
    );
    let accepted_status = get_receipt(address, &target, Some(secret));
    for (ticket, reply) in [
        (&receipt, accepted_status.clone()),
        (&second, get_receipt(address, &target2, Some(secret2))),
    ] {
        assert!(reply.starts_with("HTTP/1.1 200 "));
        assert!(reply.contains("Cache-Control: no-store\r\n"));
        assert!(!reply.contains(secret) && !reply.contains(secret2));
        let value: serde_json::Value =
            serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
        let mut expected = ticket.clone();
        let fields = expected.as_object_mut().unwrap();
        fields.remove("receipt_secret");
        fields.insert("retention".into(), "temporary".into());
        fields.insert("record_validation".into(), serde_json::Value::Null);
        fields.insert("publication".into(), serde_json::Value::Null);
        fields.insert("reasons".into(), serde_json::json!([]));
        assert_eq!(value, expected);
    }
    let mut plain_receipt = connect_https_socket(http);
    write!(
        plain_receipt,
        "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )
    .unwrap();
    let mut denied_receipt = String::new();
    plain_receipt.read_to_string(&mut denied_receipt).unwrap();
    assert_eq!(unavailable, denied_receipt);

    let mut plain = connect_https_socket(address);
    plain.write_all(request.as_bytes()).unwrap();
    plain.shutdown(Shutdown::Write).unwrap();
    let mut rejected = Vec::new();
    match plain.read_to_end(&mut rejected) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("plaintext connection was not closed: {error}"),
    }
    assert!(!rejected.windows(8).any(|bytes| bytes == b"HTTP/1.1"));

    let stalled = connect_https_socket(address);
    let mut wrong_host = verified_https_client(&cert, address);
    let wrong_request = request.replace(
        "Host: localhost\r\n",
        "Host: other.example\r\nForwarded: host=localhost\r\nX-Forwarded-Host: localhost\r\n",
    );
    wrong_host.write_all(wrong_request.as_bytes()).unwrap();
    let mut denied = Vec::new();
    wrong_host.read_to_end(&mut denied).unwrap();
    assert!(denied.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));

    let mut client = verified_https_client(&cert, address);
    client.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(client.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let body = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap()
        + 4;
    let cbor_headers = std::str::from_utf8(&response[..body]).unwrap().to_owned();
    assert_eq!(&response[body..], record.bytes());
    assert_eq!((&stalled).read(&mut [0]).unwrap(), 0);
    let mut development = connect_https_socket(http);
    development.write_all(request.as_bytes()).unwrap();
    response.clear();
    development.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(probe_cli(&temp.data()).status.success());

    let get_blob = |target| {
        let mut client = verified_https_client(&cert, address);
        write!(
            client,
            "GET /v1/blobs/{target}?scope=untrusted&genesis_id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        response
    };
    let verification = |target| {
        let mut client = verified_https_client(&cert, address);
        write!(
            client,
            "GET /v1/records/{target}/verification?scope=untrusted&genesis_id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        response
    };
    let mut revision_reference = String::new();
    for (target, status) in [
        (id, serde_json::Value::Null),
        (first.id(), "verified".into()),
    ] {
        let response = verification(target);
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let start = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body: serde_json::Value = serde_json::from_slice(&response[start..]).unwrap();
        if target == id {
            let knowledge = body["knowledge_id"].as_str().unwrap();
            let mut client = verified_https_client(&cert, address);
            write!(client, "GET /v1/knowledge/{knowledge}?scope=untrusted&genesis_id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
            let start = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let metadata: serde_json::Value = serde_json::from_slice(&response[start..]).unwrap();
            assert_eq!(
                metadata,
                serde_json::json!({"knowledge_id":knowledge,"genesis_record_id":id.to_string(),"api_version":"lngnb-http-1","scope":"untrusted","trust_anchor":"untrusted","publisher_verified":false,"heads":[shared.id().to_string()],"local_state":body["local_state"]})
            );
            let query = |target: &str| {
                let mut client = verified_https_client(&cert, address);
                write!(
                    client,
                    "GET /v1/knowledge/{target} HTTP/1.1\r\nHost: localhost\r\n\r\n"
                )
                .unwrap();
                let mut response = Vec::new();
                client.read_to_end(&mut response).unwrap();
                response
            };
            let listing = query(&format!(
                "{knowledge}/records?scope=untrusted&genesis_id={id}&page_size=2"
            ));
            assert!(listing.starts_with(b"HTTP/1.1 200 OK\r\n"));
            let start = listing.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let list: serde_json::Value = serde_json::from_slice(&listing[start..]).unwrap();
            assert_eq!(list["record_ids"].as_array().unwrap().len(), 2);
            let last = query(&format!(
                "{knowledge}/records?scope=untrusted&genesis_id={id}&page_size=2&snapshot_id={}&cursor={}",
                list["snapshot_id"].as_str().unwrap(),
                list["next_cursor"].as_str().unwrap()
            ));
            assert!(last.starts_with(b"HTTP/1.1 200 OK\r\n"));
            let start = last.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let last: serde_json::Value = serde_json::from_slice(&last[start..]).unwrap();
            assert_eq!(last["listing_complete"], true);
            assert_eq!(last["record_ids"].as_array().unwrap().len(), 1);
            let resolved = query(&format!(
                "{knowledge}/resolve?scope=untrusted&genesis_id={id}"
            ));
            assert!(resolved.starts_with(b"HTTP/1.1 200 OK\r\n"));
            let start = resolved.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let resolved: serde_json::Value = serde_json::from_slice(&resolved[start..]).unwrap();
            assert_eq!(resolved["local_state"], metadata["local_state"]);
            assert_eq!(resolved["resolution"]["heads"], metadata["heads"]);
            assert_eq!(resolved["resolution"]["status"], "single");
            assert_eq!(
                resolved["verification"]["revisions"],
                serde_json::json!([{
                    "revision_id":shared.id().to_string(),"record_validation":"valid",
                    "publisher_verified":false,"payload_status":"verified","reasons":[]
                }])
            );
            assert_eq!(
                resolved["completeness"],
                serde_json::json!({"world_complete":false,"scopes":[]})
            );
            assert_eq!(resolved["freshness"], serde_json::json!({"sources":[]}));
            let unavailable = query(knowledge);
            assert_eq!(unavailable, query(&format!("{knowledge}/resolve")));
            assert!(unavailable.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
            let missing = lngnb::id::Id {
                kind: lngnb::id::Kind::Knowledge,
                bytes: [0; 32],
            };
            assert_eq!(unavailable, query(&missing.to_string()));
            assert_eq!(
                unavailable,
                query(&format!(
                    "{knowledge}?scope=untrusted&genesis_id={}",
                    shared.id()
                ))
            );
            assert!(
                query(&format!("{knowledge}?scope=untrusted"))
                    .starts_with(b"HTTP/1.1 400 Bad Request\r\n")
            );
            let state = &body["local_state"];
            for (header, value) in [
                ("LNGNB-State-Namespace", &state["namespace"]),
                ("LNGNB-State-Generation", &state["generation"]),
                ("LNGNB-State-Scope", &state["scope"]),
                ("LNGNB-Knowledge-ID", &body["knowledge_id"]),
                ("LNGNB-Genesis-ID", &body["genesis_record_id"]),
            ] {
                let expected = format!("{header}: {}", value.as_str().unwrap());
                assert_eq!(
                    cbor_headers
                        .lines()
                        .filter(|line| *line == expected)
                        .count(),
                    1
                );
            }
        }
        if target == first.id() {
            revision_reference = body["evaluation_ref"].as_str().unwrap().to_owned();
        }
        assert_eq!(body["record_id"], target.to_string());
        assert_eq!(body["payload_status"], status);
        assert_eq!(body["reasons"], serde_json::json!([]));
        assert_eq!(body["trust_anchor"], "untrusted");
        assert_eq!(body["local_state"]["candidate_genesis_id"], id.to_string());
        assert_eq!(
            body["evaluation_ref"],
            format!(
                "lngnb-eval:1:{}:{}:untrusted:{id}:{}",
                body["local_state"]["namespace"].as_str().unwrap(),
                body["knowledge_id"].as_str().unwrap(),
                body["local_state"]["generation"].as_str().unwrap()
            )
        );
    }
    for revision in [&first, &shared] {
        let response = get_blob(blob);
        let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let header = std::str::from_utf8(&response[..split]).unwrap();
        assert!(header.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(header.contains("Content-Disposition: attachment\r\n"));
        assert!(header.contains("X-Content-Type-Options: nosniff\r\n"));
        assert_eq!(&response[split..], payload.as_slice());
        assert!(
            Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["record", "revoke-publication", "--data-dir"])
                .arg(temp.data())
                .arg("--record-id")
                .arg(revision.id().to_string())
                .args(["--reason", "test"])
                .status()
                .unwrap()
                .success()
        );
    }
    let revoked = verification(first.id());
    assert!(revoked.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    assert_eq!(revoked, verification(lngnb::id::record_id(b"missing")));
    let hidden = get_blob(blob);
    assert!(hidden.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    assert_eq!(hidden, get_blob(lngnb::id::blob_id(b"missing")));

    let wait_for_reload = |log_path: &Path, message: &str| {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            if fs::read_to_string(log_path)
                .unwrap()
                .lines()
                .any(|line| line == message)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "reload result missing: {message}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    };

    let old_certificate = fs::read(&cert).unwrap();
    generate_https_certificate(&cert, &key);
    assert_ne!(fs::read(&cert).unwrap(), old_certificate);
    server.signal("-HUP");
    wait_for_reload(&server.log, "HTTPS証明書と秘密鍵を再読込みしました。");
    let mut rotated = verified_https_client(&cert, address);
    rotated.write_all(request.as_bytes()).unwrap();
    response.clear();
    rotated.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(&response[body..], record.bytes());

    fs::remove_file(&key).unwrap();
    server.signal("-HUP");
    wait_for_reload(
        &server.log,
        "HTTPS証明書または秘密鍵の再読込みに失敗し、HTTPS待受けを停止しました。",
    );
    assert_eq!(
        TcpStream::connect_timeout(&address, Duration::from_secs(2))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert!(probe_cli(&temp.data()).status.success());
    let mut development = connect_https_socket(http);
    development.write_all(request.as_bytes()).unwrap();
    response.clear();
    development.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));

    server.signal("-TERM");
    assert!(server.wait().success());
    for path in [&server.log, &server.errors] {
        let log = fs::read_to_string(path).unwrap();
        assert!(!log.contains(secret) && !log.contains(secret2));
        assert!(!log.contains(record_ticket.secret.as_str()));
    }
    generate_https_certificate(&cert, &key);
    let origin_options = ["--https-allow-origin", "https://client.example"];
    let restart_started = Instant::now();
    let mut restarted = Server::configured(&temp, &[&https_args[..], &origin_options].concat());
    let deadline = Instant::now() + Duration::from_secs(5);
    let restarted_address = loop {
        let log = fs::read_to_string(&restarted.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
        {
            break address.parse().unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "HTTPS did not become ready after restart"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(
        restart_started.elapsed() >= Duration::from_secs(1),
        "HTTPS became ready before the previous GET window expired",
    );
    let read_only_info = info(restarted_address, "GET", "/v1/info");
    assert!(read_only_info.starts_with("HTTP/1.1 200 "));
    let (_, json) = read_only_info.split_once("\r\n\r\n").unwrap();
    let current_info: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(
        current_info["features"],
        serde_json::json!([
            "fixed_reference",
            "pull_listing",
            "catalog",
            "metadata_search",
            "citation_index",
            "receipt_status"
        ])
    );
    assert_eq!(current_info["limits"], public_info["limits"]);
    let mut read_only_cors = verified_https_client(&cert, restarted_address);
    read_only_cors.write_all(
        b"OPTIONS /v1/records HTTP/1.1\r\nHost: localhost\r\nOrigin: https://client.example\r\nAccess-Control-Request-Method: PUT\r\n\r\n",
    ).unwrap();
    let mut read_only_cors_response = String::new();
    read_only_cors
        .read_to_string(&mut read_only_cors_response)
        .unwrap();
    assert!(read_only_cors_response.starts_with("HTTP/1.1 403 "));
    assert!(!read_only_cors_response.contains("Access-Control-Allow-Origin"));

    let mut get_cors = verified_https_client(&cert, restarted_address);
    let get_cors_request = request.strip_suffix("\r\n").unwrap();
    write!(
        get_cors,
        "{get_cors_request}Origin: https://client.example\r\n\r\n"
    )
    .unwrap();
    let mut cors_response = Vec::new();
    get_cors.read_to_end(&mut cors_response).unwrap();
    let header_end = cors_response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap();
    let cors_headers = std::str::from_utf8(&cors_response[..header_end]).unwrap();
    assert!(cors_headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(cors_headers.contains("Access-Control-Allow-Origin: https://client.example"));
    assert_eq!(&cors_response[header_end + 4..], record.bytes());

    for path in ["/v1/records".to_owned(), format!("/v1/blobs/{put_id}")] {
        let mut client = verified_https_client(&cert, restarted_address);
        write!(
            client,
            "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(response.contains("\r\nAllow: GET\r\n"));
    }
    assert_eq!(
        accepted_status,
        get_receipt(restarted_address, &target, Some(secret))
    );
    assert_eq!(
        record_status,
        get_receipt(
            restarted_address,
            &record_target,
            Some(record_ticket.secret.as_str())
        )
    );
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    for path in [&restarted.log, &restarted.errors] {
        let log = fs::read_to_string(path).unwrap();
        assert!(!log.contains(secret) && !log.contains(secret2));
        assert!(!log.contains(record_ticket.secret.as_str()));
    }
    let history = |reference: &str| {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "evaluation-history", "--data-dir"])
            .arg(temp.data())
            .args(["--evaluation-ref", reference, "--record-id"])
            .arg(first.id().to_string())
            .output()
            .unwrap()
    };
    let past = history(&revision_reference);
    assert!(past.status.success());
    let saved: serde_json::Value = serde_json::from_slice(&past.stdout).unwrap();
    assert_eq!(saved["payload_status"], "verified");
    assert_eq!(saved["record_id"], first.id().to_string());
    let (prefix, _) = revision_reference.rsplit_once(':').unwrap();
    for suffix in ["0", "01", "9223372036854775807"] {
        let denied = history(&format!("{prefix}:{suffix}"));
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

#[test]
fn https_and_loopback_publication_revoke_discards_prepared_record_and_state_responses() {
    use lngnb::fixed_record_http::{FixedRecordHttpsListener, FixedRecordLoopbackListener};
    use lngnb::storage::admin_transport::Listener;
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange};
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);
    let record = fixture();
    let id = record.id();
    let data = fixture_data();
    let knowledge = data["knowledge_id"].as_str().unwrap();
    let paths = [
        format!("/v1/records/{id}"),
        format!("/v1/records/{id}/verification"),
        format!("/v1/knowledge/{knowledge}/resolve"),
        format!("/v1/knowledge/{knowledge}/records"),
    ];
    let mut https = FixedRecordHttpsListener::bind(
        ([127, 0, 0, 1], 0).into(),
        lngnb::server_tls::load_server_config(&cert, &key).unwrap(),
        None,
    )
    .unwrap();
    https.enable_interruptible_response_send();
    let address = https.local_addr().unwrap();
    let mut http = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
    http.enable_interruptible_response_send();
    let http_address = http.local_addr().unwrap();
    for (index, path) in paths.iter().enumerate() {
        let store = if index == 0 {
            RecordStore::initialize(&temp.data(), Limits::default()).unwrap()
        } else {
            RecordStore::open(&temp.data(), Limits::default()).unwrap()
        };
        let mut writer = store.begin().unwrap();
        if index == 0 {
            writer.insert(&record).unwrap();
            writer.revalidate(EvaluationLimits::default()).unwrap();
        }
        writer
            .save_manual_publication_change(id, ManualPublicationChange::ApproveUntrusted, "test")
            .unwrap();
        let mut listener =
            Listener::bind_writer(writer, lngnb::cbor::MAX_RECORD, Duration::from_secs(3)).unwrap();

        let request = format!(
            "GET {path}?scope=untrusted&genesis_id={id} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        let mut client = verified_https_client(&cert, address);
        let first_request = request.clone();
        let first = thread::spawn(move || {
            client.write_all(first_request.as_bytes()).unwrap();
            let mut received = Vec::new();
            if let Err(error) = client.read_to_end(&mut received) {
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
            }
            received
        });
        listener
            .serve_https(&mut https, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(https.response_send_pending(), "{path}");

        let mut http_client = TcpStream::connect(http_address).unwrap();
        http_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        http_client.write_all(request.as_bytes()).unwrap();
        listener
            .serve_loopback_http(&mut http, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(http.response_send_pending(), "{path}");

        let data_dir = temp.data();
        let revoke = thread::spawn(move || {
            Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["record", "revoke-publication", "--data-dir"])
                .arg(data_dir)
                .arg("--record-id")
                .arg(id.to_string())
                .args(["--reason", "revoke prepared response"])
                .output()
                .unwrap()
        });
        listener
            .accept_for(Duration::from_secs(2))
            .unwrap()
            .serve_request_with_interrupt(|| {
                https.interrupt_response_send();
                http.interrupt_response_send();
            })
            .unwrap();
        let revoked = revoke.join().unwrap();
        assert!(
            revoked.status.success(),
            "{}",
            String::from_utf8_lossy(&revoked.stderr)
        );
        assert!(!https.response_send_pending());
        assert!(first.join().unwrap().is_empty(), "{path}");
        assert!(!http.response_send_pending());
        let mut response = Vec::new();
        http_client.read_to_end(&mut response).unwrap();
        assert!(response.is_empty(), "{path}");

        let mut http_client = TcpStream::connect(http_address).unwrap();
        http_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        http_client.write_all(request.as_bytes()).unwrap();
        listener
            .serve_loopback_http(&mut http, Instant::now() + Duration::from_secs(2))
            .unwrap();
        http_client.read_to_end(&mut response).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"));

        let mut client = verified_https_client(&cert, address);
        let next = thread::spawn(move || {
            client.write_all(request.as_bytes()).unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            response
        });
        listener
            .serve_https(&mut https, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(
            next.join()
                .unwrap()
                .starts_with(b"HTTP/1.1 404 Not Found\r\n")
        );
        listener.close_writer().unwrap().finish().unwrap();
    }
}

#[test]
fn foreground_https_revoke_interrupts_stalled_blob_send() {
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange};
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let genesis = fixture();
    let payload = vec![0x5a; 16 * 1024 * 1024];
    let blob = lngnb::id::blob_id(&payload);
    let revision = parent_revision(&[], &payload);
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    for record in [&genesis, &revision] {
        writer.insert(record).unwrap();
    }
    writer.put_blob(blob, payload.as_slice()).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    for record in [&genesis, &revision] {
        writer
            .save_manual_publication_change(
                record.id(),
                ManualPublicationChange::ApproveUntrusted,
                "test",
            )
            .unwrap();
    }
    writer.finish().unwrap();

    let mut server = Server::configured(
        &temp,
        &[
            "--https-listen",
            "127.0.0.1:0",
            "--https-cert",
            cert.to_str().unwrap(),
            "--https-key",
            key.to_str().unwrap(),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let address = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
        {
            break address.parse().unwrap();
        }
        assert!(Instant::now() < deadline, "HTTPS did not become ready");
        thread::sleep(Duration::from_millis(10));
    };
    let request = format!(
        "GET /v1/blobs/{blob}?scope=untrusted&genesis_id={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        genesis.id(),
    );
    let mut slow = verified_https_client(&cert, address);
    rustix::net::sockopt::set_socket_recv_buffer_size(&slow.sock, 64 * 1024).unwrap();
    slow.write_all(request.as_bytes()).unwrap();
    let mut reader = BufReader::new(slow);
    let mut headers = String::new();
    loop {
        let before = headers.len();
        assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
        if &headers[before..] == "\r\n" {
            break;
        }
    }
    assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(headers.contains(&format!("\r\nContent-Length: {}\r\n", payload.len())));
    let mut received = vec![0; 16 * 1024];
    reader.read_exact(&mut received).unwrap();

    // A request whose headers are still arriving must be checked after revocation.
    let mut next = verified_https_client(&cert, address);
    next.write_all(&request.as_bytes()[..request.len() - 2])
        .unwrap();

    // Keep the receive window small and stop reading until the management request finishes.
    let revoke_start = Instant::now();
    let revoke = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["record", "revoke-publication", "--data-dir"])
        .arg(temp.data())
        .arg("--record-id")
        .arg(revision.id().to_string())
        .args(["--reason", "revoke during a slow download"])
        .output()
        .unwrap();
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    assert!(
        revoke_start.elapsed() < Duration::from_millis(1500),
        "revocation waited for the HTTPS send deadline"
    );

    next.write_all(b"\r\n").unwrap();

    // The old connection can still contain bytes handed off before revocation.
    if let Err(error) = reader.read_to_end(&mut received) {
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
    }
    assert!(received.len() < payload.len());
    assert!(payload.starts_with(&received));

    let mut response = Vec::new();
    next.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    server.signal("-TERM");
    assert!(server.wait().success());
}

#[test]
fn foreground_https_stops_after_publication_revoke_save_failure() {
    use lngnb::storage::{EvaluationLimits, ManualPublicationChange, PublicationPermission};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Instant;

    let temp = Temp::new();
    let cert = temp.0.join("server.crt");
    let key = temp.0.join("server.key");
    generate_https_certificate(&cert, &key);

    let genesis = fixture();
    let id = genesis.id();
    let fixture = fixture_data();
    let knowledge = fixture["knowledge_id"].as_str().unwrap();
    let payload = b"shared test payload";
    let blob = lngnb::id::blob_id(payload);
    let revision = parent_revision(&[], payload);
    let other = parent_revision(&[revision.id()], payload);
    let target = revision.id();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut writer = store.begin().unwrap();
    for record in [&genesis, &revision, &other] {
        writer.insert(record).unwrap();
    }
    writer.put_blob(blob, payload.as_slice()).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    for record in [&genesis, &revision] {
        writer
            .save_manual_publication_change(
                record.id(),
                ManualPublicationChange::ApproveUntrusted,
                "test",
            )
            .unwrap();
    }
    writer.finish().unwrap();

    let options = [
        "--https-listen",
        "127.0.0.1:0",
        "--public-base-url",
        "https://localhost",
        "--https-cert",
        cert.to_str().unwrap(),
        "--https-key",
        key.to_str().unwrap(),
    ];
    let mut server = Server::configured(&temp, &options);
    let deadline = Instant::now() + Duration::from_secs(5);
    let address: SocketAddr = loop {
        let log = fs::read_to_string(&server.log).unwrap();
        if let Some(address) = log
            .lines()
            .find_map(|line| line.strip_prefix("HTTPS待受け https://"))
        {
            break address.parse().unwrap();
        }
        assert!(Instant::now() < deadline, "HTTPS did not become ready");
        thread::sleep(Duration::from_millis(10));
    };

    let scope = format!("scope=untrusted&genesis_id={id}");
    let get = |path: &str, query: &str| {
        let mut client = verified_https_client(&cert, address);
        write!(
            client,
            "GET {path}?{query} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let body = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        response.split_off(body)
    };
    assert_eq!(
        get(&format!("/v1/records/{target}"), &scope),
        revision.bytes()
    );
    assert_eq!(get(&format!("/v1/blobs/{blob}"), &scope), payload);
    let verification: serde_json::Value =
        serde_json::from_slice(&get(&format!("/v1/records/{target}/verification"), &scope))
            .unwrap();
    assert_eq!(verification["record_id"], target.to_string());
    assert_eq!(verification["payload_status"], "verified");
    let path = format!("/v1/knowledge/{knowledge}/records");
    let listing = format!("{scope}&page_size=1");
    let first: serde_json::Value = serde_json::from_slice(&get(&path, &listing)).unwrap();
    let continuation = format!(
        "{listing}&snapshot_id={}&cursor={}",
        first["snapshot_id"].as_str().unwrap(),
        first["next_cursor"].as_str().unwrap(),
    );
    let last: serde_json::Value = serde_json::from_slice(&get(&path, &continuation)).unwrap();
    assert_eq!(last["listing_complete"], true);
    let mut actual = [
        first["record_ids"][0].as_str().unwrap(),
        last["record_ids"][0].as_str().unwrap(),
    ];
    actual.sort_unstable();
    let mut expected = [id.to_string(), target.to_string()];
    expected.sort_unstable();
    assert_eq!(actual, expected);

    // 停止履歴の追加後、同じtransactionの取消し行だけを失敗させる。
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER deny_publication_revoke BEFORE INSERT ON publication_changes
         WHEN NEW.decision = 'revoke' BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    drop(conn);
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["record", "revoke-publication", "--data-dir"])
        .arg(temp.data())
        .arg("--record-id")
        .arg(target.to_string())
        .args(["--reason", "test revoke failure"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert_eq!(server.wait().code(), Some(3));
    assert_eq!(
        TcpStream::connect_timeout(&address, Duration::from_secs(2))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert_review(&temp, true);

    let mut restart = Server::spawn(&temp, &options);
    assert_eq!(restart.wait().code(), Some(3));
    assert!(fs::read(&restart.log).unwrap().is_empty());
    assert_review(&temp, true);

    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    let permission = store.saved_publication_permission(target).unwrap().unwrap();
    assert_eq!(permission.permission, PublicationPermission::Untrusted);
    assert!(!permission.explicitly_stopped);
    assert_eq!(
        store.record(other.id()).unwrap().unwrap().bytes(),
        other.bytes()
    );
}

#[test]
fn foreground_server_refuses_invalid_https_before_starting_ipc() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let invalid = temp.0.join("invalid.pem");
    fs::write(&invalid, b"invalid test PEM").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args([
            "--dev-http-listen",
            "127.0.0.1:0",
            "--https-listen",
            "127.0.0.1:0",
            "--https-cert",
        ])
        .arg(&invalid)
        .arg("--https-key")
        .arg(&invalid)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!temp.data().join("admin.sock").exists());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

#[test]
fn foreground_server_refuses_missing_manual_wait_and_existing_endpoint() {
    for mode in 0..3 {
        let temp = Temp::new();
        if mode > 0 {
            let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
            if mode == 1 {
                drop(store.begin().unwrap());
            } else {
                drop(store);
                fs::write(temp.data().join("admin.sock"), b"preserve").unwrap();
            }
        }
        let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        if mode == 0 {
            assert!(!temp.data().exists());
        } else {
            assert_review(&temp, false);
            if mode == 2 {
                assert_eq!(
                    fs::read(temp.data().join("admin.sock")).unwrap(),
                    b"preserve"
                );
            }
        }
    }
}

#[test]
fn stop_during_partial_request_does_not_finish_and_restart_cannot_clear_review() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    // Linuxの送信queueが空になるまで待ち、最初のbyte消費後に停止を要求する。
    // 固定sleepでaccept/停止の順序を推測しない。公開試験入力だけを使う。
    let script = r#"import fcntl,os,signal,socket,struct,sys,termios,time
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect('/proc/self/fd/'+str(fd)+'/admin.sock')
s.sendall(b'L')
deadline=time.monotonic()+5
while struct.unpack('i',fcntl.ioctl(s,termios.TIOCOUTQ,struct.pack('i',0)))[0]:
 if time.monotonic()>deadline: raise RuntimeError('first byte not consumed')
 time.sleep(0.01)
os.kill(int(sys.argv[2]),signal.SIGTERM)
s.close()
os.close(fd)
"#;
    let status = Command::new(std::env::var_os("LNGNB_REFERENCE_PYTHON").unwrap())
        .args(["-c", script])
        .arg(temp.data())
        .arg(server.child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(server.wait().code(), Some(3));
    assert_review(&temp, false);
    assert!(temp.data().join("admin.sock").exists());
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_review(&temp, false);
}

#[test]
fn lost_response_keeps_committed_record_and_forbids_normal_shutdown() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    use std::io::Write;
    let mut stream = send_raw(&temp.data(), b"");
    // 送信前に受信側を閉じ、commit後の応答を確実に失敗させる。
    stream.shutdown(std::net::Shutdown::Read).unwrap();
    stream.write_all(&raw_record()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(server.wait().code(), Some(3));
    drop(stream);
    assert_review(&temp, true);
    assert!(temp.data().join("admin.sock").exists());
    assert!(
        !fs::read_to_string(&server.log)
            .unwrap()
            .contains("正常終了しました")
    );
}

#[test]
fn storage_failure_and_replaced_socket_never_become_clean_on_stop() {
    for sql in [true, false] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        let mut server = Server::start(&temp);
        if sql {
            let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
            conn.execute_batch("CREATE TRIGGER fail_admin BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
            drop(conn);
            drop(send_raw(&temp.data(), &raw_record()));
        } else {
            fs::remove_file(temp.data().join("admin.sock")).unwrap();
            fs::write(temp.data().join("admin.sock"), b"replacement").unwrap();
            server.signal("-TERM");
        }
        assert_eq!(server.wait().code(), Some(3));
        assert_review(&temp, false);
        if !sql {
            assert_eq!(
                fs::read(temp.data().join("admin.sock")).unwrap(),
                b"replacement"
            );
        }
    }
}

#[test]
fn killed_server_leaves_running_mark_and_socket() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    server.child.kill().unwrap();
    assert!(!server.wait().success());
    assert_review(&temp, false);
    assert!(temp.data().join("admin.sock").exists());
}

#[test]
fn ready_output_failure_preserves_unclean_state_and_endpoint() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_review(&temp, false);
    assert!(temp.data().join("admin.sock").exists());
}

#[test]
fn shutdown_output_failure_is_distinct_from_uncertain_storage() {
    use std::io::{BufRead, BufReader};
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut child = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("管理socketを開きました"));
    drop(reader); // 正常停止後の出力だけを失敗させる。
    let mut server = Server {
        child,
        log: temp.0.join("unused-output"),
        errors: temp.0.join("unused-errors"),
    };
    server.signal("-TERM");
    assert_eq!(server.wait().code(), Some(1));
    assert!(!temp.data().join("admin.sock").exists());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

#[test]
fn failed_final_clean_commit_is_not_reported_as_normal_shutdown() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_finish BEFORE UPDATE ON storage_state WHEN NEW.state='clean' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    drop(conn);
    server.signal("-TERM");
    assert_eq!(server.wait().code(), Some(3));
    assert!(!temp.data().join("admin.sock").exists());
    assert_review(&temp, false);
    assert!(
        !fs::read_to_string(&server.log)
            .unwrap()
            .contains("正常終了しました")
    );
}

#[test]
fn invalid_runtime_options_fail_before_creating_or_changing_data() {
    let temp = Temp::new();
    for initialized in [false, true] {
        if initialized {
            drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        }
        for args in [
            vec!["--request-timeout-ms", "0"],
            vec!["--request-timeout-ms", "30001"],
            vec!["--max-new-records", "10001"],
            vec!["--max-diagnostic-records", "0"],
            vec!["--startup-records-per-step", "0"],
            vec!["--startup-record-bytes-per-step", "0"],
            vec!["--startup-blob-bytes-per-step", "0"],
            vec!["--startup-blob-targets-per-step", "0"],
            vec!["--startup-record-edges-per-step", "0"],
            vec!["--startup-evaluation-records-per-step", "0"],
            vec!["--startup-record-input-timeout-ms", "0"],
            vec!["--startup-record-input-timeout-ms", "60001"],
            vec!["--startup-record-input-timeout-ms", "private"],
            vec!["--startup-record-input-timeout-ms", "01"],
            vec![
                "--startup-record-input-timeout-ms",
                "1",
                "--startup-record-input-timeout-ms",
                "2",
            ],
            vec!["--startup-blob-input-timeout-ms", "0"],
            vec!["--startup-blob-input-timeout-ms", "60001"],
            vec!["--startup-blob-input-timeout-ms", "private"],
            vec!["--startup-blob-input-timeout-ms", "01"],
            vec![
                "--startup-blob-input-timeout-ms",
                "1",
                "--startup-blob-input-timeout-ms",
                "2",
            ],
            vec!["--startup-evaluation-timeout-ms", "0"],
            vec!["--startup-evaluation-timeout-ms", "60001"],
            vec!["--startup-evaluation-timeout-ms", "private"],
            vec!["--startup-evaluation-timeout-ms", "01"],
            vec![
                "--startup-evaluation-timeout-ms",
                "1",
                "--startup-evaluation-timeout-ms",
                "2",
            ],
            vec!["--startup-inspection-timeout-ms", "0"],
            vec!["--startup-inspection-timeout-ms", "60001"],
            vec!["--startup-inspection-timeout-ms", "private"],
            vec!["--startup-inspection-timeout-ms", "01"],
            vec![
                "--startup-inspection-timeout-ms",
                "1",
                "--startup-inspection-timeout-ms",
                "2",
            ],
            vec!["--sql-inspection-timeout-ms", "0"],
            vec!["--sql-inspection-timeout-ms", "60001"],
            vec!["--sql-inspection-timeout-ms", "private"],
            vec!["--sql-inspection-timeout-ms", "01"],
            vec![
                "--sql-inspection-timeout-ms",
                "1",
                "--sql-inspection-timeout-ms",
                "2",
            ],
            vec!["--sql-inspection-callbacks", "0"],
            vec!["--sql-inspection-callbacks", "100001"],
            vec!["--sql-inspection-callbacks", "private"],
            vec!["--sql-inspection-callbacks", "01"],
            vec![
                "--sql-inspection-callbacks",
                "1",
                "--sql-inspection-callbacks",
                "2",
            ],
            vec!["--startup-evaluation-records-per-step", "33"],
            vec!["--startup-evaluation-records-per-step", "private"],
            vec!["--startup-evaluation-records-per-step", "01"],
            vec![
                "--startup-evaluation-records-per-step",
                "1",
                "--startup-evaluation-records-per-step",
                "2",
            ],
            vec!["--startup-record-edges-per-step", "100001"],
            vec!["--startup-record-edges-per-step", "private"],
            vec!["--startup-record-edges-per-step", "01"],
            vec![
                "--startup-record-edges-per-step",
                "1",
                "--startup-record-edges-per-step",
                "2",
            ],
            vec!["--startup-blob-targets-per-step", "10001"],
            vec!["--startup-blob-targets-per-step", "private"],
            vec!["--startup-blob-targets-per-step", "01"],
            vec![
                "--startup-blob-targets-per-step",
                "1",
                "--startup-blob-targets-per-step",
                "2",
            ],
            vec!["--startup-blob-bytes-per-step", "67108865"],
            vec!["--startup-blob-bytes-per-step", "private"],
            vec!["--startup-blob-bytes-per-step", "01"],
            vec![
                "--startup-blob-bytes-per-step",
                "1",
                "--startup-blob-bytes-per-step",
                "2",
            ],
            vec!["--startup-record-bytes-per-step", "67108865"],
            vec!["--startup-record-bytes-per-step", "private"],
            vec!["--startup-record-bytes-per-step", "01"],
            vec![
                "--startup-record-bytes-per-step",
                "1",
                "--startup-record-bytes-per-step",
                "2",
            ],
            vec!["--startup-records-per-step", "10001"],
            vec!["--startup-records-per-step", "private"],
            vec![
                "--startup-records-per-step",
                "1",
                "--startup-records-per-step",
                "2",
            ],
            vec!["--max-diagnostic-records", "10001"],
            vec!["--max-diagnostic-records", "private"],
            vec![
                "--max-diagnostic-records",
                "1",
                "--max-diagnostic-records",
                "2",
            ],
            vec!["--max-new-records", "private"],
            vec!["--max-new-records", "1", "--max-new-records", "2"],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["admin", "serve", "--data-dir"])
                .arg(temp.data())
                .args(args)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&out.stderr).contains("private"));
            assert!(!temp.data().join("admin.sock").exists());
            if initialized {
                let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
                assert_eq!(
                    store.startup_state().unwrap(),
                    lngnb::storage::StartupState::Clean
                );
                assert_eq!(store.generation().unwrap(), 0);
            } else {
                assert!(!temp.data().exists());
            }
        }
    }
}

#[test]
fn explicit_new_record_budget_preserves_duplicates_and_resets_on_normal_restart() {
    for exhaust in [false, true] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        fs::write(temp.input(), fixture().bytes()).unwrap();
        let mut server = Server::configured(&temp, &["--max-new-records", "1"]);
        for _ in 0..2 {
            assert!(cli(&temp.data(), &temp.input()).status.success());
        }
        let revision = named_fixture("revision");
        fs::write(temp.input(), revision.bytes()).unwrap();
        if exhaust {
            assert_eq!(cli(&temp.data(), &temp.input()).status.code(), Some(3));
            assert_eq!(server.wait().code(), Some(3));
            assert_review(&temp, true);
            let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
            assert!(store.record(revision.id()).unwrap().is_none());
        } else {
            server.signal("-TERM");
            assert!(server.wait().success());
            let log = fs::read_to_string(&server.log).unwrap();
            assert!(log.contains("request_timeout_ms: 30000\nmax_new_records: 1\n"));
            let mut restarted = Server::start(&temp);
            assert!(cli(&temp.data(), &temp.input()).status.success());
            restarted.signal("-TERM");
            assert!(restarted.wait().success());
            let log = fs::read_to_string(&restarted.log).unwrap();
            assert!(log.contains("request_timeout_ms: 30000\nmax_new_records: 10000\n"));
            let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
            assert!(store.record(revision.id()).unwrap().is_some());
            assert_eq!(
                store.startup_state().unwrap(),
                lngnb::storage::StartupState::Clean
            );
        }
    }
}

#[test]
fn explicit_request_deadline_is_applied_and_timeout_never_becomes_clean() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::configured(&temp, &["--request-timeout-ms", "500"]);
    let stream = send_raw(&temp.data(), b"L");
    // 既定30秒ならwaitの10秒上限を超える。相手は閉じずに期限切れを待つ。
    assert_eq!(server.wait().code(), Some(3));
    drop(stream);
    assert_review(&temp, false);
    let log = fs::read_to_string(&server.log).unwrap();
    assert!(log.contains("request_timeout_ms: 500\nmax_new_records: 10000\n"));
    assert!(!log.contains("正常終了しました"));
    assert!(temp.data().join("admin.sock").exists());
}

fn status_cli(data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "status", "--data-dir"])
        .arg(data)
        .output()
        .unwrap()
}
fn diagnostic_field(output: &Output, name: &str) -> u64 {
    let text = std::str::from_utf8(&output.stdout).unwrap();
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
        .unwrap()
        .parse()
        .unwrap()
}
#[test]
fn active_runtime_status_is_read_only_reports_limits_and_excludes_duplicate_insertions() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::configured(
        &temp,
        &["--request-timeout-ms", "5000", "--max-new-records", "2"],
    );
    let first = status_cli(&temp.data());
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(diagnostic_field(&first, "session_new_records"), 0);
    assert_eq!(diagnostic_field(&first, "max_new_records"), 2);
    assert_eq!(diagnostic_field(&first, "request_timeout_ms"), 5000);
    let again = status_cli(&temp.data());
    assert!(again.status.success());
    assert_eq!(
        diagnostic_field(&first, "generation"),
        diagnostic_field(&again, "generation")
    );
    fs::write(temp.input(), fixture().bytes()).unwrap();
    for _ in 0..2 {
        assert!(cli(&temp.data(), &temp.input()).status.success());
    }
    let second = status_cli(&temp.data());
    assert!(second.status.success());
    assert_eq!(diagnostic_field(&second, "session_new_records"), 1);
    assert_eq!(
        diagnostic_field(&second, "session_stored_bytes"),
        fixture().bytes().len() as u64
    );
    assert!(diagnostic_field(&second, "generation") > diagnostic_field(&first, "generation"));
    assert!(
        String::from_utf8(second.stdout)
            .unwrap()
            .contains("保存済み総件数ではありません")
    );
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(!temp.data().join("admin-status.sock").exists());
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    assert!(store.record(fixture().id()).unwrap().is_some());
}
#[test]
fn unavailable_status_never_initializes_or_falls_back_to_old_record_listener() {
    let temp = Temp::new();
    assert_eq!(status_cli(&temp.data()).status.code(), Some(1));
    assert!(!temp.data().exists());
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut old = Listener::bind_writer(
        store.begin().unwrap(),
        lngnb::cbor::MAX_RECORD,
        Duration::from_millis(100),
    )
    .unwrap();
    assert_eq!(status_cli(&temp.data()).status.code(), Some(1));
    assert!(matches!(
        old.accept(),
        Err(lngnb::storage::admin_transport::Error::Timeout)
    ));
    fs::hard_link(
        temp.data().join("admin.sock"),
        temp.data().join("admin-status.sock"),
    )
    .unwrap();
    assert_eq!(status_cli(&temp.data()).status.code(), Some(1));
    assert!(matches!(
        old.accept(),
        Err(lngnb::storage::admin_transport::Error::Timeout)
    ));
    fs::remove_file(temp.data().join("admin-status.sock")).unwrap();
    old.close_writer().unwrap().finish().unwrap();
}
#[test]
fn status_socket_residue_and_replacement_prevent_normal_shutdown_without_deletion() {
    for replace in [false, true] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        let path = temp.data().join("admin-status.sock");
        if replace {
            let mut server = Server::start(&temp);
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"preserve").unwrap();
            server.signal("-TERM");
            assert_eq!(server.wait().code(), Some(3));
        } else {
            fs::write(&path, b"preserve").unwrap();
            let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["admin", "serve", "--data-dir"])
                .arg(temp.data())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(3));
            assert!(out.stdout.is_empty());
        }
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        assert!(temp.data().join("admin.sock").exists());
        assert_review(&temp, false);
    }
}
#[test]
fn malformed_status_reply_is_diagnostic_failure_and_sends_no_request() {
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::net::UnixListener,
    };
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let dir = fs::File::open(temp.data()).unwrap();
    let anchored =
        PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join("admin-status.sock");
    let socket = UnixListener::bind(anchored).unwrap();
    fs::set_permissions(
        temp.data().join("admin-status.sock"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(temp.data().join("admin.sock"), b"preserve").unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = socket.accept().unwrap();
        stream.write_all(b"LNI\x02\x00\x00\x00\x3e").unwrap();
        let mut byte = [0; 1];
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    });
    let out = status_cli(&temp.data());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    worker.join().unwrap();
    assert_eq!(
        fs::read(temp.data().join("admin.sock")).unwrap(),
        b"preserve"
    );
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(store.generation().unwrap(), 0);
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

fn evaluate_cli(data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "evaluate", "--data-dir"])
        .arg(data)
        .output()
        .unwrap()
}
#[test]
fn live_evaluation_matches_stopped_diagnostic_and_preserves_dependencies() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    let empty = evaluate_cli(&temp.data());
    assert!(empty.status.success(), "{:?}", empty.stderr);
    assert_eq!(diagnostic_field(&empty, "records"), 0);
    fs::write(temp.input(), named_fixture("revision").bytes()).unwrap();
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let pending = evaluate_cli(&temp.data());
    assert!(pending.status.success());
    assert_eq!(diagnostic_field(&pending, "diagnostic_pending"), 1);
    assert_eq!(diagnostic_field(&pending, "payload_missing"), 1);
    fs::write(temp.input(), fixture().bytes()).unwrap();
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let valid = evaluate_cli(&temp.data());
    assert!(valid.status.success());
    assert_eq!(diagnostic_field(&valid, "diagnostic_valid"), 2);
    assert_eq!(diagnostic_field(&valid, "payload_missing"), 1);
    let again = evaluate_cli(&temp.data());
    assert!(again.status.success());
    assert_eq!(
        diagnostic_field(&valid, "diagnostic_generation"),
        diagnostic_field(&again, "diagnostic_generation")
    );
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(!temp.data().join("admin-evaluate.sock").exists());
    let stopped = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", "status", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert!(stopped.status.success());
    for name in [
        "records",
        "diagnostic_valid",
        "diagnostic_pending",
        "diagnostic_invalid",
        "payload_missing",
    ] {
        assert_eq!(
            diagnostic_field(&valid, name),
            diagnostic_field(&stopped, name)
        );
    }
}
#[test]
fn live_evaluation_detects_new_retained_loss_and_prevents_clean_shutdown() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    let body = b"public live retained fixture";
    let id = lngnb::id::blob_id(body);
    writer.put_blob(id, std::io::Cursor::new(body)).unwrap();
    writer.finish().unwrap();
    let mut server = Server::start(&temp);
    fs::remove_file(
        temp.data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id.bytes)),
    )
    .unwrap();
    let out = evaluate_cli(&temp.data());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(server.wait().code(), Some(3));
    assert!(temp.data().join("admin-evaluate.sock").exists());
    assert_eq!(
        RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .startup_state()
            .unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
}
#[test]
fn evaluation_requires_its_own_safe_endpoint_and_preserves_existing_name() {
    let temp = Temp::new();
    assert_eq!(evaluate_cli(&temp.data()).status.code(), Some(1));
    assert!(!temp.data().exists());
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut listener = Listener::bind_writer(
        store.begin().unwrap(),
        lngnb::cbor::MAX_RECORD,
        Duration::from_millis(20),
    )
    .unwrap();
    listener.enable_status().unwrap();
    assert_eq!(evaluate_cli(&temp.data()).status.code(), Some(1));
    assert!(matches!(
        listener.accept(),
        Err(lngnb::storage::admin_transport::Error::Timeout)
    ));
    listener.close_writer().unwrap().finish().unwrap();
    let path = temp.data().join("admin-evaluate.sock");
    fs::write(&path, b"preserve").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(fs::read(path).unwrap(), b"preserve");
}

#[test]
fn explicit_diagnostic_limit_does_not_change_storage_and_resets_on_clean_restart() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::configured(&temp, &["--max-diagnostic-records", "1"]);
    fs::write(temp.input(), fixture().bytes()).unwrap();
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 1);
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "max_new_records"), 10_000);
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(
        fs::read_to_string(&server.log)
            .unwrap()
            .contains("max_diagnostic_records: 1\n")
    );
    let mut restarted = Server::start(&temp);
    fs::write(temp.input(), named_fixture("revision").bytes()).unwrap();
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 2);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("max_diagnostic_records: 10000\n")
    );
}

#[test]
fn diagnostic_limit_does_not_reduce_startup_inspection_or_clear_review_after_failure() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    writer.insert(&named_fixture("revision")).unwrap();
    writer.finish().unwrap();
    let mut server = Server::configured(&temp, &["--max-diagnostic-records", "1"]);
    let out = evaluate_cli(&temp.data());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(server.wait().code(), Some(3));
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
    assert!(store.record(fixture().id()).unwrap().is_some());
    assert!(
        store
            .record(named_fixture("revision").id())
            .unwrap()
            .is_some()
    );
    drop(store);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert!(temp.data().join("admin-evaluate.sock").exists());
}

#[test]
fn startup_step_budget_splits_both_record_checks_without_limiting_the_collection() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    writer.insert(&named_fixture("revision")).unwrap();
    writer.finish().unwrap();
    let mut server = Server::configured(&temp, &["--startup-records-per-step", "1"]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 2);
    assert_eq!(diagnostic_field(&diagnostic, "diagnostic_valid"), 2);
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(
        fs::read_to_string(&server.log)
            .unwrap()
            .contains("startup_records_per_step: 1\n")
    );
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'records:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_input_pending' AND reason LIKE 'evaluation_input_checkpoint:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_records_per_step: 10000\n")
    );
}

#[test]
fn invalid_later_startup_record_never_opens_socket_or_clears_manual_review() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    let record = fixture();
    writer.insert(&record).unwrap();
    writer.finish().unwrap();
    // 新規試験領域だけに、正常Recordの後に並ぶID不一致の保存破損を注入する。
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    conn.execute(
        "INSERT INTO records(id,bytes) VALUES(?1,?2)",
        rusqlite::params![&[255u8; 32][..], record.bytes()],
    )
    .unwrap();
    drop(conn);
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--startup-records-per-step", "1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let checked: i64 = conn
        .query_row("SELECT checked_records FROM record_inspection", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(checked, 1);
    let state: String = conn
        .query_row("SELECT state FROM storage_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, "running");
    let count: i64 = conn
        .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    drop(conn);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert!(!temp.data().join("admin.sock").exists());
}

fn submission_token_command(data: &Path, action: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    command.args(["admin", action, "--data-dir"]).arg(data);
    command
}

fn issued_submission_token(output: Output) -> (String, zeroize::Zeroizing<String>) {
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = zeroize::Zeroizing::new(String::from_utf8(output.stdout).unwrap());
    let mut lines = text.lines();
    let id = lines.next().unwrap().strip_prefix("token_id: ").unwrap();
    let token = lines
        .next()
        .unwrap()
        .strip_prefix("submission_token: ")
        .unwrap();
    assert_eq!(id.len(), 64);
    assert!(token.starts_with("pt1_"));
    assert!(lines.next().is_none());
    (id.to_owned(), zeroize::Zeroizing::new(token.to_owned()))
}

#[test]
fn receipt_prune_cli_recovers_expired_slots_and_requires_stopped_area() {
    let temp = Temp::new();
    let data = temp.data();
    let record = fixture();
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.receive_record(&record).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "receipt-prune", "--data-dir"])
            .arg(&data)
            .output()
            .unwrap()
    };
    assert!(!run().status.success());
    writer.finish().unwrap();
    {
        let conn = rusqlite::Connection::open(data.join("database.sqlite")).unwrap();
        conn.execute("UPDATE submission_receipts SET received_at=0", [])
            .unwrap();
    }
    for count in [1, 0] {
        let out = run();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim(),
            format!("pruned_receipts: {count}")
        );
    }
    let conn = rusqlite::Connection::open(data.join("database.sqlite")).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM quarantine_records", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM history WHERE new_state='submission_receipts_pruned_local_only'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

fn blob_cleanup_cli(data: &Path, action: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", action, "--data-dir"])
        .arg(data)
        .args(args)
        .output()
        .unwrap()
}

fn cleanup_stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn cleanup_field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap()
}

#[test]
fn blob_cleanup_cli_only_executes_an_active_expired_plan() {
    use lngnb::{id::blob_id, storage::TemporaryLimits};

    let temp = Temp::new();
    let data = temp.data();
    let expired = b"expired fixture";
    let to_keep = b"kept fixture";
    let live = b"live fixture";
    let expired_id = blob_id(expired);
    let keep_id = blob_id(to_keep);
    let live_id = blob_id(live);
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    for (blob, bytes, ttl) in [
        (expired_id, expired.as_slice(), 1),
        (keep_id, to_keep.as_slice(), 1),
        (live_id, live.as_slice(), 3600),
    ] {
        writer
            .stage_blob(blob, bytes, ttl, TemporaryLimits::default())
            .unwrap();
    }
    let plan = |id: lngnb::id::Id| {
        blob_cleanup_cli(&data, "blob-cleanup-plan", &["--blob-id", &id.to_string()])
    };
    assert_eq!(plan(expired_id).status.code(), Some(1));
    writer.finish().unwrap();
    assert_eq!(cleanup_stdout(plan(live_id)), "decision: protected\n");
    assert_eq!(
        cleanup_stdout(plan(blob_id(b"unknown"))),
        "decision: unregistered\n"
    );
    std::thread::sleep(std::time::Duration::from_secs(1));

    let planned = cleanup_stdout(plan(expired_id));
    let expired_plan = cleanup_field(&planned, "plan_id: ");
    assert_eq!(cleanup_stdout(plan(expired_id)), planned);
    let keep_plan = cleanup_stdout(plan(keep_id));
    let keep_plan = cleanup_field(&keep_plan, "plan_id: ");

    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.put_blob(keep_id, to_keep.as_slice()).unwrap();
    writer.finish().unwrap();

    let execute = |id: &str| blob_cleanup_cli(&data, "blob-cleanup-execute", &["--plan-id", id]);
    assert_eq!(execute("a").status.code(), Some(2));
    assert_eq!(execute(&"00".repeat(32)).status.code(), Some(1));
    assert_eq!(execute(keep_plan).status.code(), Some(1));
    assert!(cleanup_stdout(execute(expired_plan)).starts_with("outcome: removed\n"));
    assert_eq!(execute(expired_plan).status.code(), Some(1));
    assert_eq!(cleanup_stdout(plan(expired_id)), "decision: unregistered\n");

    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    let protection = store
        .blob_protection(lngnb::storage::ProtectionBudget::default())
        .unwrap();
    let entry = |id| {
        protection
            .blobs
            .iter()
            .find(|blob| blob.blob_id == id)
            .unwrap()
    };
    assert_eq!(entry(expired_id).recorded_length, None);
    assert_eq!(entry(expired_id).temporary_holds.len(), 1);
    assert_eq!(entry(live_id).recorded_length, Some(live.len() as u64));
    assert!(entry(keep_id).manual_retention_recorded);
}

#[test]
fn blob_cleanup_cli_recovers_interrupted_unlink_without_resuming_storage() {
    use lngnb::{
        id::blob_id,
        storage::{StartupState, TemporaryLimits},
    };

    let temp = Temp::new();
    let data = temp.data();
    let bytes = b"fixture unlink before SQLite commit";
    let id = blob_id(bytes);
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer
        .stage_blob(id, bytes.as_slice(), 1, TemporaryLimits::default())
        .unwrap();
    writer.finish().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));

    let result = cleanup_stdout(blob_cleanup_cli(
        &data,
        "blob-cleanup-plan",
        &["--blob-id", &id.to_string()],
    ));
    let plan = cleanup_field(&result, "plan_id: ");
    let conn = rusqlite::Connection::open(data.join("database.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER deny_cleanup BEFORE DELETE ON blobs
        BEGIN SELECT RAISE(ABORT,'test'); END;",
    )
    .unwrap();
    let execute = || blob_cleanup_cli(&data, "blob-cleanup-execute", &["--plan-id", plan]);
    assert_eq!(execute().status.code(), Some(3));

    let status = || cleanup_stdout(blob_cleanup_cli(&data, "blob-cleanup-status", &[]));
    let result = status();
    assert!(result.starts_with("pending: true\n"));
    assert_eq!(cleanup_field(&result, "plan_id: "), plan);
    let run = cleanup_field(&result, "run_id: ");
    let recover = |id: &str, reason: &str| {
        blob_cleanup_cli(
            &data,
            "blob-cleanup-recover",
            &["--run-id", id, "--reason", reason],
        )
    };
    assert_eq!(recover(run, " ").status.code(), Some(2));
    assert_eq!(recover(&"00".repeat(32), "wrong ID").status.code(), Some(1));
    assert_eq!(status(), result);
    conn.execute_batch("DROP TRIGGER deny_cleanup;").unwrap();
    drop(conn);

    assert!(
        cleanup_stdout(recover(run, "fixture interruption verified"))
            .starts_with("outcome: recovery_absent\n")
    );
    assert_eq!(status(), "pending: false\n");
    assert_eq!(recover(run, "duplicate").status.code(), Some(1));
    assert_eq!(execute().status.code(), Some(1));
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(store.startup_state().unwrap(), StartupState::NeedsReview);
    assert_eq!(
        store.blob_cleanup_executions(1).unwrap()[0].outcome,
        Some(lngnb::storage::CleanupOutcome::RecoveryAbsent)
    );
}

#[test]
fn submission_token_cli_manages_scoped_credentials_across_sessions() {
    use lngnb::{id::Id, submission_token::Denial};

    let temp = Temp::new();
    let data = temp.data();
    drop(RecordStore::initialize(&data, Limits::default()).unwrap());
    let knowledge = Id::random_knowledge().unwrap();
    let other = Id::random_knowledge().unwrap();
    let (old_id, old_token) = issued_submission_token(
        submission_token_command(&data, "token-issue")
            .args([
                "--expires-at",
                "never",
                "--knowledge-id",
                &knowledge.to_string(),
            ])
            .output()
            .unwrap(),
    );
    let (new_id, new_token) = issued_submission_token(
        submission_token_command(&data, "token-reissue")
            .args(["--expires-at", &u64::MAX.to_string(), "--token-id", &old_id])
            .output()
            .unwrap(),
    );
    assert_ne!(old_id, new_id);
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    for (token, time, target, expected) in [
        (&old_token, 1, knowledge, Err(Denial::Unauthorized)),
        (&new_token, 1, knowledge, Ok(())),
        (&new_token, 1, other, Err(Denial::Forbidden)),
        (&new_token, u64::MAX, knowledge, Err(Denial::Unauthorized)),
    ] {
        assert_eq!(
            store
                .authorize_submission_token(token, time, Some(target.bytes))
                .unwrap(),
            expected
        );
    }
    drop(store);

    for (id, expected) in [(&old_id, 1), (&new_id, 0), (&new_id, 1)] {
        let result = submission_token_command(&data, "token-revoke")
            .args(["--token-id", id])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(expected));
        if expected == 0 {
            assert_eq!(result.stdout, b"revoked: true\n");
        } else {
            assert!(result.stdout.is_empty());
        }
    }
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store
            .authorize_submission_token(&new_token, 1, Some(knowledge.bytes))
            .unwrap(),
        Err(Denial::Unauthorized)
    );
}

#[test]
fn submission_token_cli_rejects_unsafe_arguments_active_lock_and_review() {
    let temp = Temp::new();
    let data = temp.data();
    let knowledge = lngnb::id::Id::random_knowledge().unwrap().to_string();
    for arguments in [
        vec!["--expires-at", "never"],
        vec![
            "--expires-at",
            "never",
            "--scope",
            "all",
            "--knowledge-id",
            &knowledge,
        ],
        vec!["--expires-at", "01", "--scope", "all"],
        vec![
            "--expires-at",
            "never",
            "--knowledge-id",
            &knowledge,
            "--knowledge-id",
            &knowledge,
        ],
    ] {
        let result = submission_token_command(&data, "token-issue")
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!data.exists());
    }
    let store = RecordStore::initialize(&data, Limits::default()).unwrap();
    let writer = store.begin().unwrap();
    for active in [Some(writer), None] {
        let result = submission_token_command(&data, "token-issue")
            .args(["--expires-at", "never", "--scope", "all"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(3));
        assert!(result.stdout.is_empty());
        drop(active);
    }
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
    assert!(!data.join("admin.sock").exists());
}

#[test]
fn submission_token_cli_withholds_secret_when_finish_is_unconfirmed() {
    let temp = Temp::new();
    let data = temp.data();
    drop(RecordStore::initialize(&data, Limits::default()).unwrap());
    let db = data.join("database.sqlite");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER deny_token_finish BEFORE UPDATE ON storage_state
             WHEN OLD.state='running' AND NEW.state='clean'
             BEGIN SELECT RAISE(ABORT,'test'); END;",
        )
        .unwrap();

    let result = submission_token_command(&data, "token-issue")
        .args(["--expires-at", "never", "--scope", "all"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("pt1_"));
    let count: u64 = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row("SELECT count(*) FROM submission_tokens", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
}

fn config_save_command(data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    command
        .args(["admin", "config-save", "--data-dir"])
        .arg(data)
        .args([
            "--request-timeout-ms",
            "500",
            "--max-new-records",
            "7",
            "--max-diagnostic-records",
            "8",
            "--startup-records-per-step",
            "1",
        ]);
    command
}
fn saved_config_row(data: &Path) -> (i64, i64, i64, i64) {
    rusqlite::Connection::open(data.join("database.sqlite")).unwrap().query_row(
        "SELECT request_timeout_ms,max_new_records,max_diagnostic_records,startup_records_per_step FROM admin_config WHERE singleton=1",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap()
}
#[test]
fn config_save_persists_explicit_values_and_serve_loads_them() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    writer.finish().unwrap();
    for _ in 0..2 {
        let output = config_save_command(&temp.data()).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("保存値は起動へ適用していません"));
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        assert_eq!(
            store.startup_state().unwrap(),
            lngnb::storage::StartupState::Clean
        );
        assert_eq!(
            store.record(fixture().id()).unwrap().unwrap().bytes(),
            fixture().bytes()
        );
    }
    let candidate = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["config", "show", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert!(candidate.status.success());
    assert!(String::from_utf8_lossy(&candidate.stdout).contains("未保存・未適用"));
    let mut server = Server::start(&temp);
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "max_new_records"), 7);
    assert_eq!(diagnostic_field(&runtime, "request_timeout_ms"), 500);
    server.signal("-TERM");
    assert!(server.wait().success());
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
}
#[test]
fn config_save_invalid_or_incomplete_arguments_never_touch_the_area() {
    let temp = Temp::new();
    for initialized in [false, true] {
        if initialized {
            drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        }
        for arguments in [
            vec![],
            vec!["--request-timeout-ms", "500"],
            vec!["--request-timeout-ms", "private"],
            vec!["--request-timeout-ms", "500", "--request-timeout-ms", "500"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["admin", "config-save", "--data-dir"])
                .arg(temp.data())
                .args(arguments)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains("private"));
            if initialized {
                let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
                assert_eq!(store.generation().unwrap(), 0);
                assert_eq!(store.saved_admin_config().unwrap(), None);
            } else {
                assert!(!temp.data().exists());
            }
        }
    }
}
#[test]
fn config_save_rejects_active_lock_and_manual_review_without_changing_values() {
    let temp = Temp::new();
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let output = config_save_command(&temp.data()).output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(store.saved_admin_config().unwrap(), None);
    let mut writer = store.begin().unwrap();
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 700,
            max_new_records: 9,
            max_diagnostic_records: 10,
            startup_records_per_step: 2,
        })
        .unwrap();
    drop(writer);
    let output = config_save_command(&temp.data()).output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(saved_config_row(&temp.data()), (700, 9, 10, 2));
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::NeedsReview
    );
    assert!(!temp.data().join("admin.sock").exists());
}
#[test]
fn config_save_failure_preserves_old_or_committed_new_values_and_blocks_restart() {
    for failure in ["setting", "history", "finish"] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
        let sql = match failure {
            "setting" => {
                "CREATE TRIGGER deny_settings BEFORE UPDATE ON admin_config BEGIN SELECT RAISE(ABORT,'test'); END;"
            }
            "history" => {
                "CREATE TRIGGER deny_settings BEFORE INSERT ON history WHEN NEW.new_state='admin_config_saved_local_only' BEGIN SELECT RAISE(ABORT,'test'); END;"
            }
            _ => {
                "CREATE TRIGGER deny_settings BEFORE UPDATE ON storage_state WHEN OLD.state='running' AND NEW.state='clean' BEGIN SELECT RAISE(ABORT,'test'); END;"
            }
        };
        conn.execute_batch(sql).unwrap();
        drop(conn);
        let output = config_save_command(&temp.data()).output().unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        assert_eq!(
            store.saved_admin_config().unwrap().is_some(),
            failure == "finish"
        );
        assert_eq!(
            store.startup_state().unwrap(),
            lngnb::storage::StartupState::NeedsReview
        );
        drop(store);
        let retry = config_save_command(&temp.data()).output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(!temp.data().join("admin.sock").exists());
    }
}
#[test]
fn config_save_output_failure_does_not_undo_confirmed_settings() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let output = config_save_command(&temp.data())
        .stdout(fs::File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("正常終了後"));
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
}

#[test]
fn config_save_never_repairs_corrupt_old_or_missing_storage() {
    for damaged in ["missing", "old", "config"] {
        let temp = Temp::new();
        if damaged != "missing" {
            drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
            let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
            if damaged == "old" {
                conn.pragma_update(None, "user_version", 11).unwrap();
            } else {
                conn.execute("DELETE FROM admin_config", []).unwrap();
            }
        }
        let before = fs::read(temp.data().join("database.sqlite")).ok();
        let output = config_save_command(&temp.data()).output().unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read(temp.data().join("database.sqlite")).ok(), before);
        assert!(!temp.data().join("admin.sock").exists());
    }
}

#[test]
fn saved_startup_overrides_are_per_field_and_never_saved() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    assert!(
        config_save_command(&temp.data())
            .output()
            .unwrap()
            .status
            .success()
    );
    let options = [
        "--request-timeout-ms",
        "30000",
        "--max-new-records",
        "10000",
    ];
    let mut server = Server::configured(&temp, &options);
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "request_timeout_ms"), 30_000);
    assert_eq!(diagnostic_field(&runtime, "max_new_records"), 10_000);
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains("max_diagnostic_records: 8\n"));
    assert!(text.contains("startup_records_per_step: 1\n"));
    server.signal("-TERM");
    assert!(server.wait().success());
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
    let mut restarted = Server::start(&temp);
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "request_timeout_ms"), 500);
    assert_eq!(diagnostic_field(&runtime, "max_new_records"), 7);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
}

#[test]
fn saved_startup_corruption_cannot_be_hidden_by_all_explicit_options() {
    for damage in ["missing", "value", "history"] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        assert!(
            config_save_command(&temp.data())
                .output()
                .unwrap()
                .status
                .success()
        );
        let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
        match damage {
            "missing" => {
                conn.execute("DELETE FROM admin_config", []).unwrap();
            }
            "value" => {
                conn.execute("UPDATE admin_config SET request_timeout_ms=501", [])
                    .unwrap();
            }
            _ => {
                conn.execute("UPDATE history SET reason='changed' WHERE new_state='admin_config_saved_local_only'", []).unwrap();
            }
        }
        drop(conn);
        let before = fs::read(temp.data().join("database.sqlite")).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data())
            .args([
                "--request-timeout-ms",
                "30000",
                "--max-new-records",
                "10000",
                "--max-diagnostic-records",
                "10000",
                "--startup-records-per-step",
                "10000",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert_eq!(
            fs::read(temp.data().join("database.sqlite")).unwrap(),
            before
        );
        for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
            assert!(!temp.data().join(name).exists());
        }
    }
}

#[test]
fn saved_startup_split_and_diagnostic_budget_preserve_manual_wait_after_failure() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    writer.insert(&named_fixture("revision")).unwrap();
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 1,
            startup_records_per_step: 1,
        })
        .unwrap();
    writer.finish().unwrap();
    let mut server = Server::start(&temp);
    let output = evaluate_cli(&temp.data());
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(server.wait().code(), Some(3));
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 1, 1));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'records:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_input_pending' AND reason LIKE 'evaluation_input_checkpoint:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_review(&temp, true);
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--max-diagnostic-records", "10000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 1, 1));
    }
}

fn config_show_cli(data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "config-show", "--data-dir"])
        .arg(data)
        .output()
        .unwrap()
}
#[test]
fn config_show_saved_unsaved_and_manual_wait_do_not_change_database() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let before = fs::read(temp.data().join("database.sqlite")).unwrap();
    let output = config_show_cli(&temp.data());
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("saved: false\n"));
    assert!(!text.contains("request_timeout_ms:"));
    assert_eq!(
        fs::read(temp.data().join("database.sqlite")).unwrap(),
        before
    );
    assert!(
        config_save_command(&temp.data())
            .output()
            .unwrap()
            .status
            .success()
    );
    for review in [false, true] {
        if review {
            drop(
                RecordStore::open(&temp.data(), Limits::default())
                    .unwrap()
                    .begin()
                    .unwrap(),
            );
        }
        let before = fs::read(temp.data().join("database.sqlite")).unwrap();
        let output = config_show_cli(&temp.data());
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("saved: true\n"));
        assert!(text.contains("request_timeout_ms: 500\nmax_new_records: 7\nmax_diagnostic_records: 8\nstartup_records_per_step: 1\n"));
        assert!(text.contains("現在の起動時適用値ではありません"));
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
        assert_eq!(
            fs::read(temp.data().join("database.sqlite")).unwrap(),
            before
        );
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        let expected = if review {
            lngnb::storage::StartupState::NeedsReview
        } else {
            lngnb::storage::StartupState::Clean
        };
        assert_eq!(store.startup_state().unwrap(), expected);
        assert!(!temp.data().join("admin.sock").exists());
    }
}
#[test]
fn config_show_rejects_missing_unsafe_old_and_corrupt_storage_without_repair() {
    for damage in [
        "missing", "old", "config", "value", "history", "lock", "unsafe", "symlink", "journal",
    ] {
        let temp = Temp::new();
        if damage != "missing" {
            drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
            assert!(
                config_save_command(&temp.data())
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
            match damage {
                "old" => {
                    conn.pragma_update(None, "user_version", 11).unwrap();
                }
                "config" => {
                    conn.execute("DELETE FROM admin_config", []).unwrap();
                }
                "value" => {
                    conn.execute("UPDATE admin_config SET max_new_records=8", [])
                        .unwrap();
                }
                "history" => {
                    conn.execute("UPDATE history SET reason='changed' WHERE new_state='admin_config_saved_local_only'", []).unwrap();
                }
                "journal" => {
                    conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
                }
                _ => {}
            }
            drop(conn);
            if damage == "lock" {
                fs::remove_file(temp.data().join("lock")).unwrap();
            }
            if damage == "unsafe" {
                fs::set_permissions(temp.data(), fs::Permissions::from_mode(0o755)).unwrap();
            }
            if damage == "symlink" {
                fs::rename(
                    temp.data().join("database.sqlite"),
                    temp.0.join("preserved.sqlite"),
                )
                .unwrap();
                symlink(
                    temp.0.join("preserved.sqlite"),
                    temp.data().join("database.sqlite"),
                )
                .unwrap();
            }
        }
        let before = fs::read(temp.data().join("database.sqlite")).ok();
        let output = config_show_cli(&temp.data());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read(temp.data().join("database.sqlite")).ok(), before);
        if damage == "missing" {
            assert!(!temp.data().exists());
        }
        if damage == "lock" {
            assert!(!temp.data().join("lock").exists());
        }
        assert!(!temp.data().join("admin.sock").exists());
    }
}
#[test]
fn config_show_invalid_arguments_and_active_server_never_fall_back_to_ipc() {
    let temp = Temp::new();
    for arguments in [
        vec!["--max-new-records", "1"],
        vec!["--data-dir", "private"],
        vec!["--unknown", "private"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "config-show", "--data-dir"])
            .arg(temp.data())
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private"));
        assert!(!temp.data().exists());
    }
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    let before = status_cli(&temp.data());
    let output = config_show_cli(&temp.data());
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let after = status_cli(&temp.data());
    assert!(before.status.success() && after.status.success());
    for field in [
        "generation",
        "session_new_records",
        "max_new_records",
        "request_timeout_ms",
    ] {
        assert_eq!(
            diagnostic_field(&before, field),
            diagnostic_field(&after, field)
        );
    }
    server.signal("-TERM");
    assert!(server.wait().success());
}
#[test]
fn config_show_reads_committed_wal_and_output_failure_leaves_manual_wait() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    // SQLite接続だけを保持してWALを残す。製品のlockは保持しない試験用接続。
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    conn.execute_batch("PRAGMA wal_autocheckpoint=0; SELECT * FROM storage_state;")
        .unwrap();
    let mut writer = RecordStore::open(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 700,
            max_new_records: 9,
            max_diagnostic_records: 10,
            startup_records_per_step: 2,
        })
        .unwrap();
    drop(writer);
    assert!(
        fs::metadata(temp.data().join("database.sqlite-wal"))
            .unwrap()
            .len()
            > 0
    );
    let output = config_show_cli(&temp.data());
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("request_timeout_ms: 700\nmax_new_records: 9\nmax_diagnostic_records: 10\nstartup_records_per_step: 2\n"));
    let generation: i64 = conn
        .query_row("SELECT generation FROM storage_state", [], |r| r.get(0))
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "config-show", "--data-dir"])
        .arg(temp.data())
        .stdout(fs::File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("結果出力に失敗"));
    let unchanged: (i64, String) = conn
        .query_row("SELECT generation,state FROM storage_state", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(unchanged, (generation, "running".to_owned()));
    assert_eq!(saved_config_row(&temp.data()), (700, 9, 10, 2));
}

#[test]
fn startup_byte_budget_splits_both_record_stages_and_returns_to_default() {
    let temp = Temp::new();
    let genesis = fixture();
    let revision = named_fixture("revision");
    let bytes = genesis.bytes().len().max(revision.bytes().len());
    assert!(bytes < genesis.bytes().len() + revision.bytes().len());
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    writer.insert(&revision).unwrap();
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 8,
            startup_records_per_step: 10_000,
        })
        .unwrap();
    writer.finish().unwrap();
    let value = bytes.to_string();
    let mut server = Server::configured(&temp, &["--startup-record-bytes-per-step", &value]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 2);
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "max_new_records"), 7);
    server.signal("-TERM");
    assert!(server.wait().success());
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains(&format!("startup_record_bytes_per_step: {bytes}\n")));
    assert!(text.contains("startup_records_per_step: 10000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'records:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_input_pending' AND reason LIKE 'evaluation_input_checkpoint:epoch=%:records=1:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_record_bytes_per_step: 67108864\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}

#[test]
fn startup_byte_budget_cannot_skip_one_record_or_clear_manual_wait_on_retry() {
    let temp = Temp::new();
    let record = fixture();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&record).unwrap();
    writer.finish().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args([
            "--startup-record-bytes-per-step",
            &(record.bytes().len() - 1).to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("署名不正"));
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let checked: i64 = conn
        .query_row("SELECT checked_records FROM record_inspection", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(checked, 0);
    let cursor: Option<Vec<u8>> = conn
        .query_row("SELECT cursor FROM record_inspection", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cursor, None);
    let state: String = conn
        .query_row("SELECT state FROM storage_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, "running");
    drop(conn);
    assert_review(&temp, true);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert_review(&temp, true);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(store.saved_admin_config().unwrap(), None);
    assert_eq!(
        store.record(record.id()).unwrap().unwrap().bytes(),
        record.bytes()
    );
}

// A13の公開試験鍵によるfixture署名。実運用禁止。
fn fixture_sign(body: lngnb::cbor::Value) -> LocalRecord {
    let data = fixture_data();
    let hex = data["seed_hex"].as_str().unwrap();
    let seed: [u8; 32] = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let record = LocalRecord::sign(body, &ed25519_dalek::SigningKey::from_bytes(&seed)).unwrap();
    record.check_genesis(&fixture()).unwrap();
    record
}
fn blob_revision(payload: &[u8]) -> LocalRecord {
    use lngnb::cbor::Value;
    let mut body = named_fixture("revision").body().clone();
    let Value::Map(fields) = &mut body else {
        panic!("body map")
    };
    let Value::Map(fields) = &mut fields.iter_mut().find(|(k, _)| k == "payload").unwrap().1 else {
        panic!("payload map")
    };
    fields.iter_mut().find(|(k, _)| k == "blob_id").unwrap().1 =
        Value::Bytes(lngnb::id::blob_id(payload).bytes.to_vec());
    fields
        .iter_mut()
        .find(|(k, _)| k == "byte_length")
        .unwrap()
        .1 = Value::Int(payload.len() as i64);
    fixture_sign(body)
}
fn auto_publication_cli(
    data: &Path,
    knowledge: lngnb::id::Id,
    genesis: lngnb::id::Id,
    mode: &str,
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["record", "auto-publication", "--data-dir"])
        .arg(data)
        .arg("--knowledge-id")
        .arg(knowledge.to_string())
        .arg("--genesis-id")
        .arg(genesis.to_string())
        .args(["--mode", mode, "--reason", "test policy"])
        .output()
        .unwrap()
}

#[test]
fn auto_publication_cli_disables_before_evaluation_and_preserves_prior_approval() {
    use lngnb::{
        record::PROFILE,
        storage::{DistributionGate, EvaluationLimits, RecordPublication},
    };
    let temp = Temp::new();
    let data = temp.data();
    let genesis = fixture();
    let approved = blob_revision(b"approved before disable");
    let waiting = blob_revision(b"received under the old generation");
    let new = blob_revision(b"received under the new generation");
    let knowledge = approved.revision_references().unwrap().knowledge_id;
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    writer
        .save_pin(knowledge, Some(genesis.id()), "pin")
        .unwrap();
    writer.finish().unwrap();

    let rule = |mode, changed| {
        let out = auto_publication_cli(&data, knowledge, genesis.id(), mode);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result = String::from_utf8(out.stdout).unwrap();
        assert!(result.contains(&format!("changed: {changed}")));
        result
            .lines()
            .find_map(|line| line.strip_prefix("rule_generation: "))
            .unwrap()
            .to_owned()
    };
    let first = rule("enable", true);
    assert_eq!(rule("enable", false), first);
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&approved).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    writer.insert(&waiting).unwrap(); // 未評価だが有効だった規則の世代を受信時に保存。
    writer.finish().unwrap();

    assert_eq!(rule("disable", true), "none");
    assert_eq!(rule("disable", false), "none");
    let second = rule("enable", true);
    assert!(first.parse::<i64>().unwrap() < second.parse::<i64>().unwrap());

    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store
            .received_auto_publication_generation(&waiting)
            .unwrap(),
        first.parse().ok()
    );
    let mut writer = store.begin().unwrap();
    writer.insert(&new).unwrap();
    writer.revalidate(EvaluationLimits::default()).unwrap();
    writer.finish().unwrap();
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store
            .auto_publication_generation(PROFILE, knowledge, genesis.id())
            .unwrap(),
        second.parse().ok()
    );
    for (record, expected) in [
        (&approved, RecordPublication::Public),
        (&waiting, RecordPublication::Private),
        (&new, RecordPublication::Public),
        (&genesis, RecordPublication::Private),
    ] {
        assert_eq!(
            store
                .record_publication(record.id(), DistributionGate::Open)
                .unwrap(),
            expected
        );
    }
}

#[test]
fn auto_publication_cli_requires_normal_stopped_area_and_matching_pin() {
    use lngnb::{record::PROFILE, storage::StartupState};
    let temp = Temp::new();
    let data = temp.data();
    let genesis = fixture();
    let knowledge = named_fixture("revision")
        .revision_references()
        .unwrap()
        .knowledge_id;
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    let exit = |mode| {
        auto_publication_cli(&data, knowledge, genesis.id(), mode)
            .status
            .code()
    };
    assert_eq!(exit("enable"), Some(1)); // 排他中
    writer.finish().unwrap();
    assert_eq!(exit("other"), Some(2));
    assert_eq!(exit("enable"), Some(1)); // pinなし
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(store.startup_state().unwrap(), StartupState::Clean);
    let mut writer = store.begin().unwrap();
    writer
        .save_pin(knowledge, Some(genesis.id()), "pin")
        .unwrap();
    writer
        .save_auto_publication_rule(PROFILE, knowledge, genesis.id(), true, "enable")
        .unwrap();
    drop(writer); // 正常停止印を残さない。
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    let generation = store.generation().unwrap();
    let active = store
        .auto_publication_generation(PROFILE, knowledge, genesis.id())
        .unwrap();
    assert!(active.is_some());
    drop(store);
    assert_eq!(exit("disable"), Some(1));
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(store.startup_state().unwrap(), StartupState::NeedsReview);
    assert_eq!(store.generation().unwrap(), generation);
    assert_eq!(
        store
            .auto_publication_generation(PROFILE, knowledge, genesis.id())
            .unwrap(),
        active
    );
}

#[test]
fn admit_quarantined_cli_preserves_first_generation() {
    use lngnb::{
        record::PROFILE,
        storage::{DistributionGate, RecordPublication},
    };
    let temp = Temp::new();
    let data = temp.data();
    let genesis = fixture();
    let stale_payload = b"before the current rule";
    let current_payload = b"under the current rule";
    let stale = blob_revision(stale_payload);
    let current = blob_revision(current_payload);
    let knowledge = current.revision_references().unwrap().knowledge_id;
    let mut writer = RecordStore::initialize(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    writer
        .save_pin(knowledge, Some(genesis.id()), "pin")
        .unwrap();
    writer
        .save_auto_publication_rule(PROFILE, knowledge, genesis.id(), true, "enable")
        .unwrap();
    writer.receive_record(&stale).unwrap();
    writer
        .save_auto_publication_rule(PROFILE, knowledge, genesis.id(), false, "disable")
        .unwrap();
    writer
        .save_auto_publication_rule(PROFILE, knowledge, genesis.id(), true, "re-enable")
        .unwrap();
    writer.receive_record(&current).unwrap();
    for bytes in [stale_payload.as_slice(), current_payload.as_slice()] {
        writer.put_blob(lngnb::id::blob_id(bytes), bytes).unwrap();
    }
    writer.finish().unwrap();

    let admit = |record: &LocalRecord| {
        Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["record", "admit-quarantined", "--data-dir"])
            .arg(&data)
            .arg("--record-id")
            .arg(record.id().to_string())
            .output()
            .unwrap()
    };
    for (record, inserted) in [(&stale, true), (&current, true), (&current, false)] {
        let out = admit(record);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8(out.stdout)
                .unwrap()
                .contains(&format!("inserted: {inserted}"))
        );
    }
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    for (record, expected) in [
        (&stale, RecordPublication::Private),
        (&current, RecordPublication::Public),
    ] {
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
        assert_eq!(
            store
                .record_publication(record.id(), DistributionGate::Open)
                .unwrap(),
            expected
        );
    }
    let active = store
        .auto_publication_generation(PROFILE, knowledge, genesis.id())
        .unwrap();
    assert_ne!(
        store.received_auto_publication_generation(&stale).unwrap(),
        active
    );
    assert_eq!(
        store
            .received_auto_publication_generation(&current)
            .unwrap(),
        active
    );
}

fn startup_blobs(temp: &Temp) -> Vec<Vec<u8>> {
    let payloads = vec![
        b"first startup blob".to_vec(),
        b"second startup blob".to_vec(),
    ];
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    for payload in &payloads {
        writer.insert(&blob_revision(payload)).unwrap();
        writer
            .put_blob(lngnb::id::blob_id(payload), std::io::Cursor::new(payload))
            .unwrap();
    }
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 8,
            startup_records_per_step: 10_000,
        })
        .unwrap();
    writer.finish().unwrap();
    payloads
}
fn startup_blob_path(temp: &Temp, payload: &[u8]) -> PathBuf {
    let id = lngnb::id::blob_id(payload);
    temp.data()
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(&id.bytes))
}
#[test]
fn startup_blob_byte_budget_splits_physical_and_evaluation_scans_and_is_not_saved() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let bytes = payloads.iter().map(Vec::len).max().unwrap();
    let value = bytes.to_string();
    let mut server = Server::configured(&temp, &["--startup-blob-bytes-per-step", &value]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains(&format!("startup_blob_bytes_per_step: {bytes}\n")));
    assert!(text.contains("startup_record_bytes_per_step: 67108864\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'blobs:epoch=%' AND new_state='record_inspection_pending'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_blob_pending' AND reason LIKE 'evaluation_blob_checkpoint:records=%:payloads=%:checked=1:total=2:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let verified: i64 = conn
        .query_row(
            "SELECT count(*) FROM blob_inspection_files WHERE result='verified'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(verified, 2);
    drop(conn);
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_blob_bytes_per_step: 67108864\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn startup_blob_byte_budget_below_one_file_preserves_bytes_without_calling_them_corrupt() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--startup-blob-bytes-per-step", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let corrupt: i64 = conn
        .query_row(
            "SELECT count(*) FROM blob_inspection_files WHERE result='corrupt'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(corrupt, 0);
    drop(conn);
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    assert_review(&temp, true);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert_review(&temp, true);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn startup_blob_byte_budget_detects_later_corruption_before_opening_any_socket() {
    let temp = Temp::new();
    let mut payloads = startup_blobs(&temp);
    payloads.sort_by_key(|payload| lngnb::id::blob_id(payload).bytes);
    let damaged = payloads.last().unwrap();
    fs::write(startup_blob_path(&temp, damaged), vec![0; damaged.len()]).unwrap();
    let value = payloads.iter().map(Vec::len).max().unwrap().to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--startup-blob-bytes-per-step", &value])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    for result in ["verified", "corrupt"] {
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM blob_inspection_files WHERE result=?1",
                [result],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
    drop(conn);
    assert_eq!(
        fs::read(startup_blob_path(&temp, damaged)).unwrap(),
        vec![0; damaged.len()]
    );
    fs::write(startup_blob_path(&temp, damaged), damaged).unwrap();
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert_review(&temp, true);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}

#[test]
fn startup_blob_target_budget_splits_both_stages_without_tightening_bytes_or_saving() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let mut server = Server::configured(&temp, &["--startup-blob-targets-per-step", "1"]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains("startup_blob_targets_per_step: 1\n"));
    assert!(text.contains("startup_blob_bytes_per_step: 67108864\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'blobs:epoch=%' AND new_state='record_inspection_pending'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_blob_pending' AND reason LIKE 'evaluation_blob_checkpoint:records=%:payloads=%:checked=1:total=2:bytes=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_blob_targets_per_step: 10000\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn startup_blob_target_budget_counts_unheld_payloads_even_with_zero_hash_bytes() {
    let temp = Temp::new();
    let payloads = [
        b"first unheld blob".to_vec(),
        b"second unheld blob".to_vec(),
    ];
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    for payload in &payloads {
        writer.insert(&blob_revision(payload)).unwrap();
    }
    writer.finish().unwrap();
    let mut server = Server::configured(&temp, &["--startup-blob-targets-per-step", "1"]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 2);
    server.signal("-TERM");
    assert!(server.wait().success());
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_blob_pending' AND reason LIKE 'evaluation_blob_checkpoint:records=%:payloads=%:checked=1:total=2:bytes=0:digest=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    let files: i64 = conn
        .query_row("SELECT count(*) FROM blob_inspection_files", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(files, 0);
    let checked: (i64, i64) = conn
        .query_row(
            "SELECT count(*),sum(examined_bytes) FROM evaluation_blob_facts WHERE state='missing'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(checked, (2, 0));
    drop(conn);
    for payload in &payloads {
        assert!(!startup_blob_path(&temp, payload).exists());
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    assert_eq!(store.saved_admin_config().unwrap(), None);
}

fn parent_revision(parents: &[lngnb::id::Id], payload: &[u8]) -> LocalRecord {
    use lngnb::cbor::Value;
    let mut body = blob_revision(payload).body().clone();
    let mut ids = parents.iter().map(|id| id.bytes).collect::<Vec<_>>();
    ids.sort();
    let Value::Map(fields) = &mut body else {
        panic!("body map")
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == "parents")
        .unwrap()
        .1 = Value::Array(
        ids.into_iter()
            .map(|id| Value::Bytes(id.to_vec()))
            .collect(),
    );
    fixture_sign(body)
}
fn startup_edge_records(temp: &Temp, wide: bool) -> Vec<LocalRecord> {
    let root = blob_revision(b"edge root");
    let left = if wide {
        blob_revision(b"edge second root")
    } else {
        parent_revision(&[root.id()], b"edge left")
    };
    let leaf = if wide {
        parent_revision(&[root.id(), left.id()], b"edge merge")
    } else {
        parent_revision(&[root.id()], b"edge right")
    };
    let records = vec![fixture(), root, left, leaf];
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    for record in &records {
        writer.insert(record).unwrap();
    }
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 8,
            startup_records_per_step: 10_000,
        })
        .unwrap();
    writer.finish().unwrap();
    records
}
#[test]
fn startup_edge_budget_splits_dependency_input_without_reducing_total_graph_or_saving() {
    let temp = Temp::new();
    let records = startup_edge_records(&temp, false);
    let mut server = Server::configured(&temp, &["--startup-record-edges-per-step", "1"]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 4);
    assert_eq!(diagnostic_field(&diagnostic, "diagnostic_invalid"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains("startup_record_edges_per_step: 1\n"));
    assert!(text.contains("startup_records_per_step: 10000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_input_pending' AND reason LIKE 'evaluation_input_checkpoint:epoch=%:records=%:bytes=%:edges=1:digest=%'",[],|r|r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    for record in &records {
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_record_edges_per_step: 100000\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn startup_edge_budget_below_one_revision_preserves_records_without_invalidating_them() {
    let temp = Temp::new();
    let records = startup_edge_records(&temp, true);
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--startup-record-edges-per-step", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("署名不正"));
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let invalid: i64 = conn
        .query_row("SELECT count(*) FROM known_invalid", [], |r| r.get(0))
        .unwrap();
    assert_eq!(invalid, 0);
    drop(conn);
    assert_review(&temp, true);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert_review(&temp, true);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    for record in &records {
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}

#[test]
fn startup_evaluation_budget_splits_new_assessments_and_returns_to_default_without_saving() {
    let temp = Temp::new();
    let records = startup_edge_records(&temp, false);
    let mut server = Server::configured(&temp, &["--startup-evaluation-records-per-step", "1"]);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 4);
    assert_eq!(diagnostic_field(&diagnostic, "diagnostic_invalid"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let text = fs::read_to_string(&server.log).unwrap();
    assert!(text.contains("startup_evaluation_records_per_step: 1\n"));
    assert!(text.contains("startup_records_per_step: 10000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    for count in [1, 2, 3] {
        let pattern = format!("evaluation_queue_checkpoint:input=%:digest=%:count={count}:total=4");
        let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_job_pending' AND reason LIKE ?1",[pattern],|r|r.get(0)).unwrap();
        assert_eq!(split, 1);
    }
    let result: (i64, i64) = conn
        .query_row(
            "SELECT (SELECT count(*) FROM evaluation_work),complete FROM evaluation_job",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(result, (4, 1));
    drop(conn);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    for record in &records {
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_evaluation_records_per_step: 32\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn startup_evaluation_budget_keeps_first_checkpoint_and_manual_wait_when_next_save_fails() {
    let temp = Temp::new();
    let records = startup_edge_records(&temp, false);
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    conn.execute_batch("CREATE TRIGGER deny_later_evaluation BEFORE INSERT ON evaluation_work WHEN (SELECT count(*) FROM evaluation_work)>=1 BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    drop(conn);
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--startup-evaluation-records-per-step", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let result: (i64, i64) = conn
        .query_row(
            "SELECT (SELECT count(*) FROM evaluation_work),complete FROM evaluation_job",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(result, (1, 0));
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_job_pending' AND reason LIKE 'evaluation_queue_checkpoint:input=%:digest=%:count=1:total=4'",[],|r|r.get(0)).unwrap();
    assert_eq!(split, 1);
    conn.execute_batch("DROP TRIGGER deny_later_evaluation;")
        .unwrap();
    drop(conn);
    assert_review(&temp, true);
    let retry = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(3));
    assert!(retry.stdout.is_empty());
    assert_review(&temp, true);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    for record in &records {
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}

#[test]
fn sql_callback_budget_accepts_runtime_records_and_returns_to_default_without_saving() {
    let temp = Temp::new();
    startup_edge_records(&temp, false);
    let record = blob_revision(b"SQL budget runtime record");
    fs::write(temp.input(), record.bytes()).unwrap();
    let mut server = Server::configured(&temp, &["--sql-inspection-callbacks", "50000"]);
    let submitted = cli(&temp.data(), &temp.input());
    assert!(submitted.status.success());
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "session_new_records"), 1);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 5);
    server.signal("-TERM");
    assert!(server.wait().success());
    assert!(
        fs::read_to_string(&server.log)
            .unwrap()
            .contains("sql_inspection_callbacks: 50000\n")
    );
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("sql_inspection_callbacks: 100000\n")
    );
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(record.id()).unwrap().unwrap().bytes(),
        record.bytes()
    );
    drop(store);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
}
#[test]
fn sql_callback_budget_stops_large_ledger_before_running_without_repairing_or_clearing_manual_wait()
{
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    for _ in 0..48 {
        writer
            .stage_blob(
                lngnb::id::blob_id(b"bounded SQL callback ledger"),
                std::io::Cursor::new(b"bounded SQL callback ledger"),
                86400,
                lngnb::storage::TemporaryLimits::default(),
            )
            .unwrap();
    }
    writer
        .save_admin_config(lngnb::storage::AdminConfig {
            request_timeout_ms: 500,
            max_new_records: 7,
            max_diagnostic_records: 8,
            startup_records_per_step: 10_000,
        })
        .unwrap();
    writer.finish().unwrap();
    let before = fs::read(temp.data().join("database.sqlite")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .args(["--sql-inspection-callbacks", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("署名不正"));
    assert_eq!(
        fs::read(temp.data().join("database.sqlite")).unwrap(),
        before
    );
    for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
        assert!(!temp.data().join(name).exists());
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.startup_state().unwrap(),
        lngnb::storage::StartupState::Clean
    );
    drop(store);
    let mut server = Server::start(&temp);
    server.signal("-TERM");
    assert!(server.wait().success());
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let holds: i64 = conn
        .query_row("SELECT count(*) FROM temporary_blob_holds", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(holds, 48);
    drop(conn);
    drop(
        RecordStore::open(&temp.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap(),
    );
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--sql-inspection-callbacks", "100000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

#[test]
fn sql_time_budget_is_used_for_runtime_without_saving_or_clearing_manual_wait() {
    let temp = Temp::new();
    startup_edge_records(&temp, false);
    let record = blob_revision(b"SQL time budget runtime record");
    fs::write(temp.input(), record.bytes()).unwrap();
    let mut server = Server::configured(
        &temp,
        &[
            "--sql-inspection-timeout-ms",
            "30000",
            "--sql-inspection-callbacks",
            "50000",
        ],
    );
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let runtime = status_cli(&temp.data());
    assert!(runtime.status.success());
    assert_eq!(diagnostic_field(&runtime, "session_new_records"), 1);
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 5);
    server.signal("-TERM");
    assert!(server.wait().success());
    let ready = fs::read_to_string(&server.log).unwrap();
    assert!(ready.contains("sql_inspection_timeout_ms: 30000\n"));
    assert!(ready.contains("sql_inspection_callbacks: 50000\n"));
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    let ready = fs::read_to_string(&restarted.log).unwrap();
    assert!(ready.contains("sql_inspection_timeout_ms: 60000\n"));
    assert!(ready.contains("sql_inspection_callbacks: 100000\n"));
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(record.id()).unwrap().unwrap().bytes(),
        record.bytes()
    );
    drop(store.begin().unwrap());
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--sql-inspection-timeout-ms", "30000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

#[test]
fn startup_inspection_time_budget_completes_split_checks_without_saving_or_clearing_manual_wait() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let mut server = Server::configured(
        &temp,
        &[
            "--startup-inspection-timeout-ms",
            "30000",
            "--startup-records-per-step",
            "1",
            "--startup-blob-targets-per-step",
            "1",
        ],
    );
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let ready = fs::read_to_string(&server.log).unwrap();
    assert!(ready.contains("startup_inspection_timeout_ms: 30000\n"));
    assert!(ready.contains("sql_inspection_timeout_ms: 60000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let progress: (String, i64, i64) = conn
        .query_row(
            "SELECT phase,checked_records,checked_blob_files FROM record_inspection",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(progress, ("complete".into(), 3, 2));
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'records:epoch=%:records=1:bytes=%'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason='record_inspection_checkpoint' AND old_state LIKE 'blobs:epoch=%' AND new_state='record_inspection_pending'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_inspection_timeout_ms: 60000\n")
    );
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(fixture().id()).unwrap().unwrap().bytes(),
        fixture().bytes()
    );
    for payload in &payloads {
        let record = blob_revision(payload);
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store.begin().unwrap());
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--startup-inspection-timeout-ms", "30000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

#[test]
fn startup_record_input_time_budget_completes_collection_without_saving_or_clearing_manual_wait() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let mut server = Server::configured(
        &temp,
        &[
            "--startup-record-input-timeout-ms",
            "30000",
            "--startup-records-per-step",
            "1",
            "--startup-blob-targets-per-step",
            "1",
        ],
    );
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let ready = fs::read_to_string(&server.log).unwrap();
    assert!(ready.contains("startup_record_input_timeout_ms: 30000\n"));
    assert!(ready.contains("sql_inspection_timeout_ms: 60000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let collected: (i64, i64) = conn
        .query_row("SELECT records,complete FROM evaluation_input", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(collected, (3, 1));
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason LIKE 'evaluation_input_checkpoint:%:records=1:%' AND new_state='evaluation_input_pending'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_record_input_timeout_ms: 60000\n")
    );
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(fixture().id()).unwrap().unwrap().bytes(),
        fixture().bytes()
    );
    for payload in &payloads {
        let record = blob_revision(payload);
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store.begin().unwrap());
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--startup-record-input-timeout-ms", "30000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

#[test]
fn startup_blob_input_time_budget_completes_preparation_without_saving_or_clearing_manual_wait() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let mut server = Server::configured(
        &temp,
        &[
            "--startup-blob-input-timeout-ms",
            "30000",
            "--startup-records-per-step",
            "1",
            "--startup-blob-targets-per-step",
            "1",
        ],
    );
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let ready = fs::read_to_string(&server.log).unwrap();
    assert!(ready.contains("startup_blob_input_timeout_ms: 30000\n"));
    assert!(ready.contains("sql_inspection_timeout_ms: 60000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let prepared: (i64, i64) = conn
        .query_row(
            "SELECT total,complete FROM evaluation_blob_input",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(prepared, (2, 1));
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason LIKE 'evaluation_blob_checkpoint:%:checked=1:%' AND new_state='evaluation_blob_pending'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_blob_input_timeout_ms: 60000\n")
    );
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(fixture().id()).unwrap().unwrap().bytes(),
        fixture().bytes()
    );
    for payload in &payloads {
        let record = blob_revision(payload);
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store.begin().unwrap());
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--startup-blob-input-timeout-ms", "30000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

#[test]
fn startup_parent_time_budget_completes_evaluation_without_saving_or_clearing_manual_wait() {
    let temp = Temp::new();
    let payloads = startup_blobs(&temp);
    let mut server = Server::configured(
        &temp,
        &[
            "--startup-evaluation-timeout-ms",
            "30000",
            "--startup-records-per-step",
            "1",
            "--startup-evaluation-records-per-step",
            "1",
        ],
    );
    let diagnostic = evaluate_cli(&temp.data());
    assert!(diagnostic.status.success());
    assert_eq!(diagnostic_field(&diagnostic, "records"), 3);
    assert_eq!(diagnostic_field(&diagnostic, "payload_missing"), 0);
    server.signal("-TERM");
    assert!(server.wait().success());
    let ready = fs::read_to_string(&server.log).unwrap();
    assert!(ready.contains("startup_evaluation_timeout_ms: 30000\n"));
    assert!(ready.contains("sql_inspection_timeout_ms: 60000\n"));
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let evaluated: (i64, i64) = conn
        .query_row("SELECT total,complete FROM evaluation_job", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(evaluated, (3, 1));
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE reason LIKE 'evaluation_queue_checkpoint:%:count=1:%' AND new_state='evaluation_job_pending'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    let mut restarted = Server::start(&temp);
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert!(
        fs::read_to_string(&restarted.log)
            .unwrap()
            .contains("startup_evaluation_timeout_ms: 60000\n")
    );
    for payload in &payloads {
        assert_eq!(
            fs::read(startup_blob_path(&temp, payload)).unwrap(),
            *payload
        );
    }
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    assert_eq!(
        store.record(fixture().id()).unwrap().unwrap().bytes(),
        fixture().bytes()
    );
    for payload in &payloads {
        let record = blob_revision(payload);
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
    drop(store.begin().unwrap());
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
        command
            .args(["admin", "serve", "--data-dir"])
            .arg(temp.data());
        if explicit {
            command.args(["--startup-evaluation-timeout-ms", "30000"]);
        }
        let retry = command.output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert!(retry.stdout.is_empty());
        assert_review(&temp, true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 10_000));
    }
}

fn config_change_command(data: &Path, records: &str, diagnostics: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    command
        .args(["admin", "config-change", "--data-dir"])
        .arg(data)
        .args([
            "--request-timeout-ms",
            "5000",
            "--max-new-records",
            records,
            "--max-diagnostic-records",
            diagnostics,
            "--startup-records-per-step",
            "1",
        ]);
    command
}
fn config_frame(records: u64) -> Vec<u8> {
    let mut bytes = b"LNC\x01\0\0\0\x20".to_vec();
    for value in [5000u64, records, 8, 1] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes
}
fn config_stream(data: &Path) -> std::os::unix::net::UnixStream {
    use std::{os::fd::AsRawFd, os::unix::net::UnixStream};
    let dir = fs::File::open(data).unwrap();
    let path =
        PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join("admin-config.sock");
    UnixStream::connect(path).unwrap()
}
fn assert_four_sockets(data: &Path, present: bool) {
    for name in [
        "admin.sock",
        "admin-status.sock",
        "admin-evaluate.sock",
        "admin-config.sock",
    ] {
        assert_eq!(data.join(name).exists(), present, "{name}");
    }
}

// R24/R27/R28/R30: 実CLIの保存/反映・counter非reset・次回起動の分割。
#[test]
fn config_change_saves_applies_preserves_counters_and_uses_next_startup_setting() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    fs::write(temp.input(), fixture().bytes()).unwrap();
    let mut server = Server::configured(&temp, &["--sql-inspection-callbacks", "50000"]);
    assert_four_sockets(&temp.data(), true);
    assert!(cli(&temp.data(), &temp.input()).status.success());
    let before = status_cli(&temp.data());
    let changed = config_change_command(&temp.data(), "2", "2")
        .output()
        .unwrap();
    assert!(changed.status.success(), "{:?}", changed);
    assert!(String::from_utf8_lossy(&changed.stdout).contains("起動分割件数は次回起動用"));
    let after = status_cli(&temp.data());
    for field in [
        "session_new_records",
        "session_stored_bytes",
        "max_stored_bytes",
    ] {
        assert_eq!(
            diagnostic_field(&before, field),
            diagnostic_field(&after, field)
        );
    }
    assert!(diagnostic_field(&after, "generation") > diagnostic_field(&before, "generation"));
    assert_eq!(diagnostic_field(&after, "request_timeout_ms"), 5000);
    assert_eq!(diagnostic_field(&after, "max_new_records"), 2);
    assert!(RecordStore::open(&temp.data(), Limits::default()).is_err());
    // 停止中操作はIPCへ自動切替しない。
    assert_eq!(
        config_save_command(&temp.data())
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );
    assert!(cli(&temp.data(), &temp.input()).status.success());
    fs::write(temp.input(), named_fixture("revision").bytes()).unwrap();
    assert!(cli(&temp.data(), &temp.input()).status.success());
    assert_eq!(
        diagnostic_field(&status_cli(&temp.data()), "session_new_records"),
        2
    );
    assert!(evaluate_cli(&temp.data()).status.success());
    server.signal("-TERM");
    assert!(server.wait().success());
    assert_four_sockets(&temp.data(), false);
    assert_eq!(saved_config_row(&temp.data()), (5000, 2, 2, 1));
    let mut restarted = Server::start(&temp);
    let text = fs::read_to_string(&restarted.log).unwrap();
    assert!(text.contains("startup_records_per_step: 1\n"));
    assert!(text.contains("sql_inspection_callbacks: 100000\n"));
    assert_eq!(
        diagnostic_field(&status_cli(&temp.data()), "session_new_records"),
        0
    );
    assert!(evaluate_cli(&temp.data()).status.success());
    restarted.signal("-TERM");
    assert!(restarted.wait().success());
    assert_four_sockets(&temp.data(), false);
    let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
    let split: i64 = conn.query_row("SELECT count(*) FROM history WHERE new_state='evaluation_input_pending' AND reason LIKE 'evaluation_input_checkpoint:epoch=%:records=1:bytes=%'", [], |r| r.get(0)).unwrap();
    assert!(split > 0);
    drop(conn);
    let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
    for kind in ["genesis", "revision"] {
        let record = named_fixture(kind);
        assert_eq!(
            store.record(record.id()).unwrap().unwrap().bytes(),
            record.bytes()
        );
    }
}

#[test]
fn config_change_rejection_or_sql_failure_preserves_settings_records_and_manual_wait() {
    for sql_failure in [false, true] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        assert!(
            config_save_command(&temp.data())
                .output()
                .unwrap()
                .status
                .success()
        );
        let mut server = Server::start(&temp);
        for kind in ["genesis", "revision"] {
            fs::write(temp.input(), named_fixture(kind).bytes()).unwrap();
            assert!(cli(&temp.data(), &temp.input()).status.success());
        }
        if sql_failure {
            let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
            conn.execute_batch("CREATE TRIGGER deny_live_config BEFORE INSERT ON history WHEN NEW.new_state='admin_config_saved_local_only' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        }
        let output = config_change_command(&temp.data(), if sql_failure { "7" } else { "1" }, "8")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert_eq!(server.wait().code(), Some(3));
        assert_four_sockets(&temp.data(), true);
        assert_eq!(saved_config_row(&temp.data()), (500, 7, 8, 1));
        assert_review(&temp, true);
        let retry = config_save_command(&temp.data()).output().unwrap();
        assert_eq!(retry.status.code(), Some(3));
        assert_review(&temp, true);
    }
}

#[test]
fn config_change_bad_frame_and_response_loss_preserve_unclean_state() {
    use std::{io::Write, net::Shutdown};
    for lost in [false, true] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        let mut server = Server::start(&temp);
        let mut stream = config_stream(&temp.data());
        if lost {
            // 応答を確実に受け取れなくしてから要求する。速度/短いtimeoutに依存しない。
            stream.shutdown(Shutdown::Read).unwrap();
            stream.write_all(&config_frame(7)).unwrap();
        } else {
            stream.write_all(b"LNC\x02\0\0\0\x20").unwrap();
        }
        assert_eq!(server.wait().code(), Some(3));
        assert_four_sockets(&temp.data(), true);
        let errors = fs::read_to_string(&server.errors).unwrap();
        if lost {
            assert!(errors.contains("保存・次操作への適用後、応答に失敗"));
            assert_eq!(saved_config_row(&temp.data()), (5000, 7, 8, 1));
        } else {
            assert!(
                RecordStore::open(&temp.data(), Limits::default())
                    .unwrap()
                    .saved_admin_config()
                    .unwrap()
                    .is_none()
            );
        }
        assert_review(&temp, false);
    }
}

#[test]
fn config_change_unavailable_old_or_replaced_endpoint_never_falls_back_or_cleans() {
    let temp = Temp::new();
    assert_eq!(
        config_change_command(&temp.data(), "7", "8")
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert!(!temp.data().exists());
    let store = RecordStore::initialize(&temp.data(), Limits::default()).unwrap();
    let mut listener = Listener::bind_writer(
        store.begin().unwrap(),
        lngnb::cbor::MAX_RECORD,
        Duration::from_millis(20),
    )
    .unwrap();
    listener.enable_status().unwrap();
    listener.enable_evaluation().unwrap();
    assert_eq!(
        config_change_command(&temp.data(), "7", "8")
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert!(matches!(
        listener.accept(),
        Err(lngnb::storage::admin_transport::Error::Timeout)
    ));
    listener.close_writer().unwrap().finish().unwrap();
    let path = temp.data().join("admin-config.sock");
    fs::write(&path, b"preserve").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["admin", "serve", "--data-dir"])
        .arg(temp.data())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&path).unwrap(), b"preserve");
    assert_review(&temp, false);
    // 別の正常領域で、ready後の専用名差替えも保全する。
    let other = Temp::new();
    drop(RecordStore::initialize(&other.data(), Limits::default()).unwrap());
    let mut server = Server::start(&other);
    let path = other.data().join("admin-config.sock");
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    server.signal("-TERM");
    assert_eq!(server.wait().code(), Some(3));
    assert_eq!(fs::read(path).unwrap(), b"replacement");
    assert_review(&other, false);
}

#[test]
fn config_change_invalid_arguments_never_touch_data_and_output_failure_is_confirmed() {
    let temp = Temp::new();
    for initialized in [false, true] {
        if initialized {
            drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        }
        let output = Command::new(env!("CARGO_BIN_EXE_lngnb"))
            .args(["admin", "config-change", "--data-dir"])
            .arg(temp.data())
            .args(["--request-timeout-ms", "private"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private"));
        if initialized {
            let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
            assert_eq!(store.generation().unwrap(), 0);
            assert!(store.saved_admin_config().unwrap().is_none());
        } else {
            assert!(!temp.data().exists());
        }
    }
    let mut server = Server::start(&temp);
    let output = config_change_command(&temp.data(), "7", "8")
        .stdout(fs::File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("保存・次操作への適用を確認後"));
    assert_eq!(
        diagnostic_field(&status_cli(&temp.data()), "request_timeout_ms"),
        5000
    );
    server.signal("-TERM");
    assert!(server.wait().success());
    assert_eq!(saved_config_row(&temp.data()), (5000, 7, 8, 1));
    assert_four_sockets(&temp.data(), false);
}

#[test]
fn config_change_client_rejects_bad_mismatched_or_lost_reply_without_database_access() {
    use std::{
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::net::UnixListener,
    };
    for mode in ["version", "length", "scope", "value", "lost"] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        let dir = fs::File::open(temp.data()).unwrap();
        let path =
            PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join("admin-config.sock");
        let listener = UnixListener::bind(path).unwrap();
        fs::set_permissions(
            temp.data().join("admin-config.sock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 40];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request.to_vec(), config_frame(7));
            if mode == "lost" {
                return;
            }
            let mut reply = b"LNC\x01\0\0\0\x21".to_vec();
            reply.push(3);
            reply.extend_from_slice(&request[8..]);
            match mode {
                "version" => reply[3] = 2,
                "length" => reply[7] = 255,
                "scope" => reply[8] = 1,
                "value" => reply[16] ^= 1,
                _ => unreachable!(),
            }
            let _ = stream.write_all(&reply);
        });
        // 同じ排他を保持中でもclientはDBを直接開かない。
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        let output = config_change_command(&temp.data(), "7", "8")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("確定不明"));
        worker.join().unwrap();
        assert!(store.saved_admin_config().unwrap().is_none());
        assert_eq!(store.generation().unwrap(), 0);
    }
}

#[test]
fn config_change_applies_diagnostic_limit_without_reducing_startup_or_clearing_review() {
    let temp = Temp::new();
    let mut writer = RecordStore::initialize(&temp.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&fixture()).unwrap();
    writer.insert(&named_fixture("revision")).unwrap();
    writer.finish().unwrap();
    let mut server = Server::start(&temp);
    assert!(
        config_change_command(&temp.data(), "7", "1")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(evaluate_cli(&temp.data()).status.code(), Some(1));
    assert_eq!(server.wait().code(), Some(3));
    assert_eq!(saved_config_row(&temp.data()), (5000, 7, 1, 1));
    assert_review(&temp, true);
    assert_eq!(
        config_change_command(&temp.data(), "7", "8")
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_review(&temp, true);
}

#[test]
fn config_change_stop_during_partial_frame_never_finishes_or_removes_sockets() {
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    let script = r#"import fcntl,os,signal,socket,struct,sys,termios,time
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect('/proc/self/fd/'+str(fd)+'/admin-config.sock')
s.sendall(b'L')
deadline=time.monotonic()+5
while struct.unpack('i',fcntl.ioctl(s,termios.TIOCOUTQ,struct.pack('i',0)))[0]:
 if time.monotonic()>deadline: raise RuntimeError('first byte not consumed')
 time.sleep(0.01)
os.kill(int(sys.argv[2]),signal.SIGTERM)
s.close()
os.close(fd)
"#;
    let status = Command::new(std::env::var_os("LNGNB_REFERENCE_PYTHON").unwrap())
        .args(["-c", script])
        .arg(temp.data())
        .arg(server.child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(server.wait().code(), Some(3));
    assert_four_sockets(&temp.data(), true);
    assert_review(&temp, false);
}

fn socket_inventory_command(data: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    command
        .args(["admin", "socket-inventory", "--data-dir"])
        .arg(data);
    command
}
#[test]
fn socket_inventory_cli_observes_without_contact_or_repair_and_preserves_wait() {
    use std::{os::fd::AsRawFd, os::unix::fs::MetadataExt, os::unix::net::UnixListener};
    let temp = Temp::new();
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    for review in [false, true] {
        if review {
            drop(
                RecordStore::open(&temp.data(), Limits::default())
                    .unwrap()
                    .begin()
                    .unwrap(),
            );
        }
        let before = fs::read(temp.data().join("database.sqlite")).unwrap();
        let empty = socket_inventory_command(&temp.data()).output().unwrap();
        assert!(empty.status.success(), "{:?}", empty.stderr);
        let text = String::from_utf8(empty.stdout).unwrap();
        let expected = [
            "admin.sock",
            "admin-status.sock",
            "admin-evaluate.sock",
            "admin-config.sock",
            "admin-source-status.sock",
            "admin-backup.sock",
        ];
        assert_eq!(text.matches(".observed: absent\n").count(), expected.len());
        for (n, name) in expected.into_iter().enumerate() {
            let entry = format!("entry[{n}].name: {name}\nentry[{n}].observed: absent\n");
            assert!(text.contains(&entry));
        }
        let dir = fs::File::open(temp.data()).unwrap();
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let listener = UnixListener::bind(anchored.join("admin.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        fs::set_permissions(
            temp.data().join("admin.sock"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        fs::write(temp.input(), b"PRIVATE INPUT").unwrap();
        fs::hard_link(temp.input(), temp.data().join("admin-status.sock")).unwrap();
        symlink(temp.input(), temp.data().join("admin-evaluate.sock")).unwrap();
        fs::create_dir(temp.data().join("admin-config.sock")).unwrap();
        let output = socket_inventory_command(&temp.data()).output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let live = String::from_utf8(output.stdout).unwrap();
        for (n, (name, kind)) in [
            ("admin.sock", "socket"),
            ("admin-status.sock", "regular_file"),
            ("admin-evaluate.sock", "symlink"),
            ("admin-config.sock", "directory"),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(live.contains(&format!("entry[{n}].name: {name}\n")));
            assert!(live.contains(&format!("entry[{n}].kind: {kind}\n")));
            let raw = fs::symlink_metadata(temp.data().join(name)).unwrap();
            assert!(live.contains(&format!("entry[{n}].inode: {}\n", raw.ino())));
            assert!(live.contains(&format!("entry[{n}].device: {}\n", raw.dev())));
            assert!(live.contains(&format!("entry[{n}].owner_uid: {}\n", raw.uid())));
        }
        assert!(live.contains("entry[0].mode_octal: 0666\n"));
        assert!(live.contains("entry[1].links: 2\n"));
        assert!(live.contains("不使用・元socket・削除可否の判定ではありません"));
        assert!(!live.contains("PRIVATE INPUT"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(listener);
        let dropped = socket_inventory_command(&temp.data()).output().unwrap();
        assert!(dropped.status.success());
        assert_eq!(String::from_utf8(dropped.stdout).unwrap(), live);
        let failed_output = socket_inventory_command(&temp.data())
            .stdout(fs::File::options().write(true).open("/dev/full").unwrap())
            .output()
            .unwrap();
        assert_eq!(failed_output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&failed_output.stderr).contains("観測後、結果出力に失敗"));
        assert_eq!(
            fs::read(temp.data().join("database.sqlite")).unwrap(),
            before
        );
        assert_eq!(fs::read(temp.input()).unwrap(), b"PRIVATE INPUT");
        let store = RecordStore::open(&temp.data(), Limits::default()).unwrap();
        assert_eq!(
            store.startup_state().unwrap(),
            if review {
                lngnb::storage::StartupState::NeedsReview
            } else {
                lngnb::storage::StartupState::Clean
            }
        );
        drop(store);
        // fixtureだけを次の試験条件へ戻す。製品操作は整理しない。
        for name in ["admin.sock", "admin-status.sock", "admin-evaluate.sock"] {
            fs::remove_file(temp.data().join(name)).unwrap();
        }
        fs::remove_dir(temp.data().join("admin-config.sock")).unwrap();
    }
}
#[test]
fn socket_inventory_cli_rejects_invalid_missing_unsafe_old_and_locked_without_fallback() {
    let temp = Temp::new();
    for extra in [
        vec!["--data-dir", "PRIVATE INPUT"],
        vec!["--delete", "PRIVATE INPUT"],
    ] {
        let output = socket_inventory_command(&temp.data())
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE INPUT"));
        assert!(!temp.data().exists());
    }
    assert_eq!(
        socket_inventory_command(&temp.data())
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert!(!temp.data().exists());
    drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
    let mut server = Server::start(&temp);
    let before = status_cli(&temp.data());
    let output = socket_inventory_command(&temp.data()).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let after = status_cli(&temp.data());
    for field in ["generation", "session_new_records"] {
        assert_eq!(
            diagnostic_field(&before, field),
            diagnostic_field(&after, field)
        );
    }
    server.signal("-TERM");
    assert!(server.wait().success());
    for damage in ["old", "unsafe", "symlink", "corrupt"] {
        let temp = Temp::new();
        drop(RecordStore::initialize(&temp.data(), Limits::default()).unwrap());
        if damage == "old" {
            let conn = rusqlite::Connection::open(temp.data().join("database.sqlite")).unwrap();
            conn.pragma_update(None, "user_version", 11).unwrap();
        }
        if damage == "unsafe" {
            fs::set_permissions(temp.data(), fs::Permissions::from_mode(0o755)).unwrap();
        }
        if damage == "symlink" {
            fs::rename(
                temp.data().join("database.sqlite"),
                temp.0.join("preserved.sqlite"),
            )
            .unwrap();
            symlink(
                temp.0.join("preserved.sqlite"),
                temp.data().join("database.sqlite"),
            )
            .unwrap();
        }
        if damage == "corrupt" {
            fs::write(temp.data().join("database.sqlite"), b"PRIVATE INPUT").unwrap();
        }
        let before = fs::read(temp.data().join("database.sqlite")).unwrap();
        let output = socket_inventory_command(&temp.data()).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE INPUT"));
        assert_eq!(
            fs::read(temp.data().join("database.sqlite")).unwrap(),
            before
        );
        assert!(!temp.data().join("admin.sock").exists());
    }
}
