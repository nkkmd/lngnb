//! 内蔵HTTPSの証明書と秘密鍵を検査し、待受け前にTLS設定を組み立てる。

use std::{
    fs::File,
    io::{self, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};

use rustix::fs::{Mode, OFlags, open};
use rustls::ServerConfig;
use zeroize::Zeroizing;

const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// 明示されたPEM証明書チェーンと単一の秘密鍵でTLS 1.3の設定を作る。
/// エラーにはファイル名や秘密鍵の内容を含めない。
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> io::Result<ServerConfig> {
    let cert_bytes = read_pem(cert_path, false)?;
    let key_bytes = read_pem(key_path, true)?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(cert_bytes.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid_pem())?;
    let mut key_reader = key_bytes.as_slice();
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| invalid_pem())?
        .ok_or_else(invalid_pem)?;
    if rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| invalid_pem())?
        .is_some()
    {
        return Err(invalid_pem());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| invalid_pem())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| invalid_pem())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn read_pem(path: &Path, secret: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_PEM_BYTES {
        return Err(invalid_pem());
    }
    if secret {
        check_key_permissions(
            metadata.uid(),
            metadata.mode(),
            rustix::process::geteuid().as_raw(),
        )?;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_PEM_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(invalid_pem());
    }
    Ok(bytes)
}

fn check_key_permissions(owner: u32, mode: u32, effective_uid: u32) -> io::Result<()> {
    if owner != effective_uid || mode & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn invalid_pem() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid TLS certificate or private key",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        path::PathBuf,
        process::Command,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "lngnb-server-tls-{}",
                crate::id::Id::random_knowledge().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn certificate(&self, name: &str) -> (PathBuf, PathBuf) {
            let cert = self.0.join(format!("{name}.crt"));
            let key = self.0.join(format!("{name}.key"));
            let output = Command::new("openssl")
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
                .arg(&cert)
                .arg("-keyout")
                .arg(&key)
                .output()
                .expect("TLS regression tests require openssl");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            (cert, key)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn verified_client(cert: &Path) -> rustls::ClientConnection {
        let mut roots = rustls::RootCertStore::empty();
        let cert_file = File::open(cert).unwrap();
        roots
            .add(
                rustls_pemfile::certs(&mut BufReader::new(cert_file))
                    .next()
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        rustls::ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
            .unwrap()
    }

    #[test]
    fn replication_tls_requires_the_registered_name_and_a_trusted_certificate() {
        use crate::replication::{
            SourceEndpoint,
            transport::{Timeouts, connect},
        };
        use std::{net::TcpListener, time::Duration};

        let temp = TempDir::new();
        let (cert, key) = temp.certificate("replication");
        let config = Arc::new(load_server_config(&cert, &key).unwrap());
        for (host, ca, accepted) in [
            ("localhost", Some(cert.as_path()), true),
            ("127.0.0.1", Some(cert.as_path()), false),
            ("localhost", None, false),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let peer = listener.local_addr().unwrap();
            let source = SourceEndpoint::check(
                &format!("https://{host}:{}", peer.port()),
                &[],
                &[peer.ip()],
            )
            .unwrap();
            let config = Arc::clone(&config);
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut tls = rustls::ServerConnection::new(config).unwrap();
                let result = tls.complete_io(&mut socket);
                if accepted {
                    result.unwrap();
                    assert_eq!(tls.server_name(), Some("localhost"));
                    assert_eq!(
                        tls.protocol_version(),
                        Some(rustls::ProtocolVersion::TLSv1_3)
                    );
                }
            });
            let result = connect(&source, ca, Timeouts::default());
            match result {
                Ok(connection) => {
                    assert!(accepted, "{host}");
                    assert_eq!(connection.peer_addr(), peer);
                }
                Err(error) => {
                    assert!(!accepted, "{host}: {error}");
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                }
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn matching_pem_negotiates_tls13_with_verified_certificate_and_http11() {
        let temp = TempDir::new();
        let (cert, key) = temp.certificate("server");
        let server_config = load_server_config(&cert, &key).unwrap();
        let mut client = verified_client(&cert);
        let mut server = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..8 {
            let mut outgoing = Vec::new();
            client.write_tls(&mut outgoing).unwrap();
            if !outgoing.is_empty() {
                server.read_tls(&mut outgoing.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            outgoing.clear();
            server.write_tls(&mut outgoing).unwrap();
            if !outgoing.is_empty() {
                client.read_tls(&mut outgoing.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(client.alpn_protocol(), Some(b"http/1.1".as_slice()));
    }

    #[test]
    fn https_listener_closes_incomplete_handshake_and_serves_next_request() {
        use crate::fixed_record_http::FixedRecordHttpsListener;
        use crate::storage::{DistributionGate, Limits, RecordStore};
        use std::io::Write;
        use std::net::TcpStream;
        use std::time::{Duration, Instant};

        let temp = TempDir::new();
        let (cert, key) = temp.certificate("server");
        let store = RecordStore::initialize(&temp.0.join("data"), Limits::default()).unwrap();
        let mut writer = store.begin().unwrap();
        let config = load_server_config(&cert, &key).unwrap();
        let mut listener =
            FixedRecordHttpsListener::bind(([127, 0, 0, 1], 0).into(), config, None).unwrap();
        let address = listener.local_addr().unwrap();
        let mut stalled = TcpStream::connect(address).unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        listener
            .serve_ready(
                &mut writer,
                DistributionGate::Open,
                Instant::now() + Duration::from_millis(50),
                10_000,
            )
            .unwrap();
        assert_eq!(stalled.read(&mut [0]).unwrap(), 0);

        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut client = rustls::StreamOwned::new(verified_client(&cert), socket);
        let reader = std::thread::spawn(move || {
            client
                .write_all(b"GET /v1/records/invalid HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        });
        listener
            .serve_ready(
                &mut writer,
                DistributionGate::Open,
                Instant::now() + Duration::from_secs(2),
                10_000,
            )
            .unwrap();
        reader.join().unwrap();
        writer.finish().unwrap();
    }

    #[test]
    fn a_stalled_tls_handshake_does_not_hold_the_shared_writer() {
        use crate::fixed_record_http::{
            FixedRecordHttpsListener, FixedRecordLoopbackListener, HttpIntake,
        };
        use crate::storage::{DistributionGate, Limits, RecordStore};
        use std::{
            io::Write,
            net::TcpStream,
            time::{Duration, Instant},
        };

        let temp = TempDir::new();
        let (cert, key) = temp.certificate("concurrent");
        let https = FixedRecordHttpsListener::bind(
            ([127, 0, 0, 1], 0).into(),
            load_server_config(&cert, &key).unwrap(),
            None,
        )
        .unwrap();
        let mut http = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut writer = RecordStore::initialize(&temp.0.join("data"), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let mut intake = HttpIntake::new(2, 1);

        let stalled = TcpStream::connect(https.local_addr().unwrap()).unwrap();
        stalled.set_nonblocking(true).unwrap();
        intake.accept(Some(&http), Some(&https)).unwrap();

        let mut client = TcpStream::connect(http.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let limit = Instant::now() + Duration::from_secs(3);
        let request = loop {
            intake.accept(Some(&http), Some(&https)).unwrap();
            if let Some(request) = intake.next_http() {
                break request;
            }
            assert!(Instant::now() < limit, "HTTP did not become ready");
            std::thread::sleep(Duration::from_millis(5));
        };
        http.serve_admitted(&mut writer, DistributionGate::Open, Some(request))
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(intake.has_pending());

        // A failed reload can stop the unfinished HTTPS handshake immediately.
        intake.drop_https();
        assert_eq!((&stalled).read(&mut [0_u8]).unwrap(), 0);
        assert!(!intake.has_pending());
        writer.finish().unwrap();
    }

    #[test]
    fn https_overflow_returns_503_when_http_already_fills_the_shared_queue() {
        use crate::fixed_record_http::{
            FixedRecordHttpsListener, FixedRecordLoopbackListener, HttpIntake,
        };
        use crate::storage::{DistributionGate, Limits, RecordStore};
        use std::{
            io::Write,
            net::TcpStream,
            time::{Duration, Instant},
        };

        let temp = TempDir::new();
        let (cert, key) = temp.certificate("overload");
        let https = FixedRecordHttpsListener::bind(
            ([127, 0, 0, 1], 0).into(),
            load_server_config(&cert, &key).unwrap(),
            None,
        )
        .unwrap();
        let mut http = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let mut writer = RecordStore::initialize(&temp.0.join("data"), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let mut intake = HttpIntake::new(1, 1);
        let request = b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n\r\n";

        let stalled = TcpStream::connect(http.local_addr().unwrap()).unwrap();
        intake.accept(Some(&http), Some(&https)).unwrap();

        let mut queued = TcpStream::connect(http.local_addr().unwrap()).unwrap();
        queued
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        queued.write_all(request).unwrap();
        intake.accept(Some(&http), Some(&https)).unwrap();
        assert!(intake.next_http().is_none());

        let socket = TcpStream::connect(https.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut excess = rustls::StreamOwned::new(verified_client(&cert), socket);
        intake.accept(Some(&http), Some(&https)).unwrap();
        excess.write_all(request).unwrap();
        let mut busy = String::new();
        excess.read_to_string(&mut busy).unwrap();
        assert!(busy.starts_with("HTTP/1.1 503 "));
        assert!(busy.contains("Retry-After: 1\r\n"));
        assert!(busy.contains("\"code\":\"policy_limit\""));
        assert!(!busy.contains("record_profiles"));
        assert!(intake.next_https().is_none());

        let limit = Instant::now() + Duration::from_secs(4);
        let accepted = loop {
            intake.accept(Some(&http), Some(&https)).unwrap();
            if let Some(accepted) = intake.next_http() {
                break accepted;
            }
            assert!(
                Instant::now() < limit,
                "queued HTTP request must be dispatched"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(
            http.serve_admitted(&mut writer, DistributionGate::Open, Some(accepted))
                .unwrap(),
            Some(true)
        );
        let mut reply = String::new();
        queued.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 "));
        assert_eq!((&stalled).read(&mut [0_u8]).unwrap(), 0);
        assert!(!intake.has_pending());
        writer.finish().unwrap();
    }

    #[test]
    fn blob_put_enforces_tls_framing_and_restricted_credentials() {
        use crate::fixed_record_http::FixedRecordHttpsListener;
        use crate::storage::{DistributionGate, Limits, RecordStore};
        use std::io::Write;
        use std::net::TcpStream;
        use std::time::{Duration, Instant};
        let temp = TempDir::new();
        let (cert, key) = temp.certificate("put");
        let mut listener = FixedRecordHttpsListener::bind(
            ([127, 0, 0, 1], 0).into(),
            load_server_config(&cert, &key).unwrap(),
            None,
        )
        .unwrap();
        let mut writer = RecordStore::initialize(&temp.0.join("data"), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let id = crate::id::blob_id(b"abc");
        let request = |listener: &mut FixedRecordHttpsListener,
                       writer: &mut crate::storage::RecordWriter,
                       request: String,
                       incomplete: bool| {
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut client = rustls::StreamOwned::new(verified_client(&cert), socket);
            let response = std::thread::spawn(move || {
                client.write_all(request.as_bytes()).unwrap();
                if incomplete {
                    client.conn.send_close_notify();
                }
                client.flush().unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).unwrap();
                response
            });
            listener
                .serve_ready(
                    writer,
                    DistributionGate::Open,
                    Instant::now() + Duration::from_secs(2),
                    10_000,
                )
                .unwrap();
            response.join().unwrap()
        };
        let put = |length| {
            format!(
                "PUT /v1/blobs/{id} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\nContent-Type: application/octet-stream\r\n\r\nabc"
            )
        };
        assert!(request(&mut listener, &mut writer, put(0), false).starts_with("HTTP/1.1 405 "));
        listener.enable_open_blob_put();
        assert!(request(&mut listener, &mut writer, put(4), true).starts_with("HTTP/1.1 400 "));
        let response = request(&mut listener, &mut writer, put(3), false);
        assert!(response.starts_with("HTTP/1.1 202 "));
        let json: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(json["object_id"], id.to_string());
        assert_eq!(json["persisted"], true);

        let path = json["status_url"]
            .as_str()
            .unwrap()
            .strip_prefix("../")
            .unwrap();
        let secret = json["receipt_secret"].as_str().unwrap();
        let get = |authorization: &str| {
            format!("GET /v1/{path} HTTP/1.1\r\nHost: localhost\r\n{authorization}\r\n")
        };
        let authorized = get(&format!("Authorization: Bearer {secret}\r\n"));
        let status = request(&mut listener, &mut writer, authorized.clone(), false);
        assert!(status.starts_with("HTTP/1.1 200 "));
        assert!(!status.contains(secret) && !status.contains("receipt_secret"));
        let missing = request(&mut listener, &mut writer, get(""), false);
        assert!(missing.starts_with("HTTP/1.1 404 "));
        let duplicate = get(&format!(
            "Authorization: Bearer {secret}\r\nAuthorization: Bearer {secret}\r\n"
        ));
        assert_eq!(
            missing,
            request(&mut listener, &mut writer, duplicate, false)
        );
        use crate::fixed_record_http::BlobPutMode;
        use crate::id::Id;
        use crate::storage::{SubmissionRateLimits, SubmissionSource};
        listener.enable_blob_put(BlobPutMode::Restricted);
        let knowledge = Id::random_knowledge().unwrap();
        let other = Id::random_knowledge().unwrap();
        let (token, verifier) = writer
            .issue_submission_token(None, Some(&[knowledge.bytes]))
            .unwrap();
        let (expired, _) = writer.issue_submission_token(Some(1), None).unwrap();
        let (revoked, revoked_key) = writer.issue_submission_token(None, None).unwrap();
        assert!(writer.revoke_submission_token(revoked_key).unwrap());
        let unknown = crate::submission_token::issue().unwrap().0;
        let restricted_put = |credential: Option<&str>, scope: Option<Id>, body: &str| {
            let mut request = format!(
                "PUT /v1/blobs/{id} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nContent-Type: application/octet-stream\r\n"
            );
            if let Some(bearer) = credential {
                request.push_str(&format!("Authorization: Bearer {bearer}\r\n"));
            }
            if let Some(scope) = scope {
                request.push_str(&format!("LNGNB-Knowledge-ID: {scope}\r\n"));
            }
            request.push_str("\r\n");
            request.push_str(body);
            request
        };
        for bearer in [
            None,
            Some(unknown.as_str()),
            Some(expired.as_str()),
            Some(revoked.as_str()),
        ] {
            let denied = request(
                &mut listener,
                &mut writer,
                restricted_put(bearer, Some(knowledge), ""),
                false,
            );
            assert!(denied.starts_with("HTTP/1.1 401 "));
            assert!(denied.contains("WWW-Authenticate: Bearer\r\n"));
            assert!(!denied.contains("pt1_"));
        }
        for target in [None, Some(other)] {
            let denied = request(
                &mut listener,
                &mut writer,
                restricted_put(Some(token.as_str()), target, ""),
                false,
            );
            assert!(denied.starts_with("HTTP/1.1 403 "));
        }
        let accepted = request(
            &mut listener,
            &mut writer,
            restricted_put(Some(token.as_str()), Some(knowledge), "abc"),
            false,
        );
        assert!(accepted.starts_with("HTTP/1.1 202 "));
        assert!(!accepted.contains(token.as_str()));
        let limits = SubmissionRateLimits::default();
        for _ in 1..limits.restricted_per_token {
            assert!(
                writer
                    .reserve_submission_attempt(SubmissionSource::Restricted(verifier), &limits)
                    .unwrap()
            );
        }
        let limited = request(
            &mut listener,
            &mut writer,
            restricted_put(Some(token.as_str()), Some(knowledge), ""),
            false,
        );
        assert!(limited.starts_with("HTTP/1.1 429 "));
        let (unscoped, _) = writer.issue_submission_token(None, None).unwrap();
        let accepted = request(
            &mut listener,
            &mut writer,
            restricted_put(Some(unscoped.as_str()), None, "abc"),
            false,
        );
        assert!(accepted.starts_with("HTTP/1.1 202 "));
        writer.finish().unwrap();

        let mut writer = RecordStore::open(&temp.0.join("data"), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        let mut restarted = FixedRecordHttpsListener::bind(
            ([127, 0, 0, 1], 0).into(),
            load_server_config(&cert, &key).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            status,
            request(&mut restarted, &mut writer, authorized, false)
        );
        writer.finish().unwrap();
    }

    #[test]
    fn rejects_mismatched_multiple_symlinked_and_public_keys() {
        let temp = TempDir::new();
        let (cert, key) = temp.certificate("server");
        let (_, other_key) = temp.certificate("other");
        assert_eq!(
            load_server_config(&cert, &other_key).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut duplicate = Zeroizing::new(fs::read(&key).unwrap());
        duplicate.extend_from_within(..);
        fs::write(&other_key, duplicate.as_slice()).unwrap();
        assert_eq!(
            load_server_config(&cert, &other_key).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let link = temp.0.join("linked.key");
        symlink(&key, &link).unwrap();
        assert_eq!(
            load_server_config(&cert, &link).unwrap_err().raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error()),
        );
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            load_server_config(&cert, &key).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn rejects_key_owned_by_another_user_even_with_private_mode() {
        assert_eq!(
            check_key_permissions(1001, 0o600, 1000).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
        );
    }

    #[test]
    fn accepts_exact_pem_limit_and_rejects_one_extra_byte() {
        let temp = TempDir::new();
        let (cert, key) = temp.certificate("server");
        let mut padded = fs::read(&cert).unwrap();
        padded.resize(MAX_PEM_BYTES as usize, b'\n');
        fs::write(&cert, &padded).unwrap();
        load_server_config(&cert, &key).unwrap();
        padded.push(b'\n');
        fs::write(&cert, padded).unwrap();
        assert_eq!(
            load_server_config(&cert, &key).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
