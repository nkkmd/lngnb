//! R01/R24/R28/R30: 実CLIの初期化・管理診断と保全。A13公開fixtureのみ。
#![cfg(target_os = "linux")]
use lngnb::{
    id::{self, Id},
    record::LocalRecord,
    storage::{Limits, RecordInspection, RecordStore},
};
use rusqlite::Connection;
use std::{
    fs,
    io::Cursor,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "lngnb-data-cli-{}",
            Id::random_knowledge().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli(action: &str, path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", action, "--data-dir"])
        .arg(path)
        .output()
        .unwrap()
}
fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    String::from_utf8(out.stdout).unwrap()
}
fn reject(out: Output, code: i32) {
    assert_eq!(out.status.code(), Some(code));
    assert!(out.stdout.is_empty());
}

fn backup_cli(data: &Path, destination: &Path, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", "backup", "--data-dir"])
        .arg(data)
        .arg("--destination")
        .arg(destination)
        .args(options)
        .output()
        .unwrap()
}

#[test]
fn data_backup_cli_preserves_source_state_and_supports_missing_catalog_payload() {
    use sha2::{Digest, Sha256};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&record("genesis")).unwrap();
    writer.insert(&record("revision")).unwrap();
    writer.finish().unwrap();
    let before = snapshot(&data);
    let destination = temp.0.join("backup 日本語");
    let text = success(backup_cli(&data, &destination, &["--max-blobs", "0"]));
    assert!(text.contains("blobs: 0"));
    assert_eq!(snapshot(&destination), before);
    assert_eq!(snapshot(&data), before);
    assert_eq!(fs::read_dir(destination.join("blobs")).unwrap().count(), 0);

    let manifest = fs::read(destination.join("manifest.cbor")).unwrap();
    let complete = fs::read(destination.join("COMPLETE")).unwrap();
    assert_eq!(
        complete,
        format!("{:x}\n", Sha256::digest(&manifest)).as_bytes()
    );
    reject(backup_cli(&data, &destination, &[]), 1);
    assert_eq!(
        fs::read(destination.join("manifest.cbor")).unwrap(),
        manifest
    );
    assert_eq!(fs::read(destination.join("COMPLETE")).unwrap(), complete);
    assert_eq!(snapshot(&data), before);
}

#[test]
fn data_backup_cli_transfers_retained_blobs_and_preserves_incomplete_output() {
    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let body = b"retained body";
    let blob = id::blob_id(body);
    let name = data_encoding::HEXLOWER.encode(&blob.bytes);
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.put_blob(blob, &body[..]).unwrap();
    writer.finish().unwrap();
    let before = snapshot(&data);
    let complete = temp.0.join("complete");
    assert!(success(backup_cli(&data, &complete, &[])).contains("blobs: 1"));
    assert_eq!(fs::read(complete.join("blobs").join(&name)).unwrap(), body);
    assert!(complete.join("COMPLETE").is_file());

    fs::remove_file(data.join("blobs").join(&name)).unwrap();
    let incomplete = temp.0.join("incomplete");
    reject(backup_cli(&data, &incomplete, &[]), 1);
    assert!(incomplete.join("database.sqlite").is_file());
    assert!(!incomplete.join("COMPLETE").exists());
    assert_eq!(snapshot(&data), before);
}

#[test]
fn data_backup_cli_rejects_busy_review_unsafe_and_out_of_budget_requests() {
    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let destination = temp.0.join("backup");
    let before = snapshot(&data);
    for options in [
        &["--max-bytes", "1"][..],
        &["--snapshot-timeout-ms", "0"][..],
        &["--max-blobs", "1", "--max-blobs", "2"][..],
    ] {
        let exit = if options[0] == "--max-bytes" { 1 } else { 2 };
        reject(backup_cli(&data, &destination, options), exit);
        assert!(!destination.exists());
    }
    let inside = data.join("backup");
    reject(backup_cli(&data, &inside, &[]), 1);
    assert!(!inside.exists());
    assert_eq!(snapshot(&data), before);

    let writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    let busy = backup_cli(&data, &destination, &[]);
    assert!(String::from_utf8_lossy(&busy.stderr).contains("data_area_busy"));
    reject(busy, 1);
    drop(writer);
    let before = snapshot(&data);
    let review = backup_cli(&data, &destination, &[]);
    assert!(String::from_utf8_lossy(&review.stderr).contains("manual_review_required"));
    reject(review, 1);
    assert!(!destination.exists());
    assert_eq!(snapshot(&data), before);
}

fn source_command(data: &Path, action: &str, options: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    command
        .args(["admin", action, "--data-dir"])
        .arg(data)
        .args(["--name", "branch-library"])
        .args(options);
    command
}

fn source_cli(data: &Path, action: &str, options: &[&str]) -> Output {
    source_command(data, action, options).output().unwrap()
}

#[test]
fn source_schedule_run_retries_and_stops_when_its_scope_is_disabled() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::mpsc,
        time::Duration,
    };

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let knowledge = Id::random_knowledge().unwrap().to_string();
    let genesis = record("genesis").id().to_string();
    let scope = [
        "--knowledge-id",
        &knowledge,
        "--genesis-id",
        &genesis,
        "--scope",
        "public",
    ];
    let selected = [&scope[..], &["--mode", "metadata"]].concat();
    let enable = [&selected[..], &["--interval-seconds", "1"]].concat();
    success(source_cli(&data, "source-schedule-enable", &enable));
    let other = [&scope[..], &["--mode", "with_payloads"]].concat();
    let report = serde_json::from_str::<serde_json::Value>(&success(source_cli(
        &data,
        "source-schedule-run",
        &other,
    )))
    .unwrap();
    assert_eq!(report["outcome"], "schedule_disabled");
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    listener.set_nonblocking(false).unwrap();

    let response_knowledge = knowledge.clone();
    let response_genesis = genesis.clone();
    let server = std::thread::spawn(move || {
        let send = |target: &str, status: &str, body: &str| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(request.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        };
        send("/v1/info", "503 Service Unavailable", "");
        send(
            "/v1/info",
            "200 OK",
            &serde_json::json!({
                "api_version":"lngnb-http-1","validation_rules":"lngnb-validation-1",
                "record_profiles":[lngnb::record::PROFILE],"features":["pull_listing"],
                "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
            })
            .to_string(),
        );
        send(
            &format!(
                "/v1/knowledge/{response_knowledge}/records?genesis_id={response_genesis}&scope=public&mode=metadata&page_size=100"
            ),
            "200 OK",
            &serde_json::json!({
                "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                "knowledge_id":response_knowledge,"genesis_record_id":response_genesis,
                "scope":"public","mode":"metadata","snapshot_id":format!("st1_{}", "a".repeat(52)),
                "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                "record_ids":[],"listing_complete":true
            })
            .to_string(),
        );
    });
    let mut runner = source_command(&data, "source-schedule-run", &selected)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(runner.stdout.take().unwrap()).lines();
    let (send, receive) = mpsc::channel();
    let output = std::thread::spawn(move || {
        for line in lines {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let next = || {
        serde_json::from_str::<serde_json::Value>(
            &receive.recv_timeout(Duration::from_secs(30)).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(next()["outcome"], "schedule_remote_error");
    assert_eq!(next()["outcome"], "listing_saved");
    success(source_cli(&data, "source-schedule-disable", &selected));
    assert_eq!(next()["outcome"], "schedule_disabled");
    assert!(runner.wait().unwrap().success());
    output.join().unwrap();
    server.join().unwrap();
}

#[test]
fn source_schedule_changes_only_the_explicit_scope_and_rolls_back_on_audit_failure() {
    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    success(source_cli(
        &data,
        "source-register",
        &["--url", "https://example.org/library"],
    ));
    let genesis = record("genesis");
    let knowledge = Id::random_knowledge().unwrap().to_string();
    let genesis_id = genesis.id().to_string();
    let scope = [
        "--knowledge-id",
        &knowledge,
        "--genesis-id",
        &genesis_id,
        "--scope",
        "public",
    ];
    let run = |action, mode, options: &[&str]| {
        let args = [&scope[..], &["--mode", mode], options].concat();
        source_cli(&data, action, &args)
    };
    let json = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    let before = snapshot(&data);
    assert_eq!(
        json(run("source-schedule-show", "metadata", &[]))["enabled"],
        false
    );
    assert_eq!(
        json(run("source-schedule-disable", "metadata", &[]))["changed"],
        false
    );
    for value in ["0", "-1", "4294967296"] {
        reject(
            run(
                "source-schedule-enable",
                "metadata",
                &["--interval-seconds", value],
            ),
            2,
        );
    }
    reject(source_cli(&data, "source-schedule-show", &scope), 2);
    assert_eq!(snapshot(&data), before);

    let enable = |seconds| {
        run(
            "source-schedule-enable",
            "metadata",
            &["--interval-seconds", seconds],
        )
    };
    let enabled = json(enable("3600"));
    assert_eq!(enabled["enabled"], true);
    assert_eq!(enabled["interval_seconds"], 3600);
    assert_eq!(enabled["changed"], true);
    assert_eq!(
        json(run("source-schedule-show", "with_payloads", &[]))["enabled"],
        false
    );
    let unchanged = json(enable("3600"));
    assert_eq!(unchanged["changed"], false);
    assert_eq!(unchanged["configured_at"], enabled["configured_at"]);

    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 52);
    for table in [
        "replication_listings",
        "replication_listing_observations",
        "replication_public_scopes",
    ] {
        let count: u32 = conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    conn.execute_batch(
        "CREATE TRIGGER reject_schedule_history BEFORE INSERT ON history
         WHEN NEW.reason LIKE 'source_schedule:%' BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    reject(enable("7200"), 3);
    assert_eq!(
        json(run("source-schedule-show", "metadata", &[]))["interval_seconds"],
        3600
    );
    conn.execute_batch("DROP TRIGGER reject_schedule_history;")
        .unwrap();
    let updated = json(enable("7200"));
    assert_eq!(updated["interval_seconds"], 7200);
    assert_eq!(updated["changed"], true);
    let disabled = json(run("source-schedule-disable", "metadata", &[]));
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["changed"], true);
    assert!(disabled["interval_seconds"].is_null());
    assert_eq!(
        json(run("source-schedule-disable", "metadata", &[]))["changed"],
        false
    );
}

#[test]
fn source_probe_connects_to_the_saved_endpoint_without_sending_http() {
    use std::{io::Read, net::TcpListener, time::Duration};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    reject(source_cli(&data, "source-probe", &[]), 1);
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://localhost:{}/library", peer.port()),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let before = snapshot(&data);
    reject(
        source_cli(
            &data,
            "source-probe",
            &["--url", "https://elsewhere.example"],
        ),
        2,
    );
    let result: serde_json::Value =
        serde_json::from_str(&success(source_cli(&data, "source-probe", &[]))).unwrap();
    assert_eq!(
        result,
        serde_json::json!({"name": "branch-library", "outcome": "connected", "peer": peer.to_string(), "tls": false})
    );
    let (mut server, _) = listener.accept().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(server.read(&mut [0]).unwrap(), 0);
    assert_eq!(snapshot(&data), before);
}

#[test]
fn source_info_uses_saved_authority_and_base_path_and_stops_at_redirects() {
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://localhost:{}/library", peer.port()),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let before = snapshot(&data);
    let server = std::thread::spawn(move || {
        for reply in [
            {
                let body = serde_json::json!({
                    "api_version": "lngnb-http-1",
                    "validation_rules": "lngnb-validation-1",
                    "record_profiles": [lngnb::record::PROFILE],
                    "features": ["pull_listing"],
                    "limits": {"max_record_bytes": "2097152", "max_blob_bytes": "0", "max_page_size": 125, "snapshot_ttl_seconds": 45},
                    "extra": "peer-data",
                }).to_string();
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            },
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://localhost:{}/different\r\nContent-Length: 0\r\n\r\n",
                peer.port()
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(request.starts_with("GET /library/v1/info HTTP/1.1\r\n"));
            assert!(request.contains(&format!("\r\nHost: localhost:{}\r\n", peer.port())));
            stream.write_all(reply.as_bytes()).unwrap();
        }
        listener
    });
    let report = success(source_cli(&data, "source-info", &[]));
    let value: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(value["outcome"], "compatible");
    assert_eq!(value["limits"]["max_page_size"], 125);
    assert_eq!(value["limits"]["max_blob_bytes"], "0");
    assert!(!report.contains("peer-data"));
    let redirect = source_cli(&data, "source-info", &[]);
    assert!(String::from_utf8_lossy(&redirect.stderr).contains("HTTP 307"));
    reject(redirect, 1);
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(snapshot(&data), before);
}

fn read_source_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::{BufRead, BufReader};
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut request = String::new();
    let mut reader = BufReader::new(stream);
    loop {
        let previous = request.len();
        assert_ne!(reader.read_line(&mut request).unwrap(), 0);
        if &request[previous..] == "\r\n" {
            return request;
        }
    }
}

#[test]
fn source_records_follows_only_the_checked_snapshot_and_discards_partial_results() {
    use lngnb::id::Kind;
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}/library"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let knowledge = Id {
        kind: Kind::Knowledge,
        bytes: [3; 32],
    };
    let genesis = Id {
        kind: Kind::Record,
        bytes: [1; 32],
    };
    let revision = Id {
        kind: Kind::Record,
        bytes: [240; 32],
    };
    let snapshot_id = format!("st1_{}", "a".repeat(52));
    let cursor = format!("cu1_{}", "a".repeat(52));
    let path = format!(
        "/library/v1/knowledge/{knowledge}/records?genesis_id={genesis}&scope=untrusted&mode=with_payloads&page_size=1"
    );
    Connection::open(data.join("database.sqlite"))
        .unwrap()
        .execute_batch(
            "DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE IF EXISTS replication_payload_coverage_facts; DROP TABLE IF EXISTS replication_payload_coverage; DROP TABLE IF EXISTS replication_record_coverage_queue; DROP TABLE IF EXISTS replication_record_coverage; DROP TABLE IF EXISTS replication_listing_observations; DROP TABLE IF EXISTS replication_parent_frontier; DROP TABLE replication_record_attempts; DROP TABLE replication_listing_pages;
             DROP TABLE replication_listing_progress;
             DROP TABLE replication_listings;
             PRAGMA user_version=40;",
        )
        .unwrap();
    let before = snapshot(&data);

    let server = std::thread::spawn(move || {
        let info = serde_json::json!({
            "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
            "record_profiles":[lngnb::record::PROFILE], "features":["pull_listing"],
            "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":1,"snapshot_ttl_seconds":600}
        });
        let first_page = serde_json::json!({
            "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
            "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis.to_string(),
            "scope":"untrusted","mode":"with_payloads","snapshot_id":snapshot_id,
            "expires_at":"2099-12-10T10:10:00.000Z","record_ids":[genesis.to_string()],
            "next_cursor":cursor,"listing_complete":false
        });
        let mut last_page = first_page.clone();
        last_page["record_ids"] = serde_json::json!([revision.to_string()]);
        last_page["next_cursor"] = serde_json::Value::Null;
        last_page["listing_complete"] = true.into();
        let final_path = format!("{path}&snapshot_id={snapshot_id}&cursor={cursor}");
        let mut wrong_snapshot = last_page.clone();
        wrong_snapshot["snapshot_id"] = format!("st1_b{}", "a".repeat(51)).into();
        let json_response = |value: &serde_json::Value| {
            let body = value.to_string();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let mut replacement = last_page.clone();
        replacement["snapshot_id"] = wrong_snapshot["snapshot_id"].clone();
        let conflict = "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n";
        let send = |target: &str, reply: &str| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(request.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            assert!(request.contains(&format!("\r\nHost: {peer}\r\n")));
            stream.write_all(reply.as_bytes()).unwrap();
        };
        let info_request = || send("/library/v1/info", &json_response(&info));
        let start = || send(&path, &json_response(&first_page));
        for ending in [
            json_response(&last_page),
            json_response(&wrong_snapshot),
            conflict.to_owned(),
            json_response(&last_page),
            json_response(&wrong_snapshot),
        ] {
            info_request();
            start();
            send(&final_path, &ending);
        }
        // 保存失敗後にも同じcursorから再開できる。
        for _ in 0..2 {
            info_request();
            send(&final_path, &json_response(&last_page));
        }
        // 続きのHTTP 409は旧ページを破棄し、同じ起動中に先頭から照合する。
        info_request();
        start();
        send(&final_path, &json_response(&wrong_snapshot));
        info_request();
        send(&final_path, conflict);
        send(&path, &json_response(&replacement));
        // 期限切れは旧cursorに接続する前に検出する。
        info_request();
        start();
        send(&final_path, &json_response(&wrong_snapshot));
        info_request();
        send(&path, &json_response(&replacement));
    });
    let options = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis.to_string(),
        "--scope",
        "untrusted",
        "--mode",
        "with_payloads",
        "--page-size",
        "10",
    ];
    let read_status = |args: &[&str]| {
        serde_json::from_str::<serde_json::Value>(&success(source_cli(
            &data,
            "source-status",
            args,
        )))
        .unwrap()
    };
    let status_args = &options[..8];
    let untouched = read_status(status_args);
    assert_eq!(untouched["listing_complete"], false);
    assert_eq!(untouched["freshness"]["assessment"], "unobserved");
    assert!(untouched["freshness"]["last_attempt_at"].is_null());
    let raw = success(source_cli(&data, "source-records", &options));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["outcome"], "inspected");
    assert_eq!(
        report["record_ids"],
        serde_json::json!([genesis.to_string(), revision.to_string()])
    );
    assert!(!raw.contains("st1_") && !raw.contains("cu1_"));
    let bad = source_cli(&data, "source-records", &options);
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("st1_"));
    reject(bad, 1);
    let expired = source_cli(&data, "source-records", &options);
    assert!(String::from_utf8_lossy(&expired.stderr).contains("HTTP 409"));
    reject(expired, 1);
    assert_eq!(snapshot(&data), before);

    let raw = success(source_cli(&data, "source-save-listing", &options));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["outcome"], "listing_saved");
    assert!(!raw.contains("st1_") && !raw.contains("cu1_"));
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 45);
    let read_ids = || -> Vec<u8> {
        conn.query_row(
            "SELECT l.record_ids FROM replication_listings l
             JOIN replication_sources s ON s.generation=l.source_generation
             WHERE s.name='branch-library' AND l.profile=?1 AND l.knowledge=?2 AND l.genesis=?3
             AND l.scope='untrusted' AND l.mode='with_payloads'",
            rusqlite::params![lngnb::record::PROFILE, &knowledge.bytes, &genesis.bytes],
            |row| row.get(0),
        )
        .unwrap()
    };
    let complete = [genesis.bytes, revision.bytes].concat();
    assert_eq!(read_ids(), complete);

    let observed = read_status(status_args);
    assert_eq!(observed["listing_complete"], true);
    assert_eq!(observed["listed_count"], 2);
    assert_eq!(observed["freshness"]["last_attempt_result"], "success");
    assert_eq!(observed["freshness"]["assessment"], "within_threshold");
    assert_eq!(observed["freshness"]["threshold_seconds"], 86400);
    let mut other_mode = status_args.to_vec();
    other_mode[7] = "metadata";
    assert_eq!(
        read_status(&other_mode)["freshness"]["assessment"],
        "unobserved"
    );

    conn.execute(
        "UPDATE replication_listings SET observed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','-2 hours')",
        [],
    ).unwrap();
    let before_status = snapshot(&data);
    let mut shorter = status_args.to_vec();
    shorter.extend(["--freshness-seconds", "3600"]);
    assert_eq!(
        read_status(&shorter)["freshness"]["assessment"],
        "recheck_recommended"
    );
    let successful_at = read_status(status_args)["freshness"]["last_success_at"].clone();
    assert_eq!(snapshot(&data), before_status);
    conn.execute(
        "UPDATE replication_listing_observations SET clock_floor='2090-12-10T00:00:00.000Z'",
        [],
    )
    .unwrap();
    let uncertain = read_status(status_args);
    assert_eq!(uncertain["freshness"]["assessment"], "time_uncertain");
    assert!(uncertain["freshness"]["age_seconds"].is_null());

    // 形式41の確定一覧は、観測台帳への移行後に照合失敗しても維持される。
    conn.execute_batch(
        "DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE IF EXISTS replication_payload_coverage_facts; DROP TABLE IF EXISTS replication_payload_coverage; DROP TABLE IF EXISTS replication_record_coverage_queue; DROP TABLE IF EXISTS replication_record_coverage; DROP TABLE IF EXISTS replication_listing_observations; DROP TABLE IF EXISTS replication_parent_frontier; DROP TABLE replication_record_attempts; DROP TABLE replication_listing_pages;
         DROP TABLE replication_listing_progress;
         PRAGMA user_version=41;",
    )
    .unwrap();
    reject(source_cli(&data, "source-save-listing", &options), 1);
    assert_eq!(read_ids(), complete);
    let failed = read_status(status_args);
    assert_eq!(failed["freshness"]["last_success_at"], successful_at);
    assert_eq!(failed["freshness"]["last_attempt_result"], "failure");
    assert_eq!(failed["freshness"]["reason"], "malformed_response");
    let checkpoint = serde_json::from_str::<serde_json::Value>(&success(source_cli(
        &data,
        "source-record-coverage-step",
        status_args,
    )))
    .unwrap();
    assert_eq!(checkpoint["missing_records"], 2);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        46
    );
    assert_eq!(
        read_status(status_args)["record_coverage"]["finished"],
        true
    );
    let pending = snapshot(&data);
    assert_eq!(
        pending
            .iter()
            .find(|(name, _)| name == "replication_listing_pages")
            .unwrap()
            .1
            .len(),
        1
    );
    conn.execute_batch(
        "CREATE TRIGGER reject_listing_update BEFORE UPDATE ON replication_listings
         BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    reject(source_cli(&data, "source-save-listing", &options), 3);
    let outside_observations = |value: Vec<(String, Vec<String>)>| {
        value
            .into_iter()
            .filter(|(name, _)| name != "replication_listing_observations")
            .collect::<Vec<_>>()
    };
    assert_eq!(
        outside_observations(snapshot(&data)),
        outside_observations(pending)
    );
    conn.execute_batch("DROP TRIGGER reject_listing_update;")
        .unwrap();
    let raw = success(source_cli(&data, "source-save-listing", &options));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["listing_complete"], true);
    assert!(read_status(status_args)["record_coverage"].is_null());
    assert_eq!(
        report["record_ids"],
        serde_json::json!([genesis.to_string(), revision.to_string()])
    );
    let page_count = || -> u32 {
        conn.query_row(
            "SELECT count(*) FROM replication_listing_pages",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(page_count(), 0);

    reject(source_cli(&data, "source-save-listing", &options), 1);
    let raw = success(source_cli(&data, "source-save-listing", &options));
    assert!(!raw.contains("st1_") && !raw.contains("cu1_"));
    assert_eq!(read_ids(), revision.bytes);
    assert_eq!(page_count(), 0);

    reject(source_cli(&data, "source-save-listing", &options), 1);
    conn.execute_batch(
        "UPDATE replication_listing_progress
         SET started_at='2000-01-01T00:00:00.000Z', expires_at='2001-01-01T00:00:00.000Z';",
    )
    .unwrap();
    success(source_cli(&data, "source-save-listing", &options));
    assert_eq!(read_ids(), revision.bytes);
    assert_eq!(page_count(), 0);
    server.join().unwrap();
}

#[test]
fn source_save_listing_continues_after_the_job_id_budget() {
    listing_resumes_after_the_job_budget(false);
}

#[test]
fn scheduled_listing_advances_to_record_fetch_and_preserves_retry_waits() {
    run_scheduled_record_fixture(ScheduledFixture::ListedGenesis);
}

#[test]
fn scheduled_listing_advances_to_required_parent_and_preserves_retry_waits() {
    run_scheduled_record_fixture(ScheduledFixture::MissingGenesis);
}

#[test]
fn scheduled_parent_step_advances_past_a_locally_held_record_in_another_scope() {
    run_scheduled_record_fixture(ScheduledFixture::WrongScope);
}

#[test]
fn scheduled_payload_retries_then_reuses_the_verified_blob() {
    run_scheduled_record_fixture(ScheduledFixture::Payload);
}

#[test]
fn scheduled_payload_exhausts_the_listing_with_unavailable_blob() {
    run_scheduled_record_fixture(ScheduledFixture::PayloadUnavailable);
}

enum ScheduledFixture {
    ListedGenesis,
    MissingGenesis,
    WrongScope,
    Payload,
    PayloadUnavailable,
}

fn run_scheduled_record_fixture(scenario: ScheduledFixture) {
    use lngnb::id::Kind;
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let wrong_scope = matches!(scenario, ScheduledFixture::WrongScope);
    let require_parent = !matches!(scenario, ScheduledFixture::ListedGenesis);
    let listed = record(if require_parent {
        "revision"
    } else {
        "genesis"
    });
    let listed_id = listed.id();
    let fixture = fixture();
    let body = unhex(fixture["blob_hex"].as_str().unwrap());
    let blob_id = id::blob_id(&body);
    let payload_unavailable = matches!(scenario, ScheduledFixture::PayloadUnavailable);
    let with_payloads = payload_unavailable || matches!(scenario, ScheduledFixture::Payload);
    let mode = if with_payloads {
        "with_payloads"
    } else {
        "metadata"
    };
    let knowledge = if wrong_scope {
        let mut writer = RecordStore::open(&data, Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        writer.insert(&listed).unwrap();
        writer.finish().unwrap();
        Id::random_knowledge().unwrap()
    } else {
        Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap()
    };
    let target = format!(
        "/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope=public&mode={mode}&page_size=100"
    );
    let record_target = format!("/v1/records/{listed_id}?scope=public&genesis_id={genesis_id}");
    let parent_target = format!("/v1/records/{genesis_id}?scope=public&genesis_id={genesis_id}");
    let blob_target = format!("/v1/blobs/{blob_id}?scope=public&genesis_id={genesis_id}");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let args = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis_id.to_string(),
        "--scope",
        "public",
        "--mode",
        mode,
    ];
    let enable = [&args[..], &["--interval-seconds", "3600"]].concat();
    success(source_cli(&data, "source-schedule-enable", &enable));
    let server = std::thread::spawn(move || {
        let send = |target: &str, status: &str, media: &str, data: &[u8]| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(request.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            // The client can close as soon as it reads a non-200 status line.
            let mut response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .into_bytes();
            response.extend_from_slice(data);
            stream.write_all(&response).unwrap();
        };
        let info = || {
            send(
                "/v1/info",
                "200 OK",
                "application/json",
                serde_json::json!({
                    "api_version":"lngnb-http-1","validation_rules":"lngnb-validation-1",
                    "record_profiles":[lngnb::record::PROFILE],"features":["pull_listing"],
                    "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
                })
                .to_string()
                .as_bytes(),
            );
        };
        info();
        send(
            &target,
            "200 OK",
            "application/json",
            serde_json::json!({
                "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis_id.to_string(),
                "scope":"public","mode":mode,"snapshot_id":format!("st1_{}", "a".repeat(52)),
                "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                "record_ids":[listed_id.to_string()],"listing_complete":true
            })
            .to_string()
            .as_bytes(),
        );
        if wrong_scope {
            return;
        }
        info();
        send(
            &record_target,
            "503 Service Unavailable",
            "application/cbor",
            &[],
        );
        info();
        send(&record_target, "200 OK", "application/cbor", listed.bytes());
        if require_parent {
            info();
            send(
                &parent_target,
                "503 Service Unavailable",
                "application/cbor",
                &[],
            );
            info();
            send(
                &parent_target,
                "200 OK",
                "application/cbor",
                genesis.bytes(),
            );
        }
        if with_payloads {
            info();
            let status = if payload_unavailable {
                "404 Not Found"
            } else {
                "503 Service Unavailable"
            };
            send(&blob_target, status, "application/octet-stream", &[]);
            if !payload_unavailable {
                info();
                send(&blob_target, "200 OK", "application/octet-stream", &body);
            }
        }
    });
    let step = || source_cli(&data, "source-schedule-step", &args);
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    assert_eq!(report(step())["outcome"], "listing_saved");
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    let due = || {
        conn.execute(
            "UPDATE replication_schedule_attempts SET next_attempt=last_clock",
            [],
        )
        .unwrap();
    };
    if wrong_scope {
        due();
        assert_eq!(report(step())["outcome"], "listed_records_complete");
        due();
        assert_eq!(report(step())["outcome"], "parent_search_rejected");
        due();
        assert_eq!(report(step())["outcome"], "parent_search_blocked");
        due();
        assert_eq!(report(step())["outcome"], "evaluation_committed");
        due();
        let validation = report(step());
        assert_eq!(validation["outcome"], "validation_incomplete");
        assert_eq!(validation["validation_complete"], false);
        assert_eq!(report(step())["outcome"], "schedule_not_due");
        server.join().unwrap();
        return;
    }
    due();
    reject(step(), 1);
    conn.execute(
        "UPDATE replication_record_attempts SET next_at=unixepoch()+60",
        [],
    )
    .unwrap();
    due();
    assert_eq!(report(step())["outcome"], "records_waiting");
    conn.execute("UPDATE replication_record_attempts SET next_at=last_at", [])
        .unwrap();
    due();
    let stored = report(step());
    assert_eq!(stored["outcome"], "record_stored");
    assert_eq!(stored["record_id"], listed_id.to_string());
    due();
    assert_eq!(report(step())["outcome"], "listed_records_complete");
    if require_parent {
        due();
        reject(step(), 1);
        conn.execute(
            "UPDATE replication_record_attempts SET next_at=unixepoch()+60",
            [],
        )
        .unwrap();
        due();
        let waiting = report(step());
        assert_eq!(waiting["outcome"], "parent_search_waiting");
        assert_eq!(waiting["record_id"], genesis_id.to_string());
        conn.execute("UPDATE replication_record_attempts SET next_at=last_at", [])
            .unwrap();
        due();
        let stored = report(step());
        assert_eq!(stored["outcome"], "parent_stored");
        assert_eq!(stored["record_id"], genesis_id.to_string());
        due();
        assert_eq!(report(step())["outcome"], "parent_search_drained");
        let frontier_count: usize = conn
            .query_row(
                "SELECT count(*) FROM replication_parent_frontier",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(frontier_count, 0);
    }
    due();
    assert_eq!(report(step())["outcome"], "parent_search_complete");
    if with_payloads {
        due();
        reject(step(), 1);
        conn.execute(
            "UPDATE replication_schedule_attempts SET next_attempt=last_clock+60",
            [],
        )
        .unwrap();
        assert_eq!(report(step())["outcome"], "schedule_not_due");
        due();
        if payload_unavailable {
            assert_eq!(report(step())["outcome"], "payloads_blocked");
        } else {
            let stored = report(step());
            assert_eq!(stored["outcome"], "payload_stored");
            assert_eq!(stored["blob_id"], blob_id.to_string());
            due();
            assert_eq!(report(step())["outcome"], "payload_already_stored");
            due();
            assert_eq!(report(step())["outcome"], "payloads_complete");
        }
    }
    assert_eq!(report(step())["outcome"], "schedule_not_due");
    due();
    assert_eq!(report(step())["outcome"], "evaluation_committed");
    let (version, dirty, published): (i64, bool, i64) = conn
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version),dirty,
                    (SELECT count(*) FROM publication_changes) FROM evaluation_state",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!((version, dirty, published), (57, false, 0));
    due();
    let validation = report(step());
    assert_eq!(validation["outcome"], "validation_complete");
    assert_eq!(validation["validation_complete"], true);
    assert_eq!(
        validation["validation_counts"]["valid"],
        if require_parent { 2 } else { 1 }
    );
    assert_eq!(validation["validation_counts"]["pending"], 0);
    assert_eq!(report(step())["outcome"], "schedule_not_due");
    let remaining_attempts: i64 = conn
        .query_row(
            "SELECT count(*) FROM replication_record_attempts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining_attempts, 0);
    server.join().unwrap();
}

#[test]
fn source_schedule_step_checks_opt_in_and_resumes_the_same_listing() {
    listing_resumes_after_the_job_budget(true);
}

fn listing_resumes_after_the_job_budget(scheduled: bool) {
    use lngnb::id::Kind;
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));
    let knowledge = Id {
        kind: Kind::Knowledge,
        bytes: [3; 32],
    };
    let record_id = |n: u32| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        Id {
            kind: Kind::Record,
            bytes,
        }
        .to_string()
    };
    let genesis = record_id(0);
    let options = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis,
        "--page-size",
        "500",
    ];
    let selected = [&options[..], &["--scope", "public", "--mode", "metadata"]].concat();
    let run = || {
        if scheduled {
            source_cli(&data, "source-schedule-step", &selected)
        } else {
            source_cli(&data, "source-save-listing", &options)
        }
    };
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    if scheduled {
        assert_eq!(report(run())["outcome"], "schedule_disabled");
        let args = [
            &selected[..4],
            &[
                "--scope",
                "public",
                "--mode",
                "metadata",
                "--interval-seconds",
                "3600",
            ],
        ]
        .concat();
        success(source_cli(&data, "source-schedule-enable", &args));
        let mut other = selected.clone();
        *other.last_mut().unwrap() = "with_payloads";
        assert_eq!(
            report(source_cli(&data, "source-schedule-step", &other))["outcome"],
            "schedule_disabled"
        );
    }
    let path = format!(
        "/v1/knowledge/{knowledge}/records?genesis_id={genesis}&scope=public&mode=metadata&page_size=500"
    );
    let response_genesis = genesis.clone();
    let server = std::thread::spawn(move || {
        let send = |target: &str, value: serde_json::Value| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(request.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            let body = value.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ).unwrap();
        };
        let info = serde_json::json!({
            "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
            "record_profiles":[lngnb::record::PROFILE], "features":["pull_listing"],
            "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
        });
        let cursor = |page: u8| {
            format!(
                "cu1_{}",
                data_encoding::BASE32_NOPAD
                    .encode(&[page; 32])
                    .to_ascii_lowercase()
            )
        };
        let snapshot_id = format!("st1_{}", "a".repeat(52));
        for page in 0..=20 {
            if page == 0 || page == 20 {
                send("/v1/info", info.clone());
            }
            let target = if page == 0 {
                path.clone()
            } else {
                format!("{path}&snapshot_id={snapshot_id}&cursor={}", cursor(page))
            };
            let start = u32::from(page) * 500;
            let end = (start + 500).min(10_001);
            let ids: Vec<_> = (start..end).map(record_id).collect();
            send(
                &target,
                serde_json::json!({
                    "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                    "knowledge_id":knowledge.to_string(),"genesis_record_id":response_genesis,
                    "scope":"public","mode":"metadata","snapshot_id":snapshot_id,
                    "expires_at":"2099-12-10T10:10:00.000Z","record_ids":ids,
                    "next_cursor":(page < 20).then(|| cursor(page + 1)),"listing_complete":page == 20
                }),
            );
        }
    });
    let raw = success(run());
    let partial: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(partial["outcome"], "listing_partial");
    let status = serde_json::from_str::<serde_json::Value>(&success(source_cli(
        &data,
        "source-status",
        &options[..4],
    )))
    .unwrap();
    assert_eq!(status["listing_complete"], false);
    assert_eq!(status["coverage_status"], "unobserved");
    assert_eq!(status["records_complete"], serde_json::Value::Null);
    assert_eq!(status["freshness"]["last_attempt_result"], "incomplete");
    assert_eq!(status["freshness"]["reason"], "job_budget");

    assert_eq!(partial["listing_complete"], false);
    assert_eq!(partial["record_id_count"], 10_000);
    assert!(partial.get("record_ids").is_none());
    assert!(!raw.contains("st1_") && !raw.contains("cu1_"));

    if scheduled {
        let conn = Connection::open(data.join("database.sqlite")).unwrap();
        conn.execute(
            "UPDATE replication_schedule_attempts
             SET last_clock=unixepoch()+3600,next_attempt=unixepoch()+3605",
            [],
        )
        .unwrap();
        assert_eq!(report(run())["outcome"], "time_uncertain");
        conn.execute(
            "UPDATE replication_schedule_attempts
             SET last_clock=unixepoch(),next_attempt=unixepoch()+3600,outcome='running'",
            [],
        )
        .unwrap();
        assert_eq!(report(run())["outcome"], "schedule_not_due");
        conn.execute(
            "UPDATE replication_schedule_attempts SET next_attempt=last_clock",
            [],
        )
        .unwrap();
    }
    let raw = success(run());
    let complete: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(complete["outcome"], "listing_saved");
    if scheduled {
        assert_eq!(complete["record_id_count"], 10_001);
        assert!(complete.get("record_ids").is_none());
        let conn = Connection::open(data.join("database.sqlite")).unwrap();
        let delay: i64 = conn
            .query_row(
                "SELECT next_attempt-last_clock FROM replication_schedule_attempts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(delay, 5);
    } else {
        let ids = complete["record_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 10_001);
        assert_eq!(ids[0], record_id(0));
        assert_eq!(ids[10_000], record_id(10_000));
    }
    server.join().unwrap();
    let status: serde_json::Value =
        serde_json::from_str(&success(source_cli(&data, "source-status", &options[..4]))).unwrap();
    assert_eq!(status["listing_complete"], true);
    assert_eq!(status["coverage_status"], "record_budget");
    assert_eq!(status["records_complete"], serde_json::Value::Null);
    assert_eq!(status["missing_records"], serde_json::Value::Null);
    assert_eq!(status["payloads_complete"], "not_requested");
    assert_eq!(status["validation_complete"], serde_json::Value::Null);

    if scheduled {
        let scope = [&options[..4], &["--scope", "public", "--mode", "metadata"]].concat();
        success(source_cli(&data, "source-schedule-disable", &scope));
        assert_eq!(report(run())["outcome"], "schedule_disabled");
        let conn = Connection::open(data.join("database.sqlite")).unwrap();
        let attempts: u32 = conn
            .query_row(
                "SELECT count(*) FROM replication_schedule_attempts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(attempts, 0);
        return;
    }

    let step = |limit: &str| {
        let mut args = options[..4].to_vec();
        args.extend(["--limit", limit]);
        source_cli(&data, "source-record-coverage-step", &args)
    };
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    let first = report(step("1"));
    assert_eq!(first["record_coverage"]["checked_records"], 1);
    assert!(first["records_complete"].is_null());
    assert!(first["missing_records"].is_null());
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_record_coverage BEFORE UPDATE ON replication_record_coverage
        BEGIN SELECT RAISE(ABORT, 'test checkpoint rollback'); END;",
    )
    .unwrap();
    let prior = snapshot(&data);
    reject(step("1"), 3);
    assert_eq!(snapshot(&data), prior);
    conn.execute_batch("DROP TRIGGER fail_record_coverage;")
        .unwrap();
    let last = report(step("10000"));
    assert_eq!(last["record_coverage"]["checked_records"], 10_001);
    assert_eq!(last["record_coverage"]["finished"], true);
    assert_eq!(last["records_complete"], false);
    assert_eq!(last["missing_records"], 10_001);
    let after = snapshot(&data);
    assert_eq!(report(step("1")), last);
    let status = report(source_cli(&data, "source-status", &options[..4]));
    assert_eq!(status["records_complete"], false);
    assert_eq!(status["missing_records"], 10_001);
    assert!(status["validation_complete"].is_null());
    assert_eq!(snapshot(&data), after);
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let validate = |limit: &str| {
        let mut args = options[..4].to_vec();
        args.extend(["--limit", limit]);
        report(source_cli(&data, "source-validation-coverage-step", &args))
    };
    let partial = validate("1");
    assert_eq!(partial["validation_coverage"]["listed_cursor"], 1);
    assert!(partial["validation_complete"].is_null());
    let final_result = validate("10000");
    assert_eq!(final_result["validation_coverage"]["listed_cursor"], 10_001);
    assert_eq!(final_result["validation_complete"], false);
    let status = report(source_cli(&data, "source-status", &options[..4]));
    assert_eq!(status["validation_complete"], false);
    assert_eq!(status["validation_coverage"]["assessment"], "current");
}

#[test]
fn source_fetch_record_binds_completed_scope_and_checks_the_signed_bytes() {
    use lngnb::{
        id::Kind,
        replication::listing::{Mode, Scope, Selection},
        storage::{ListedRecordError, NextListedRecordOutcome, SourceName, StorageError},
    };
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}/library"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));

    let fixture = fixture();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let other = Id {
        kind: Kind::Knowledge,
        bytes: [240; 32],
    };
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let revision = record("revision");
    let revision_id = revision.id();
    let signature = unhex(fixture["revision"]["signature_hex"].as_str().unwrap());
    let mut invalid = revision.bytes().to_vec();
    let start = invalid
        .windows(signature.len())
        .position(|v| v == signature)
        .unwrap();
    invalid[start] ^= 1;
    let invalid_id = id::record_id(&invalid);
    let fetch = |knowledge: Id, id: Id, scope: &str| {
        source_cli(
            &data,
            "source-fetch-record",
            &[
                "--knowledge-id",
                &knowledge.to_string(),
                "--genesis-id",
                &genesis_id.to_string(),
                "--record-id",
                &id.to_string(),
                "--scope",
                scope,
            ],
        )
    };
    let list = |knowledge: Id| {
        source_cli(
            &data,
            "source-save-listing",
            &[
                "--knowledge-id",
                &knowledge.to_string(),
                "--genesis-id",
                &genesis_id.to_string(),
                "--scope",
                "untrusted",
            ],
        )
    };
    let queue = |scope: &str, limit: &str| {
        source_cli(
            &data,
            "source-record-queue",
            &[
                "--knowledge-id",
                &knowledge.to_string(),
                "--genesis-id",
                &genesis_id.to_string(),
                "--scope",
                scope,
                "--limit",
                limit,
            ],
        )
    };
    let next = |scope: &str| {
        source_cli(
            &data,
            "source-fetch-next",
            &[
                "--knowledge-id",
                &knowledge.to_string(),
                "--genesis-id",
                &genesis_id.to_string(),
                "--scope",
                scope,
            ],
        )
    };
    let server = std::thread::spawn(move || {
        let send = |target: &str, media: &str, headers: &str, body: &[u8]| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            assert!(request.contains(&format!("\r\nHost: {peer}\r\n")));
            assert!(request.contains(&format!("\r\nAccept: {media}\r\n")));
            stream.write_all(headers.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        };
        let ok = |target: &str, media: &str, body: &[u8]| {
            send(
                target,
                media,
                &format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                ),
                body,
            );
        };
        let json = |target: &str, body: serde_json::Value| {
            ok(target, "application/json", body.to_string().as_bytes());
        };
        let info = || {
            json(
                "/library/v1/info",
                serde_json::json!({
                    "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
                    "record_profiles":[lngnb::record::PROFILE],"features":["pull_listing"],
                    "limits":{"max_record_bytes":"10000","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
                }),
            )
        };
        let listing = |knowledge: Id, scope: &str, mode: &str, mut ids: Vec<Id>| {
            info();
            ids.sort_by_key(|id| id.bytes);
            let ids: Vec<_> = ids.iter().map(ToString::to_string).collect();
            let target = format!(
                "/library/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope={scope}&mode={mode}&page_size=100"
            );
            json(
                &target,
                serde_json::json!({
                    "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                    "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis_id.to_string(),
                    "scope":scope,"mode":mode,"snapshot_id":format!("st1_{}", "a".repeat(52)),
                    "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,"record_ids":ids,"listing_complete":true
                }),
            );
        };
        let target =
            |id| format!("/library/v1/records/{id}?scope=untrusted&genesis_id={genesis_id}");
        listing(
            knowledge,
            "untrusted",
            "metadata",
            vec![revision_id, invalid_id],
        );
        let unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
        info();
        send(&target(revision_id), "application/cbor", unavailable, &[]);
        info();
        ok(&target(invalid_id), "application/cbor", &invalid);
        for headers in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /somewhere-else\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: 10001\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
        ] {
            info();
            send(&target(revision_id), "application/cbor", headers, &[]);
        }
        info();
        ok(&target(revision_id), "application/cbor", genesis.bytes());
        info();
        ok(&target(invalid_id), "application/cbor", &invalid);
        listing(other, "untrusted", "metadata", vec![revision_id]);
        info();
        ok(&target(revision_id), "application/cbor", revision.bytes());
        for _ in 0..3 {
            info();
            send(&target(revision_id), "application/cbor", unavailable, &[]);
        }
        listing(knowledge, "untrusted", "with_payloads", vec![revision_id]);
        info();
        ok(&target(revision_id), "application/cbor", revision.bytes());
        info();
        ok(&target(revision_id), "application/cbor", revision.bytes());
        listing(knowledge, "public", "metadata", vec![revision_id]);
    });

    reject(fetch(knowledge, revision_id, "untrusted"), 1);
    reject(queue("untrusted", "1"), 1);
    reject(next("untrusted"), 1);
    reject(queue("untrusted", "501"), 2);
    success(list(knowledge));
    reject(fetch(knowledge, genesis_id, "untrusted"), 1);
    reject(fetch(knowledge, revision_id, "public"), 1);
    let before = snapshot(&data);
    reject(queue("public", "1"), 1);
    let raw = success(queue("untrusted", "1"));
    let pending: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(pending["listed_count"], 2);
    assert_eq!(pending["locally_present_count"], 0);
    assert_eq!(pending["missing_count"], 2);
    assert_eq!(pending["more_missing"], true);
    assert_eq!(
        pending["missing_record_ids"],
        serde_json::json!([revision_id.to_string()])
    );
    assert!(!raw.contains("st1_") && !raw.contains("cu1_"));
    assert_eq!(snapshot(&data), before);
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    conn.execute_batch("DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE IF EXISTS replication_payload_coverage_facts; DROP TABLE IF EXISTS replication_payload_coverage; DROP TABLE IF EXISTS replication_record_coverage_queue; DROP TABLE IF EXISTS replication_record_coverage; DROP TABLE IF EXISTS replication_listing_observations; DROP TABLE IF EXISTS replication_parent_frontier; DROP TABLE replication_record_attempts; PRAGMA user_version=42;")
        .unwrap();
    let out = next("untrusted");
    assert!(String::from_utf8_lossy(&out.stderr).contains("HTTP 503"));
    reject(out, 1);
    let waiting = || -> serde_json::Value {
        serde_json::from_str(&success(queue("untrusted", "2"))).unwrap()
    };
    let report = waiting();
    assert_eq!(report["waiting_count"], 1);
    let attempt = &report["waiting_records"][0];
    assert_eq!(attempt["record_id"], revision_id.to_string());
    assert_eq!(attempt["attempts"], 1);
    assert_eq!(attempt["reason"], "http_503");
    assert!(
        attempt["next_attempt_unix"].as_i64().unwrap()
            >= attempt["last_attempt_unix"].as_i64().unwrap() + 5
    );
    conn.execute(
        "UPDATE replication_record_attempts SET next_at=253402300799",
        [],
    )
    .unwrap();
    let out = next("untrusted");
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_signature"));
    reject(out, 1);
    let report = waiting();
    assert_eq!(report["waiting_count"], 2);
    assert_eq!(report["waiting_records"][1]["reason"], "invalid_signature");
    assert!(report["waiting_records"][1]["next_attempt_unix"].is_null());
    let before = snapshot(&data);
    for want in [
        "HTTP 404",
        "HTTP 302",
        "policy_limit",
        "仕様に適合",
        "record_id_mismatch",
    ] {
        let out = fetch(knowledge, revision_id, "untrusted");
        assert!(String::from_utf8_lossy(&out.stderr).contains(want));
        reject(out, 1);
        assert_eq!(snapshot(&data), before);
    }
    let out = fetch(knowledge, invalid_id, "untrusted");
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_signature"));
    reject(out, 1);
    assert_eq!(snapshot(&data), before);
    success(list(other));
    let both = snapshot(&data);
    let out = fetch(other, revision_id, "untrusted");
    assert!(String::from_utf8_lossy(&out.stderr).contains("取得範囲と一致しません"));
    reject(out, 1);
    assert_eq!(snapshot(&data), both);

    for (count, seconds) in [(2, Some(30)), (3, Some(120)), (4, None)] {
        conn.execute(
            "UPDATE replication_record_attempts SET next_at=last_at WHERE record_id=?1",
            [&revision_id.bytes],
        )
        .unwrap();
        let out = next("untrusted");
        assert!(String::from_utf8_lossy(&out.stderr).contains("HTTP 503"));
        reject(out, 1);
        let report = waiting();
        let attempt = &report["waiting_records"][0];
        assert_eq!(attempt["attempts"], count);
        if let Some(seconds) = seconds {
            assert!(
                attempt["next_attempt_unix"].as_i64().unwrap()
                    >= attempt["last_attempt_unix"].as_i64().unwrap() + seconds
            );
        } else {
            assert!(attempt["next_attempt_unix"].is_null());
        }
    }
    let report: serde_json::Value = serde_json::from_str(&success(next("untrusted"))).unwrap();
    assert_eq!(report["outcome"], "waiting_listed_records");
    assert_eq!(report["waiting_count"], 2);
    success(source_cli(
        &data,
        "source-save-listing",
        &[
            "--knowledge-id",
            &knowledge.to_string(),
            "--genesis-id",
            &genesis_id.to_string(),
            "--scope",
            "untrusted",
            "--mode",
            "with_payloads",
        ],
    ));
    let selection = Selection {
        knowledge,
        genesis: genesis_id,
        scope: Scope::Untrusted,
        mode: Mode::WithPayloads,
    };
    let name = SourceName::parse("branch-library").unwrap();
    let limits = Limits {
        session_bytes: 1,
        ..Limits::default()
    };
    let fetch_with_small_budget = || {
        let store = RecordStore::open(&data, limits).unwrap();
        let source = store.source_for_listing(&name).unwrap().unwrap();
        store.fetch_next_listed_record(&source, None, selection)
    };
    assert!(matches!(
        fetch_with_small_budget(),
        Err(ListedRecordError::Storage(StorageError::BudgetExceeded))
    ));
    let held = RecordStore::read_source_record_queue(&data, &name, selection, 1)
        .unwrap()
        .unwrap();
    assert_eq!(held.waiting_count, 1);
    assert_eq!(held.waiting_records[0].reason, "storage_budget");
    assert_eq!(held.waiting_records[0].next_attempt_unix, None);
    assert!(matches!(
        fetch_with_small_budget(),
        Ok(NextListedRecordOutcome::Waiting(1))
    ));
    conn.execute(
        "UPDATE replication_listings SET expires_at='2001-01-01T00:00:00.000Z'",
        [],
    )
    .unwrap();
    let raw = success(fetch(knowledge, revision_id, "untrusted"));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["outcome"], "record_stored");
    assert_eq!(report["record_id"], revision_id.to_string());
    let pending: serde_json::Value =
        serde_json::from_str(&success(queue("untrusted", "1"))).unwrap();
    assert_eq!(pending["locally_present_count"], 1);
    assert_eq!(pending["missing_count"], 1);
    assert_eq!(pending["waiting_count"], 1);
    assert_eq!(pending["more_missing"], false);
    assert_eq!(
        pending["missing_record_ids"],
        serde_json::json!([invalid_id.to_string()])
    );
    success(source_cli(
        &data,
        "source-save-listing",
        &[
            "--knowledge-id",
            &knowledge.to_string(),
            "--genesis-id",
            &genesis_id.to_string(),
        ],
    ));
    server.join().unwrap();
    let raw = success(next("public"));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(report["outcome"], "no_missing_listed_records");
    assert!(report.get("records_complete").is_none());
    let after = snapshot(&data);
    let raw = success(fetch(knowledge, revision_id, "untrusted"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&raw).unwrap()["outcome"],
        "record_already_stored"
    );
    assert_eq!(snapshot(&data), after);
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    assert_eq!(
        store.record(revision_id).unwrap().unwrap().bytes(),
        record("revision").bytes()
    );
    assert!(store.saved_pin(knowledge).unwrap().is_none());
    let publication_count: u32 = conn
        .query_row("SELECT count(*) FROM publication_changes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(publication_count, 0);
}

#[test]
fn source_fetch_parent_requires_signed_dependency_and_leaves_evaluation_local() {
    use lngnb::{
        cbor::Value,
        id::Kind,
        storage::{Reason, Validation},
    };
    use serde_json::json;
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}/library"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));

    let fixture = fixture();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let parent = record("revision");
    let parent_id = parent.id();
    // A13公開試験seed。運用の署名には使用しない。
    let key = ed25519_dalek::SigningKey::from_bytes(
        &unhex(fixture["seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let mut body = parent.body().clone();
    let Value::Map(fields) = &mut body else {
        panic!()
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == "parents")
        .unwrap()
        .1 = Value::Array(vec![Value::Bytes(parent_id.bytes.to_vec())]);
    let child = LocalRecord::sign(body, &key).unwrap();
    let child_id = child.id();
    let options = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis_id.to_string(),
    ];
    let fetch = |child: Id, parent: Id, scope: &str| {
        let mut args = options.to_vec();
        let (child, parent) = (child.to_string(), parent.to_string());
        args.extend([
            "--record-id",
            &child,
            "--parent-id",
            &parent,
            "--scope",
            scope,
        ]);
        source_cli(&data, "source-fetch-parent", &args)
    };
    let assess = || {
        RecordStore::open(&data, Limits::default())
            .unwrap()
            .evaluate(Default::default())
            .unwrap()
            .records
            .into_iter()
            .find(|record| record.record_id == child_id)
            .unwrap()
    };
    let status = || {
        serde_json::from_str::<serde_json::Value>(&success(source_cli(
            &data,
            "source-status",
            &options,
        )))
        .unwrap()
    };

    let server = std::thread::spawn(move || {
        let reply = |target: &str, status: &str, media: &str, body: &[u8]| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        };
        let json = |target: &str, body: serde_json::Value| {
            reply(
                target,
                "200 OK",
                "application/json",
                body.to_string().as_bytes(),
            );
        };
        let info = || {
            json(
                "/library/v1/info",
                json!({
                    "api_version": "lngnb-http-1", "validation_rules": "lngnb-validation-1",
                    "record_profiles": [lngnb::record::PROFILE], "features": ["pull_listing"],
                    "limits":{"max_record_bytes":"10000","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
                }),
            )
        };
        let target = |id| format!("/library/v1/records/{id}?scope=public&genesis_id={genesis_id}");
        info();
        json(
            &format!(
                "/library/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope=public&mode=metadata&page_size=100"
            ),
            json!({
                "api_version":"lngnb-http-1", "profile_id": lngnb::record::PROFILE,
                "knowledge_id": knowledge.to_string(), "genesis_record_id": genesis_id.to_string(),
                "scope": "public", "mode":"metadata", "snapshot_id": format!("st1_{}", "a".repeat(52)),
                "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                "record_ids":[child_id.to_string()], "listing_complete":true
            }),
        );
        info();
        reply(
            &target(child_id),
            "200 OK",
            "application/cbor",
            child.bytes(),
        );
        info();
        reply(
            &target(genesis_id),
            "200 OK",
            "application/cbor",
            genesis.bytes(),
        );
        info();
        reply(&target(parent_id), "404 Not Found", "application/cbor", &[]);
        info();
        reply(
            &target(parent_id),
            "200 OK",
            "application/cbor",
            genesis.bytes(),
        );
        info();
        reply(
            &target(parent_id),
            "200 OK",
            "application/cbor",
            parent.bytes(),
        );
    });

    reject(fetch(child_id, parent_id, "public"), 1);
    success(source_cli(&data, "source-save-listing", &options));
    reject(fetch(child_id, parent_id, "public"), 1);
    success(source_cli(&data, "source-fetch-next", &options));
    reject(fetch(child_id, parent_id, "untrusted"), 1);
    reject(fetch(parent_id, genesis_id, "public"), 1);
    reject(fetch(child_id, child_id, "public"), 1);

    assert_eq!(assess().reason, Some(Reason::MissingGenesis));
    let report_before_parents = status();
    assert_eq!(report_before_parents["records_complete"], false);
    assert_eq!(report_before_parents["missing_records"], 2);
    assert_eq!(report_before_parents["payloads_complete"], "not_requested");
    assert_eq!(report_before_parents["validation_complete"], false);
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    assert_eq!(
        report(fetch(child_id, genesis_id, "public"))["outcome"],
        "parent_stored"
    );
    assert_eq!(assess().reason, Some(Reason::MissingParent));
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    let failed = |reason: &str| {
        let row: (String, Option<i64>) = conn
            .query_row(
                "SELECT reason,next_at FROM replication_record_attempts WHERE record_id=?1",
                [&parent_id.bytes],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(row, (reason.to_owned(), None));
        let pending = assess();
        assert_eq!(pending.validation, Validation::Pending);
        assert_eq!(pending.reason, Some(Reason::MissingParent));
        assert_eq!(pending.related, Some(parent_id));
    };
    reject(fetch(child_id, parent_id, "public"), 1);
    failed("http_404");
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let waiting = status();
    assert_eq!(waiting["records_complete"], false);
    assert_eq!(waiting["missing_records"], 1);
    assert_eq!(waiting["validation_complete"], false);
    assert_eq!(waiting["validation"]["pending"], 1);
    conn.execute_batch("DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE replication_validation_coverage_evidence; DROP TABLE replication_validation_coverage_queue;
        DROP TABLE replication_validation_coverage; PRAGMA user_version=47;").unwrap();
    let validate = |limit: &str| {
        let mut args = options.to_vec();
        args.extend(["--limit", limit]);
        report(source_cli(&data, "source-validation-coverage-step", &args))
    };
    assert!(validate("1")["validation_complete"].is_null());
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        48
    );
    assert_eq!(validate("3")["validation"]["pending"], 1);

    let coverage_step = || {
        let mut args = options.to_vec();
        args.extend(["--limit", "1"]);
        report(source_cli(&data, "source-record-coverage-step", &args))
    };
    assert!(coverage_step()["records_complete"].is_null());
    assert!(coverage_step()["records_complete"].is_null());
    let missing_parent = coverage_step();
    assert_eq!(missing_parent["record_coverage"]["checked_records"], 3);
    assert_eq!(missing_parent["missing_records"], 1);
    reject(fetch(child_id, parent_id, "public"), 1);
    failed("record_id_mismatch");
    assert_eq!(
        report(fetch(child_id, parent_id, "public"))["outcome"],
        "parent_stored"
    );
    server.join().unwrap();
    let before = snapshot(&data);
    assert_eq!(
        report(fetch(child_id, parent_id, "public"))["outcome"],
        "parent_already_stored"
    );
    assert_eq!(snapshot(&data), before);
    assert_eq!(assess().validation, Validation::Valid);
    let retained = status();
    assert_eq!(retained["records_complete"], true);
    assert_eq!(retained["missing_records"], 0);
    assert_eq!(retained["validation_complete"], false);
    assert!(retained["validation"].is_null());
    assert!(retained["validation_coverage"].is_null());
    assert_eq!(
        validate("1")["validation_coverage"]["assessment"],
        "awaiting_evaluation"
    );

    assert!(retained["record_coverage"].is_null());
    assert!(coverage_step()["records_complete"].is_null());
    assert!(coverage_step()["records_complete"].is_null());
    let acquired = coverage_step();
    assert_eq!(acquired["record_coverage"]["checked_records"], 3);
    assert_eq!(acquired["records_complete"], true);
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let one = validate("1");
    assert_eq!(one["validation_coverage"]["listed_cursor"], 1);
    assert!(one["validation_complete"].is_null());
    let all = validate("2");
    assert_eq!(all["validation_complete"], true);
    assert_eq!(all["validation"]["valid"], 3);
    let before = snapshot(&data);
    let complete = status();
    assert_eq!(complete["records_complete"], true);
    assert_eq!(complete["payloads_complete"], "not_requested");
    assert_eq!(complete["validation_complete"], true);
    assert_eq!(
        complete["validation"],
        json!({"valid":3,"invalid":0,"pending":0})
    );
    assert_eq!(snapshot(&data), before);
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let revalidated = status();
    assert!(revalidated["validation_coverage"].is_null());
    assert_eq!(revalidated["validation_complete"], true);
    for table in ["replication_record_attempts", "publication_changes"] {
        let count: u32 = conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(
        RecordStore::open(&data, Limits::default())
            .unwrap()
            .saved_pin(knowledge)
            .unwrap()
            .is_none()
    );
}

#[test]
fn source_parent_step_resumes_past_depth_budget_and_waits_for_missing_parent() {
    use lngnb::{cbor::Value, id::Kind, storage::Validation};
    use serde_json::json;
    use std::{
        io::Write,
        net::TcpListener,
        time::{Duration, Instant},
    };

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let database = Connection::open(data.join("database.sqlite")).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}/library"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));

    let fixture = fixture();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let missing = record("revision");
    let missing_id = missing.id();
    // A13公開試験seed。運用の署名には使用しない。
    let key = ed25519_dalek::SigningKey::from_bytes(
        &unhex(fixture["seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    let mut parent = missing_id;
    let mut nearest_to_missing = None;
    for _ in 0..34 {
        let mut body = missing.body().clone();
        let Value::Map(fields) = &mut body else {
            panic!()
        };
        fields
            .iter_mut()
            .find(|(name, _)| name == "parents")
            .unwrap()
            .1 = Value::Array(vec![Value::Bytes(parent.bytes.to_vec())]);
        let revision = LocalRecord::sign(body, &key).unwrap();
        writer.insert(&revision).unwrap();
        parent = revision.id();
        nearest_to_missing.get_or_insert(parent);
    }
    writer.finish().unwrap();
    let root = parent;
    let direct_child = nearest_to_missing.unwrap();
    let options = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis_id.to_string(),
    ];
    let step = |scope| {
        let mut args = options.to_vec();
        let root = root.to_string();
        args.extend(["--record-id", &root, "--scope", scope]);
        source_cli(&data, "source-parent-step", &args)
    };
    let resume = || {
        let mut args = options.to_vec();
        let child = direct_child.to_string();
        let missing = missing_id.to_string();
        args.extend(["--record-id", &child, "--parent-id", &missing]);
        source_cli(&data, "source-fetch-parent", &args)
    };
    let server = std::thread::spawn(move || {
        let reply = |target: &str, status: &str, media: &str, body: &[u8]| {
            let deadline = Instant::now() + Duration::from_secs(120);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no request for {target}");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let request = read_source_request(&mut stream);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        };
        let info = || {
            reply("/library/v1/info", "200 OK", "application/json", json!({
            "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
            "record_profiles":[lngnb::record::PROFILE], "features":["pull_listing"],
            "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
        }).to_string().as_bytes())
        };
        let listing = || {
            info();
            reply(&format!("/library/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope=public&mode=metadata&page_size=100"),
                "200 OK", "application/json", json!({
                    "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                    "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis_id.to_string(),
                    "scope":"public","mode":"metadata","snapshot_id":format!("st1_{}", "a".repeat(52)),
                    "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                    "record_ids":[root.to_string()],"listing_complete":true
                }).to_string().as_bytes());
        };
        listing();
        let target =
            format!("/library/v1/records/{missing_id}?scope=public&genesis_id={genesis_id}");
        info();
        reply(&target, "404 Not Found", "application/cbor", &[]);
        info();
        reply(&target, "200 OK", "application/cbor", missing.bytes());
        listing();
    });

    reject(step("public"), 1);
    success(source_cli(&data, "source-save-listing", &options));
    database
        .execute_batch(
            "DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE replication_payload_coverage_facts; DROP TABLE replication_payload_coverage; DROP TABLE replication_record_coverage_queue; DROP TABLE replication_record_coverage; DROP TABLE replication_listing_observations; DROP TABLE replication_parent_frontier;
         PRAGMA user_version=43;",
        )
        .unwrap();
    let version = || {
        database
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(version(), 43);
    reject(step("untrusted"), 1);
    reject(resume(), 1);
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    let first = report(step("public"));
    assert_eq!(first["outcome"], "parent_search_partial");
    assert_eq!(first["next_depth"], 32);
    assert!(first.get("validation_complete").is_none());
    assert_eq!(version(), 44);
    assert_eq!(
        database
            .query_row(
                "SELECT min(depth) FROM replication_parent_frontier WHERE state=0",
                [],
                |r| r.get::<_, u32>(0),
            )
            .unwrap(),
        32
    );

    let failed = step("public");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("HTTP 404"));
    reject(failed, 1);
    let waiting = report(step("public"));
    assert_eq!(waiting["outcome"], "parent_search_waiting");
    assert_eq!(waiting["parent_record_id"], missing_id.to_string());
    assert_eq!(waiting["depth"], 34);
    assert_eq!(waiting["reason"], "http_404");
    assert!(waiting["next_attempt_unix"].is_null());
    let evaluation = || {
        RecordStore::open(&data, Limits::default())
            .unwrap()
            .evaluate(Default::default())
            .unwrap()
            .records
            .into_iter()
            .find(|record| record.record_id == root)
            .unwrap()
            .validation
    };
    assert_eq!(evaluation(), Validation::Pending);
    assert_eq!(report(resume())["outcome"], "parent_stored");
    assert_eq!(report(step("public"))["outcome"], "parent_search_drained");
    assert_eq!(evaluation(), Validation::Valid);
    assert_eq!(report(resume())["outcome"], "parent_already_stored");

    success(source_cli(&data, "source-save-listing", &options));
    server.join().unwrap();
    reject(resume(), 1); // 新一覧では署名済みの経路から探索し直す。
    assert_eq!(report(step("public"))["next_depth"], 32);
    assert_eq!(report(step("public"))["outcome"], "parent_search_drained");
}

#[test]
fn source_fetch_blob_checks_with_payloads_scope_length_and_hash() {
    use lngnb::{
        cbor::Value,
        id::Kind,
        storage::{PayloadReason, PayloadStatus, Validation},
    };
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}/library"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));

    let fixture = fixture();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let revision = record("revision");
    let revision_id = revision.id();
    let mut wrong = revision.body().clone();
    let Value::Map(fields) = &mut wrong else {
        panic!("body map")
    };
    let Value::Map(payload) = &mut fields
        .iter_mut()
        .find(|(key, _)| key == "payload")
        .unwrap()
        .1
    else {
        panic!("payload map")
    };
    let Value::Int(length) = &mut payload
        .iter_mut()
        .find(|(key, _)| key == "byte_length")
        .unwrap()
        .1
    else {
        panic!("declared length")
    };
    *length += 1;
    // A13公開試験seed。運用の署名には使用しない。
    let key = ed25519_dalek::SigningKey::from_bytes(
        &unhex(fixture["seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let wrong = LocalRecord::sign(wrong, &key).unwrap();
    let wrong_id = wrong.id();

    let body = unhex(fixture["blob_hex"].as_str().unwrap());
    let blob_id = id::blob_id(&body);
    let expected = body.clone();
    let options = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis_id.to_string(),
    ];
    let fetch = |id: Id, mode, scope| {
        let mut args = options.to_vec();
        let id = id.to_string();
        args.extend(["--record-id", &id, "--mode", mode, "--scope", scope]);
        source_cli(&data, "source-fetch-blob", &args)
    };
    let server = std::thread::spawn(move || {
        let reply = |target: &str, status: &str, media: &str, body: &[u8]| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            assert!(request.contains(&format!("\r\nAccept: {media}\r\n")));
            assert!(request.contains("\r\nAccept-Encoding: identity\r\n"));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        };
        let info = |limit: &str| {
            reply("/library/v1/info", "200 OK", "application/json", json!({
            "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
            "record_profiles":[lngnb::record::PROFILE], "features":["pull_listing"],
            "limits":{"max_record_bytes":"2097152","max_blob_bytes":limit,"max_page_size":500,"snapshot_ttl_seconds":600}
        }).to_string().as_bytes())
        };
        info("16777216");
        let mut ids = [genesis_id, revision_id, wrong_id];
        ids.sort_by_key(|id| id.bytes);
        reply(&format!("/library/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope=public&mode=with_payloads&page_size=100"),
            "200 OK", "application/json", json!({
                "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis_id.to_string(),
                "scope":"public","mode":"with_payloads","snapshot_id":format!("st1_{}", "a".repeat(52)),
                "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                "record_ids":ids.map(|id|id.to_string()),"listing_complete":true
            }).to_string().as_bytes());
        let route = format!("/library/v1/blobs/{blob_id}?scope=public&genesis_id={genesis_id}");
        info("1");
        reply(&route, "200 OK", "application/octet-stream", &body);
        info("16777216");
        reply(&route, "404 Not Found", "application/octet-stream", &[]);
        info("16777216");
        reply(
            &route,
            "200 OK",
            "application/octet-stream",
            &body[..body.len() - 1],
        );
        let mut damaged = body.clone();
        damaged[0] ^= 1;
        info("16777216");
        reply(&route, "200 OK", "application/octet-stream", &damaged);
        info("16777216");
        reply(&route, "200 OK", "application/octet-stream", &body);
    });

    reject(fetch(revision_id, "with_payloads", "public"), 1);
    let mut with_payloads = options.to_vec();
    with_payloads.extend(["--mode", "with_payloads"]);
    let status = || {
        serde_json::from_str::<serde_json::Value>(&success(source_cli(
            &data,
            "source-status",
            &with_payloads,
        )))
        .unwrap()
    };
    success(source_cli(&data, "source-save-listing", &with_payloads));
    reject(fetch(revision_id, "with_payloads", "public"), 1);
    let unknown = status();
    assert_eq!(unknown["payloads_complete"], false);
    assert!(unknown["missing_payloads"].is_null());
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&genesis).unwrap();
    writer.insert(&revision).unwrap();
    writer.insert(&wrong).unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let missing = status();
    assert_eq!(missing["records_complete"], true);
    assert_eq!(missing["payloads_complete"], false);
    assert_eq!(missing["missing_payloads"], 1);
    assert_eq!(missing["validation_complete"], true);
    let coverage_step = |limit: &str| {
        let mut args = options.to_vec();
        args.extend(["--limit", limit]);
        serde_json::from_str::<serde_json::Value>(&success(source_cli(
            &data,
            "source-payload-coverage-step",
            &args,
        )))
        .unwrap()
    };
    let db = Connection::open(data.join("database.sqlite")).unwrap();
    db.execute_batch(
        "DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE replication_payload_coverage_facts;
        DROP TABLE replication_payload_coverage; PRAGMA user_version=46;",
    )
    .unwrap();
    let partial = coverage_step("1");
    assert!(partial["payloads_complete"].is_null());
    assert_eq!(partial["payload_coverage"]["listed_cursor"], 1);
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        47
    );
    let absent = coverage_step("2");
    assert_eq!(absent["payload_coverage"]["assessment"], "current");
    assert_eq!(absent["missing_payloads"], 1);
    reject(fetch(revision_id, "metadata", "public"), 1);
    reject(fetch(revision_id, "with_payloads", "untrusted"), 1);
    reject(fetch(genesis_id, "with_payloads", "public"), 1);

    for reason in [
        "policy_limit",
        "HTTP 404",
        "transfer_hash_mismatch",
        "transfer_hash_mismatch",
    ] {
        let out = fetch(revision_id, "with_payloads", "public");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
        reject(out, 1);
        let store = RecordStore::open(&data, Limits::default()).unwrap();
        assert!(store.blob(blob_id).unwrap().is_none());
    }
    let mismatched = fetch(wrong_id, "with_payloads", "public");
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("署名済み宣言長"));
    reject(mismatched, 1);
    let mut automatic_mode = options.to_vec();
    let revision_arg = revision_id.to_string();
    automatic_mode.extend(["--record-id", &revision_arg]);
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    let stored = report(source_cli(&data, "source-fetch-blob", &automatic_mode));
    assert_eq!(stored["outcome"], "blob_already_stored");
    assert_eq!(stored["blob_id"], blob_id.to_string());
    assert_eq!(stored["byte_length"], expected.len().to_string());
    server.join().unwrap();

    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.revalidate(Default::default()).unwrap();
    writer.finish().unwrap();
    let mismatch = status();
    assert_eq!(mismatch["records_complete"], true);
    assert_eq!(mismatch["payloads_complete"], false);
    assert_eq!(mismatch["missing_payloads"], 0);
    assert_eq!(mismatch["payload_length_mismatches"], 1);
    assert!(mismatch["payload_coverage"].is_null());
    assert!(coverage_step("1")["payloads_complete"].is_null());
    let confirmed = coverage_step("2");
    assert_eq!(confirmed["missing_payloads"], 0);
    assert_eq!(confirmed["payload_length_mismatches"], 1);
    assert_eq!(status()["payload_coverage"]["assessment"], "current");
    let validate = |limit: &str| {
        let mut args = with_payloads.clone();
        args.extend(["--limit", limit]);
        report(source_cli(&data, "source-validation-coverage-step", &args))
    };
    assert!(validate("1")["validation_complete"].is_null());
    assert_eq!(validate("3")["validation"]["invalid"], 1);

    let local_blob = data
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(&blob_id.bytes));
    fs::write(local_blob, &expected).unwrap();
    assert_eq!(status()["payload_coverage"]["assessment"], "stale");
    assert_eq!(status()["validation_coverage"]["assessment"], "stale");
    assert!(validate("1")["validation_complete"].is_null());
    assert_eq!(validate("3")["validation"]["invalid"], 1);

    assert_eq!(coverage_step("1")["payload_coverage"]["listed_cursor"], 1);
    assert_eq!(
        coverage_step("2")["payload_coverage"]["assessment"],
        "current"
    );
    assert_eq!(mismatch["validation_complete"], true);
    assert_eq!(
        mismatch["validation"],
        json!({"valid":2,"invalid":1,"pending":0})
    );

    let before = snapshot(&data);
    assert_eq!(
        report(fetch(revision_id, "with_payloads", "public"))["outcome"],
        "blob_already_stored"
    );
    assert_eq!(snapshot(&data), before);
    let store = RecordStore::open(&data, Limits::default()).unwrap();
    let mut actual = Vec::new();
    store
        .blob(blob_id)
        .unwrap()
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(
        store
            .evaluate(Default::default())
            .unwrap()
            .records
            .into_iter()
            .find(|result| result.record_id == revision_id,)
            .unwrap()
            .payload_status,
        Some(PayloadStatus::Verified)
    );
    let wrong = store
        .evaluate(Default::default())
        .unwrap()
        .records
        .into_iter()
        .find(|record| record.record_id == wrong_id)
        .unwrap();
    assert_eq!(wrong.validation, Validation::Invalid);
    assert_eq!(
        wrong.payload_reason,
        Some(PayloadReason::DeclaredLengthMismatch)
    );
    assert!(store.saved_pin(knowledge).unwrap().is_none());
    let db = Connection::open(data.join("database.sqlite")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM publication_changes", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        0
    );
}

#[test]
fn source_parent_step_rechecks_provisional_parents_when_genesis_arrives() {
    use lngnb::{
        cbor::Value,
        id::Kind,
        storage::{Reason, Validation},
    };
    use serde_json::json;
    use std::{io::Write, net::TcpListener};

    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    success(source_cli(
        &data,
        "source-register",
        &[
            "--url",
            &format!("http://{peer}"),
            "--allow-loopback-ip",
            "127.0.0.1",
        ],
    ));

    let fixture = fixture();
    let knowledge = Id::parse(Kind::Knowledge, fixture["knowledge_id"].as_str().unwrap()).unwrap();
    let genesis = record("genesis");
    let genesis_id = genesis.id();
    let ancestor = record("revision");
    let ancestor_id = ancestor.id();
    let mut body = ancestor.body().clone();
    let Value::Map(fields) = &mut body else {
        panic!("ancestor body")
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == "parents")
        .unwrap()
        .1 = Value::Array(vec![Value::Bytes(ancestor_id.bytes.to_vec())]);
    // 公開fixtureと別の試験鍵で、同じGenesisを指す親を署名する。運用には使わない。
    let other = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let parent = LocalRecord::sign(body.clone(), &other).unwrap();
    let parent_id = parent.id();
    let Value::Map(fields) = &mut body else {
        panic!("Revision body")
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == "parents")
        .unwrap()
        .1 = Value::Array(vec![Value::Bytes(parent_id.bytes.to_vec())]);
    let publisher = ed25519_dalek::SigningKey::from_bytes(
        &unhex(fixture["seed_hex"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    let root = LocalRecord::sign(body, &publisher).unwrap();
    let root_id = root.id();
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    writer.insert(&parent).unwrap();
    writer.insert(&root).unwrap();
    writer.finish().unwrap();

    let server = std::thread::spawn(move || {
        let respond = |target: &str, status: &str, media: &str, body: &[u8]| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_source_request(&mut stream);
            assert!(
                request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
                "{request}"
            );
            let mut response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
                body.len(),
            )
            .into_bytes();
            response.extend_from_slice(body);
            stream.write_all(&response).unwrap();
        };
        let info = || {
            respond("/v1/info", "200 OK", "application/json", json!({
            "api_version":"lngnb-http-1", "validation_rules":"lngnb-validation-1",
            "record_profiles":[lngnb::record::PROFILE], "features":["pull_listing"],
            "limits":{"max_record_bytes":"2097152","max_blob_bytes":"16777216","max_page_size":500,"snapshot_ttl_seconds":600}
        }).to_string().as_bytes())
        };
        info();
        respond(
            &format!(
                "/v1/knowledge/{knowledge}/records?genesis_id={genesis_id}&scope=public&mode=metadata&page_size=100"
            ),
            "200 OK",
            "application/json",
            json!({
                "api_version":"lngnb-http-1","profile_id":lngnb::record::PROFILE,
                "knowledge_id":knowledge.to_string(),"genesis_record_id":genesis_id.to_string(),
                "scope":"public","mode":"metadata","snapshot_id":format!("st1_{}", "a".repeat(52)),
                "expires_at":"2099-12-11T00:00:00.000Z","next_cursor":null,
                "record_ids":[root_id.to_string()],"listing_complete":true
            })
            .to_string()
            .as_bytes(),
        );
        let target = format!("/v1/records/{genesis_id}?scope=public&genesis_id={genesis_id}");
        info();
        respond(&target, "404 Not Found", "application/cbor", &[]);

        let ancestor_target =
            format!("/v1/records/{ancestor_id}?scope=public&genesis_id={genesis_id}");
        info();
        respond(&ancestor_target, "404 Not Found", "application/cbor", &[]);
        info();
        respond(
            &ancestor_target,
            "200 OK",
            "application/cbor",
            ancestor.bytes(),
        );
        info();
        respond(&target, "200 OK", "application/cbor", genesis.bytes());
    });

    let selection = [
        "--knowledge-id",
        &knowledge.to_string(),
        "--genesis-id",
        &genesis_id.to_string(),
    ];
    success(source_cli(&data, "source-save-listing", &selection));
    let mut origin = selection.to_vec();
    let root_arg = root_id.to_string();
    origin.extend(["--record-id", &root_arg]);
    let step = || source_cli(&data, "source-parent-step", &origin);
    let rejected_get = step();
    assert!(String::from_utf8_lossy(&rejected_get.stderr).contains("HTTP 404"));
    reject(rejected_get, 1);
    let missing_ancestor = step();
    assert!(String::from_utf8_lossy(&missing_ancestor.stderr).contains("HTTP 404"));
    reject(missing_ancestor, 1);
    let report = |out| serde_json::from_str::<serde_json::Value>(&success(out)).unwrap();
    assert_eq!(report(step())["outcome"], "parent_search_waiting");
    let db = Connection::open(data.join("database.sqlite")).unwrap();
    let state = || {
        db.query_row(
            "SELECT state FROM replication_parent_frontier WHERE record_id=?1",
            [&parent_id.bytes],
            |r| r.get::<_, u32>(0),
        )
        .unwrap()
    };
    assert_eq!(state(), 3);
    let mut retry_ancestor = selection.to_vec();
    let (child, parent) = (parent_id.to_string(), ancestor_id.to_string());
    retry_ancestor.extend(["--record-id", &child, "--parent-id", &parent]);
    assert_eq!(
        report(source_cli(&data, "source-fetch-parent", &retry_ancestor))["outcome"],
        "parent_stored"
    );
    assert_eq!(report(step())["outcome"], "parent_search_waiting");
    assert_eq!(state(), 3);
    let mut manual = origin.clone();
    let genesis_arg = genesis_id.to_string();
    manual.extend(["--parent-id", &genesis_arg]);
    assert_eq!(
        report(source_cli(&data, "source-fetch-parent", &manual))["outcome"],
        "parent_stored"
    );
    server.join().unwrap();
    assert_eq!(report(step())["outcome"], "parent_search_rejected");
    assert_eq!(state(), 2);

    let store = RecordStore::open(&data, Limits::default()).unwrap();
    let result = store
        .evaluate(Default::default())
        .unwrap()
        .records
        .into_iter()
        .find(|item| item.record_id == root_id)
        .unwrap();
    assert_eq!(result.validation, Validation::Invalid);
    assert_eq!(result.reason, Some(Reason::InvalidParent));
}

#[test]
fn source_registration_is_local_exact_and_idempotent() {
    let temp = Temp::new();
    let data = temp.data();
    let options = [
        "--url",
        "https://Relay.Example:443/lib",
        "--allow-internal-ip",
        "::ffff:10.0.0.5",
    ];
    reject(source_cli(&data, "source-register", &options), 3);
    assert!(!data.exists());
    success(cli("init", &data));
    let before = snapshot(&data);
    reject(
        source_cli(
            &data,
            "source-register",
            &[
                "--url",
                "https://relay.example",
                "--allow-internal-ip",
                "fd00:ec2::254",
            ],
        ),
        2,
    );
    reject(source_cli(&data, "source-show", &[]), 1);
    assert_eq!(snapshot(&data), before);
    let register = |options: &[&str]| -> serde_json::Value {
        serde_json::from_str(&success(source_cli(&data, "source-register", options))).unwrap()
    };
    assert_eq!(
        register(&options),
        serde_json::json!({
            "outcome": "registered", "name": "branch-library", "url": "https://relay.example/lib",
            "allowed_ips": ["10.0.0.5"],
        })
    );
    let saved = snapshot(&data);
    assert_eq!(
        register(&[
            "--url",
            "https://relay.example/lib",
            "--allow-internal-ip",
            "10.0.0.5"
        ])["outcome"],
        "unchanged"
    );
    reject(
        source_cli(
            &data,
            "source-register",
            &["--url", "https://relay.example:8443/lib"],
        ),
        1,
    );
    let shown: serde_json::Value =
        serde_json::from_str(&success(source_cli(&data, "source-show", &[]))).unwrap();
    assert_eq!(shown["outcome"], "saved");
    assert_eq!(shown["allowed_ips"], serde_json::json!(["10.0.0.5"]));
    assert_eq!(snapshot(&data), saved);
    let held = RecordStore::open(&data, Limits::default()).unwrap();
    reject(source_cli(&data, "source-register", &options), 1);
    reject(source_cli(&data, "source-show", &[]), 1);
    let writer = held.begin().unwrap();
    drop(writer);
    reject(source_cli(&data, "source-register", &options), 1);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&success(source_cli(&data, "source-show", &[])))
            .unwrap(),
        shown
    );
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    conn.execute("UPDATE replication_sources SET permitted='10.0.0.6'", [])
        .unwrap();
    reject(source_cli(&data, "source-show", &[]), 1);
    reject(source_cli(&data, "source-register", &options), 1);
}

#[test]
fn source_registration_upgrades_schema_39_only_on_commit() {
    let temp = Temp::new();
    let data = temp.data();
    success(cli("init", &data));
    let mut writer = RecordStore::open(&data, Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    assert!(writer.insert(&record("genesis")).unwrap());
    writer.finish().unwrap();
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    conn.execute_batch("DROP TABLE IF EXISTS replication_public_scopes; DROP TABLE IF EXISTS replication_public_sources; DROP TABLE IF EXISTS replication_validation_coverage_evidence; DROP TABLE IF EXISTS replication_validation_coverage_queue; DROP TABLE IF EXISTS replication_validation_coverage; DROP TABLE IF EXISTS replication_payload_coverage_facts; DROP TABLE IF EXISTS replication_payload_coverage; DROP TABLE IF EXISTS replication_record_coverage_queue; DROP TABLE IF EXISTS replication_record_coverage; DROP TABLE IF EXISTS replication_listing_observations; DROP TABLE IF EXISTS replication_parent_frontier; DROP TABLE replication_record_attempts; DROP TABLE replication_listing_pages; DROP TABLE replication_listing_progress;
        DROP TABLE replication_listings; DROP TABLE replication_sources; PRAGMA user_version=39;
        CREATE TRIGGER reject_source_history BEFORE INSERT ON history
        WHEN NEW.reason LIKE 'source_registered_local_only:%' BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
    drop(conn);
    success(cli("status", &data));
    reject(source_cli(&data, "source-show", &[]), 1);
    let previous = snapshot(&data);
    let options = [
        "--url",
        "http://[::1]:8080/dev",
        "--allow-loopback-ip",
        "::1",
    ];
    reject(source_cli(&data, "source-register", &options), 3);
    assert_eq!(snapshot(&data), previous);
    let conn = Connection::open(data.join("database.sqlite")).unwrap();
    let version = || {
        conn.pragma_query_value::<i64, _>(None, "user_version", |row| row.get(0))
            .unwrap()
    };
    assert_eq!(version(), 39);
    conn.execute_batch("DROP TRIGGER reject_source_history;")
        .unwrap();
    success(source_cli(&data, "source-register", &options));
    assert_eq!(version(), 40);
    success(cli("status", &data));
    let after = snapshot(&data);
    for (table, rows) in previous
        .into_iter()
        .filter(|(table, _)| !matches!(table.as_str(), "history" | "storage_state"))
    {
        assert!(after.contains(&(table, rows)));
    }
}
fn snapshot(path: &Path) -> Vec<(String, Vec<String>)> {
    let c = Connection::open(path.join("database.sqlite")).unwrap();
    let names = c
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut s = c
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY rowid"))
                .unwrap();
            let cols = s.column_count();
            let rows = s
                .query_map([], |r| {
                    (0..cols)
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .map(|r| format!("{:?}", r.unwrap()))
                .collect();
            (name, rows)
        })
        .collect()
}
fn fixture() -> serde_json::Value {
    serde_json::from_str(
        include_str!("../docs/specification-v1.0.0.md")
            .split("## 付録A13 ")
            .nth(1)
            .unwrap()
            .split("```json\n")
            .nth(1)
            .unwrap()
            .split("\n```")
            .next()
            .unwrap(),
    )
    .unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn record(name: &str) -> LocalRecord {
    LocalRecord::check(
        &unhex(fixture()[name]["envelope_cbor_hex"].as_str().unwrap()),
        None,
    )
    .unwrap()
}

#[test]
fn explicit_initialization_and_status_do_not_overwrite_or_change_healthy_state() {
    let t = Temp::new();
    success(cli("init", &t.data()));
    assert_eq!(fs::metadata(t.data()).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(
        fs::metadata(t.data().join("database.sqlite"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    let before = snapshot(&t.data());
    let text = success(cli("status", &t.data()));
    for field in [
        "startup_state: clean\n",
        "diagnostic_generation: 0\n",
        "records: 0\n",
        "diagnostic_valid: 0\n",
        "payload_missing: 0\n",
    ] {
        assert!(text.contains(field));
    }
    assert_eq!(snapshot(&t.data()), before);
    reject(cli("init", &t.data()), 1);
    assert_eq!(snapshot(&t.data()), before);
    let empty = t.0.join("empty");
    fs::create_dir(&empty).unwrap();
    reject(cli("init", &empty), 1);
    assert_eq!(fs::read_dir(empty).unwrap().count(), 0);
    let partial = t.0.join("partial");
    fs::create_dir(&partial).unwrap();
    fs::write(partial.join("database.sqlite"), b"incomplete public test").unwrap();
    reject(cli("init", &partial), 1);
    reject(cli("status", &partial), 1);
    assert_eq!(
        fs::read(partial.join("database.sqlite")).unwrap(),
        b"incomplete public test"
    );
}

#[test]
fn diagnoses_missing_dependencies_and_inspection_without_clearing_manual_wait() {
    let t = Temp::new();
    success(cli("init", &t.data()));
    let mut w = RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    w.insert(&record("revision")).unwrap();
    w.finish().unwrap();
    let before = snapshot(&t.data());
    let text = success(cli("status", &t.data()));
    assert!(text.contains("diagnostic_pending: 1\n") && text.contains("payload_missing: 1\n"));
    assert_eq!(snapshot(&t.data()), before);
    let mut w = RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    w.insert(&record("genesis")).unwrap();
    drop(w);
    let before = snapshot(&t.data());
    let text = success(cli("status", &t.data()));
    assert!(
        text.contains("startup_state: manual_review_required\n")
            && text.contains("diagnostic_valid: 2\n")
    );
    assert_eq!(snapshot(&t.data()), before);
    let t2 = Temp::new();
    success(cli("init", &t2.data()));
    RecordInspection::open(&t2.data(), Limits::default())
        .unwrap()
        .pause()
        .unwrap();
    let before = snapshot(&t2.data());
    let text = success(cli("status", &t2.data()));
    assert!(text.contains("startup_state: inspection_pending\n"));
    assert_eq!(snapshot(&t2.data()), before);
    // A13公開試験seedのみ。真正な共有本文と異なる宣言長を独立に診断する。
    let t3 = Temp::new();
    success(cli("init", &t3.data()));
    let f = fixture();
    let body = unhex(f["blob_hex"].as_str().unwrap());
    let key = ed25519_dalek::SigningKey::from_bytes(
        &unhex(f["seed_hex"].as_str().unwrap()).try_into().unwrap(),
    );
    let mut bad = record("revision").body().clone();
    if let lngnb::cbor::Value::Map(fields) = &mut bad {
        let (_, lngnb::cbor::Value::Map(p)) =
            fields.iter_mut().find(|(k, _)| k == "payload").unwrap()
        else {
            panic!()
        };
        p.iter_mut().find(|(k, _)| k == "byte_length").unwrap().1 =
            lngnb::cbor::Value::Int(body.len() as i64 + 1);
    }
    let mut w = RecordStore::open(&t3.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    w.insert(&record("genesis")).unwrap();
    w.insert(&record("revision")).unwrap();
    w.insert(&LocalRecord::sign(bad, &key).unwrap()).unwrap();
    w.put_blob(id::blob_id(&body), Cursor::new(&body)).unwrap();
    w.finish().unwrap();
    let before = snapshot(&t3.data());
    let text = success(cli("status", &t3.data()));
    for field in [
        "diagnostic_valid: 2\n",
        "diagnostic_invalid: 1\n",
        "payload_verified: 1\n",
        "payload_unavailable: 1\n",
    ] {
        assert!(text.contains(field));
    }
    assert_eq!(snapshot(&t3.data()), before); // 不正診断を既知不正へ永続確定したとはしない。
}

#[test]
fn newly_missing_retained_blob_records_stop_and_never_repairs_or_resumes() {
    let t = Temp::new();
    success(cli("init", &t.data()));
    let body = b"public retained test";
    let id = id::blob_id(body);
    let mut w = RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    w.put_blob(id, Cursor::new(body)).unwrap();
    w.finish().unwrap();
    let raw = fs::read(
        t.data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id.bytes)),
    )
    .unwrap();
    fs::remove_file(
        t.data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id.bytes)),
    )
    .unwrap();
    let text = success(cli("status", &t.data()));
    assert!(
        text.contains("startup_state: manual_review_required\n")
            && text.contains("missing_retained_blobs: 1\n")
    );
    let before = snapshot(&t.data());
    success(cli("status", &t.data()));
    assert_eq!(snapshot(&t.data()), before);
    fs::write(
        t.data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id.bytes)),
        raw,
    )
    .unwrap();
    fs::set_permissions(
        t.data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id.bytes)),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let text = success(cli("status", &t.data()));
    assert!(
        text.contains("startup_state: manual_review_required\n")
            && text.contains("missing_retained_blobs: 0\n")
    );
    assert!(
        RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .is_err()
    );
}

#[test]
fn missing_unsafe_busy_and_unsupported_inputs_never_become_initialization() {
    let t = Temp::new();
    reject(cli("status", &t.data()), 1);
    assert!(!t.data().exists());
    let bad = t.0.join("absent-parent/data");
    reject(cli("init", &bad), 3);
    assert!(!bad.exists());
    success(cli("init", &t.data()));
    let store = RecordStore::open(&t.data(), Limits::default()).unwrap();
    reject(cli("status", &t.data()), 1);
    drop(store);
    let link = t.0.join("link");
    symlink(t.data(), &link).unwrap();
    reject(cli("status", &link), 1);
    reject(cli("init", &link), 1);
    Connection::open(t.data().join("database.sqlite"))
        .unwrap()
        .pragma_update(None, "user_version", 10)
        .unwrap();
    let bytes = fs::read(t.data().join("database.sqlite")).unwrap();
    reject(cli("status", &t.data()), 1);
    assert_eq!(fs::read(t.data().join("database.sqlite")).unwrap(), bytes);
    reject(cli("init", &t.data()), 1);
    assert_eq!(fs::read(t.data().join("database.sqlite")).unwrap(), bytes);
}

#[test]
fn concurrent_initialization_and_output_failures_preserve_confirmed_data() {
    let t = Temp::new();
    let mut children = Vec::new();
    for _ in 0..2 {
        children.push(
            Command::new(env!("CARGO_BIN_EXE_lngnb"))
                .args(["data", "init", "--data-dir"])
                .arg(t.data())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    let outputs: Vec<_> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    assert_eq!(outputs.iter().filter(|o| o.status.success()).count(), 1);
    assert_eq!(
        outputs
            .iter()
            .filter(|o| o.status.code() == Some(1))
            .count(),
        1
    );
    success(cli("status", &t.data()));
    let t2 = Temp::new();
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", "init", "--data-dir"])
        .arg(t2.data())
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("初期化は完了")
    );
    success(cli("status", &t2.data()));
    let before = snapshot(&t2.data());
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", "status", "--data-dir"])
        .arg(t2.data())
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(snapshot(&t2.data()), before);
}

fn recovery_fixture(t: &Temp) -> Vec<u8> {
    let f = fixture();
    let body = unhex(f["blob_hex"].as_str().unwrap());
    let key = ed25519_dalek::SigningKey::from_bytes(
        &unhex(f["seed_hex"].as_str().unwrap()).try_into().unwrap(),
    );
    let lngnb::cbor::Value::Map(mut fields) = record("revision").body().clone() else {
        unreachable!()
    };
    let lngnb::cbor::Value::Map(payload) =
        &mut fields.iter_mut().find(|(k, _)| k == "payload").unwrap().1
    else {
        unreachable!()
    };
    payload
        .iter_mut()
        .find(|(k, _)| k == "byte_length")
        .unwrap()
        .1 = lngnb::cbor::Value::Int(body.len() as i64 + 1);
    let bad = LocalRecord::sign(lngnb::cbor::Value::Map(fields), &key).unwrap();
    let mut writer = RecordStore::initialize(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    for r in [&record("genesis"), &record("revision"), &bad] {
        writer.insert(r).unwrap();
    }
    writer
        .put_blob(id::blob_id(&body), Cursor::new(&body))
        .unwrap();
    writer
        .revalidate(lngnb::storage::EvaluationLimits::default())
        .unwrap();
    drop(writer);
    body
}
fn generation(t: &Temp) -> i64 {
    RecordStore::open(&t.data(), Limits::default())
        .unwrap()
        .generation()
        .unwrap()
}
fn recovery_command(path: &Path, g: i64) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    c.args(["data", "recovery-confirm", "--data-dir"])
        .arg(path)
        .args([
            "--expect-generation",
            &g.to_string(),
            "--restored",
            "真正本文を復元 PRIVATE NOTE",
            "--unconfirmed",
            "公開設定・未確定制限は未確認",
        ]);
    c
}
fn protected_unchanged(before: &[(String, Vec<String>)], after: &[(String, Vec<String>)]) {
    for (table, rows) in before {
        let current = &after.iter().find(|(n, _)| n == table).unwrap().1;
        if !["history", "storage_state", "evaluation_state"].contains(&table.as_str()) {
            assert_eq!(current, rows, "{table}");
        }
        if table == "history" {
            assert_eq!(&current[..rows.len()], rows.as_slice());
        }
    }
}
#[test]
fn recovery_confirmation_records_only_review_and_keeps_wait_after_output_failure() {
    use std::io::Write;
    let t = Temp::new();
    let body = recovery_fixture(&t);
    let g = generation(&t);
    let before = snapshot(&t.data());
    let out = recovery_command(&t.data(), g).output().unwrap();
    let text = success(out);
    assert!(!text.contains("PRIVATE NOTE"));
    assert!(text.contains(&format!("source_generation: {g}\n")));
    assert!(text.contains(&format!("recorded_generation: {}\n", g + 2)));
    assert!(text.contains("checked_evidence: 1\nmanual_review_required: true\n"));
    assert_eq!(generation(&t), g + 2);
    protected_unchanged(&before, &snapshot(&t.data()));
    let conn = Connection::open(t.data().join("database.sqlite")).unwrap();
    let (reason, actor, rules): (String, String, String) = conn
        .query_row(
            "SELECT reason,actor,rules FROM history ORDER BY generation DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(rules, "lngnb-validation-1");
    assert_eq!(
        actor,
        format!("uid:{}", rustix::process::geteuid().as_raw())
    );
    assert_eq!(
        conn.query_row("SELECT dirty FROM evaluation_state", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    // 独立CBORで実際の履歴を復号し、申告を改変せず保存したことを確認する。
    let mut checker=Command::new(std::env::var_os("LNGNB_REFERENCE_PYTHON").expect("independent checker required"))
        .args(["-c","import json,sys,cbor2; x=json.load(sys.stdin); raw=bytes.fromhex(x['reason'].removeprefix('evidence_recovery_review:')); d=cbor2.loads(raw); assert cbor2.dumps(d,canonical=True)==raw; assert d=={'operation':'confirm_evidence_recovery','source_generation':x['generation'],'checked_evidence':1,'restored':'真正本文を復元 PRIVATE NOTE','unconfirmed':'公開設定・未確定制限は未確認'}"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    checker
        .stdin
        .take()
        .unwrap()
        .write_all(
            serde_json::to_string(&serde_json::json!({"reason":reason,"generation":g}))
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    assert!(checker.wait_with_output().unwrap().status.success());
    drop(conn);
    assert_eq!(
        fs::read(
            t.data()
                .join("blobs")
                .join(data_encoding::HEXLOWER.encode(&id::blob_id(&body).bytes))
        )
        .unwrap(),
        body
    );
    assert!(
        RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .is_err()
    );
    let before = snapshot(&t.data());
    reject(recovery_command(&t.data(), g).output().unwrap(), 1);
    assert_eq!(snapshot(&t.data()), before);
    let out = recovery_command(&t.data(), g + 2)
        .stdout(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("確認は記録")
    );
    assert_eq!(generation(&t), g + 4);
    protected_unchanged(&before, &snapshot(&t.data()));
    assert!(success(cli("status", &t.data())).contains("manual_review_required"));
    assert!(
        RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .is_err()
    );
}
#[test]
fn recovery_confirmation_preflight_never_adopts_clean_stale_pending_or_unsafe_storage() {
    let t = Temp::new();
    let out = recovery_command(&t.data(), 0)
        .args(["--restored", "PRIVATE INPUT"])
        .output()
        .unwrap();
    reject(out, 2);
    assert!(!t.data().exists());
    reject(recovery_command(&t.data(), 0).output().unwrap(), 1);
    assert!(!t.data().exists());
    success(cli("init", &t.data()));
    let before = snapshot(&t.data());
    reject(recovery_command(&t.data(), 0).output().unwrap(), 1);
    assert_eq!(snapshot(&t.data()), before);
    let store = RecordStore::open(&t.data(), Limits::default()).unwrap();
    reject(recovery_command(&t.data(), 0).output().unwrap(), 1);
    drop(store);
    assert_eq!(snapshot(&t.data()), before);
    let link = t.0.join("linked");
    symlink(t.data(), &link).unwrap();
    reject(recovery_command(&link, 0).output().unwrap(), 1);
    assert_eq!(snapshot(&t.data()), before);
    RecordInspection::open(&t.data(), Limits::default())
        .unwrap()
        .pause()
        .unwrap();
    let g = generation(&t);
    let before = snapshot(&t.data());
    reject(recovery_command(&t.data(), g).output().unwrap(), 1);
    assert_eq!(snapshot(&t.data()), before);
    let old = Temp::new();
    success(cli("init", &old.data()));
    Connection::open(old.data().join("database.sqlite"))
        .unwrap()
        .pragma_update(None, "user_version", 11)
        .unwrap();
    let before = snapshot(&old.data());
    reject(recovery_command(&old.data(), 0).output().unwrap(), 1);
    assert_eq!(snapshot(&old.data()), before);
}
#[test]
fn recovery_confirmation_missing_corrupt_or_sql_failure_preserves_primary_and_wait() {
    for fault in ["missing", "corrupt", "sql"] {
        let t = Temp::new();
        let body = recovery_fixture(&t);
        let path = t
            .data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id::blob_id(&body).bytes));
        match fault {
            "missing" => fs::remove_file(&path).unwrap(),
            "corrupt" => fs::write(&path, b"corrupt public fixture").unwrap(),
            _ => {
                Connection::open(t.data().join("database.sqlite")).unwrap().execute_batch("CREATE TRIGGER deny_review BEFORE INSERT ON history WHEN NEW.reason LIKE 'evidence_recovery_review:%' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
            }
        }
        let g = generation(&t);
        let before = snapshot(&t.data());
        let out = recovery_command(&t.data(), g).output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE NOTE"));
        reject(out, 1);
        protected_unchanged(&before, &snapshot(&t.data()));
        assert_eq!(generation(&t), g + 1);
        let c = Connection::open(t.data().join("database.sqlite")).unwrap();
        assert_eq!(
            c.query_row(
                "SELECT count(*) FROM history WHERE reason LIKE 'evidence_recovery_review:%'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            c.query_row("SELECT dirty FROM evaluation_state", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(
            RecordStore::open(&t.data(), Limits::default())
                .unwrap()
                .begin()
                .is_err()
        );
        if fault == "sql" {
            assert_eq!(fs::read(&path).unwrap(), body);
        } else if fault == "corrupt" {
            assert_eq!(fs::read(&path).unwrap(), b"corrupt public fixture");
        } else {
            assert!(!path.exists());
        }
    }
}

const RESUME_REASON: &str =
    "未確定制限を確認/再適用済み。未解決障害なしと判断。PRIVATE CONFIRMATION";
fn resume_command(path: &Path, source: i64, review: i64, count: u64) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_lngnb"));
    c.args(["data", "resume-local", "--data-dir"])
        .arg(path)
        .args([
            "--source-generation",
            &source.to_string(),
            "--review-generation",
            &review.to_string(),
            "--checked-evidence",
            &count.to_string(),
            "--confirm-restrictions-reapplied",
            "--confirmation",
            RESUME_REASON,
        ]);
    c
}
fn reviewed_fixture(t: &Temp) -> (i64, i64, Vec<u8>) {
    let body = recovery_fixture(t);
    let source = generation(t);
    success(recovery_command(&t.data(), source).output().unwrap());
    (source, generation(t), body)
}
fn resume_primary_unchanged(before: &[(String, Vec<String>)], after: &[(String, Vec<String>)]) {
    for (name, rows) in before {
        let current = &after.iter().find(|(n, _)| n == name).unwrap().1;
        if ![
            "history",
            "storage_state",
            "evaluation_state",
            "evaluations",
            "parent_edges",
        ]
        .contains(&name.as_str())
        {
            assert_eq!(current, rows, "{name}");
        }
        if name == "history" {
            assert_eq!(&current[..rows.len()], rows.as_slice());
        }
    }
}
#[test]
fn explicit_local_resume_rechecks_actual_history_and_finishes_even_when_output_fails() {
    use std::io::Write;
    for full in [false, true] {
        let t = Temp::new();
        let (source, review, body) = reviewed_fixture(&t);
        let before = snapshot(&t.data());
        let mut command = resume_command(&t.data(), source, review, 1);
        if full {
            command
                .stdout(
                    fs::OpenOptions::new()
                        .write(true)
                        .open("/dev/full")
                        .unwrap(),
                )
                .stderr(Stdio::piped());
        }
        let out = command.output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE CONFIRMATION"));
        let c = Connection::open(t.data().join("database.sqlite")).unwrap();
        let (g,reason,actor,rules):(i64,String,String,String)=c.query_row("SELECT generation,reason,actor,rules FROM history WHERE reason LIKE 'explicit_local_resume:%'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(
            actor,
            format!("uid:{}", rustix::process::geteuid().as_raw())
        );
        assert_eq!(rules, "lngnb-validation-1");
        assert_eq!(
            c.query_row("SELECT state FROM storage_state", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "clean"
        );
        assert_eq!(
            c.query_row("SELECT dirty FROM evaluation_state", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            c.query_row(
                "SELECT count(*) FROM evaluations WHERE validation='invalid'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let latest: (i64, String) = c
            .query_row(
                "SELECT generation,reason FROM history ORDER BY generation DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(latest, (g + 1, "finish_record_session".into()));
        drop(c);
        if full {
            assert_eq!(out.status.code(), Some(1));
            assert!(
                String::from_utf8(out.stderr)
                    .unwrap()
                    .contains("正常停止は確認")
            );
        } else {
            let text = success(out);
            assert!(!text.contains("PRIVATE CONFIRMATION"));
            assert!(text.contains(&format!("resumed_generation: {g}\n")));
            assert!(text.contains("normal_stop_confirmed: true"));
        }
        let mut checker=Command::new(std::env::var_os("LNGNB_REFERENCE_PYTHON").expect("independent checker required"))
            .args(["-c","import json,sys,cbor2; x=json.load(sys.stdin); raw=bytes.fromhex(x['reason'].removeprefix('explicit_local_resume:')); d=cbor2.loads(raw); assert cbor2.dumps(d,canonical=True)==raw; assert d=={'review_generation':x['review'],'confirmation':x['confirmation'],'scope':'local_storage_writes_only'}"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        checker.stdin.take().unwrap().write_all(serde_json::to_string(&serde_json::json!({"reason":reason,"review":review,"confirmation":RESUME_REASON})).unwrap().as_bytes()).unwrap();
        assert!(checker.wait_with_output().unwrap().status.success());
        resume_primary_unchanged(&before, &snapshot(&t.data()));
        assert_eq!(
            fs::read(
                t.data()
                    .join("blobs")
                    .join(data_encoding::HEXLOWER.encode(&id::blob_id(&body).bytes))
            )
            .unwrap(),
            body
        );
        assert!(success(cli("status", &t.data())).contains("startup_state: clean\n"));
        let before = snapshot(&t.data());
        reject(
            resume_command(&t.data(), source, review, 1)
                .output()
                .unwrap(),
            3,
        );
        assert_eq!(snapshot(&t.data()), before);
        let writer = RecordStore::open(&t.data(), Limits::default())
            .unwrap()
            .begin()
            .unwrap();
        drop(writer);
    }
    // 通常のmissing/依存不足は保存障害や全件validと同義ではない。
    let t = Temp::new();
    let mut w = RecordStore::initialize(&t.data(), Limits::default())
        .unwrap()
        .begin()
        .unwrap();
    w.insert(&record("revision")).unwrap();
    drop(w);
    let source = generation(&t);
    success(recovery_command(&t.data(), source).output().unwrap());
    let review = generation(&t);
    success(
        resume_command(&t.data(), source, review, 0)
            .output()
            .unwrap(),
    );
    assert!(success(cli("status", &t.data())).contains("diagnostic_pending: 1\n"));
}
#[test]
fn resume_local_requires_explicit_intent_and_does_not_trust_forged_or_stale_receipts() {
    let absent = Temp::new();
    let out = Command::new(env!("CARGO_BIN_EXE_lngnb"))
        .args(["data", "resume-local", "--data-dir"])
        .arg(absent.data())
        .args([
            "--source-generation",
            "0",
            "--review-generation",
            "2",
            "--checked-evidence",
            "0",
            "--confirmation",
            RESUME_REASON,
        ])
        .output()
        .unwrap();
    reject(out, 2);
    assert!(!absent.data().exists());
    reject(resume_command(&absent.data(), 0, 2, 0).output().unwrap(), 3);
    assert!(!absent.data().exists());
    success(cli("init", &absent.data()));
    let before = snapshot(&absent.data());
    reject(resume_command(&absent.data(), 0, 2, 0).output().unwrap(), 3);
    assert_eq!(snapshot(&absent.data()), before);
    let t = Temp::new();
    let (source, review, _) = reviewed_fixture(&t);
    let before = snapshot(&t.data());
    reject(
        resume_command(&t.data(), source, review, 2)
            .output()
            .unwrap(),
        3,
    );
    assert_eq!(snapshot(&t.data()), before);
    let store = RecordStore::open(&t.data(), Limits::default()).unwrap();
    reject(
        resume_command(&t.data(), source, review, 1)
            .output()
            .unwrap(),
        3,
    );
    drop(store);
    assert_eq!(snapshot(&t.data()), before);
    let link = t.0.join("linked");
    symlink(t.data(), &link).unwrap();
    reject(
        resume_command(&link, source, review, 1).output().unwrap(),
        3,
    );
    assert_eq!(snapshot(&t.data()), before);
    success(recovery_command(&t.data(), review).output().unwrap());
    let before = snapshot(&t.data());
    reject(
        resume_command(&t.data(), source, review, 1)
            .output()
            .unwrap(),
        3,
    );
    assert_eq!(snapshot(&t.data()), before);
    Connection::open(t.data().join("database.sqlite"))
        .unwrap()
        .pragma_update(None, "user_version", 11)
        .unwrap();
    let before = snapshot(&t.data());
    reject(
        resume_command(&t.data(), review, review + 2, 1)
            .output()
            .unwrap(),
        3,
    );
    assert_eq!(snapshot(&t.data()), before);
}
#[test]
fn resume_local_storage_or_audit_or_finish_failure_never_reports_clean_success() {
    for fault in [
        "missing",
        "corrupt",
        "orphan",
        "staging",
        "history",
        "resume-sql",
        "finish-sql",
    ] {
        let t = Temp::new();
        let (source, review, body) = reviewed_fixture(&t);
        let blob = t
            .data()
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(&id::blob_id(&body).bytes));
        match fault {
            "missing" => fs::remove_file(&blob).unwrap(),
            "corrupt" => fs::write(&blob, b"corrupt public fixture").unwrap(),
            "orphan" | "staging" => {
                let name = data_encoding::HEXLOWER.encode(&id::blob_id(b"extra").bytes);
                let path = if fault == "orphan" {
                    t.data().join("blobs").join(name)
                } else {
                    t.data().join("staging").join(format!("{name}.part"))
                };
                fs::write(&path, b"extra").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            "history" => {
                Connection::open(t.data().join("database.sqlite")).unwrap().execute("UPDATE history SET reason='evidence_recovery_review:00' WHERE generation=?1",[review]).unwrap();
            }
            "resume-sql" => {
                Connection::open(t.data().join("database.sqlite")).unwrap().execute_batch("CREATE TRIGGER deny_resume BEFORE INSERT ON history WHEN NEW.reason LIKE 'explicit_local_resume:%' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
            }
            _ => {
                Connection::open(t.data().join("database.sqlite")).unwrap().execute_batch("CREATE TRIGGER deny_finish BEFORE UPDATE OF state ON storage_state WHEN NEW.state='clean' BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
            }
        }
        let before = snapshot(&t.data());
        let out = resume_command(&t.data(), source, review, 1)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE CONFIRMATION"));
        reject(out, 3);
        resume_primary_unchanged(&before, &snapshot(&t.data()));
        let c = Connection::open(t.data().join("database.sqlite")).unwrap();
        assert_eq!(
            c.query_row("SELECT state FROM storage_state", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "running"
        );
        let count = c
            .query_row(
                "SELECT count(*) FROM history WHERE reason LIKE 'explicit_local_resume:%'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(count, if fault == "finish-sql" { 1 } else { 0 });
        drop(c);
        if fault == "finish-sql" {
            let before = snapshot(&t.data());
            reject(
                resume_command(&t.data(), source, review, 1)
                    .output()
                    .unwrap(),
                3,
            );
            assert_eq!(snapshot(&t.data()), before);
        }
        assert!(
            RecordStore::open(&t.data(), Limits::default())
                .unwrap()
                .begin()
                .is_err()
        );
        if fault == "missing" {
            assert!(!blob.exists());
        } else if fault == "corrupt" {
            assert_eq!(fs::read(&blob).unwrap(), b"corrupt public fixture");
        } else {
            assert_eq!(fs::read(&blob).unwrap(), body);
        }
    }
}
