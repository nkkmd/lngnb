//! 固定Record取得のHTTP応答。接続の解析と期限管理は呼び出し側が担う。

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use crate::citation::{FixedReference, PublicBaseUrl};
use crate::id::{Id, Kind};
use crate::record::metadata_search::MetadataQuery;
use crate::storage::FixedRecordState;
use crate::storage::listing::{CatalogSelection, MAX_PAGE_SIZE, SearchQuery};
use crate::storage::{DistributionGate, FixedRecordScope, RecordWriter, StorageError};

pub use cors::CorsOrigins;

const JSON: &str = "application/json";
const GET_RATE_EXCEEDED: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"rate_limited","message":"Too many requests","retry_after_seconds":1}}"#;
const FORBIDDEN: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"forbidden","message":"Forbidden","retry_after_seconds":null}}"#;
const INVALID: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"invalid_request","message":"Invalid request","retry_after_seconds":null}}"#;
const UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"not_available","message":"This Record is unavailable on this relay","retry_after_seconds":null}}"#;

const SNAPSHOT_INVALID: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"snapshot_invalid","message":"Snapshot unavailable","retry_after_seconds":null}}"#;
const POLICY_LIMIT: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"policy_limit","message":"Listing limit reached","retry_after_seconds":null}}"#;
const KNOWLEDGE_UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"not_available","message":"This Knowledge is unavailable on this relay","retry_after_seconds":null}}"#;
const INDEX_UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"index_unavailable","message":"Index unavailable","retry_after_seconds":null}}"#;

const STORAGE_UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"storage_unavailable","message":"Service unavailable","retry_after_seconds":null}}"#;

const RECEIPT_UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"not_available","message":"This receipt is unavailable on this relay","retry_after_seconds":null}}"#;

const BLOB_UNAVAILABLE: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"not_available","message":"This Blob is unavailable on this relay","retry_after_seconds":null}}"#;

const REQUEST_TARGET_LIMIT: usize = 16 * 1024;
const METHOD_NOT_ALLOWED: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"method_not_allowed","message":"Method not allowed","retry_after_seconds":null}}"#;

const REQUEST_LINE_LIMIT: usize = REQUEST_TARGET_LIMIT + 1024;
const REQUEST_HEADERS_LIMIT: usize = 32 * 1024;

/// HTTP/1.xのリクエスト行とヘッダー終端までを絶対期限付きで受信する。
/// 解析と振り分けはこの受信が成功した後に行う。残りのデータはreaderに保持する。
/// blocking socketを専有し、エラー時は接続を閉じる。
pub fn read_request_head(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    read_request_head_from(reader, deadline, |socket| {
        socket.read_until_deadline(deadline)
    })
}

fn read_request_head_from<R: Read>(
    reader: &mut BufReader<R>,
    deadline: Instant,
    mut prepare: impl FnMut(&mut R) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut line_start = 0;
    let mut request_line_end = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        prepare(reader.get_mut())?;
        let chunk = match reader.fill_buf() {
            Ok([]) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(chunk) => chunk,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(error) => return Err(error),
        };
        let mut end = None;
        for (index, &byte) in chunk.iter().enumerate() {
            let (start, limit) = request_line_end.map_or((0, REQUEST_LINE_LIMIT), |start| {
                (start, REQUEST_HEADERS_LIMIT)
            });
            if head.len() - start == limit {
                return Err(io::ErrorKind::InvalidData.into());
            }
            head.push(byte);
            if byte == b'\n' {
                if !head.ends_with(b"\r\n") {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if request_line_end.is_none() {
                    if head.len() == 2 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    request_line_end = Some(head.len());
                } else if head.len() - line_start == 2 {
                    end = Some(index + 1);
                    break;
                }
                line_start = head.len();
            }
        }
        let consumed = end.unwrap_or(chunk.len());
        reader.consume(consumed);
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if end.is_some() {
            return Ok(head);
        }
    }
}

pub use intake::{DEFAULT_ACTIVE_LIMIT, DEFAULT_WAITING_LIMIT, HttpIntake};

/// 受理からの絶対期限と接続元を保持する。受付枠だけでは公開判断を行わない。
pub struct AcceptedHttp {
    socket: TcpStream,
    peer: SocketAddr,
    deadline: Instant,
}

pub struct PreparedHttp(PreparedRequest<TcpStream>);
pub struct PreparedHttps(PreparedRequest<TlsStream>);

type TlsStream = rustls::StreamOwned<rustls::ServerConnection, DeadlineTcp>;

struct PreparedRequest<S> {
    reader: BufReader<S>,
    head: Vec<u8>,
    peer: SocketAddr,
    deadline: Instant,
}

impl<S: RequestStream> PreparedRequest<S> {
    fn read(stream: S, peer: SocketAddr, deadline: Instant) -> io::Result<Self> {
        let mut reader = BufReader::new(stream);
        let head = read_request_head_from(&mut reader, deadline, |stream| {
            stream.read_until_deadline(deadline)
        })?;
        Ok(Self {
            reader,
            head,
            peer,
            deadline,
        })
    }
}

fn prepare_http(accepted: AcceptedHttp) -> io::Result<PreparedHttp> {
    accepted.socket.set_nonblocking(false)?;
    PreparedRequest::read(accepted.socket, accepted.peer, accepted.deadline).map(PreparedHttp)
}

fn prepare_https(
    accepted: AcceptedHttp,
    config: &Arc<rustls::ServerConfig>,
) -> io::Result<Option<PreparedHttps>> {
    let peer = accepted.peer;
    let deadline = accepted.deadline;
    https_stream(accepted, config)?
        .map(|stream| PreparedRequest::read(stream, peer, deadline).map(PreparedHttps))
        .transpose()
}

fn accept_http(listener: &TcpListener, deadline: Instant) -> io::Result<Option<AcceptedHttp>> {
    match listener.accept() {
        Ok((socket, peer)) => Ok(Some(AcceptedHttp {
            socket,
            peer,
            deadline,
        })),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

/// 明示的に起動する開発用の平文HTTP待受け。ループバックだけにbindする。
pub struct FixedRecordLoopbackListener {
    listener: TcpListener,
    interruptible_response_send: bool,
    pending_response: Option<PendingLoopbackResponse>,
}

impl FixedRecordLoopbackListener {
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "loopback address required",
            ));
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            interruptible_response_send: false,
            pending_response: None,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn enable_interruptible_response_send(&mut self) {
        self.interruptible_response_send = true;
    }

    pub fn response_send_pending(&self) -> bool {
        self.pending_response.is_some()
    }

    pub fn interrupt_response_send(&mut self) {
        self.pending_response = None;
    }

    /// 待機中の接続を最大一件処理する。接続がなければNoneを返す。
    /// 接続を受理した場合のboolは固定Record処理の応答有無を示す。
    pub fn serve_ready(
        &mut self,
        writer: &mut RecordWriter,
        gate: DistributionGate,
        deadline: Instant,
    ) -> Result<Option<bool>, StorageError> {
        let accepted = if self.response_send_pending() {
            None
        } else {
            accept_http(&self.listener, deadline)?
                .map(prepare_http)
                .transpose()?
        };
        self.serve_admitted(writer, gate, accepted)
    }

    pub fn serve_admitted(
        &mut self,
        writer: &mut RecordWriter,
        gate: DistributionGate,
        accepted: Option<PreparedHttp>,
    ) -> Result<Option<bool>, StorageError> {
        if let Some(mut pending) = self.pending_response.take() {
            if !pending.advance()? {
                self.pending_response = Some(pending);
            }
            return Ok(Some(true));
        }
        let Some(PreparedHttp(mut request)) = accepted else {
            return Ok(None);
        };
        let (deadline, peer) = (request.deadline, request.peer);
        remaining(deadline)?;
        let mut deferred_response = None;
        let handled = serve_request_head(
            writer,
            gate,
            (&mut request.reader, &request.head),
            deadline,
            peer.ip(),
            None,
            self.interruptible_response_send
                .then_some(&mut deferred_response),
        )?;
        if let Some(prepared) = deferred_response {
            let stream = request.reader.into_inner();
            stream.set_nonblocking(true)?;
            self.pending_response = Some(PendingLoopbackResponse {
                stream,
                bytes: BufReader::with_capacity(
                    16 * 1024,
                    io::Cursor::new(prepared.head.into_bytes()).chain(prepared.body),
                ),
                deadline,
            });
        }
        Ok(Some(handled))
    }
}

struct PendingLoopbackResponse {
    stream: TcpStream,
    bytes: BufReader<io::Chain<io::Cursor<Vec<u8>>, PreparedBody>>,
    deadline: Instant,
}

impl PendingLoopbackResponse {
    fn advance(&mut self) -> io::Result<bool> {
        for _ in 0..16 {
            remaining(self.deadline)?;
            let chunk = self.bytes.fill_buf()?;
            if chunk.is_empty() {
                return Ok(true);
            }
            remaining(self.deadline)?;
            match self.stream.write(chunk) {
                Ok(0) => return Err(io::ErrorKind::ConnectionAborted.into()),
                Ok(count) => self.bytes.consume(count),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(connection_error(error)),
            }
        }
        Ok(false)
    }
}

/// 管理者が指定したリバースプロキシの接続元。照合にはTCPの対向アドレスを使う。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxySources(Vec<std::net::IpAddr>);

impl TrustedProxySources {
    /// 単一のIPアドレスを登録する。IPv4-mapped IPv6はIPv4に正規化する。
    pub fn insert(&mut self, ip: std::net::IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            || self.0.contains(&ip)
        {
            return false;
        }
        self.0.push(ip);
        true
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn trusts_peer(&self, stream: &TcpStream) -> io::Result<bool> {
        Ok(self.0.contains(&stream.peer_addr()?.ip().to_canonical()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobPutMode {
    Open,
    Restricted,
}

/// 固定オブジェクトの取得と、明示設定時の投稿を扱うHTTPS待受け。
pub struct FixedRecordHttpsListener {
    blob_put_mode: Option<BlobPutMode>,
    record_put: bool,
    refresh_after_put: Option<Instant>,
    pending_payload_after: Option<[u8; 32]>,
    pending_payload_due: Instant,
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    host: Option<HttpsHost>,
    cors_origins: CorsOrigins,
    public_base_url: Option<PublicBaseUrl>,
    interruptible_response_send: bool,
    pending_response: Option<PendingHttpsResponse>,
}

impl FixedRecordHttpsListener {
    pub fn bind(
        address: SocketAddr,
        config: rustls::ServerConfig,
        host: Option<HttpsHost>,
    ) -> io::Result<Self> {
        if !address.ip().is_loopback() && host.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTPS host required",
            ));
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            blob_put_mode: None,
            record_put: false,
            refresh_after_put: None,
            pending_payload_after: None,
            pending_payload_due: Instant::now(),
            config: Arc::new(config),
            host,
            cors_origins: CorsOrigins::default(),
            public_base_url: None,
            interruptible_response_send: false,
            pending_response: None,
        })
    }

    pub fn set_public_base_url(&mut self, base: Option<PublicBaseUrl>) {
        self.public_base_url = base;
    }

    pub fn set_cors_origins(&mut self, origins: CorsOrigins) {
        self.cors_origins = origins;
    }

    pub fn enable_blob_put(&mut self, mode: BlobPutMode) {
        self.blob_put_mode = Some(mode);
        self.record_put = false;
    }

    pub fn enable_submission_put(&mut self, mode: BlobPutMode) {
        self.enable_blob_put(mode);
        self.record_put = true;
    }

    pub fn enable_open_blob_put(&mut self) {
        self.enable_blob_put(BlobPutMode::Open);
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// 管理要求と交互に処理する前面サーバー向けの送信方式を選ぶ。
    pub fn enable_interruptible_response_send(&mut self) {
        self.interruptible_response_send = true;
    }

    pub fn response_send_pending(&self) -> bool {
        self.pending_response.is_some()
    }

    pub fn interrupt_response_send(&mut self) {
        self.pending_response = None;
    }

    /// 検証済みの設定を新しい接続に適用する。
    pub fn replace_config(&mut self, config: rustls::ServerConfig) {
        self.config = Arc::new(config);
    }

    fn refresh_due(
        &mut self,
        writer: &mut RecordWriter,
        records: u64,
        deadline: Instant,
    ) -> Result<(), StorageError> {
        if self
            .refresh_after_put
            .is_none_or(|when| when > Instant::now())
        {
            return Ok(());
        }
        let elapsed = deadline.saturating_duration_since(Instant::now());
        if elapsed.is_zero() {
            return Ok(());
        }
        match writer.refresh_after_blob_put(crate::storage::EvaluationLimits {
            records,
            elapsed,
            ..Default::default()
        }) {
            Ok(()) => self.refresh_after_put = None,
            Err(StorageError::BudgetExceeded | StorageError::Capacity) => {
                self.refresh_after_put = Some(Instant::now() + std::time::Duration::from_secs(5));
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn adopt_pending_payload(
        &mut self,
        writer: &mut RecordWriter,
        gate: DistributionGate,
        deadline: Instant,
    ) -> Result<(), StorageError> {
        let now = Instant::now();
        if gate != DistributionGate::Open || now < self.pending_payload_due || now >= deadline {
            return Ok(());
        }
        match writer.adopt_next_pending_payload(
            self.pending_payload_after,
            crate::storage::TemporaryLimits::default().bytes,
            deadline,
        ) {
            Ok(next) => {
                self.pending_payload_after = next;
                self.pending_payload_due = Instant::now()
                    + std::time::Duration::from_millis(if next.is_some() { 100 } else { 1000 });
                Ok(())
            }
            Err(StorageError::BudgetExceeded) => {
                self.pending_payload_due = Instant::now() + std::time::Duration::from_secs(1);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn serve_ready(
        &mut self,
        writer: &mut RecordWriter,
        gate: DistributionGate,
        deadline: Instant,
        records: u64,
    ) -> Result<(), StorageError> {
        let accepted = if self.response_send_pending() {
            None
        } else if let Some(accepted) = accept_http(&self.listener, deadline)? {
            prepare_https(accepted, &self.config)?
        } else {
            None
        };
        self.serve_admitted(writer, gate, deadline, records, accepted)
    }

    pub(crate) fn serve_admitted(
        &mut self,
        writer: &mut RecordWriter,
        gate: DistributionGate,
        deadline: Instant,
        records: u64,
        accepted: Option<PreparedHttps>,
    ) -> Result<(), StorageError> {
        if let Some(mut pending) = self.pending_response.take() {
            if !pending.advance()? {
                self.pending_response = Some(pending);
            }
            return Ok(());
        }
        self.refresh_due(writer, records, deadline)?;
        let Some(PreparedHttps(mut request)) = accepted else {
            return self.adopt_pending_payload(writer, gate, deadline);
        };
        let (deadline, peer) = (request.deadline, request.peer);
        remaining(deadline)?;
        let mut deferred_response = None;
        let response = serve_request_head(
            writer,
            gate,
            (&mut request.reader, &request.head),
            deadline,
            peer.ip(),
            Some(HttpsRequest {
                host: self.host.as_ref(),
                public_base_url: self.public_base_url.as_ref(),
                cors_origins: &self.cors_origins,
                record_put: self.record_put,
                blob_put: self
                    .blob_put_mode
                    .map(|mode| (mode, peer.ip(), &mut self.refresh_after_put)),
            }),
            self.interruptible_response_send
                .then_some(&mut deferred_response),
        );
        let mut stream = request.reader.into_inner();
        if let Some(prepared) = deferred_response {
            response?;
            stream.sock.socket.set_nonblocking(true)?;
            stream.conn.writer().write_all(prepared.head.as_bytes())?;
            self.pending_response = Some(PendingHttpsResponse {
                stream,
                body: prepared.body,
                closing: false,
            });
            return Ok(());
        }
        stream.conn.send_close_notify();
        // 応答送信後の切断は保存セッションの失敗にしない。
        let _ = stream.flush();
        self.refresh_due(writer, records, deadline)?;
        self.adopt_pending_payload(writer, gate, deadline)?;
        response.map(|_| ())
    }
}

fn https_stream(
    accepted: AcceptedHttp,
    config: &Arc<rustls::ServerConfig>,
) -> io::Result<Option<TlsStream>> {
    let AcceptedHttp {
        socket, deadline, ..
    } = accepted;
    socket.set_nonblocking(false)?;
    let mut connection =
        rustls::ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    let mut socket = DeadlineTcp { socket, deadline };
    if connection.complete_io(&mut socket).is_err() || connection.is_handshaking() {
        return Ok(None);
    }
    Ok(Some(rustls::StreamOwned::new(connection, socket)))
}

struct PreparedResponse {
    head: String,
    body: PreparedBody,
}

enum PreparedBody {
    Bytes(io::Cursor<Vec<u8>>),
    Blob { file: std::fs::File, remaining: u64 },
}

impl Read for PreparedBody {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Bytes(bytes) => bytes.read(buffer),
            Self::Blob { file, remaining } => {
                let count = (*remaining).min(buffer.len() as u64) as usize;
                file.read_exact(&mut buffer[..count])?;
                *remaining -= count as u64;
                Ok(count)
            }
        }
    }
}

struct PendingHttpsResponse {
    stream: rustls::StreamOwned<rustls::ServerConnection, DeadlineTcp>,
    body: PreparedBody,
    closing: bool,
}

impl PendingHttpsResponse {
    /// 一巡の処理量を制限し、次の管理要求を確認できるようにする。
    fn advance(&mut self) -> io::Result<bool> {
        let mut buffer = [0; 16 * 1024];
        for _ in 0..16 {
            remaining(self.stream.sock.deadline)?;
            if self.stream.conn.wants_write() {
                match self.stream.conn.write_tls(&mut self.stream.sock.socket) {
                    Ok(0) => return Err(io::ErrorKind::ConnectionAborted.into()),
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(connection_error(error)),
                }
                if self.stream.conn.wants_write() {
                    continue;
                }
            }
            if self.closing {
                return Ok(true);
            }
            let count = self.body.read(&mut buffer)?;
            if count == 0 {
                self.stream.conn.send_close_notify();
                self.closing = true;
            } else {
                self.stream.conn.writer().write_all(&buffer[..count])?;
            }
        }
        Ok(false)
    }
}

fn remaining(deadline: Instant) -> io::Result<std::time::Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(duration)
}

// rustlsが内部で行う複数回のI/Oにも毎回同じ絶対期限を適用する。
struct DeadlineTcp {
    socket: TcpStream,
    deadline: Instant,
}

fn connection_error(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::Interrupted => error,
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => io::Error::new(io::ErrorKind::ConnectionAborted, error),
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))
            .map_err(connection_error)?;
        self.socket.read(bytes).map_err(connection_error)
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?))
            .map_err(connection_error)?;
        self.socket.write(bytes).map_err(connection_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

trait RequestStream: Read + Write {
    fn read_until_deadline(&mut self, deadline: Instant) -> io::Result<()>;
    fn write_until_deadline(&mut self, deadline: Instant) -> io::Result<()>;
}

impl RequestStream for TcpStream {
    fn read_until_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.set_read_timeout(Some(remaining(deadline)?))
    }

    fn write_until_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.set_write_timeout(Some(remaining(deadline)?))
    }
}

impl RequestStream for rustls::StreamOwned<rustls::ServerConnection, DeadlineTcp> {
    fn read_until_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.sock.deadline = deadline;
        Ok(())
    }

    fn write_until_deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.sock.deadline = deadline;
        Ok(())
    }
}

/// 受理済みのTCP接続から、本文を持たないHTTP/1.1要求を一件処理する。
/// 接続はこの関数が所有し、戻る際に閉じる。
/// falseは固定Record以外の経路、Errは受信・保存・送信の失敗を示す。
pub fn serve_fixed_record_connection(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    stream: TcpStream,
    read_deadline: Instant,
    write_deadline: Instant,
) -> Result<bool, StorageError> {
    let peer = stream.peer_addr()?;
    let mut request = PreparedRequest::read(stream, peer, read_deadline)?;
    serve_request_head(
        writer,
        gate,
        (&mut request.reader, &request.head),
        write_deadline,
        peer.ip(),
        None,
        None,
    )
}

struct HttpsRequest<'a> {
    host: Option<&'a HttpsHost>,
    public_base_url: Option<&'a PublicBaseUrl>,
    cors_origins: &'a CorsOrigins,
    record_put: bool,
    blob_put: Option<(BlobPutMode, std::net::IpAddr, &'a mut Option<Instant>)>,
}

fn serve_request_head(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    (reader, head): (&mut BufReader<impl RequestStream>, &[u8]),
    write_deadline: Instant,
    peer: std::net::IpAddr,
    https: Option<HttpsRequest<'_>>,
    deferred_response: Option<&mut Option<PreparedResponse>>,
) -> Result<bool, StorageError> {
    let is_https = https.is_some();
    let (expected_host, cors_origins, record_put, mut blob_put, public_base_url) = https
        .map(|request| {
            (
                request.host,
                (!request.cors_origins.is_empty()).then_some(request.cors_origins),
                request.record_put,
                request.blob_put,
                request.public_base_url,
            )
        })
        .unwrap_or_default();
    let allowed_origin = cors_origins.and_then(|origins| origins.allowed_origin(head));
    let cors_headers = allowed_origin.map(cors::response_headers);
    let response_headers = cors_headers.as_deref().unwrap_or_default();
    if head.starts_with(b"PUT /v1/blobs/")
        || record_put
            && (head.starts_with(b"PUT /v1/records ") || head.starts_with(b"PUT /v1/records?"))
    {
        if let Some(options) = blob_put.take() {
            return blob_put::serve(
                writer,
                gate,
                reader,
                blob_put::RequestHead {
                    bytes: head,
                    host: expected_host,
                    cors_headers: cors_headers.as_deref(),
                },
                options,
                write_deadline,
            );
        }
    }
    let (method, target, host, authorization) =
        parse_bodyless_request(head).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    if expected_host.is_some_and(|expected| HttpsHost::parse(host).as_ref() != Some(expected)) {
        write_response(reader.get_mut(), write_deadline, method, 400, JSON, INVALID)?;
        return Ok(true);
    }
    if method == "GET" && !writer.admit_public_get(peer) {
        write_response_with_headers(
            reader.get_mut(),
            write_deadline,
            method,
            429,
            JSON,
            GET_RATE_EXCEEDED,
            &format!("Retry-After: 1\r\n{response_headers}"),
        )?;
        return Ok(true);
    }
    if method == "OPTIONS" && cors_origins.is_some() {
        if let Some(headers) = allowed_origin.and_then(|origin| {
            cors::preflight_headers(head, origin, target, record_put, blob_put.is_some())
        }) {
            write_response_with_headers(
                reader.get_mut(),
                write_deadline,
                method,
                200,
                JSON,
                b"",
                &headers,
            )?;
        } else {
            write_response(
                reader.get_mut(),
                write_deadline,
                method,
                403,
                JSON,
                FORBIDDEN,
            )?;
        }
        return Ok(true);
    }
    if target.split('?').next() == Some("/v1/info") {
        let info;
        let (status, bytes) = if method != "GET" {
            (405, METHOD_NOT_ALLOWED)
        } else if target != "/v1/info" {
            (400, INVALID)
        } else {
            info = relay_info(writer.blob_input_limit(), is_https, blob_put.is_some());
            (200, info.as_bytes())
        };
        write_response_with_headers(
            reader.get_mut(),
            write_deadline,
            method,
            status,
            JSON,
            bytes,
            response_headers,
        )?;
        return Ok(true);
    }
    if target.len() <= REQUEST_TARGET_LIMIT {
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(path, query)| (path, Some(query)));
        if let Some(id) = path.strip_prefix("/v1/receipts/") {
            let (status, body) = if !is_https {
                (404, RECEIPT_UNAVAILABLE)
            } else if method != "GET" {
                (405, METHOD_NOT_ALLOWED)
            } else if query.is_some() {
                (400, INVALID)
            } else if let Some(secret) = bearer_secret(authorization) {
                match writer.receipt_status(id, secret) {
                    Ok(Some(receipt)) => {
                        let (kind, stage, retention) = if receipt.object_id.kind == Kind::Record {
                            ("record", "received", "retained")
                        } else if let Some(retention) = receipt.linked_retention {
                            ("blob", "checked", retention)
                        } else {
                            (
                                "blob",
                                if receipt.expired { "expired" } else { "staged" },
                                if receipt.persisted {
                                    "temporary"
                                } else {
                                    "missing"
                                },
                            )
                        };
                        let body = serde_json::json!({
                            "api_version": "lngnb-http-1",
                            "receipt_id": id,
                            "object_kind": kind,
                            "object_id": receipt.object_id.to_string(),
                            "stage": stage,
                            "persisted": receipt.persisted,
                            "expires_at": receipt.expires_at,
                            "status_url": format!("../receipts/{id}"),
                            "retention": retention,
                            "record_validation": null,
                            "publication": null,
                            "reasons": [],
                        });
                        write_response_with_headers(
                            reader.get_mut(),
                            write_deadline,
                            method,
                            200,
                            JSON,
                            body.to_string().as_bytes(),
                            response_headers,
                        )?;
                        return Ok(true);
                    }
                    Ok(None) => (404, RECEIPT_UNAVAILABLE),
                    Err(_) => (503, STORAGE_UNAVAILABLE),
                }
            } else {
                (404, RECEIPT_UNAVAILABLE)
            };
            write_response_with_headers(
                reader.get_mut(),
                write_deadline,
                method,
                status,
                JSON,
                body,
                response_headers,
            )?;
            return Ok(true);
        }
        if path == "/v1/records" && method != "GET" && record_put {
            write_response_with_headers(
                reader.get_mut(),
                write_deadline,
                method,
                405,
                JSON,
                METHOD_NOT_ALLOWED,
                &format!("Allow: GET, PUT\r\n{response_headers}"),
            )?;
            return Ok(true);
        }
        if method == "GET" && browser::download_path(path) && query == Some("download=1") {
            let stream = reader.get_mut();
            match browser::prepare_download(writer, gate, path, write_deadline) {
                Ok(Some((file, length, blob))) => {
                    deliver_blob(
                        stream,
                        write_deadline,
                        (file, length),
                        Some(blob),
                        response_headers,
                        deferred_response,
                    )?;
                }
                Ok(None) => write_response_with_headers(
                    stream,
                    write_deadline,
                    method,
                    404,
                    JSON,
                    UNAVAILABLE,
                    response_headers,
                )?,
                Err(StorageError::BudgetExceeded) => write_response_with_headers(
                    stream,
                    write_deadline,
                    method,
                    503,
                    JSON,
                    POLICY_LIMIT,
                    response_headers,
                )?,
                Err(error) => return Err(error),
            }
            return Ok(true);
        }
        if let Some(raw) = path.strip_prefix("/v1/blobs/") {
            if raw.is_empty() || raw.contains('/') {
                return Ok(false);
            }
            let stream = reader.get_mut();
            let (status, body) = if method != "GET" {
                (405, METHOD_NOT_ALLOWED)
            } else if let (Ok(id), Some(scope)) = (Id::parse(Kind::Blob, raw), parse_scope(query)) {
                let limit = std::num::NonZeroU32::new(100).unwrap();
                match writer.prepare_public_blob(id, gate, scope, limit) {
                    Ok(Some(file)) => {
                        deliver_blob(
                            stream,
                            write_deadline,
                            file,
                            None,
                            response_headers,
                            deferred_response,
                        )?;
                        return Ok(true);
                    }
                    Ok(None) | Err(StorageError::BudgetExceeded) => (404, BLOB_UNAVAILABLE),
                    Err(error) => return Err(error),
                }
            } else {
                (400, INVALID)
            };
            if status == 405 && blob_put.is_some() {
                write_response_with_headers(
                    stream,
                    write_deadline,
                    method,
                    status,
                    JSON,
                    body,
                    &format!("Allow: GET, PUT\r\n{response_headers}"),
                )?;
            } else {
                write_response_with_headers(
                    stream,
                    write_deadline,
                    method,
                    status,
                    JSON,
                    body,
                    response_headers,
                )?;
            }
            return Ok(true);
        }
    }
    send_record_http(
        writer,
        gate,
        method,
        target,
        reader.get_mut(),
        write_deadline,
        (deferred_response, response_headers, public_base_url),
    )
}

fn relay_info(max_blob_bytes: u64, receipts: bool, staged_upload: bool) -> String {
    let mut features = vec![
        "fixed_reference",
        "pull_listing",
        "catalog",
        "metadata_search",
        "citation_index",
    ];
    if staged_upload {
        features.push("staged_upload");
    }
    if receipts {
        features.push("receipt_status");
    }
    serde_json::json!({
        "api_version": crate::replication::info::API_VERSION,
        "record_profiles": [crate::record::PROFILE],
        "validation_rules": crate::replication::info::VALIDATION_RULES,
        "features": features,
        "limits": {
            "max_record_bytes": crate::cbor::MAX_RECORD.to_string(),
            "max_blob_bytes": max_blob_bytes.to_string(),
            "max_page_size": MAX_PAGE_SIZE,
            "snapshot_ttl_seconds": crate::storage::listing::TTL.as_secs(),
        }
    })
    .to_string()
}

fn bearer_secret(authorization: Option<&str>) -> Option<&str> {
    let (scheme, credential) = authorization?.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("Bearer")
        .then(|| credential.trim_start_matches(' '))
}

fn parse_bodyless_request(head: &[u8]) -> Option<(&str, &str, &str, Option<&str>)> {
    let head = std::str::from_utf8(head).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let method = request.next()?;
    let target = request.next()?;
    if method.is_empty()
        || !method.bytes().all(is_token)
        || !target.starts_with('/')
        || target.len() > REQUEST_TARGET_LIMIT
        || !target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        || request.next() != Some("HTTP/1.1")
        || request.next().is_some()
    {
        return None;
    }

    let mut host = None;
    let mut length_seen = false;
    let mut authorization = None;
    let mut duplicate_authorization = false;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name.bytes().all(is_token)
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() || parse_host_authority(value).is_none() {
                return None;
            }
            host = Some(value);
        } else if name.eq_ignore_ascii_case("authorization") {
            duplicate_authorization |= authorization.replace(value).is_some();
        } else if name.eq_ignore_ascii_case("content-length") {
            if length_seen || value.is_empty() || !value.bytes().all(|byte| byte == b'0') {
                return None;
            }
            length_seen = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("expect")
        {
            return None;
        }
    }
    Some((
        method,
        target,
        host?,
        authorization.filter(|_| !duplicate_authorization),
    ))
}

/// HTTPSで受け入れる単一の公開authority。既定ポートは443。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsHost {
    name: String,
    port: u16,
}

impl HttpsHost {
    pub fn parse(value: &str) -> Option<Self> {
        let (name, port) = parse_host_authority(value)?;
        let name = if name.contains(':') {
            name.parse::<std::net::Ipv6Addr>().ok()?.to_string()
        } else {
            name.to_ascii_lowercase()
        };
        Some(Self {
            name,
            port: port.unwrap_or(443),
        })
    }
}

pub(crate) fn parse_host_authority(value: &str) -> Option<(&str, Option<u16>)> {
    if let Some(bracketed) = value.strip_prefix('[') {
        let (address, suffix) = bracketed.split_once(']')?;
        address.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(parse_host_port(suffix.strip_prefix(':')?)?)
        };
        return Some((address, port));
    }

    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(parse_host_port(port)?)),
        None => (value, None),
    };
    let name = host.strip_suffix('.').unwrap_or(host);
    let valid = name.len() <= 253
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        });
    valid.then_some((name, port))
}

fn parse_host_port(port: &str) -> Option<u16> {
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse().ok()
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || b"!#$%&'*+-.^_".contains(&byte)
        || matches!(byte, b'`' | b'|' | b'~')
}

/// 解析済みHTTP要求を固定Record経路へ振り分ける。
/// falseの場合は応答を送らず、呼び出し側が他の経路を処理する。
/// sendは応答全体を期限内に同期送信し、405にはAllow: GETを付ける。
pub fn route_fixed_record_request(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    method: &str,
    target: &str,
    send: impl FnOnce(u16, &'static str, &[u8]) -> io::Result<()>,
) -> Result<bool, StorageError> {
    route_record(
        writer,
        gate,
        method,
        target,
        (None, None),
        |status, mime, bytes, _| send(status, mime, bytes),
    )
}

fn route_record(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    method: &str,
    target: &str,
    options: (Option<Instant>, Option<&PublicBaseUrl>),
    send: impl FnOnce(u16, &'static str, &[u8], Option<&FixedRecordState>) -> io::Result<()>,
) -> Result<bool, StorageError> {
    let (deadline, _) = options;
    if target.len() > REQUEST_TARGET_LIMIT {
        send(400, JSON, INVALID, None)?;
        return Ok(true);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    if browser::handles(path) {
        browser::route(writer, gate, method, (path, query), options, send)?;
        return Ok(true);
    }
    if matches!(path, "/v1/catalog" | "/v1/search") {
        if method != "GET" {
            send(405, JSON, METHOD_NOT_ALLOWED, None)?;
        } else if let Some((scope, (page_size, token, cursor), search)) =
            parse_catalog_request(query, path == "/v1/search")
        {
            let selection = CatalogSelection {
                scope,
                search: search.as_ref(),
                browser: false,
                deadline,
            };
            match writer.catalog_page(selection, page_size, token, cursor, gate) {
                Ok(Some(body)) => send(200, JSON, body.as_bytes(), None)?,
                Ok(None) if token.is_some() => send(409, JSON, SNAPSHOT_INVALID, None)?,
                Ok(None) => send(404, JSON, KNOWLEDGE_UNAVAILABLE, None)?,
                Err(StorageError::BudgetExceeded) => send(503, JSON, POLICY_LIMIT, None)?,
                Err(StorageError::EvaluationInputPending) => {
                    send(503, JSON, INDEX_UNAVAILABLE, None)?
                }
                Err(StorageError::RandomUnavailable | StorageError::UnresolvedFailure) => {
                    send(503, JSON, STORAGE_UNAVAILABLE, None)?;
                }
                Err(error) => return Err(error),
            }
        } else {
            send(400, JSON, INVALID, None)?;
        }
        return Ok(true);
    }
    if let Some(raw) = path
        .strip_prefix("/v1/knowledge/")
        .and_then(|path| path.strip_suffix("/genesis-candidates"))
    {
        use crate::storage::listing::Page;
        if method != "GET" {
            send(405, JSON, METHOD_NOT_ALLOWED, None)?;
        } else if let Some((listing, token, cursor)) = parse_candidate_listing(raw, query) {
            match writer.candidate_page(listing, token, cursor, gate) {
                Ok(Page::Available(body)) => send(200, JSON, body.as_bytes(), None)?,
                Ok(Page::Invalid) => send(409, JSON, SNAPSHOT_INVALID, None)?,
                Ok(Page::Hidden) => send(404, JSON, KNOWLEDGE_UNAVAILABLE, None)?,
                Err(StorageError::BudgetExceeded) => send(503, JSON, POLICY_LIMIT, None)?,
                Err(StorageError::RandomUnavailable) => send(503, JSON, STORAGE_UNAVAILABLE, None)?,
                Err(error) => return Err(error),
            }
        } else {
            send(400, JSON, INVALID, None)?;
        }
        return Ok(true);
    }
    let listing_path = path
        .strip_prefix("/v1/knowledge/")
        .and_then(|p| p.strip_suffix("/records"));
    if path == "/v1/records" || listing_path.is_some_and(|s| !s.is_empty() && !s.contains('/')) {
        use crate::storage::listing::Page;
        if method != "GET" {
            send(405, JSON, METHOD_NOT_ALLOWED, None)?;
        } else if let Some((listing, token, cursor)) = parse_listing(listing_path, query) {
            match writer.record_page(listing, token, cursor, gate) {
                Ok(Page::Available(body)) => send(200, JSON, body.as_bytes(), None)?,
                Ok(Page::Invalid) => send(409, JSON, SNAPSHOT_INVALID, None)?,
                Ok(Page::Hidden) => send(404, JSON, KNOWLEDGE_UNAVAILABLE, None)?,
                Err(StorageError::BudgetExceeded) => send(503, JSON, POLICY_LIMIT, None)?,
                Err(StorageError::RandomUnavailable) => send(503, JSON, STORAGE_UNAVAILABLE, None)?,
                Err(error) => return Err(error),
            }
        } else {
            send(400, JSON, INVALID, None)?;
        }
        return Ok(true);
    }
    if let Some(raw) = path.strip_prefix("/v1/knowledge/") {
        let resolve = raw.strip_suffix("/resolve");
        let raw = resolve.unwrap_or(raw);
        if raw.is_empty() || raw.contains('/') {
            return Ok(false);
        }
        if method != "GET" {
            send(405, JSON, METHOD_NOT_ALLOWED, None)?;
        } else if let (Ok(id), Some(scope)) = (Id::parse(Kind::Knowledge, raw), parse_scope(query))
        {
            match writer.knowledge_response(id, scope, gate, resolve.is_some()) {
                Ok(Some(body)) => send(200, JSON, body.as_bytes(), None)?,
                Ok(None) => send(404, JSON, KNOWLEDGE_UNAVAILABLE, None)?,
                Err(StorageError::BudgetExceeded | StorageError::EvaluationInputPending) => {
                    send(503, JSON, STORAGE_UNAVAILABLE, None)?
                }
                Err(error) => return Err(error),
            }
        } else {
            send(400, JSON, INVALID, None)?;
        }
        return Ok(true);
    }
    let Some(record_id) = path.strip_prefix("/v1/records/") else {
        return Ok(false);
    };
    if let Some((revision, operation)) = record_id.split_once('/') {
        let direction = match operation {
            "citations" => Some(crate::storage::CitationDirection::Outgoing),
            "cited-by" => Some(crate::storage::CitationDirection::Incoming),
            _ => None,
        };
        if let Some(direction) = direction.filter(|_| !revision.is_empty()) {
            if method != "GET" {
                send(405, JSON, METHOD_NOT_ALLOWED, None)?;
            } else if let Some((reference, (page_size, token, cursor))) =
                parse_citation_page(revision, query)
            {
                use crate::storage::listing::Page;
                let request = crate::storage::CitationQuery {
                    reference,
                    direction,
                    page_size,
                    browser: false,
                };
                match writer.citation_page(request, token, cursor, gate, deadline) {
                    Ok(Page::Available(body)) => send(200, JSON, body.as_bytes(), None)?,
                    Ok(Page::Hidden) => send(404, JSON, UNAVAILABLE, None)?,
                    Ok(Page::Invalid) => send(409, JSON, SNAPSHOT_INVALID, None)?,
                    Err(
                        StorageError::BudgetExceeded
                        | StorageError::EvaluationInputPending
                        | StorageError::Corrupt,
                    ) => send(503, JSON, INDEX_UNAVAILABLE, None)?,
                    Err(StorageError::RandomUnavailable) => {
                        send(503, JSON, STORAGE_UNAVAILABLE, None)?
                    }
                    Err(error) => return Err(error),
                }
            } else {
                send(400, JSON, INVALID, None)?;
            }
            return Ok(true);
        }
    }
    let verification = record_id.strip_suffix("/verification");
    let record_id = verification.unwrap_or(record_id);
    if record_id.is_empty() || record_id.contains('/') {
        return Ok(false);
    }
    if method == "GET" {
        let (Ok(id), Some(scope)) = (Id::parse(Kind::Record, record_id), parse_scope(query)) else {
            send(400, JSON, INVALID, None)?;
            return Ok(true);
        };
        let verify = verification.is_some();
        let mime = if verify { JSON } else { "application/cbor" };
        let mut send = Some(send);
        if !writer.send_fixed_representation(id, gate, scope, verify, |bytes, state| {
            send.take().expect("single response")(200, mime, bytes, state)
        })? {
            send.expect("response not started")(404, JSON, UNAVAILABLE, None)?;
        }
    } else {
        send(405, JSON, METHOD_NOT_ALLOWED, None)?;
    }
    Ok(true)
}

/// 解析済みの固定Record要求にHTTP/1.1応答を送る。
/// deadlineはヘッダーと本文に共通の絶対期限。呼び出し側はblocking
/// socketを専有し、応答済みまたは送信エラーの場合は接続を閉じる。
pub fn send_fixed_record_response(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    method: &str,
    target: &str,
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<bool, StorageError> {
    send_record_http(
        writer,
        gate,
        method,
        target,
        stream,
        deadline,
        (None, "", None),
    )
}

fn send_record_http(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    method: &str,
    target: &str,
    stream: &mut impl RequestStream,
    deadline: Instant,
    (deferred_response, cors_headers, public_base_url): (
        Option<&mut Option<PreparedResponse>>,
        &str,
        Option<&PublicBaseUrl>,
    ),
) -> Result<bool, StorageError> {
    route_record(
        writer,
        gate,
        method,
        target,
        (Some(deadline), public_base_url),
        |status, mime, bytes, state| {
            let mut headers = state.map(|s| format!(
            "LNGNB-State-Namespace: {}\r\nLNGNB-State-Generation: {}\r\nLNGNB-State-Scope: {}\r\nLNGNB-Knowledge-ID: {}\r\nLNGNB-Genesis-ID: {}\r\n",
            s.namespace, s.generation, s.scope, s.knowledge, s.genesis
        )).unwrap_or_default();
            if matches!(mime, browser::HTML | browser::CSS) {
                headers.push_str(browser::HEADERS);
            }
            headers.push_str(cors_headers);
            if let Some(deferred) = deferred_response.filter(|_| status == 200) {
                remaining(deadline)?;
                *deferred = Some(PreparedResponse {
                    head: response_head(status, mime, bytes.len(), &headers)?,
                    body: PreparedBody::Bytes(io::Cursor::new(bytes.to_vec())),
                });
                Ok(())
            } else {
                write_response_with_headers(stream, deadline, method, status, mime, bytes, &headers)
            }
        },
    )
}

fn write_response(
    stream: &mut impl RequestStream,
    deadline: Instant,
    method: &str,
    status: u16,
    content_type: &str,
    bytes: &[u8],
) -> io::Result<()> {
    write_response_with_headers(stream, deadline, method, status, content_type, bytes, "")
}

fn write_response_with_headers(
    stream: &mut impl RequestStream,
    deadline: Instant,
    method: &str,
    status: u16,
    content_type: &str,
    bytes: &[u8],
    headers: &str,
) -> io::Result<()> {
    let head = response_head(status, content_type, bytes.len(), headers)?;
    write_before(stream, deadline, head.as_bytes())?;
    if method != "HEAD" {
        write_before(stream, deadline, bytes)?;
    }
    stream.flush()
}

fn response_head(
    status: u16,
    content_type: &str,
    length: usize,
    headers: &str,
) -> io::Result<String> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        401 => "Unauthorized",
        403 => "Forbidden",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let allow = if status == 405 && !headers.lines().any(|line| line.starts_with("Allow: ")) {
        "Allow: GET\r\n"
    } else {
        ""
    };
    Ok(format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {length}\r\nConnection: close\r\nCache-Control: no-store\r\n{allow}{headers}\r\n"
    ))
}

fn blob_response_head(length: u64, filename: Option<Id>, headers: &str) -> String {
    let filename = filename
        .map(|id| format!("; filename=\"{id}\""))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment{filename}\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Length: {length}\r\nConnection: close\r\nCache-Control: no-store\r\n{headers}\r\n"
    )
}

fn deliver_blob(
    stream: &mut impl RequestStream,
    deadline: Instant,
    (mut file, mut length): (std::fs::File, u64),
    filename: Option<Id>,
    headers: &str,
    deferred: Option<&mut Option<PreparedResponse>>,
) -> io::Result<()> {
    let head = blob_response_head(length, filename, headers);
    if let Some(deferred) = deferred {
        remaining(deadline)?;
        *deferred = Some(PreparedResponse {
            head,
            body: PreparedBody::Blob {
                file,
                remaining: length,
            },
        });
        return Ok(());
    }
    write_before(stream, deadline, head.as_bytes())?;
    let mut buffer = [0; 16 * 1024];
    while length > 0 {
        remaining(deadline)?;
        let count = length.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        write_before(stream, deadline, &buffer[..count])?;
        length -= count as u64;
    }
    stream.write_until_deadline(deadline)?;
    stream.flush()
}

fn write_before(
    stream: &mut impl RequestStream,
    deadline: Instant,
    mut bytes: &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.write_until_deadline(deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// 固定RecordのGETへ振り分け済みの要求を処理する。
/// IDはパスの正規表記、queryはHTTP層で分離した未デコードの値。
/// sendは応答全体を期限内に同期送信する。エラー後の再送は行わない。
pub fn send_fixed_record_get(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    record_id: &str,
    query: Option<&str>,
    send: impl FnOnce(u16, &'static str, &[u8]) -> io::Result<()>,
) -> Result<(), StorageError> {
    let Ok(id) = Id::parse(Kind::Record, record_id) else {
        return send(400, JSON, INVALID).map_err(StorageError::Io);
    };
    let Some(scope) = parse_scope(query) else {
        return send(400, JSON, INVALID).map_err(StorageError::Io);
    };

    let mut send = Some(send);
    let sent = writer.send_fixed_record(id, gate, scope, |bytes| {
        send.take().expect("single response")(200, "application/cbor", bytes)
    })?;
    if !sent {
        send.expect("response not started")(404, JSON, UNAVAILABLE)?;
    }
    Ok(())
}

type ListingRequest = (
    crate::storage::listing::Listing,
    Option<[u8; 32]>,
    Option<[u8; 32]>,
);

type Pagination = (usize, Option<[u8; 32]>, Option<[u8; 32]>);

fn listing_fields(query: &str) -> Option<std::collections::BTreeMap<&str, String>> {
    let mut fields = std::collections::BTreeMap::new();
    for param in query.split('&') {
        let (key, raw) = param.split_once('=')?;
        if fields.insert(key, decode_value(raw)?).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn parse_pagination(mut fields: std::collections::BTreeMap<&str, String>) -> Option<Pagination> {
    use crate::storage::listing::parse_token;
    let page_size = match fields.remove("page_size") {
        None => 100,
        Some(raw) => {
            let n = raw.parse::<usize>().ok()?;
            if !(1..=MAX_PAGE_SIZE).contains(&n) || n.to_string() != raw {
                return None;
            }
            n
        }
    };
    let token = match fields.remove("snapshot_id") {
        Some(s) => Some(parse_token(&s, "st1_")?),
        None => None,
    };
    let cursor = match fields.remove("cursor") {
        Some(s) => Some(parse_token(&s, "cu1_")?),
        None => None,
    };
    if !fields.is_empty() || cursor.is_some() && token.is_none() {
        return None;
    }
    Some((page_size, token, cursor))
}

fn parse_citation_page(
    revision: &str,
    query: Option<&str>,
) -> Option<(FixedReference, Pagination)> {
    let mut fields = listing_fields(query?)?;
    let knowledge = Id::parse(Kind::Knowledge, &fields.remove("knowledge_id")?).ok()?;
    let genesis = Id::parse(Kind::Record, &fields.remove("genesis_id")?).ok()?;
    let revision = Id::parse(Kind::Record, revision).ok()?;
    Some((
        FixedReference::new(knowledge, genesis, revision)?,
        parse_pagination(fields)?,
    ))
}

type CandidateRequest = (
    crate::storage::listing::CandidateListing,
    Option<[u8; 32]>,
    Option<[u8; 32]>,
);

fn parse_catalog_request(
    query: Option<&str>,
    search: bool,
) -> Option<(FixedRecordScope, Pagination, Option<SearchQuery>)> {
    let mut fields = match query {
        Some(query) => listing_fields(query)?,
        None => std::collections::BTreeMap::new(),
    };
    let scope = fields.remove("scope");
    let genesis_id = match fields.remove("genesis_id") {
        Some(raw) => Some(Id::parse(Kind::Record, &raw).ok()?),
        None => None,
    };
    let search = if search {
        let history = match fields.remove("history").as_deref().unwrap_or("false") {
            "false" => false,
            "true" => true,
            _ => return None,
        };
        let terms = MetadataQuery::parse(
            fields.remove("q").as_deref(),
            fields.remove("knowledge_id").as_deref(),
            fields.remove("information_type").as_deref(),
            fields.remove("resource_type").as_deref(),
            fields.remove("language").as_deref(),
        )
        .ok()?;
        Some(SearchQuery { terms, history })
    } else {
        None
    };
    Some((
        parse_scope_values(scope.as_deref(), genesis_id)?,
        parse_pagination(fields)?,
        search,
    ))
}

fn parse_candidate_listing(raw: &str, query: Option<&str>) -> Option<CandidateRequest> {
    use crate::storage::listing::CandidateListing;
    let knowledge = Id::parse(Kind::Knowledge, raw).ok()?;
    let fields = match query {
        Some(query) => listing_fields(query)?,
        None => std::collections::BTreeMap::new(),
    };
    let (page_size, token, cursor) = parse_pagination(fields)?;
    Some((
        CandidateListing {
            knowledge,
            page_size,
        },
        token,
        cursor,
    ))
}

fn parse_listing(path_id: Option<&str>, query: Option<&str>) -> Option<ListingRequest> {
    use crate::storage::listing::Listing;
    let mut fields = listing_fields(query?)?;
    let query_id = fields.remove("knowledge_id");
    let knowledge = Id::parse(Kind::Knowledge, path_id.xor(query_id.as_deref())?).ok()?;
    let genesis = Id::parse(Kind::Record, &fields.remove("genesis_id")?).ok()?;
    let untrusted = match fields.remove("scope").as_deref().unwrap_or("public") {
        "public" => false,
        "untrusted" => true,
        _ => return None,
    };
    let with_payloads = match fields.remove("mode").as_deref().unwrap_or("metadata") {
        "metadata" => false,
        "with_payloads" => true,
        _ => return None,
    };
    let (page_size, token, cursor) = parse_pagination(fields)?;
    Some((
        Listing {
            knowledge,
            genesis,
            untrusted,
            with_payloads,
            page_size,
        },
        token,
        cursor,
    ))
}

fn parse_scope(query: Option<&str>) -> Option<FixedRecordScope> {
    let mut scope = None;
    let mut genesis_id = None;
    for parameter in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let (key, value) = parameter.split_once('=')?;
        match key {
            "scope" if scope.is_none() => scope = Some(decode_value(value)?),
            "genesis_id" if genesis_id.is_none() => {
                genesis_id = Some(Id::parse(Kind::Record, &decode_value(value)?).ok()?);
            }
            _ => return None,
        }
    }
    parse_scope_values(scope.as_deref(), genesis_id)
}

fn parse_scope_values(scope: Option<&str>, genesis_id: Option<Id>) -> Option<FixedRecordScope> {
    match scope.unwrap_or("public") {
        "public" => Some(FixedRecordScope::Public { genesis_id }),
        "untrusted" => Some(FixedRecordScope::Untrusted {
            genesis_id: genesis_id?,
        }),
        _ => None,
    }
}

fn decode_value(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    let mut decoded = Vec::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            (high * 16 + low) as u8
        } else {
            byte
        };
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::Duration;

    #[test]
    fn trusted_proxy_sources_match_the_tcp_peer_only() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let mut sources = TrustedProxySources::default();
        assert!(!sources.trusts_peer(&peer).unwrap());
        assert!(sources.insert("127.0.0.2".parse().unwrap()));
        assert!(!sources.trusts_peer(&peer).unwrap());
        assert!(sources.insert("::ffff:127.0.0.1".parse().unwrap()));
        assert!(sources.trusts_peer(&peer).unwrap());
        assert!(!sources.insert("127.0.0.1".parse().unwrap()));
        assert!(!sources.insert("::".parse().unwrap()));
        assert!(!sources.insert("224.0.0.1".parse().unwrap()));
    }

    #[test]
    fn https_host_matches_normalized_name_and_effective_port() {
        assert_eq!(
            HttpsHost::parse("Example.COM.:443"),
            HttpsHost::parse("example.com")
        );
        assert_ne!(
            HttpsHost::parse("example.com:8443"),
            HttpsHost::parse("example.com")
        );
        assert_eq!(
            HttpsHost::parse("[0:0:0:0:0:0:0:1]:443"),
            HttpsHost::parse("[::1]")
        );
        assert!(HttpsHost::parse("https://example.com").is_none());
        assert!(HttpsHost::parse("example.com,other.example").is_none());
    }

    #[test]
    fn request_requires_one_valid_host_and_ignores_forwarding_headers() {
        let parse = |headers: &str| {
            let request = format!("GET /v1/records/id HTTP/1.1\r\n{headers}\r\n");
            parse_bodyless_request(request.as_bytes()).is_some()
        };
        for host in [
            "localhost",
            "Example.COM.:443",
            "127.0.0.1:8080",
            "[::1]",
            "[2001:db8::1]:443",
        ] {
            assert!(parse(&format!("Host: {host}\r\n")), "{host}");
        }
        for host in [
            "",
            "a:65536",
            "a:",
            "a:+80",
            "a:80:90",
            "a..b",
            "-host",
            "host-",
            "user@host",
            "https://host",
            "host/path",
            "a,b",
            "a b",
            "::1",
            "[::1",
            "[::1]extra",
            "[fe80::1%eth0]",
            "[127.0.0.1]",
            "[::1]:",
        ] {
            assert!(!parse(&format!("Host: {host}\r\n")), "{host}");
        }
        assert!(!parse("Host: localhost\r\nhOsT: localhost\r\n"));
        let forwarded = "Forwarded: host=proxy.example\r\nX-Forwarded-Host: proxy.example\r\n";
        assert!(!parse(forwarded));
        assert!(parse(&format!("Host: localhost\r\n{forwarded}")));
    }

    #[test]
    fn request_head_bounds_and_preserves_remaining_bytes() {
        for (header_size, expected_error) in [
            (REQUEST_HEADERS_LIMIT, None),
            (REQUEST_HEADERS_LIMIT + 1, Some(io::ErrorKind::InvalidData)),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();
            let head = format!(
                "GET /v1/records/id HTTP/1.1\r\nX: {}\r\n\r\n",
                "a".repeat(header_size - 7)
            );
            client.write_all(head.as_bytes()).unwrap();
            client.write_all(b"tail").unwrap();
            let mut reader = BufReader::with_capacity(1024, server);
            assert_eq!(
                read_request_head(&mut reader, Instant::now())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::TimedOut
            );
            let result = read_request_head(&mut reader, Instant::now() + Duration::from_secs(2));
            if let Some(kind) = expected_error {
                assert_eq!(result.unwrap_err().kind(), kind);
            } else {
                assert_eq!(result.unwrap(), head.as_bytes());
                let mut tail = [0; 4];
                reader.read_exact(&mut tail).unwrap();
                assert_eq!(&tail, b"tail");
            }
        }
    }

    #[test]
    fn response_writes_allow_and_refuses_expired_deadlines() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        assert_eq!(
            write_response(&mut server, Instant::now(), "PUT", 405, JSON, b"error")
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut,
        );
        write_response(
            &mut server,
            Instant::now() + Duration::from_secs(2),
            "PUT",
            405,
            JSON,
            b"error",
        )
        .unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(response.contains("\r\nAllow: GET\r\n"));
        assert!(response.contains("\r\nContent-Length: 5\r\n"));
        assert!(response.ends_with("\r\n\r\nerror"));
    }
}

mod blob_put;
mod browser;
mod cors;

mod intake;
