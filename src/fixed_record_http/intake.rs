//! HTTP(S)の待ち行列。保存処理と過負荷応答の実行枠を独立させる。
use super::*;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};

pub const DEFAULT_WAITING_LIMIT: usize = 128;
const ACCEPT_PER_TICK: usize = 16;
const QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const BUSY_BODY: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"policy_limit","message":"Request queue is full","retry_after_seconds":1}}"#;

pub struct HttpIntake {
    waiting: VecDeque<(Transport, AcceptedHttp)>,
    waiting_limit: usize,
    next: Transport,
    rejecting: Arc<AtomicBool>,
    rejection: Option<SyncSender<Reject>>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Http,
    Https,
}

impl Transport {
    fn other(self) -> Self {
        match self {
            Self::Http => Self::Https,
            Self::Https => Self::Http,
        }
    }
}

struct Reject {
    connection: AcceptedHttp,
    tls: Option<(Arc<rustls::ServerConfig>, CorsOrigins, Option<HttpsHost>)>,
}

impl HttpIntake {
    pub fn new(waiting_limit: usize) -> Self {
        Self {
            waiting: VecDeque::new(),
            waiting_limit,
            next: Transport::Http,
            rejecting: Arc::new(AtomicBool::new(false)),
            rejection: None,
            worker: None,
        }
    }

    fn start_overload_worker(&mut self) -> io::Result<()> {
        if self.worker.is_some() {
            return Ok(());
        }
        let (sender, receiver) = sync_channel::<Reject>(1);
        let busy = Arc::clone(&self.rejecting);
        self.worker = Some(thread::Builder::new().name("http-overload".into()).spawn(
            move || {
                while let Ok(request) = receiver.recv() {
                    let _ = reject(request);
                    busy.store(false, Ordering::Release);
                }
            },
        )?);
        self.rejection = Some(sender);
        Ok(())
    }

    pub fn accept(
        &mut self,
        http: Option<&FixedRecordLoopbackListener>,
        https: Option<&FixedRecordHttpsListener>,
    ) -> io::Result<()> {
        self.expire_waiting();
        for _ in 0..ACCEPT_PER_TICK {
            let full = self.waiting.len() >= self.waiting_limit;
            if full && self.rejecting.load(Ordering::Acquire) {
                break;
            }
            let take = |which| {
                let listener = match which {
                    Transport::Http => http.map(|http| &http.listener),
                    Transport::Https => https.map(|https| &https.listener),
                };
                match listener {
                    Some(listener) => accept_http(listener, Instant::now() + QUEUE_TIMEOUT),
                    None => Ok(None),
                }
            };
            let mut transport = self.next;
            let connection = match take(transport)? {
                Some(connection) => connection,
                None => {
                    transport = transport.other();
                    let Some(connection) = take(transport)? else {
                        break;
                    };
                    connection
                }
            };
            self.next = transport.other();
            if full {
                self.start_overload_worker()?;
                let mut connection = connection;
                connection.deadline = Instant::now() + REQUEST_TIMEOUT;
                let tls = match transport {
                    Transport::Http => None,
                    Transport::Https => {
                        let https = https.expect("active HTTPS listener");
                        Some((
                            Arc::clone(&https.config),
                            https.cors_origins.clone(),
                            https.host.clone(),
                        ))
                    }
                };
                self.rejecting.store(true, Ordering::Release);
                self.rejection
                    .as_ref()
                    .expect("active overload worker")
                    .try_send(Reject { connection, tls })
                    .map_err(io::Error::other)?;
            } else {
                self.waiting.push_back((transport, connection));
            }
        }
        Ok(())
    }

    fn expire_waiting(&mut self) {
        let now = Instant::now();
        self.expire_at(now);
    }

    fn expire_at(&mut self, now: Instant) {
        while self
            .waiting
            .front()
            .is_some_and(|(_, connection)| connection.deadline <= now)
        {
            self.waiting.pop_front();
        }
    }

    fn next_for(&mut self, transport: Transport) -> Option<AcceptedHttp> {
        let now = Instant::now();
        self.expire_at(now);
        if self
            .waiting
            .front()
            .is_some_and(|(kind, _)| *kind == transport)
        {
            return self.waiting.pop_front().map(|(_, mut connection)| {
                connection.deadline = now + REQUEST_TIMEOUT;
                connection
            });
        }
        None
    }

    pub fn next_http(&mut self) -> Option<AcceptedHttp> {
        self.next_for(Transport::Http)
    }

    pub fn next_https(&mut self) -> Option<AcceptedHttp> {
        self.next_for(Transport::Https)
    }

    pub fn drop_https(&mut self) {
        self.waiting.retain(|(kind, _)| *kind != Transport::Https);
    }

    pub fn has_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }
}

impl Drop for HttpIntake {
    fn drop(&mut self) {
        drop(self.rejection.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn reject(request: Reject) -> io::Result<()> {
    let deadline = request.connection.deadline;
    if let Some((config, origins, host)) = request.tls {
        let Some(mut stream) = https_stream(request.connection, &config)? else {
            return Ok(());
        };
        let result = send_busy(&mut stream, deadline, Some(&origins), host.as_ref());
        stream.conn.send_close_notify();
        let _ = stream.flush();
        result
    } else {
        let mut stream = request.connection.socket;
        stream.set_nonblocking(false)?;
        send_busy(&mut stream, deadline, None, None)
    }
}

fn send_busy(
    stream: &mut impl RequestStream,
    deadline: Instant,
    origins: Option<&CorsOrigins>,
    host: Option<&HttpsHost>,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let head = read_request_head_from(&mut reader, deadline, |stream| {
        stream.read_until_deadline(deadline)
    })?;
    let Some((method, _, actual_host, _)) = parse_bodyless_request(&head) else {
        return Ok(());
    };
    if host.is_some_and(|expected| HttpsHost::parse(actual_host).as_ref() != Some(expected)) {
        return Ok(());
    }
    let mut headers = "Retry-After: 1\r\n".to_owned();
    if let Some(origin) = origins.and_then(|origins| origins.allowed_origin(&head)) {
        headers.push_str(&cors::response_headers(origin));
    }
    write_response_with_headers(
        *reader.get_mut(),
        deadline,
        method,
        503,
        JSON,
        BUSY_BODY,
        &headers,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_accepted_connections_free_a_waiting_slot() {
        let http = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let address = http.local_addr().unwrap();
        let mut intake = HttpIntake::new(1);
        let first = TcpStream::connect(address).unwrap();
        intake.accept(Some(&http), None).unwrap();
        intake.waiting.front_mut().unwrap().1.deadline = Instant::now();

        let second = TcpStream::connect(address).unwrap();
        intake.accept(Some(&http), None).unwrap();
        let accepted = intake.next_http().unwrap();
        assert_eq!(accepted.peer, second.local_addr().unwrap());
        assert_ne!(accepted.peer, first.local_addr().unwrap());
        assert!(intake.next_http().is_none());
        assert!(intake.worker.is_none());
    }

    #[test]
    fn queued_connection_gets_a_separate_io_deadline_when_dispatched() {
        let http = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let client = TcpStream::connect(http.local_addr().unwrap()).unwrap();
        let mut intake = HttpIntake::new(1);
        intake.accept(Some(&http), None).unwrap();

        let dispatch = Instant::now();
        let queue_deadline = intake.waiting.front().unwrap().1.deadline;
        let accepted = intake.next_http().unwrap();
        assert_eq!(accepted.peer, client.local_addr().unwrap());
        assert!(accepted.deadline >= dispatch + REQUEST_TIMEOUT);
        assert!(accepted.deadline <= Instant::now() + REQUEST_TIMEOUT);
        assert_ne!(accepted.deadline, queue_deadline);
    }
}
