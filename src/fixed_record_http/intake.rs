//! HTTP(S)の待ち行列。保存処理と過負荷応答の実行枠を独立させる。
use super::*;
use std::{collections::VecDeque, net::Shutdown, thread, time::Duration};

pub const DEFAULT_ACTIVE_LIMIT: usize = 32;
pub const DEFAULT_WAITING_LIMIT: usize = 128;
const ACCEPT_PER_TICK: usize = 16;
const QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const BUSY_BODY: &[u8] = br#"{"api_version":"lngnb-http-1","error":{"code":"policy_limit","message":"Request queue is full","retry_after_seconds":1}}"#;

pub struct HttpIntake {
    waiting: VecDeque<(Transport, AcceptedHttp)>,
    waiting_limit: usize,
    reading: Vec<Reading>,
    ready: VecDeque<Ready>,
    active_limit: usize,
    next: Transport,
    rejection: Option<Job<()>>,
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

struct Job<T> {
    transport: Transport,
    socket: TcpStream,
    thread: thread::JoinHandle<T>,
}

impl<T> Job<T> {
    fn cancel(&self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

type Reading = Job<Option<Ready>>;

enum Ready {
    Http(PreparedHttp),
    Https(Box<PreparedHttps>),
}

impl Ready {
    fn transport(&self) -> Transport {
        match self {
            Self::Http(_) => Transport::Http,
            Self::Https(_) => Transport::Https,
        }
    }

    fn deadline(&self) -> Instant {
        match self {
            Self::Http(request) => request.0.deadline,
            Self::Https(request) => request.0.deadline,
        }
    }
}

struct Reject {
    connection: AcceptedHttp,
    tls: Option<(Arc<rustls::ServerConfig>, CorsOrigins, Option<HttpsHost>)>,
}

impl HttpIntake {
    pub fn new(active_limit: usize, waiting_limit: usize) -> Self {
        Self {
            waiting: VecDeque::new(),
            waiting_limit,
            reading: Vec::new(),
            ready: VecDeque::new(),
            active_limit,
            next: Transport::Http,
            rejection: None,
        }
    }

    pub fn accept(
        &mut self,
        http: Option<&FixedRecordLoopbackListener>,
        https: Option<&FixedRecordHttpsListener>,
    ) -> io::Result<()> {
        self.collect_ready()?;
        let sending = usize::from(http.is_some_and(|http| http.response_send_pending()))
            + usize::from(https.is_some_and(|https| https.response_send_pending()));
        for _ in 0..ACCEPT_PER_TICK {
            let active_full = self.reading.len() + self.ready.len() + sending >= self.active_limit;
            if !active_full {
                if let Some((transport, connection)) = self.waiting.pop_front() {
                    self.start_reading(transport, connection, https)?;
                    continue;
                }
            }
            let full = self.waiting.len() >= self.waiting_limit && active_full;
            if full && self.rejection.is_some() {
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
                self.start_rejection(transport, connection, https)?;
            } else if active_full {
                self.waiting.push_back((transport, connection));
            } else {
                self.start_reading(transport, connection, https)?;
            }
        }
        Ok(())
    }

    fn collect_ready(&mut self) -> io::Result<()> {
        if self
            .rejection
            .as_ref()
            .is_some_and(|job| job.thread.is_finished())
        {
            let job = self.rejection.take().expect("finished overload job");
            job.thread
                .join()
                .map_err(|_| io::Error::other("overload worker failed"))?;
        }
        let now = Instant::now();
        self.waiting
            .retain(|(_, connection)| connection.deadline > now);
        self.ready.retain(|request| request.deadline() > now);
        let mut index = 0;
        while index < self.reading.len() {
            if !self.reading[index].thread.is_finished() {
                index += 1;
                continue;
            }
            let job = self.reading.remove(index);
            let request = job
                .thread
                .join()
                .map_err(|_| io::Error::other("request worker failed"))?;
            if let Some(request) = request.filter(|request| request.deadline() > Instant::now()) {
                self.ready.push_back(request);
            }
        }
        Ok(())
    }

    fn start_reading(
        &mut self,
        transport: Transport,
        mut connection: AcceptedHttp,
        https: Option<&FixedRecordHttpsListener>,
    ) -> io::Result<()> {
        connection.deadline = Instant::now() + REQUEST_TIMEOUT;
        let socket = connection.socket.try_clone()?;
        let tls = match transport {
            Transport::Http => None,
            Transport::Https => Some(Arc::clone(&https.expect("active HTTPS listener").config)),
        };
        let thread =
            thread::Builder::new()
                .name("http-request".into())
                .spawn(move || match tls {
                    None => prepare_http(connection).ok().map(Ready::Http),
                    Some(config) => prepare_https(connection, &config)
                        .ok()
                        .flatten()
                        .map(|request| Ready::Https(Box::new(request))),
                })?;
        self.reading.push(Job {
            transport,
            socket,
            thread,
        });
        Ok(())
    }

    fn start_rejection(
        &mut self,
        transport: Transport,
        mut connection: AcceptedHttp,
        https: Option<&FixedRecordHttpsListener>,
    ) -> io::Result<()> {
        connection.deadline = Instant::now() + REQUEST_TIMEOUT;
        let socket = connection.socket.try_clone()?;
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
        let thread = thread::Builder::new()
            .name("http-overload".into())
            .spawn(move || {
                let _ = reject(Reject { connection, tls });
            })?;
        self.rejection = Some(Job {
            transport,
            socket,
            thread,
        });
        Ok(())
    }

    fn next_for(&mut self, transport: Transport) -> Option<Ready> {
        self.ready
            .retain(|request| request.deadline() > Instant::now());
        if self
            .ready
            .front()
            .is_some_and(|request| request.transport() == transport)
        {
            return self.ready.pop_front();
        }
        None
    }

    pub fn next_http(&mut self) -> Option<PreparedHttp> {
        self.next_for(Transport::Http).map(|request| match request {
            Ready::Http(request) => request,
            Ready::Https(_) => unreachable!("HTTP request"),
        })
    }

    pub fn next_https(&mut self) -> Option<PreparedHttps> {
        self.next_for(Transport::Https)
            .map(|request| match request {
                Ready::Https(request) => *request,
                Ready::Http(_) => unreachable!("HTTPS request"),
            })
    }

    pub fn drop_https(&mut self) {
        self.waiting
            .retain(|(transport, _)| *transport != Transport::Https);
        self.ready
            .retain(|request| request.transport() != Transport::Https);
        for job in self
            .reading
            .iter()
            .filter(|job| job.transport == Transport::Https)
        {
            job.cancel();
        }
        // 完成済み結果もHTTPS停止後は引き渡さない。
        let mut index = 0;
        while index < self.reading.len() {
            if self.reading[index].transport == Transport::Https {
                let _ = self.reading.remove(index).thread.join();
            } else {
                index += 1;
            }
        }
        if self
            .rejection
            .as_ref()
            .is_some_and(|job| job.transport == Transport::Https)
        {
            let job = self.rejection.take().expect("HTTPS overload job");
            job.cancel();
            let _ = job.thread.join();
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.waiting.is_empty() || !self.reading.is_empty() || !self.ready.is_empty()
    }
}

impl Drop for HttpIntake {
    fn drop(&mut self) {
        for job in &self.reading {
            job.cancel();
        }
        for job in self.reading.drain(..) {
            let _ = job.thread.join();
        }
        if let Some(job) = self.rejection.take() {
            job.cancel();
            let _ = job.thread.join();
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
    fn an_expired_waiting_connection_frees_capacity_and_dispatch_resets_its_deadline() {
        let mut intake = HttpIntake::new(1, 1);
        let listener = FixedRecordLoopbackListener::bind(([127, 0, 0, 1], 0).into()).unwrap();
        let address = listener.local_addr().unwrap();
        let active = TcpStream::connect(address).unwrap();
        let expired = TcpStream::connect(address).unwrap();
        intake.accept(Some(&listener), None).unwrap();
        assert_eq!(intake.reading.len(), 1);
        intake.waiting.front_mut().unwrap().1.deadline = Instant::now();

        let mut next = TcpStream::connect(address).unwrap();
        next.write_all(b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        intake.accept(Some(&listener), None).unwrap();
        let waiting = &intake.waiting.front().unwrap().1;
        assert_eq!(waiting.peer, next.local_addr().unwrap());
        assert_ne!(waiting.peer, expired.local_addr().unwrap());
        let queue_deadline = waiting.deadline;
        assert!(intake.rejection.is_none());

        drop(active);
        let earliest = Instant::now() + REQUEST_TIMEOUT;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            intake.accept(Some(&listener), None).unwrap();
            if let Some(PreparedHttp(request)) = intake.next_http() {
                assert_eq!(request.peer, next.local_addr().unwrap());
                assert!(request.deadline >= earliest);
                assert_ne!(request.deadline, queue_deadline);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
    }
}
