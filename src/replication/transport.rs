//! 登録元への同期接続。接続先の数値アドレスとTLSの照合名を固定する。

use super::SourceEndpoint;
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const MAX_DNS_JOBS: usize = 2;
const MAX_ADDRESSES: usize = 32;
static DNS_JOBS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub read_idle: Duration,
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            read_idle: Duration::from_secs(15),
            total: Duration::from_secs(60),
        }
    }
}

pub struct Connection {
    peer: SocketAddr,
    deadline: Instant,
    stream: Stream,
}

enum Stream {
    Tls(Box<StreamOwned<ClientConnection, TimedSocket>>),
    Development(TimedSocket),
}

impl Connection {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl Read for Connection {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        remaining(self.deadline)?;
        match &mut self.stream {
            Stream::Tls(stream) => stream.read(bytes),
            Stream::Development(stream) => stream.read(bytes),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        remaining(self.deadline)?;
        match &mut self.stream {
            Stream::Tls(stream) => stream.write(bytes),
            Stream::Development(stream) => stream.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        match &mut self.stream {
            Stream::Tls(stream) => stream.flush(),
            Stream::Development(stream) => stream.flush(),
        }
    }
}

/// 新しい接続ごとに解決・許可照合する。TLS成功前は呼び出し側に接続を渡さない。
pub fn connect(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    timeouts: Timeouts,
) -> io::Result<Connection> {
    if timeouts.connect.is_zero() || timeouts.read_idle.is_zero() || timeouts.total.is_zero() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let start = Instant::now();
    let total = start
        .checked_add(timeouts.total)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let connect_until = start + timeouts.connect.min(timeouts.total);
    let tls = if source.uses_tls() {
        let name = ServerName::try_from(source.host().to_owned())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let config = crate::client_tls::load_client_config(ca)?;
        Some(ClientConnection::new(config, name).map_err(io::Error::other)?)
    } else {
        if ca.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        None
    };
    let addresses = resolve(source, connect_until)?;
    let (peer, stream) = dial(source, addresses, connect_until)?;
    let mut socket = TimedSocket {
        stream,
        deadline: connect_until,
        read_idle: timeouts.read_idle,
    };
    let stream = if let Some(mut tls) = tls {
        while tls.is_handshaking() {
            tls.complete_io(&mut socket)?;
        }
        remaining(connect_until)?;
        socket.deadline = total;
        Stream::Tls(Box::new(StreamOwned::new(tls, socket)))
    } else {
        socket.deadline = total;
        Stream::Development(socket)
    };
    Ok(Connection {
        peer,
        deadline: total,
        stream,
    })
}

struct DnsSlot;

impl Drop for DnsSlot {
    fn drop(&mut self) {
        DNS_JOBS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn resolve(source: &SourceEndpoint, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    remaining(deadline)?;
    let port = source.port();
    if let Ok(ip) = source.host().parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    DNS_JOBS
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |jobs| {
            (jobs < MAX_DNS_JOBS).then_some(jobs + 1)
        })
        .map_err(|_| io::ErrorKind::WouldBlock)?;
    let slot = DnsSlot;
    let host = source.host().to_owned();
    let (send, recv) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let result = (host.as_str(), port)
            .to_socket_addrs()
            .map(|addresses| addresses.take(MAX_ADDRESSES).collect());
        drop(slot);
        let _ = send.send(result);
    })?;
    recv.recv_timeout(remaining(deadline)?)
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
            mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::Other,
        })?
}

fn dial(
    source: &SourceEndpoint,
    addresses: Vec<SocketAddr>,
    deadline: Instant,
) -> io::Result<(SocketAddr, TcpStream)> {
    let mut last_error = io::ErrorKind::PermissionDenied.into();
    for peer in addresses
        .into_iter()
        .filter_map(|address| source.authorize(address))
    {
        match TcpStream::connect_timeout(&peer, remaining(deadline)?) {
            Ok(stream) => {
                if source.authorize(stream.peer_addr()?) != Some(peer) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                remaining(deadline)?;
                return Ok((peer, stream));
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(time)
    }
}

struct TimedSocket {
    stream: TcpStream,
    deadline: Instant,
    read_idle: Duration,
}

impl Read for TimedSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(self.read_idle.min(remaining(self.deadline)?)))?;
        self.stream.read(bytes)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn changed_resolution_without_a_permitted_address_never_dials() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = listener.local_addr().unwrap();
        let source = SourceEndpoint::check(
            &format!("http://localhost:{}", peer.port()),
            &[],
            &[peer.ip()],
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let unauthorized = SocketAddr::new("127.0.0.2".parse().unwrap(), peer.port());
        let wrong_port = SocketAddr::new(peer.ip(), peer.port() - 1);
        assert_eq!(
            dial(&source, vec![unauthorized, wrong_port], deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let (actual, _socket) = dial(&source, vec![unauthorized, peer], deadline).unwrap();
        assert_eq!(actual, peer);
        listener.accept().unwrap();
    }

    #[test]
    fn development_connection_obeys_read_idle_and_total_deadlines() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = listener.local_addr().unwrap();
        let source = SourceEndpoint::check(&format!("http://{peer}"), &[], &[peer.ip()]).unwrap();
        let limits = Timeouts {
            connect: Duration::from_secs(1),
            read_idle: Duration::from_millis(120),
            total: Duration::from_secs(2),
        };
        let mut stream = connect(&source, None, limits).unwrap();
        let (_silent, _) = listener.accept().unwrap();
        let error = stream.read(&mut [0]).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        stream.deadline = Instant::now();
        assert_eq!(
            stream.write(b"late").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn incomplete_handshake_cannot_use_the_request_time_budget() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = listener.local_addr().unwrap();
        let source = SourceEndpoint::check(&format!("https://{peer}"), &[], &[peer.ip()]).unwrap();
        let limits = Timeouts {
            connect: Duration::from_millis(400),
            read_idle: Duration::from_secs(3),
            total: Duration::from_secs(6),
        };
        let start = Instant::now();
        let error = connect(&source, None, limits)
            .err()
            .expect("TLS handshake never completes");
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(start.elapsed() < limits.read_idle);
    }
}
