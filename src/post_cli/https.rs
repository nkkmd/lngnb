//! 明示したリレーへの固定長HTTP/1.1要求。TLS、証明書・ホスト照合はrustlsへ任せる。
use super::{Error, Ticket};
use lngnb::{cbor::MAX_RECORD, citation::PublicBaseUrl, id::Id};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    fmt::Write as _,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_HEADERS: u64 = 16 * 1024;
const MAX_JSON: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Client {
    authority: String,
    host: ServerName<'static>,
    addresses: Vec<SocketAddr>,
    prefix: String,
    tls: Arc<ClientConfig>,
}

pub(crate) struct Response {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

impl Client {
    pub fn new(url: PublicBaseUrl, ca: Option<&Path>) -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        let system = Path::new("/etc/ssl/certs/ca-certificates.crt");
        match File::open(system) {
            Ok(file) => add_roots(&mut roots, file)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound && ca.is_some() => (),
            Err(_) => return Err(Error::Input),
        }
        if let Some(ca) = ca {
            let fd = rustix::fs::openat(
                rustix::fs::CWD,
                ca,
                super::READ_PRIVATE,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| Error::Input)?;
            let file = File::from(fd);
            if !file.metadata().map_err(|_| Error::Input)?.is_file() {
                return Err(Error::Input);
            }
            add_roots(&mut roots, file)?;
        }
        if roots.is_empty() {
            return Err(Error::Input);
        }
        let mut tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| Error::Input)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let authority = url.authority().to_owned();
        let (name, port) = if let Some(value) = authority.strip_prefix('[') {
            let (name, port) = value.split_once(']').ok_or(Error::Input)?;
            (name, port.strip_prefix(':'))
        } else {
            authority
                .split_once(':')
                .map_or((authority.as_str(), None), |(name, port)| {
                    (name, Some(port))
                })
        };
        let port = port
            .map_or(Ok(443), str::parse::<u16>)
            .map_err(|_| Error::Input)?;
        let host = ServerName::try_from(name.to_owned()).map_err(|_| Error::Input)?;
        let name = name.to_owned();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .spawn(move || {
                let result = (name.as_str(), port)
                    .to_socket_addrs()
                    .map(|addresses| addresses.take(16).collect::<Vec<_>>());
                let _ = tx.send(result);
            })
            .map_err(|_| Error::Network)?;
        let addresses = rx
            .recv_timeout(TIMEOUT)
            .map_err(|_| Error::Network)?
            .map_err(|_| Error::Network)?;
        let api = url.api_base_url();
        let prefix = api["https://".len() + authority.len()..].to_owned();
        Ok(Self {
            authority,
            host,
            addresses,
            prefix,
            tls: Arc::new(tls),
        })
    }

    pub(super) fn put_blob(
        &self,
        blob: Id,
        knowledge: Id,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Response, Error> {
        let scope = format!("LNGNB-Knowledge-ID: {knowledge}\r\n");
        self.put(
            &format!("blobs/{blob}"),
            "application/octet-stream",
            token,
            &scope,
            body,
        )
    }

    pub(super) fn put_record(
        &self,
        token: Option<&str>,
        receipt: &Ticket,
        body: &[u8],
    ) -> Result<Response, Error> {
        let link = Zeroizing::new(format!(
            "LNGNB-Blob-Receipt: {}.{}\r\n",
            receipt.id,
            receipt.secret.as_str()
        ));
        self.put("records", "application/cbor", token, &link, body)
    }

    fn put(
        &self,
        route: &str,
        mime: &str,
        token: Option<&str>,
        headers: &str,
        body: &[u8],
    ) -> Result<Response, Error> {
        let fields = Zeroizing::new(format!(
            "{headers}Content-Type: {mime}\r\nContent-Length: {}\r\n",
            body.len(),
        ));
        self.request("PUT", route, token, &fields, body, ResponseFormat::Json)
    }

    pub(super) fn get_receipt(&self, id: &str, secret: &str) -> Result<Response, Error> {
        self.request(
            "GET",
            &format!("receipts/{id}"),
            Some(secret),
            "",
            &[],
            ResponseFormat::Json,
        )
    }

    pub fn get_fixed_record(&self, genesis: Id, revision: Id) -> Result<Response, Error> {
        self.request(
            "GET",
            &format!("records/{revision}?genesis_id={genesis}"),
            None,
            "",
            &[],
            ResponseFormat::Record,
        )
    }

    fn request(
        &self,
        method: &str,
        route: &str,
        token: Option<&str>,
        fields: &str,
        body: &[u8],
        format: ResponseFormat,
    ) -> Result<Response, Error> {
        let deadline = Instant::now() + TIMEOUT;
        let stream = self
            .addresses
            .iter()
            .find_map(|address| {
                let duration = deadline.saturating_duration_since(Instant::now());
                TcpStream::connect_timeout(address, duration).ok()
            })
            .ok_or(Error::Network)?;
        let tls = ClientConnection::new(Arc::clone(&self.tls), self.host.clone())
            .map_err(|_| Error::Network)?;
        let mut stream = StreamOwned::new(tls, Deadline { stream, deadline });
        let mut head = Zeroizing::new(format!(
            "{method} {}/{route} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: {}\r\n{fields}",
            self.prefix,
            self.authority,
            format.mime(),
        ));
        if let Some(token) = token {
            write!(head, "Authorization: Bearer {token}\r\n").map_err(|_| Error::Network)?;
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|_| Error::Network)?;
        read_response(&mut BufReader::new(stream), format)
    }
}

fn add_roots(roots: &mut RootCertStore, file: File) -> Result<(), Error> {
    const MAX_CA: u64 = 4 * 1024 * 1024;
    let mut reader = BufReader::new(file.take(MAX_CA + 1));
    let before = roots.len();
    for certificate in rustls_pemfile::certs(&mut reader) {
        roots
            .add(certificate.map_err(|_| Error::Input)?)
            .map_err(|_| Error::Input)?;
    }
    if reader.get_ref().limit() == 0 || roots.len() == before {
        return Err(Error::Input);
    }
    Ok(())
}

struct Deadline {
    stream: TcpStream,
    deadline: Instant,
}

impl Deadline {
    fn remaining(&self) -> io::Result<Duration> {
        let duration = self.deadline.saturating_duration_since(Instant::now());
        if duration.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(duration)
        }
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[derive(Clone, Copy)]
enum ResponseFormat {
    Json,
    Record,
}

impl ResponseFormat {
    fn mime(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Record => "application/cbor",
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Json => MAX_JSON,
            Self::Record => MAX_RECORD,
        }
    }
}

fn read_response(reader: &mut impl BufRead, format: ResponseFormat) -> Result<Response, Error> {
    let mut head = reader.take(MAX_HEADERS);
    let mut line = Zeroizing::new(String::new());
    head.read_line(&mut line).map_err(|_| Error::Network)?;
    let status = line
        .strip_suffix("\r\n")
        .and_then(|l| l.strip_prefix("HTTP/1.1 "))
        .and_then(|l| l.split(' ').next())
        .filter(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(Error::Receipt)?;
    if !(status == 200 || status == 202 && matches!(format, ResponseFormat::Json)) {
        return Ok(Response {
            status,
            body: Zeroizing::new(Vec::new()),
        });
    }
    let mut length = None;
    loop {
        line.clear();
        if head.read_line(&mut line).map_err(|_| Error::Network)? == 0 {
            return Err(Error::Receipt);
        }
        let line = line.strip_suffix("\r\n").ok_or(Error::Receipt)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(Error::Receipt)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::Receipt);
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n = value
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= format.limit())
                .ok_or(Error::Receipt)?;
            if length.replace(n).is_some() {
                return Err(Error::Receipt);
            }
        }
    }
    let mut body = Zeroizing::new(vec![0; length.ok_or(Error::Receipt)?]);
    reader.read_exact(&mut body).map_err(|_| Error::Network)?;
    Ok(Response { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_response_is_bounded_and_redirect_body_is_ignored() {
        let read = |bytes: &[u8]| read_response(&mut BufReader::new(bytes), ResponseFormat::Json);
        let success = read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(success.status, 200);
        assert_eq!(success.body.as_slice(), b"{}");
        let redirect =
            read(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.test\r\n\r\n")
                .unwrap();
        assert_eq!(redirect.status, 307);
        for bytes in [
            b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(read(bytes).is_err());
        }
    }
}
