//! 共通のHTTPSクライアント用信頼設定。証明書の検査はrustlsに委ねる。

use rustix::fs::{Mode, OFlags, open};
use rustls::{ClientConfig, RootCertStore};
use std::{
    fs::File,
    io::{self, BufReader, Read},
    path::Path,
    sync::Arc,
};

/// OSのルート証明書と指定された追加PEMを読み込み、TLS 1.3を使用する。
pub fn load_client_config(ca: Option<&Path>) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let system = Path::new("/etc/ssl/certs/ca-certificates.crt");
    match File::open(system) {
        Ok(file) => add_roots(&mut roots, file)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound && ca.is_some() => (),
        Err(_) => return Err(invalid_ca()),
    }
    if let Some(ca) = ca {
        let fd = open(
            ca,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| invalid_ca())?;
        let file = File::from(fd);
        if !file.metadata().map_err(|_| invalid_ca())?.is_file() {
            return Err(invalid_ca());
        }
        add_roots(&mut roots, file)?;
    }
    if roots.is_empty() {
        return Err(invalid_ca());
    }
    let mut tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid_ca())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

fn add_roots(roots: &mut RootCertStore, file: File) -> io::Result<()> {
    const MAX_CA: u64 = 4 * 1024 * 1024;
    let mut reader = BufReader::new(file.take(MAX_CA + 1));
    let before = roots.len();
    for certificate in rustls_pemfile::certs(&mut reader) {
        roots
            .add(certificate.map_err(|_| invalid_ca())?)
            .map_err(|_| invalid_ca())?;
    }
    if reader.get_ref().limit() == 0 || roots.len() == before {
        return Err(invalid_ca());
    }
    Ok(())
}

fn invalid_ca() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid TLS trust configuration",
    )
}
