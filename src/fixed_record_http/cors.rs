//! HTTPS 待受けの明示的な Origin 許可とプリフライト。
use super::{Id, Kind, parse_host_authority};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorsOrigins(BTreeSet<String>);

impl CorsOrigins {
    pub fn insert(&mut self, value: &str) -> bool {
        let Some((scheme, authority)) = value.split_once("://") else {
            return false;
        };
        let default_port = match scheme {
            "http" => 80,
            "https" => 443,
            _ => return false,
        };
        let Some((host, port)) = parse_host_authority(authority) else {
            return false;
        };
        let canonical_host = match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]"),
            Err(_) => host.to_ascii_lowercase(),
        };
        let canonical = match port.filter(|&port| port != default_port) {
            Some(port) => format!("{canonical_host}:{port}"),
            None => canonical_host,
        };
        authority == canonical && self.0.insert(value.to_owned())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn allowed_origin<'a>(&self, head: &'a [u8]) -> Option<&'a str> {
        let origin = header(head, "origin").ok()??;
        self.0.contains(origin).then_some(origin)
    }
}

fn header<'a>(head: &'a [u8], key: &str) -> Result<Option<&'a str>, ()> {
    let text = std::str::from_utf8(head).map_err(|_| ())?;
    let mut values = text
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.trim_matches([' ', '\t']));
    let first = values.next();
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

pub(super) fn response_headers(origin: &str) -> String {
    format!(
        "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n\
         Access-Control-Expose-Headers: LNGNB-State-Namespace, LNGNB-State-Generation, \
         LNGNB-State-Scope, LNGNB-Knowledge-ID, LNGNB-Genesis-ID, Content-Disposition\r\n"
    )
}

pub(super) fn preflight_headers(
    head: &[u8],
    origin: &str,
    target: &str,
    record_put: bool,
    blob_put: bool,
) -> Option<String> {
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(path, query)| (path, Some(query)));
    let method = header(head, "access-control-request-method").ok()??;
    let allowed_headers: &[&str] = match method {
        "GET" if readable_path(path) => &["authorization"],
        "PUT"
            if query.is_none()
                && ((record_put && path == "/v1/records") || (blob_put && blob_path(path))) =>
        {
            &[
                "authorization",
                "content-type",
                "lngnb-knowledge-id",
                "lngnb-blob-receipt",
            ]
        }
        _ => return None,
    };
    if let Some(requested) = header(head, "access-control-request-headers").ok()? {
        if !requested.split(',').all(|name| {
            let name = name.trim_matches([' ', '\t']);
            allowed_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(name))
        }) {
            return None;
        }
    }
    Some(format!(
        "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Methods: {method}\r\n\
         Access-Control-Allow-Headers: {}\r\n\
         Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers\r\n",
        allowed_headers.join(", ")
    ))
}

fn blob_path(path: &str) -> bool {
    path.strip_prefix("/v1/blobs/")
        .is_some_and(|id| Id::parse(Kind::Blob, id).is_ok())
}

fn readable_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/info" | "/v1/records" | "/v1/catalog" | "/v1/search"
    ) || blob_path(path)
        || path.strip_prefix("/v1/records/").is_some_and(|id| {
            Id::parse(Kind::Record, id.strip_suffix("/verification").unwrap_or(id)).is_ok()
        })
        || path.strip_prefix("/v1/knowledge/").is_some_and(|id| {
            let id = id
                .strip_suffix("/records")
                .or_else(|| id.strip_suffix("/resolve"))
                .or_else(|| id.strip_suffix("/genesis-candidates"))
                .unwrap_or(id);
            Id::parse(Kind::Knowledge, id).is_ok()
        })
        || path
            .strip_prefix("/v1/receipts/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_explicit_origins_match() {
        let mut origins = CorsOrigins::default();
        for invalid in [
            "*",
            "null",
            "https://*.example.test",
            "https://user@example.test",
            "https://example.test/",
            "https://example.test?key=value",
            "https://example.test:443",
            "https://example.test\r\nX-Injected: ok",
        ] {
            assert!(!origins.insert(invalid), "{invalid}");
        }
        assert!(origins.insert("https://example.test"));
        assert!(origins.insert("http://[::1]:8080"));
        assert!(!origins.insert("https://example.test"));
        for origin in [
            "null",
            "http://example.test",
            "https://example.test:8443",
            "https://sub.example.test",
        ] {
            let head = format!("GET /v1/records HTTP/1.1\r\nOrigin: {origin}\r\n\r\n");
            assert_eq!(origins.allowed_origin(head.as_bytes()), None, "{origin}");
        }
        let head = b"GET /v1/records HTTP/1.1\r\nOrigin: https://example.test\r\n\r\n";
        assert_eq!(origins.allowed_origin(head), Some("https://example.test"));
        let duplicate = b"GET /v1/records HTTP/1.1\r\nOrigin: https://example.test\r\noRiGiN: https://example.test\r\n\r\n";
        assert_eq!(origins.allowed_origin(duplicate), None);
    }

    #[test]
    fn preflight_checks_route_method_and_requested_headers() {
        let origin = "https://example.test";
        let records = "/v1/records";
        let blob = format!("/v1/blobs/{}", crate::id::blob_id(b"test"));
        let put = b"OPTIONS / HTTP/1.1\r\nAccess-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: Content-Type, Authorization\r\n\r\n";
        let get = b"OPTIONS / HTTP/1.1\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: authorization\r\n\r\n";
        assert!(preflight_headers(put, origin, records, false, false).is_none());
        assert!(preflight_headers(put, origin, records, false, true).is_none());
        assert!(preflight_headers(put, origin, &blob, false, true).is_some());
        assert!(preflight_headers(put, origin, "/v1/records?x=1", true, true).is_none());
        assert!(preflight_headers(get, origin, "/v1/receipts/unknown", false, false).is_some());
        assert!(preflight_headers(get, origin, "/v1/catalog?page_size=2", false, false).is_some());
        assert!(preflight_headers(put, origin, "/v1/catalog", true, true).is_none());
        assert!(preflight_headers(get, origin, "/admin", true, true).is_none());
        let unknown = b"OPTIONS / HTTP/1.1\r\nAccess-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: *\r\n\r\n";
        assert!(preflight_headers(unknown, origin, records, true, true).is_none());
        let duplicate = b"OPTIONS / HTTP/1.1\r\nAccess-Control-Request-Method: PUT\r\nAccess-Control-Request-Method: PUT\r\n\r\n";
        assert!(preflight_headers(duplicate, origin, records, true, true).is_none());
    }
}
