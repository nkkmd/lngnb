//! 同期元の /v1/info を読み、Pullに必要な能力と配布上限を照合する。

use super::{
    SourceEndpoint,
    transport::{self, Timeouts},
};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{
    cell::Cell,
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
};

pub const API_VERSION: &str = "lngnb-http-1";
pub const VALIDATION_RULES: &str = "lngnb-validation-1";
const MAX_JSON: usize = 65_536;
const MAX_HEADERS: u64 = 32 * 1024;
const MAX_DEPTH: u8 = 16;

#[derive(Debug)]
pub enum Error {
    Transport(io::Error),
    HttpStatus(u16),
    Malformed,
    Incompatible,
    PolicyLimit,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_record_bytes: u64,
    pub max_blob_bytes: u64,
    pub max_page_size: u32,
    pub snapshot_ttl_seconds: u32,
}

pub fn fetch(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    timeouts: Timeouts,
) -> Result<Limits, Error> {
    let (root, _) = get_json(source, ca, timeouts, "info", MAX_JSON)?;
    check_info(&root)
}

pub(super) fn get_json(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    timeouts: Timeouts,
    route: &str,
    body_limit: usize,
) -> Result<(Value, usize), Error> {
    let body = get(
        source,
        ca,
        timeouts,
        route,
        body_limit.min(MAX_JSON),
        Media::Json,
    )?;
    Ok((decode_json(&body)?, body.len()))
}

#[derive(Clone, Copy)]
pub(super) enum Media {
    Json,
    Cbor,
    OctetStream,
}

impl Media {
    fn name(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Cbor => "application/cbor",
            Self::OctetStream => "application/octet-stream",
        }
    }

    fn matches(self, value: &str) -> bool {
        let (media, parameter) = value
            .split_once(';')
            .map_or((value, None), |(media, param)| {
                (media.trim_end(), Some(param.trim()))
            });
        media.eq_ignore_ascii_case(self.name())
            && match (self, parameter) {
                (_, None) => true,
                (Self::Json, Some(p)) => {
                    p.eq_ignore_ascii_case("charset=utf-8")
                        || p.eq_ignore_ascii_case("charset=\"utf-8\"")
                }
                (Self::Cbor | Self::OctetStream, Some(_)) => false,
            }
    }
}

pub(super) fn get(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    timeouts: Timeouts,
    route: &str,
    body_limit: usize,
    media: Media,
) -> Result<Vec<u8>, Error> {
    let mut connection = transport::connect(source, ca, timeouts)?;
    write!(
        connection,
        "GET {}/{route} HTTP/1.1\r\nHost: {}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        source.api_base_path(),
        source.authority(),
        media.name(),
    )?;
    connection.flush()?;
    read_body(&mut BufReader::new(connection), body_limit, media)
}

fn line(reader: &mut impl BufRead) -> Result<String, Error> {
    let mut text = String::new();
    reader.read_line(&mut text)?;
    if !text.ends_with("\r\n") {
        return Err(Error::Malformed);
    }
    text.truncate(text.len() - 2);
    if text.bytes().any(|b| (b < b' ' && b != b'\t') || b == 127) {
        return Err(Error::Malformed);
    }
    Ok(text)
}

fn header(line: &str) -> Result<(&str, &str), Error> {
    let (key, value) = line.split_once(':').ok_or(Error::Malformed)?;
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&b))
    {
        return Err(Error::Malformed);
    }
    Ok((key, value.trim_matches([' ', '\t'])))
}

fn read_body(reader: &mut impl BufRead, limit: usize, media: Media) -> Result<Vec<u8>, Error> {
    let mut headers = reader.take(MAX_HEADERS);
    let status = line(&mut headers)?;
    let (version, rest) = status.split_once(' ').ok_or(Error::Malformed)?;
    let code = rest.split_once(' ').map_or(rest, |(code, _)| code);
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Malformed);
    }
    let code = code.parse::<u16>().map_err(|_| Error::Malformed)?;
    if code != 200 {
        return Err(Error::HttpStatus(code));
    }
    let (mut length, mut chunked, mut content_type, mut identity) = (None, false, false, false);
    loop {
        let text = line(&mut headers)?;
        if text.is_empty() {
            break;
        }
        let (key, value) = header(&text)?;
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
            length = Some(value.parse::<usize>().map_err(|_| Error::PolicyLimit)?);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || version != "HTTP/1.1" || !value.eq_ignore_ascii_case("chunked") {
                return Err(Error::Malformed);
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case("content-type") {
            if content_type || !media.matches(value) {
                return Err(Error::Malformed);
            }
            content_type = true;
        } else if key.eq_ignore_ascii_case("content-encoding") {
            if identity || !value.eq_ignore_ascii_case("identity") {
                return Err(Error::Malformed);
            }
            identity = true;
        }
    }
    if !content_type || chunked && length.is_some() {
        return Err(Error::Malformed);
    }
    if chunked {
        return read_chunks(reader, limit);
    }
    let mut body = Vec::new();
    if let Some(length) = length {
        append(reader, &mut body, length, limit)?;
    } else {
        reader.take(limit as u64 + 1).read_to_end(&mut body)?;
        if body.len() > limit {
            return Err(Error::PolicyLimit);
        }
    }
    Ok(body)
}

fn append(
    reader: &mut impl Read,
    body: &mut Vec<u8>,
    length: usize,
    limit: usize,
) -> Result<(), Error> {
    if length > limit - body.len() {
        return Err(Error::PolicyLimit);
    }
    let offset = body.len();
    body.resize(offset + length, 0);
    reader.read_exact(&mut body[offset..])?;
    Ok(())
}

fn read_chunks(reader: &mut impl BufRead, limit: usize) -> Result<Vec<u8>, Error> {
    let mut reader = reader.take(limit as u64 + MAX_HEADERS);
    let mut body = Vec::new();
    loop {
        let text = line(&mut reader)?;
        let size = text.split_once(';').map_or(text.as_str(), |(size, _)| size);
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Malformed);
        }
        let size = usize::from_str_radix(size, 16).map_err(|_| Error::PolicyLimit)?;
        if size == 0 {
            loop {
                let text = line(&mut reader)?;
                if text.is_empty() {
                    return Ok(body);
                }
                let (key, _) = header(&text)?;
                if [
                    "content-type",
                    "content-length",
                    "content-encoding",
                    "transfer-encoding",
                ]
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
                {
                    return Err(Error::Malformed);
                }
            }
        }
        append(&mut reader, &mut body, size, limit)?;
        let mut end = [0; 2];
        reader.read_exact(&mut end)?;
        if end != *b"\r\n" {
            return Err(Error::Malformed);
        }
    }
}

fn decode_json(bytes: &[u8]) -> Result<Value, Error> {
    let depth_limit = Cell::new(false);
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let root = Json {
        depth: 0,
        depth_limit: &depth_limit,
    }
    .deserialize(&mut decoder)
    .map_err(|_| {
        if depth_limit.get() {
            Error::PolicyLimit
        } else {
            Error::Malformed
        }
    })?;
    decoder.end().map_err(|_| Error::Malformed)?;
    Ok(root)
}

pub(super) fn check_info(root: &Value) -> Result<Limits, Error> {
    let api = root["api_version"].as_str().ok_or(Error::Malformed)?;
    let rules = root["validation_rules"].as_str().ok_or(Error::Malformed)?;
    let offers = |list: &Value, required: &str| -> Result<bool, Error> {
        let entries = list.as_array().ok_or(Error::Malformed)?;
        let mut found = false;
        for entry in entries {
            found |= entry.as_str().ok_or(Error::Malformed)? == required;
        }
        Ok(found)
    };
    let profile = offers(&root["record_profiles"], crate::record::PROFILE)?;
    let listing = offers(&root["features"], "pull_listing")?;
    if api != API_VERSION || rules != VALIDATION_RULES || !profile || !listing {
        return Err(Error::Incompatible);
    }
    let limits = &root["limits"];
    let small = |key: &str| {
        limits[key]
            .as_u64()
            .filter(|&n| (1..=i32::MAX as u64).contains(&n))
            .map(|n| n as u32)
            .ok_or(Error::Malformed)
    };
    let byte_count = |key: &str| {
        let value = limits[key].as_str().ok_or(Error::Malformed)?;
        if value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_digit())
            || value.len() > 1 && value.starts_with('0')
        {
            return Err(Error::Malformed);
        }
        value
            .parse::<u64>()
            .ok()
            .filter(|&n| n <= i64::MAX as u64)
            .ok_or(Error::Malformed)
    };
    let max_record_bytes = byte_count("max_record_bytes")?;
    if max_record_bytes == 0 {
        return Err(Error::Incompatible);
    }
    Ok(Limits {
        max_record_bytes,
        max_blob_bytes: byte_count("max_blob_bytes")?,
        max_page_size: small("max_page_size")?,
        snapshot_ttl_seconds: small("snapshot_ttl_seconds")?,
    })
}

// Validate unknown fields too, so duplicate keys and deep containers cannot hide there.
#[derive(Clone, Copy)]
struct Json<'a> {
    depth: u8,
    depth_limit: &'a Cell<bool>,
}

impl Json<'_> {
    fn child<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= MAX_DEPTH {
            self.depth_limit.set(true);
            return Err(E::custom("JSON depth limit"));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut array = Vec::new();
        while let Some(entry) = entries.next_element_seed(child)? {
            array.push(entry);
        }
        Ok(Value::Array(array))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut object = Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            object.insert(key, entries.next_value_seed(child)?);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(bytes: &[u8]) -> Result<Limits, Error> {
        check_info(&decode_json(bytes)?)
    }

    fn example() -> Value {
        serde_json::json!({
            "api_version": API_VERSION,
            "validation_rules": VALIDATION_RULES,
            "record_profiles": [crate::record::PROFILE],
            "features": ["pull_listing"],
            "limits": {
                "max_record_bytes": "2097152",
                "max_blob_bytes": "16777216",
                "max_page_size": 500,
                "snapshot_ttl_seconds": 60,
            },
            "future": {"optional": [null, 1.25, false]}
        })
    }

    #[test]
    fn checks_capabilities_and_remote_limit_types() {
        let check_value = |value: &Value| check(value.to_string().as_bytes());
        assert_eq!(
            check_value(&example()).unwrap(),
            Limits {
                max_record_bytes: 2_097_152,
                max_blob_bytes: 16_777_216,
                max_page_size: 500,
                snapshot_ttl_seconds: 60,
            }
        );
        for (key, value) in [
            ("api_version", Value::from("lngnb-http-2")),
            ("validation_rules", Value::from("lngnb-validation-2")),
            ("record_profiles", serde_json::json!(["foreign"])),
            ("features", serde_json::json!(["catalog"])),
        ] {
            let mut info = example();
            info[key] = value;
            assert!(
                matches!(check_value(&info), Err(Error::Incompatible)),
                "{key}"
            );
        }
        for (key, value) in [
            ("max_record_bytes", Value::from(123)),
            ("max_blob_bytes", Value::from("001")),
            ("max_blob_bytes", Value::from("9223372036854775808")),
            ("max_blob_bytes", Value::Null),
            ("max_page_size", Value::from("500")),
            ("max_page_size", Value::from(i64::from(i32::MAX) + 1)),
            ("snapshot_ttl_seconds", Value::from(-1)),
        ] {
            let mut info = example();
            info["limits"][key] = value;
            assert!(matches!(check_value(&info), Err(Error::Malformed)), "{key}");
        }
    }

    #[test]
    fn rejects_duplicate_keys_invalid_values_and_deep_unknown_fields() {
        for raw in [
            br#"{"limits":{"max_record_bytes":"1","max_record_bytes":"2"}}"#.as_slice(),
            br#"{"future":{"x":1,"\u0078":2}}"#,
            br#"{"future":NaN}"#,
            b"{\"future\":\"\xFF\"}",
            b"{} {}",
        ] {
            assert!(matches!(check(raw), Err(Error::Malformed)));
        }
        let mut raw = example().to_string();
        raw.pop();
        let value = |n: usize| format!("{raw},\"extension\":{}0{}}}", "[".repeat(n), "]".repeat(n));
        assert!(check(value(15).as_bytes()).is_ok());
        assert!(matches!(
            check(value(16).as_bytes()),
            Err(Error::PolicyLimit)
        ));
    }

    #[test]
    fn bounded_http_framing_and_redirects() {
        let parse = |bytes: &[u8]| read_body(&mut BufReader::new(bytes), MAX_JSON, Media::Json);
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n1;foo=bar\r\n{\r\n1\r\n}\r\n0\r\nX-Extra: value\r\n\r\n",
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
        ] {
            assert_eq!(parse(raw).unwrap(), b"{}");
        }
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}x\r\n0\r\n\r\n",
        ] {
            assert!(matches!(parse(raw), Err(Error::Malformed)));
        }
        for raw in [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n",
        ] {
            assert!(matches!(parse(raw), Err(Error::PolicyLimit)));
        }
        let location = b"HTTP/1.1 302 Found\r\nLocation: https://another.test/info\r\n\r\n";
        assert!(matches!(parse(location), Err(Error::HttpStatus(302))));
    }
}
