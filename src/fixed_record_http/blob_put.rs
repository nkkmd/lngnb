//! 管理者が明示したHTTPS待受けでのBlob受付。接続ごとに一要求だけ扱う。
use super::*;
use crate::storage::{
    DEFAULT_MAX_RECEIPTS, OpenBlobBudget, SubmissionRateLimits, SubmissionSource, TemporaryLimits,
};
use std::net::IpAddr;

type Failure = (u16, &'static str);

#[derive(PartialEq, Eq)]
struct PutHead<'a> {
    id: Id,
    length: u64,
    authorization: Option<&'a str>,
    knowledge: Option<Id>,
}

fn parse<'a>(
    head: &'a [u8],
    host: Option<&HttpsHost>,
    mode: BlobPutMode,
) -> Result<PutHead<'a>, Failure> {
    let invalid = (400, "invalid_request");
    let text = std::str::from_utf8(head)
        .ok()
        .and_then(|s| s.strip_suffix("\r\n\r\n"))
        .ok_or(invalid)?;
    let mut lines = text.split("\r\n");
    let raw = lines
        .next()
        .and_then(|s| s.strip_prefix("PUT /v1/blobs/"))
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .ok_or(invalid)?;
    let id = Id::parse(Kind::Blob, raw).map_err(|_| invalid)?;
    let mut authority = None;
    let mut length = None;
    let mut mime = None;
    let mut encoding = None;
    let mut authorization = None;
    let mut knowledge = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(invalid)?;
        if name.is_empty()
            || !name.bytes().all(is_token)
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(invalid);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "host" => {
                if authority.is_some() {
                    return Err(invalid);
                }
                authority = Some(HttpsHost::parse(value).ok_or(invalid)?);
            }
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(invalid);
                }
                length = Some(value.parse::<u64>().map_err(|_| (413, "policy_limit"))?);
            }
            "content-type" => {
                if mime.replace(value).is_some() {
                    return Err(invalid);
                }
            }
            "content-encoding" => {
                if encoding.replace(value).is_some() {
                    return Err(invalid);
                }
            }
            "authorization" if mode == BlobPutMode::Restricted => {
                if authorization.replace(value).is_some() {
                    return Err(invalid);
                }
            }
            "lngnb-knowledge-id" if mode == BlobPutMode::Restricted => {
                let id = Id::parse(Kind::Knowledge, value).map_err(|_| invalid)?;
                if knowledge.replace(id).is_some() {
                    return Err(invalid);
                }
            }
            "origin" => return Err((403, "forbidden")),
            "transfer-encoding" | "expect" | "content-range" => return Err(invalid),
            _ => (),
        }
    }
    let actual = authority.ok_or(invalid)?;
    if host.is_some_and(|expected| expected != &actual) {
        return Err(invalid);
    }
    if !mime.is_some_and(|m| m.eq_ignore_ascii_case("application/octet-stream"))
        || encoding.is_some_and(|e| !e.eq_ignore_ascii_case("identity"))
    {
        return Err((415, "unsupported_media_type"));
    }
    Ok(PutHead {
        id,
        length: length.ok_or(invalid)?,
        authorization,
        knowledge,
    })
}

// take()だけでは途中EOFと正常な終端を区別できない。
struct Body<'a, R> {
    reader: &'a mut R,
    left: u64,
}
impl<R: Read> Read for Body<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max = self.left.min(buf.len() as u64) as usize;
        if max == 0 {
            return Ok(0);
        }
        let n = self.reader.read(&mut buf[..max])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

pub(super) fn serve<S: RequestStream>(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    reader: &mut BufReader<&mut S>,
    head: &[u8],
    host: Option<&HttpsHost>,
    (mode, source, refresh): (BlobPutMode, IpAddr, &mut Option<Instant>),
    deadline: Instant,
) -> Result<bool, StorageError> {
    let result = (|| -> Result<_, Failure> {
        if gate != DistributionGate::Open || refresh.is_some() {
            return Err((503, "storage_unavailable"));
        }
        let reserve = |writer: &mut RecordWriter, source| match writer
            .reserve_submission_attempt(source, &SubmissionRateLimits::default())
        {
            Ok(true) => Ok(()),
            Ok(false) => Err((429, "rate_limited")),
            Err(_) => Err((503, "storage_unavailable")),
        };
        if mode == BlobPutMode::Open {
            reserve(writer, SubmissionSource::Open(source))?;
        }
        let PutHead {
            id,
            length,
            authorization,
            knowledge,
        } = parse(head, host, mode)?;
        let open_budget = match mode {
            BlobPutMode::Open => Some(OpenBlobBudget::new(source)),
            BlobPutMode::Restricted => {
                use crate::submission_token::Denial;
                let bearer = bearer_secret(authorization).ok_or((401, "unauthorized"))?;
                let verifier = writer
                    .authorize_blob_submission(bearer, knowledge)
                    .map_err(|_| (503, "storage_unavailable"))?
                    .map_err(|denial| match denial {
                        Denial::Unauthorized => (401, "unauthorized"),
                        Denial::Forbidden => (403, "forbidden"),
                    })?;
                reserve(writer, SubmissionSource::Restricted(verifier))?;
                None
            }
        };
        if length > writer.blob_input_limit() {
            return Err((413, "policy_limit"));
        }
        *refresh = Some(Instant::now());
        let (held, receipt) = writer
            .receive_blob_submission(
                id,
                Body {
                    reader,
                    left: length,
                },
                86_400,
                TemporaryLimits::default(),
                open_budget,
                DEFAULT_MAX_RECEIPTS,
            )
            .map_err(|e| match e {
                StorageError::BlobHashMismatch => (400, "transfer_hash_mismatch"),
                StorageError::Io(ref e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    (400, "invalid_request")
                }
                _ => (503, "storage_unavailable"),
            })?;
        let expires = writer
            .receipt_expiration_utc(held.expires_at)
            .map_err(|_| (503, "storage_unavailable"))?;
        Ok(serde_json::json!({
            "api_version": "lngnb-http-1",
            "receipt_id": receipt.id,
            "receipt_secret": receipt.secret.as_str(),
            "object_kind": "blob",
            "object_id": id.to_string(),
            "stage": "staged",
            "persisted": true,
            "expires_at": expires,
            "status_url": format!("../receipts/{}", receipt.id)
        }))
    })();
    let (status, json) = match result {
        Ok(json) => (202, json),
        Err((status, code)) => (
            status,
            serde_json::json!({"api_version":"lngnb-http-1","error":{"code":code,"message":code,"retry_after_seconds":null}}),
        ),
    };
    let headers = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    write_response_with_headers(
        *reader.get_mut(),
        deadline,
        "PUT",
        status,
        JSON,
        json.to_string().as_bytes(),
        headers,
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_length_requires_the_entire_frame_and_preserves_trailing_bytes() {
        let mut input = &b"abcdef"[..];
        let mut body = Body {
            reader: &mut input,
            left: 3,
        };
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(input, b"def");
        let mut body = Body {
            reader: &mut input,
            left: 4,
        };
        assert_eq!(
            body.read_to_end(&mut Vec::new()).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn put_checks_host_framing_media_and_origin() {
        let id = crate::id::blob_id(b"x");
        let head = format!(
            "PUT /v1/blobs/{id} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n"
        );
        let host = HttpsHost::parse("localhost");
        let check = |extra: &str| {
            parse(
                format!("{head}{extra}\r\n").as_bytes(),
                host.as_ref(),
                BlobPutMode::Open,
            )
            .map(|parsed| (parsed.id, parsed.length))
        };
        assert_eq!(check(""), Ok((id, 1)));
        assert_eq!(check("Content-Encoding: identity\r\n"), Ok((id, 1)));
        for (line, status) in [
            ("Host: localhost", 400),
            ("hOsT: other", 400),
            ("Content-Length: 1", 400),
            ("Transfer-Encoding: chunked", 400),
            ("Content-Encoding: gzip", 415),
            ("Origin: null", 403),
        ] {
            assert_eq!(check(&format!("{line}\r\n")).unwrap_err().0, status);
        }
        assert_eq!(
            parse(
                format!("{head}\r\n").as_bytes(),
                HttpsHost::parse("other").as_ref(),
                BlobPutMode::Open
            )
            .err()
            .unwrap()
            .0,
            400
        );
    }
}
