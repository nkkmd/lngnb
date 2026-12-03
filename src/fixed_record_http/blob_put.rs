//! 管理者が明示したHTTPS待受けでの投稿受付。接続ごとに一要求だけ扱う。
use super::*;
use crate::storage::{
    DEFAULT_MAX_RECEIPTS, OpenBlobBudget, SubmissionRateLimits, SubmissionSource, TemporaryLimits,
};
use crate::{record::LocalRecord, submission_token::Denial};
use std::net::IpAddr;

type Failure = (u16, &'static str);

#[derive(PartialEq, Eq)]
struct PutHead<'a> {
    blob: Option<Id>,
    length: u64,
    authorization: Option<&'a str>,
    knowledge: Option<Id>,
    blob_receipt: Option<(&'a str, &'a str)>,
}

fn parse<'a>(
    head: &'a [u8],
    host: Option<&HttpsHost>,
    mode: BlobPutMode,
    origin_allowed: bool,
) -> Result<PutHead<'a>, Failure> {
    let invalid = (400, "invalid_request");
    let text = std::str::from_utf8(head)
        .ok()
        .and_then(|s| s.strip_suffix("\r\n\r\n"))
        .ok_or(invalid)?;
    let mut lines = text.split("\r\n");
    let raw = lines
        .next()
        .and_then(|s| s.strip_prefix("PUT "))
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .ok_or(invalid)?;
    let blob = if raw == "/v1/records" {
        None
    } else {
        let id = raw.strip_prefix("/v1/blobs/").ok_or(invalid)?;
        Some(Id::parse(Kind::Blob, id).map_err(|_| invalid)?)
    };
    let mut authority = None;
    let mut length = None;
    let mut mime = None;
    let mut encoding = None;
    let mut authorization = None;
    let mut knowledge = None;
    let mut blob_receipt = None;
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
            "lngnb-knowledge-id" if blob.is_some() && mode == BlobPutMode::Restricted => {
                let id = Id::parse(Kind::Knowledge, value).map_err(|_| invalid)?;
                if knowledge.replace(id).is_some() {
                    return Err(invalid);
                }
            }
            "lngnb-blob-receipt" if blob.is_none() => {
                let credentials = value.split_once('.').ok_or((403, "forbidden"))?;
                if blob_receipt.replace(credentials).is_some() {
                    return Err((403, "forbidden"));
                }
            }
            "origin" if !origin_allowed => return Err((403, "forbidden")),
            "transfer-encoding" | "expect" | "content-range" => return Err(invalid),
            _ => (),
        }
    }
    let actual = authority.ok_or(invalid)?;
    if host.is_some_and(|expected| expected != &actual) {
        return Err(invalid);
    }
    let media_type = if blob.is_some() {
        "application/octet-stream"
    } else {
        "application/cbor"
    };
    if !mime.is_some_and(|m| m.eq_ignore_ascii_case(media_type))
        || encoding.is_some_and(|e| !e.eq_ignore_ascii_case("identity"))
    {
        return Err((415, "unsupported_media_type"));
    }
    Ok(PutHead {
        blob,
        length: length.ok_or(invalid)?,
        authorization,
        knowledge,
        blob_receipt,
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

pub(super) struct RequestHead<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) host: Option<&'a HttpsHost>,
    pub(super) cors_headers: Option<&'a str>,
}

pub(super) fn serve<S: RequestStream>(
    writer: &mut RecordWriter,
    gate: DistributionGate,
    reader: &mut BufReader<&mut S>,
    head: RequestHead<'_>,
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
            blob,
            length,
            authorization,
            knowledge,
            blob_receipt,
        } = parse(head.bytes, head.host, mode, head.cors_headers.is_some())?;
        let bearer = match mode {
            BlobPutMode::Open => None,
            BlobPutMode::Restricted => {
                let bearer = bearer_secret(authorization).ok_or((401, "unauthorized"))?;
                let verifier = if blob.is_some() {
                    writer.authorize_submission(bearer, knowledge)
                } else {
                    writer.authenticate_submission(bearer)
                };
                reserve(
                    writer,
                    SubmissionSource::Restricted(check_credential(verifier)?),
                )?;
                Some(bearer)
            }
        };
        let body = Body {
            reader,
            left: length,
        };
        let Some(id) = blob else {
            return receive_record(writer, body, bearer, blob_receipt, deadline);
        };
        let open_budget = (mode == BlobPutMode::Open).then(|| OpenBlobBudget::new(source));
        if length > writer.blob_input_limit() {
            return Err((413, "policy_limit"));
        }
        *refresh = Some(Instant::now());
        let (held, receipt) = writer
            .receive_blob_submission(
                id,
                body,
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
    let mut headers = head.cors_headers.unwrap_or_default().to_owned();
    if status == 401 {
        headers.push_str("WWW-Authenticate: Bearer\r\n");
    }
    write_response_with_headers(
        *reader.get_mut(),
        deadline,
        "PUT",
        status,
        JSON,
        json.to_string().as_bytes(),
        &headers,
    )?;
    Ok(true)
}

fn check_credential(
    result: crate::storage::Result<Result<[u8; 32], Denial>>,
) -> Result<[u8; 32], Failure> {
    result
        .map_err(|_| (503, "storage_unavailable"))?
        .map_err(|denial| match denial {
            Denial::Unauthorized => (401, "unauthorized"),
            Denial::Forbidden => (403, "forbidden"),
        })
}

fn receive_record(
    writer: &mut RecordWriter,
    body: Body<'_, impl Read>,
    bearer: Option<&str>,
    blob_receipt: Option<(&str, &str)>,
    deadline: Instant,
) -> Result<serde_json::Value, Failure> {
    let length = body.left;
    if length > crate::cbor::MAX_RECORD as u64 {
        return Err((413, "policy_limit"));
    }
    let mut bytes = vec![0; length as usize];
    let mut body = body;
    body.read_exact(&mut bytes)
        .map_err(|_| (400, "invalid_request"))?;
    let record = LocalRecord::check(&bytes, None).map_err(|error| match error {
        crate::Error::UnsupportedProfile => (415, "unsupported_profile"),
        crate::Error::UnsupportedKind => (415, "unsupported_kind"),
        crate::Error::InvalidSignature | crate::Error::WrongPublisher => (400, "invalid_signature"),
        _ => (400, "invalid_format"),
    })?;
    if let Some(bearer) = bearer {
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: record.identity().knowledge,
        };
        check_credential(writer.authorize_submission(bearer, Some(knowledge)))?;
    }
    remaining(deadline).map_err(|_| (503, "storage_unavailable"))?;
    let receipt = writer
        .receive_record_submission(&record, blob_receipt)
        .map_err(|error| match error {
            StorageError::InvalidBlobReceipt => (403, "forbidden"),
            _ => (503, "storage_unavailable"),
        })?;
    Ok(serde_json::json!({
        "api_version": "lngnb-http-1",
        "receipt_id": receipt.id,
        "receipt_secret": receipt.secret.as_str(),
        "object_kind": "record",
        "object_id": record.id().to_string(),
        "stage": "received",
        "persisted": true,
        "expires_at": null,
        "status_url": format!("receipts/{}", receipt.id)
    }))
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
                false,
            )
            .map(|parsed| (parsed.blob, parsed.length))
        };
        assert_eq!(check(""), Ok((Some(id), 1)));
        assert_eq!(check("Content-Encoding: identity\r\n"), Ok((Some(id), 1)));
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
                BlobPutMode::Open,
                false,
            )
            .err()
            .unwrap()
            .0,
            400
        );
    }
}
