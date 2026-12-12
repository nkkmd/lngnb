//! 稼働中の一覧観測専用IPC。ローカル管理者が一範囲だけを指定する。

use super::*;
use crate::{
    id::{Id, Kind},
    replication::listing::{Mode, Scope, Selection},
    storage::SourceName,
};

pub(super) const NAME: &str = "admin-source-status.sock";
pub(super) const MAGIC: [u8; 4] = *b"LNS\x01";
pub(super) const SIZE: usize = 138;
pub(super) const MAX_REPLY: usize = 2048;
const QUERY_TIME: Duration = Duration::from_millis(200);

pub(super) fn encode(name: &SourceName, selection: Selection, seconds: u64) -> Option<[u8; SIZE]> {
    if selection.knowledge.kind != Kind::Knowledge
        || selection.genesis.kind != Kind::Record
        || seconds == 0
    {
        return None;
    }
    let mut bytes = [0; SIZE];
    let name = name.as_str().as_bytes();
    bytes[..name.len()].copy_from_slice(name);
    bytes[64..96].copy_from_slice(&selection.knowledge.bytes);
    bytes[96..128].copy_from_slice(&selection.genesis.bytes);
    bytes[128] = u8::from(selection.scope == Scope::Untrusted);
    bytes[129] = u8::from(selection.mode == Mode::WithPayloads);
    bytes[130..].copy_from_slice(&seconds.to_be_bytes());
    Some(bytes)
}

fn decode(bytes: &[u8; SIZE]) -> Option<(SourceName, Selection, u64)> {
    let end = bytes[..64].iter().position(|&b| b == 0).unwrap_or(64);
    if bytes[end..64].iter().any(|&b| b != 0) {
        return None;
    }
    let name = SourceName::parse(std::str::from_utf8(&bytes[..end]).ok()?)?;
    let selection = Selection {
        knowledge: Id {
            kind: Kind::Knowledge,
            bytes: bytes[64..96].try_into().ok()?,
        },
        genesis: Id {
            kind: Kind::Record,
            bytes: bytes[96..128].try_into().ok()?,
        },
        scope: match bytes[128] {
            0 => Scope::Public,
            1 => Scope::Untrusted,
            _ => return None,
        },
        mode: match bytes[129] {
            0 => Mode::Metadata,
            1 => Mode::WithPayloads,
            _ => return None,
        },
    };
    let seconds = u64::from_be_bytes(bytes[130..].try_into().ok()?);
    (seconds != 0).then_some((name, selection, seconds))
}

impl Listener {
    pub fn enable_source_status(&mut self) -> Result<()> {
        self.check_endpoint()?;
        match &self.access {
            Access::Write(writer) if !writer.failed => (),
            Access::Write(_) => return Err(Error::SessionFailed),
            _ => return Err(Error::WrongMode),
        }
        if self.source_status.is_some() {
            return Err(Error::EndpointExists);
        }
        self.source_status = Some(status::Endpoint::bind(
            self.access.store(),
            self.owner,
            NAME,
        )?);
        Ok(())
    }

    pub fn serve_source_status_if_pending(&self) -> Result<bool> {
        self.check_endpoint()?;
        let endpoint = self.source_status.as_ref().ok_or(Error::WrongMode)?;
        endpoint.check(self.access.store(), self.owner)?;
        let Some(mut stream) = endpoint.accept()? else {
            return Ok(false);
        };
        if authenticate(&stream, self.owner).is_err() {
            return Ok(true);
        }
        self.check_endpoint()?;
        endpoint.check(self.access.store(), self.owner)?;
        // 不正な要求やクライアント切断は、この読取り接続だけを閉じる。
        let _ = self.serve_source_status_request(&mut stream);
        Ok(true)
    }

    fn serve_source_status_request(&self, stream: &mut UnixStream) -> Result<()> {
        stream.set_nonblocking(true).map_err(|_| Error::Io)?;
        let deadline = Instant::now() + self.timeout.min(QUERY_TIME);
        let mut header = [0; 8];
        transfer(stream, &mut header, deadline)?;
        if header[..4] != MAGIC || header[4..] != (SIZE as u32).to_be_bytes() {
            return Err(Error::InvalidFrame);
        }
        let mut bytes = [0; SIZE];
        transfer(stream, &mut bytes, deadline)?;
        let (name, selection, seconds) = decode(&bytes).ok_or(Error::InvalidFrame)?;
        let Access::Write(writer) = &self.access else {
            return Err(Error::WrongMode);
        };
        if writer.failed {
            return Err(Error::SessionFailed);
        }

        let store = &writer.store;
        let mut budget = store.limits.sql_inspection;
        budget.elapsed = budget
            .elapsed
            .min(deadline.saturating_duration_since(Instant::now()));
        let observation = crate::storage::sql_inspection::run(&store.conn, budget, || {
            writer.observe_source_listing(&name, selection, seconds)
        })
        .map_err(|_| Error::SessionFailed)?;
        let body = if let Some(listing) = observation {
            // 応答時間を残し、未判定はnullとして一覧観測を返す。
            let remaining = deadline.saturating_duration_since(Instant::now());
            let work = budget
                .elapsed
                .min(remaining.saturating_sub(Duration::from_millis(30)));
            let mut coverage = None;
            let mut coverage_unavailable = false;
            if let Some(listed) = listing.listed_count.filter(|_| !work.is_zero()) {
                let work_deadline = Instant::now() + work;
                let query = crate::storage::sql_inspection::run(
                    &store.conn,
                    crate::storage::SqlInspectionBudget {
                        elapsed: work,
                        ..budget
                    },
                    || store.observe_runtime_coverage(&name, selection, listed, work_deadline),
                );
                match query {
                    Ok(result) => coverage = Some(result),
                    Err(StorageError::BudgetExceeded) => (),
                    Err(_) => coverage_unavailable = true,
                }
            }
            let payloads = if selection.mode == Mode::Metadata {
                serde_json::json!("not_requested")
            } else {
                serde_json::json!(coverage.as_ref().and_then(|c| c.payloads_complete))
            };
            let validation = coverage.as_ref().and_then(|value| value.validation).map(|counts| {
                serde_json::json!({"valid":counts.valid,"invalid":counts.invalid,"pending":counts.pending})
            });
            serde_json::json!({
                "outcome":"source_status_live",
                "name":name.as_str(),
                "knowledge_id":selection.knowledge.to_string(),
                "genesis_record_id":selection.genesis.to_string(),
                "scope":selection.scope.as_str(),
                "mode":selection.mode.as_str(),
                "listing_complete":listing.listed_count.is_some(),
                "listed_count":listing.listed_count,
                "coverage_unavailable":coverage_unavailable,
                "records_complete":coverage.as_ref().and_then(|c| c.records_complete),
                "payloads_complete":payloads,
                "validation_complete":coverage.as_ref().and_then(|c| c.validation_complete),
                "validation":validation,
                "missing_records":coverage.as_ref().and_then(|c| c.missing_records),
                "missing_payloads":coverage.as_ref().and_then(|c| c.missing_payloads),
                "freshness":{
                    "last_success_at":listing.last_success_at,
                    "last_attempt_at":listing.last_attempt_at,
                    "last_attempt_result":listing.last_attempt_result,
                    "reason":listing.last_attempt_reason,
                    "assessment":listing.assessment,
                    "age_seconds":listing.age_seconds,
                    "threshold_seconds":seconds,
                }
            })
            .to_string()
            .into_bytes()
        } else {
            Vec::new()
        };
        if body.len() > MAX_REPLY {
            return Err(Error::Policy);
        }
        header[4..].copy_from_slice(&((SIZE + body.len()) as u32).to_be_bytes());
        send_all(stream, &header, deadline)?;
        send_all(stream, &bytes, deadline)?;
        send_all(stream, &body, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_query_frame_checks_exact_scope_and_padding() {
        let name = SourceName::parse("library").unwrap();
        let selection = Selection {
            knowledge: Id {
                kind: Kind::Knowledge,
                bytes: [1; 32],
            },
            genesis: Id {
                kind: Kind::Record,
                bytes: [2; 32],
            },
            scope: Scope::Untrusted,
            mode: Mode::WithPayloads,
        };
        let encoded = encode(&name, selection, 42).unwrap();
        assert_eq!(decode(&encoded), Some((name, selection, 42)));
        for (offset, byte) in [(0, b'/'), (63, b'x'), (128, 2), (129, 2), (137, 0)] {
            let mut bad = encoded;
            bad[offset] = byte;
            assert!(decode(&bad).is_none());
        }
    }
}
