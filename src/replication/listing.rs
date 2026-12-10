//! Pull用Record ID一覧を、同一snapshotの範囲内で照合する。

use super::{
    SourceEndpoint,
    info::{self, API_VERSION, Error},
    transport::Timeouts,
};
use crate::{
    id::{Id, Kind},
    record::PROFILE,
    storage::listing::parse_token,
};
use serde_json::Value;
use std::{
    collections::HashSet,
    fmt::Write as _,
    path::Path,
    time::{Duration, Instant},
};

pub(crate) const MAX_IDS: usize = 10_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const JOB_TIME: Duration = Duration::from_secs(60);
pub const MAX_PAGE_SIZE: usize = crate::storage::listing::MAX_PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Public,
    Untrusted,
}

impl Scope {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "public" => Some(Self::Public),
            "untrusted" => Some(Self::Untrusted),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Untrusted => "untrusted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Metadata,
    WithPayloads,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "metadata" => Some(Self::Metadata),
            "with_payloads" => Some(Self::WithPayloads),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::WithPayloads => "with_payloads",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub knowledge: Id,
    pub genesis: Id,
    pub scope: Scope,
    pub mode: Mode,
}

pub fn fetch(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    timeouts: Timeouts,
    selection: Selection,
    page_size: usize,
) -> Result<Vec<Id>, Error> {
    let mut requests = Requests::start(source, ca, timeouts, selection, page_size)?;
    let page_size = requests.page_size;
    let mut ids: Vec<Id> = Vec::new();
    let mut after: Option<Position> = None;
    let mut cursors = HashSet::new();
    loop {
        let page = requests.page(page_size, after.as_ref(), ids.last().map(|id| id.bytes))?;
        if ids.len() + page.ids.len() > MAX_IDS {
            return Err(Error::PolicyLimit);
        }
        ids.extend(page.ids);
        let Some(next) = page.next else {
            return Ok(ids);
        };
        if ids.len() == MAX_IDS {
            return Err(Error::PolicyLimit);
        }
        if !cursors.insert(next.clone()) {
            return Err(Error::Malformed);
        }
        after = Some(Position {
            snapshot: page.snapshot,
            expiry: page.expiry,
            cursor: next,
        });
    }
}

pub(crate) struct Position {
    pub snapshot: String,
    pub expiry: String,
    pub cursor: String,
}

pub(crate) struct CheckedPage {
    pub snapshot: String,
    pub expiry: String,
    pub ids: Vec<Id>,
    pub next: Option<String>,
}

pub(crate) struct Requests<'a> {
    source: &'a SourceEndpoint,
    ca: Option<&'a Path>,
    timeouts: Timeouts,
    selection: Selection,
    deadline: Instant,
    total_bytes: usize,
    pub page_size: usize,
    pub max_page_size: usize,
}

impl<'a> Requests<'a> {
    pub(crate) fn start(
        source: &'a SourceEndpoint,
        ca: Option<&'a Path>,
        timeouts: Timeouts,
        selection: Selection,
        page_size: usize,
    ) -> Result<Self, Error> {
        if selection.knowledge.kind != Kind::Knowledge
            || selection.genesis.kind != Kind::Record
            || !(1..=MAX_PAGE_SIZE).contains(&page_size)
        {
            return Err(Error::Malformed);
        }
        let deadline = Instant::now() + JOB_TIME.min(timeouts.total);
        let (root, total_bytes) = request(source, ca, timeouts, deadline, "info", MAX_BYTES)?;
        let max_page_size = info::check_info(&root)?.max_page_size as usize;
        Ok(Self {
            source,
            ca,
            timeouts,
            selection,
            deadline,
            total_bytes,
            page_size: page_size.min(max_page_size),
            max_page_size,
        })
    }

    pub(crate) fn budget_reached(&self) -> bool {
        self.total_bytes > MAX_BYTES - 65536 || Instant::now() >= self.deadline
    }

    pub(crate) fn page(
        &mut self,
        page_size: usize,
        after: Option<&Position>,
        previous: Option<[u8; 32]>,
    ) -> Result<CheckedPage, Error> {
        let selection = self.selection;
        let mut route = format!(
            "knowledge/{}/records?genesis_id={}&scope={}&mode={}&page_size={page_size}",
            selection.knowledge,
            selection.genesis,
            selection.scope.as_str(),
            selection.mode.as_str(),
        );
        if let Some(after) = after {
            write!(
                route,
                "&snapshot_id={}&cursor={}",
                after.snapshot, after.cursor
            )
            .expect("String write");
        }
        if self.total_bytes == MAX_BYTES {
            return Err(Error::PolicyLimit);
        }
        let (root, bytes) = request(
            self.source,
            self.ca,
            self.timeouts,
            self.deadline,
            &route,
            MAX_BYTES - self.total_bytes,
        )?;
        self.total_bytes += bytes;
        let page = Page::check(&root, selection, page_size, previous)?;
        if after.is_some_and(|after| after.snapshot != page.snapshot || after.expiry != page.expiry)
        {
            return Err(Error::Malformed);
        }
        remaining(self.deadline)?;
        Ok(CheckedPage {
            snapshot: page.snapshot.to_owned(),
            expiry: page.expiry.to_owned(),
            ids: page.ids,
            next: page.next.map(str::to_owned),
        })
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let remain = deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        Err(Error::PolicyLimit)
    } else {
        Ok(remain)
    }
}

fn request(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    mut timeouts: Timeouts,
    deadline: Instant,
    route: &str,
    body_limit: usize,
) -> Result<(Value, usize), Error> {
    timeouts.total = timeouts.total.min(remaining(deadline)?);
    let result = info::get_json(source, ca, timeouts, route, body_limit);
    remaining(deadline)?;
    result
}

struct Page<'a> {
    snapshot: &'a str,
    expiry: &'a str,
    ids: Vec<Id>,
    next: Option<&'a str>,
}

impl<'a> Page<'a> {
    fn check(
        value: &'a Value,
        selection: Selection,
        page_size: usize,
        previous: Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        for (key, expected) in [
            ("api_version", API_VERSION),
            ("profile_id", PROFILE),
            ("scope", selection.scope.as_str()),
            ("mode", selection.mode.as_str()),
        ] {
            if value[key].as_str() != Some(expected) {
                return Err(Error::Malformed);
            }
        }
        for (key, expected) in [
            ("knowledge_id", selection.knowledge),
            ("genesis_record_id", selection.genesis),
        ] {
            let actual = value[key]
                .as_str()
                .and_then(|s| Id::parse(expected.kind, s).ok());
            if actual != Some(expected) {
                return Err(Error::Malformed);
            }
        }
        let snapshot = value["snapshot_id"]
            .as_str()
            .filter(|s| parse_token(s, "st1_").is_some())
            .ok_or(Error::Malformed)?;
        let expiry = value["expires_at"]
            .as_str()
            .filter(|s| valid_expiry(s))
            .ok_or(Error::Malformed)?;
        let complete = value["listing_complete"]
            .as_bool()
            .ok_or(Error::Malformed)?;
        let next = match value.get("next_cursor") {
            Some(Value::Null) if complete => None,
            Some(Value::String(cursor)) if !complete && parse_token(cursor, "cu1_").is_some() => {
                Some(cursor.as_str())
            }
            _ => return Err(Error::Malformed),
        };
        let records = value["record_ids"].as_array().ok_or(Error::Malformed)?;
        if records.len() > page_size || records.is_empty() && (next.is_some() || previous.is_some())
        {
            return Err(Error::Malformed);
        }
        let mut previous = previous;
        let mut ids = Vec::with_capacity(records.len());
        for item in records {
            let id = item
                .as_str()
                .and_then(|s| Id::parse(Kind::Record, s).ok())
                .ok_or(Error::Malformed)?;
            if previous.is_some_and(|before| before >= id.bytes) {
                return Err(Error::Malformed);
            }
            previous = Some(id.bytes);
            ids.push(id);
        }
        Ok(Self {
            snapshot,
            expiry,
            ids,
            next,
        })
    }
}

pub(crate) fn valid_expiry(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 24
        || !bytes
            .iter()
            .zip(b"dddd-dd-ddTdd:dd:dd.dddZ")
            .all(|(&actual, &pattern)| {
                if pattern == b'd' {
                    actual.is_ascii_digit()
                } else {
                    actual == pattern
                }
            })
    {
        return false;
    }
    let number = |start, end| value[start..end].parse::<u32>().expect("validated digits");
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => return false,
    };
    (1..=days).contains(&day) && number(11, 13) < 24 && number(14, 16) < 60 && number(17, 19) < 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_require_matching_scope_and_strict_raw_id_order() {
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: [3; 32],
        };
        let genesis = Id {
            kind: Kind::Record,
            bytes: [1; 32],
        };
        let revision = Id {
            kind: Kind::Record,
            bytes: [240; 32],
        };
        let selection = Selection {
            knowledge,
            genesis,
            scope: Scope::Public,
            mode: Mode::Metadata,
        };
        let valid = serde_json::json!({
            "api_version": API_VERSION, "profile_id": PROFILE,
            "knowledge_id": knowledge.to_string(), "genesis_record_id": genesis.to_string(),
            "scope": "public", "mode": "metadata",
            "snapshot_id": format!("st1_{}", "a".repeat(52)), "expires_at":"2028-02-29T10:11:12.345Z",
            "listing_complete":true, "next_cursor":null, "record_ids":[genesis.to_string(),revision.to_string()]
        });
        assert_eq!(
            Page::check(&valid, selection, 2, None).unwrap().ids,
            [genesis, revision]
        );
        assert!(Page::check(&valid, selection, 1, None).is_err());
        assert!(Page::check(&valid, selection, 2, Some(genesis.bytes)).is_err());
        for (key, value) in [
            ("api_version", "lngnb-http-2".into()),
            ("profile_id", "another".into()),
            ("knowledge_id", genesis.to_string().into()),
            ("genesis_record_id", revision.to_string().into()),
            ("scope", "untrusted".into()),
            ("mode", "with_payloads".into()),
            ("snapshot_id", format!("cu1_{}", "a".repeat(52)).into()),
            ("snapshot_id", format!("st1_{}b", "a".repeat(51)).into()),
            ("expires_at", "2027-02-29T10:11:12.345Z".into()),
            ("listing_complete", false.into()),
            ("next_cursor", format!("cu1_{}", "a".repeat(52)).into()),
            (
                "record_ids",
                serde_json::json!([revision.to_string(), genesis.to_string()]),
            ),
            (
                "record_ids",
                serde_json::json!([genesis.to_string(), genesis.to_string()]),
            ),
            ("record_ids", serde_json::json!([knowledge.to_string()])),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(Page::check(&invalid, selection, 2, None).is_err(), "{key}");
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("next_cursor");
        assert!(Page::check(&missing, selection, 2, None).is_err());
        missing["record_ids"] = serde_json::json!([]);
        missing["next_cursor"] = format!("cu1_{}", "a".repeat(52)).into();
        missing["listing_complete"] = false.into();
        assert!(Page::check(&missing, selection, 2, None).is_err());
    }
}
