//! 固定Recordを、指定した同期範囲と受信側の規則で照合する。

use super::{
    SourceEndpoint,
    info::{self, Media},
    listing::Selection,
    transport::Timeouts,
};
use crate::{cbor::MAX_RECORD, id::Id, record::LocalRecord};
use std::{path::Path, time::Instant};

#[derive(Debug)]
pub enum Error {
    Remote(info::Error),
    Record(crate::Error),
    ScopeMismatch,
}

impl From<info::Error> for Error {
    fn from(error: info::Error) -> Self {
        Self::Remote(error)
    }
}

pub(crate) fn fetch(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    selection: Selection,
    id: Id,
    job_deadline: Option<Instant>,
) -> Result<LocalRecord, Error> {
    let mut timeouts = Timeouts::default();
    let start = Instant::now();
    let deadline = job_deadline.map_or(start + timeouts.total, |limit| {
        limit.min(start + timeouts.total)
    });
    timeouts.total = deadline.saturating_duration_since(start);
    if timeouts.total.is_zero() {
        return Err(info::Error::PolicyLimit.into());
    }
    let info = info::fetch(source, ca, timeouts)?;
    let route = format!(
        "records/{id}?scope={}&genesis_id={}",
        selection.scope.as_str(),
        selection.genesis,
    );
    timeouts.total = deadline.saturating_duration_since(Instant::now());
    if timeouts.total.is_zero() {
        return Err(info::Error::PolicyLimit.into());
    }
    let limit = info.max_record_bytes.min(MAX_RECORD as u64) as usize;
    let bytes = info::get(source, ca, timeouts, &route, limit, Media::Cbor)?;
    let record = LocalRecord::check(&bytes, Some(id)).map_err(Error::Record)?;
    check_scope(&record, selection)?;
    Ok(record)
}

pub(crate) fn check_scope(record: &LocalRecord, selection: Selection) -> Result<(), Error> {
    if record.identity().knowledge != selection.knowledge.bytes
        || record.genesis().map_err(Error::Record)? != selection.genesis.bytes
    {
        return Err(Error::ScopeMismatch);
    }
    Ok(())
}
