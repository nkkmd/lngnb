//! 指定した同期元の現在の公開範囲から、署名に含まれるBlobを取得する。

use super::{
    SourceEndpoint,
    info::{self, Media},
    listing::Selection,
    transport::Timeouts,
};
use crate::id::Id;
use std::{path::Path, time::Instant};

pub(crate) fn fetch(
    source: &SourceEndpoint,
    ca: Option<&Path>,
    selection: Selection,
    id: Id,
    declared: u64,
    local_limit: u64,
) -> Result<Vec<u8>, info::Error> {
    let mut timeouts = Timeouts::default();
    let deadline = Instant::now() + timeouts.total;
    let remote = info::fetch(source, ca, timeouts)?;
    let limit = local_limit.min(remote.max_blob_bytes);
    if declared > limit {
        return Err(info::Error::PolicyLimit);
    }
    let limit = usize::try_from(limit).map_err(|_| info::Error::PolicyLimit)?;
    let route = format!(
        "blobs/{id}?scope={}&genesis_id={}",
        selection.scope.as_str(),
        selection.genesis,
    );
    timeouts.total = deadline.saturating_duration_since(Instant::now());
    if timeouts.total.is_zero() {
        return Err(info::Error::PolicyLimit);
    }
    info::get(source, ca, timeouts, &route, limit, Media::OctetStream)
}
