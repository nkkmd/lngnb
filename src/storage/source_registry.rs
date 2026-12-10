//! 停止中の管理操作で同期元一件を確定する。

use super::*;
use crate::replication::{AddressClass, SourceEndpoint};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

const MAX_SOURCES: u32 = 1024;
const MAX_PERMITTED: usize = 32;
const MAX_URL: usize = 4096;
pub(super) const SCHEMA: &str = "
CREATE TABLE replication_sources (
 name TEXT PRIMARY KEY NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
 url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 4096),
 permitted TEXT NOT NULL CHECK(length(permitted)<=1279),
 generation INTEGER NOT NULL UNIQUE REFERENCES history(generation)
) STRICT;";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceName(String);

impl SourceName {
    pub fn parse(value: &str) -> Option<Self> {
        (!value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        .then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRegistration {
    name: SourceName,
    endpoint: SourceEndpoint,
}

impl SourceRegistration {
    pub fn check(
        name: SourceName,
        url: &str,
        internal: &[IpAddr],
        loopback: &[IpAddr],
    ) -> Option<Self> {
        if url.len() > MAX_URL || internal.len().saturating_add(loopback.len()) > MAX_PERMITTED {
            return None;
        }
        let endpoint = SourceEndpoint::check(url, internal, loopback)?;
        if endpoint.canonical_base_url().len() > MAX_URL {
            return None;
        }
        Some(Self { name, endpoint })
    }

    pub fn name(&self) -> &SourceName {
        &self.name
    }

    pub fn url(&self) -> String {
        self.endpoint.canonical_base_url()
    }

    pub fn permitted_ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.endpoint.permitted_ips()
    }

    pub fn endpoint(&self) -> &SourceEndpoint {
        &self.endpoint
    }

    fn encoded_ips(&self) -> String {
        self.permitted_ips()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// 既存の同一設定は再利用する。名前の付け替え・再採用は別操作。
    pub fn register_stopped(&self, path: &Path) -> Result<bool> {
        let mut store = RecordStore::open(path, Limits::default())?;
        match store.startup_state()? {
            StartupState::Clean => (),
            StartupState::NeedsReview => return Err(StorageError::NeedsReview),
            StartupState::InspectionPending => return Err(StorageError::InspectionPending),
        }
        if cleanup::pending(&store.conn, store.limits.sql_inspection)? {
            return Err(StorageError::CleanupPending);
        }
        let version = schema_version(&store.conn)?;
        if version >= REGISTRY_SCHEMA_VERSION {
            if let Some(existing) = load(&store.conn, &self.name)? {
                return if *self == existing {
                    Ok(false)
                } else {
                    Err(StorageError::SourceNameConflict)
                };
            }
            let count: u32 = store.conn.query_row(
                "SELECT count(*) FROM (SELECT 1 FROM replication_sources LIMIT ?1)",
                [MAX_SOURCES],
                |row| row.get(0),
            )?;
            if count >= MAX_SOURCES {
                return Err(StorageError::BudgetExceeded);
            }
        }
        let capacity = store.capacity()?;
        if capacity.available <= capacity.reserved_floor.saturating_add(65536) {
            return Err(StorageError::Capacity);
        }
        let tx = store.conn.transaction()?;
        if version == PRE_REGISTRY_SCHEMA_VERSION {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", REGISTRY_SCHEMA_VERSION)?;
        }
        let url = self.url();
        let permitted = self.encoded_ips();
        advance(&tx)?;
        audit(
            &tx,
            None,
            "clean",
            "clean",
            &reason(&self.name, &url, &permitted),
        )?;
        tx.execute(
            "INSERT INTO replication_sources(name,url,permitted,generation)
             SELECT ?1,?2,?3,generation FROM storage_state WHERE singleton=1",
            params![self.name.as_str(), url, permitted],
        )?;
        tx.commit()?;
        store
            .conn
            .close()
            .map_err(|(_, error)| StorageError::Sql(error))?;
        Ok(true)
    }

    pub fn read_stopped(path: &Path, name: &SourceName) -> Result<Option<Self>> {
        RecordStore::read_stopped_snapshot(path, |conn| {
            if schema_version(conn)? == PRE_REGISTRY_SCHEMA_VERSION {
                return Ok(None);
            }
            load(conn, name)
        })
    }
}

pub(super) fn schema_version(conn: &Connection) -> Result<i64> {
    Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

pub(super) fn check_schema(conn: &Connection, version: i64) -> Result<()> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='replication_sources')",
        [], |row| row.get(0),
    )?;
    if present != (version >= REGISTRY_SCHEMA_VERSION) {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

fn reason(name: &SourceName, url: &str, ips: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(url);
    digest.update(b"\0");
    digest.update(ips);
    format!(
        "source_registered_local_only:{}:{:x}",
        name.as_str(),
        digest.finalize()
    )
}

pub(super) fn load(conn: &Connection, name: &SourceName) -> Result<Option<SourceRegistration>> {
    let row: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT s.url,s.permitted,h.reason FROM replication_sources s
         LEFT JOIN history h ON h.generation=s.generation AND h.new_state='clean'
           AND h.old_state='clean' AND h.target IS NULL AND h.rules='lngnb-validation-1'
         WHERE s.name=?1",
            [name.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((url, permitted, audit_reason)) = row else {
        return Ok(None);
    };
    if url.len() > MAX_URL || permitted.len() > 1279 {
        return Err(StorageError::Corrupt);
    }
    let (mut internal, mut loopback) = (Vec::new(), Vec::new());
    for ip in permitted.split_terminator(',') {
        let ip = ip.parse::<IpAddr>().map_err(|_| StorageError::Corrupt)?;
        match AddressClass::classify(ip) {
            AddressClass::Internal => internal.push(ip),
            AddressClass::Loopback => loopback.push(ip),
            _ => return Err(StorageError::Corrupt),
        }
    }
    let source = SourceRegistration::check(name.clone(), &url, &internal, &loopback)
        .ok_or(StorageError::Corrupt)?;
    if source.url() != url
        || source.encoded_ips() != permitted
        || audit_reason.as_deref() != Some(&reason(name, &url, &permitted))
    {
        return Err(StorageError::Corrupt);
    }
    Ok(Some(source))
}
