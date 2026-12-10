//! 管理者が明示した同期範囲の確定一覧を保存する。

use super::*;
use crate::{record::PROFILE, replication::listing::Observation};

const MAX_LISTINGS: u32 = 1024;
pub(super) const SCHEMA: &str = "
CREATE TABLE replication_listings (
 source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
 mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
 snapshot TEXT NOT NULL CHECK(length(snapshot)=56),
 expires_at TEXT NOT NULL CHECK(length(expires_at)=24),
 observed_at TEXT NOT NULL CHECK(length(observed_at)=24),
 record_ids BLOB NOT NULL CHECK(length(record_ids)<=320000 AND length(record_ids)%32=0),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;";

pub(super) fn check_schema(conn: &Connection, version: i64) -> Result<()> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='replication_listings')",
        [],
        |row| row.get(0),
    )?;
    if present != (version == SCHEMA_VERSION) {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

impl RecordStore {
    /// 停止中の同じ排他を保持したまま、照合に使う同期元を返す。
    pub fn source_for_listing(&self, name: &SourceName) -> Result<Option<SourceRegistration>> {
        match self.startup_state()? {
            StartupState::Clean => (),
            StartupState::NeedsReview => return Err(StorageError::NeedsReview),
            StartupState::InspectionPending => return Err(StorageError::InspectionPending),
        }
        if cleanup::pending(&self.conn, self.limits.sql_inspection)? {
            return Err(StorageError::CleanupPending);
        }
        if source_registry::schema_version(&self.conn)? == PRE_REGISTRY_SCHEMA_VERSION {
            return Ok(None);
        }
        source_registry::load(&self.conn, name)
    }

    /// 全ページの照合結果を一つのトランザクションで確定する。
    pub fn save_source_listing(&mut self, name: &SourceName, listing: &Observation) -> Result<()> {
        let source = self
            .source_for_listing(name)?
            .ok_or(StorageError::Corrupt)?;
        if source.endpoint() != &listing.endpoint {
            return Err(StorageError::SourceNameConflict);
        }
        let ids: Vec<u8> = listing.ids.iter().flat_map(|id| id.bytes).collect();
        let capacity = self.capacity()?;
        let headroom = 65536 + 2 * ids.len() as u64;
        if capacity.available <= capacity.reserved_floor.saturating_add(headroom) {
            return Err(StorageError::Capacity);
        }
        let version = source_registry::schema_version(&self.conn)?;
        let selection = listing.selection;
        let scope = selection.scope.as_str();
        let mode = selection.mode.as_str();
        let tx = self.conn.transaction()?;
        if version == REGISTRY_SCHEMA_VERSION {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        let source_generation: i64 = tx.query_row(
            "SELECT generation FROM replication_sources WHERE name=?1",
            [name.as_str()],
            |row| row.get(0),
        )?;
        let count: u32 = tx.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM replication_listings LIMIT ?1)",
            [MAX_LISTINGS],
            |row| row.get(0),
        )?;
        let changed = tx.execute(
            "INSERT INTO replication_listings
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8,strftime('%Y-%m-%dT%H:%M:%fZ','now'),?9
             WHERE ?10 OR EXISTS (
                 SELECT 1 FROM replication_listings WHERE source_generation=?1 AND profile=?2
                 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6
             )
             ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode) DO UPDATE SET
                 snapshot=excluded.snapshot, expires_at=excluded.expires_at,
                 observed_at=excluded.observed_at, record_ids=excluded.record_ids",
            params![
                source_generation,
                PROFILE,
                &selection.knowledge.bytes,
                &selection.genesis.bytes,
                scope,
                mode,
                listing.snapshot,
                listing.expiry,
                ids,
                count < MAX_LISTINGS,
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::BudgetExceeded);
        }
        tx.commit()?;
        Ok(())
    }
}
