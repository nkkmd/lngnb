//! 確定一覧の子Revisionを起点とする親探索を、署名済みの辺ごとに進める。

use super::*;
use std::time::Instant;

const DEPTH_PER_JOB: u32 = 32;

pub(in crate::storage) const PARENT_SCHEMA: &str = "
CREATE TABLE replication_parent_frontier (
 source_generation INTEGER NOT NULL,
 profile TEXT NOT NULL,
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 scope TEXT NOT NULL,
 mode TEXT NOT NULL,
 root_id BLOB NOT NULL CHECK(length(root_id)=32),
 record_id BLOB NOT NULL CHECK(length(record_id)=32),
 depth INTEGER NOT NULL CHECK(depth BETWEEN 0 AND 100000),
 kind INTEGER NOT NULL CHECK(kind IN (0,1)),
 state INTEGER NOT NULL CHECK(state IN (0,1,2,3)),
 PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id),
 FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
 REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
) STRICT;
CREATE INDEX replication_parent_ready
 ON replication_parent_frontier
 (source_generation,profile,knowledge,genesis,scope,mode,root_id,state,depth,kind,record_id);
CREATE INDEX replication_parent_expanded
 ON replication_parent_frontier
 (source_generation,profile,knowledge,genesis,scope,mode,record_id,state);";

pub enum ParentStep {
    Stored {
        id: Id,
        depth: u32,
    },
    Waiting {
        id: Id,
        depth: u32,
        reason: String,
        next_attempt_unix: Option<i64>,
    },
    Partial {
        depth: u32,
    },
    Drained,
    Rejected,
}

struct Entry {
    id: Id,
    depth: u32,
    kind: RecordKind,
}

fn encode_kind(kind: RecordKind) -> u32 {
    match kind {
        RecordKind::Genesis => 0,
        RecordKind::Revision => 1,
    }
}

fn add(tx: &Transaction<'_>, key: &ScopeKey, root: Id, entry: &Entry) -> Result<usize> {
    let args = key.record_params(&root.bytes);
    let [source, profile, knowledge, genesis, scope, mode, root] = args;
    Ok(tx.execute(
        "INSERT INTO replication_parent_frontier VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,0)
         ON CONFLICT(source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id)
         DO NOTHING",
        params![
            source,
            profile,
            knowledge,
            genesis,
            scope,
            mode,
            root,
            entry.id.bytes,
            entry.depth,
            encode_kind(entry.kind)
        ],
    )?)
}

pub(super) fn prepare_schema(tx: &Transaction<'_>, version: i64) -> Result<()> {
    if version < PARENT_FRONTIER_SCHEMA_VERSION {
        upgrade(tx, version)?;
        tx.execute_batch(PARENT_SCHEMA)?;
        tx.pragma_update(None, "user_version", PARENT_FRONTIER_SCHEMA_VERSION)?;
    }
    Ok(())
}

pub(super) fn clear(tx: &Transaction<'_>, key: &ScopeKey) -> Result<()> {
    tx.execute(
        "DELETE FROM replication_parent_frontier WHERE source_generation=?1 AND profile=?2
         AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
        key.params(),
    )?;
    Ok(())
}

pub(super) fn expanded(conn: &Connection, key: &ScopeKey, id: Id) -> Result<bool> {
    if source_registry::schema_version(conn)? < PARENT_FRONTIER_SCHEMA_VERSION {
        return Ok(false);
    }
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM replication_parent_frontier WHERE source_generation=?1
         AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6
         AND record_id=?7 AND state IN (1,3) AND kind=1)",
        key.record_params(&id.bytes),
        |row| row.get(0),
    )?)
}

fn next(conn: &Connection, key: &ScopeKey, root: Id, has_genesis: bool) -> Result<Option<Entry>> {
    let now = retry::clock(conn)?;
    let [source, profile, knowledge, genesis, scope, mode, root] = key.record_params(&root.bytes);
    let entry = conn
        .query_row(
            "SELECT f.record_id,f.depth,f.kind FROM replication_parent_frontier f
         LEFT JOIN replication_record_attempts a
           ON a.source_generation=f.source_generation AND a.profile=f.profile
           AND a.knowledge=f.knowledge AND a.genesis=f.genesis AND a.scope=f.scope
           AND a.mode=f.mode AND a.record_id=f.record_id
         WHERE f.source_generation=?1 AND f.profile=?2 AND f.knowledge=?3 AND f.genesis=?4
           AND f.scope=?5 AND f.mode=?6 AND f.root_id=?7 AND f.state IN (0,?9)
           AND (a.record_id IS NULL OR (a.last_at<=?8 AND a.next_at<=?8)
                OR EXISTS(SELECT 1 FROM records r WHERE r.id=f.record_id))
         ORDER BY f.depth,f.kind,f.record_id LIMIT 1",
            params![
                source,
                profile,
                knowledge,
                genesis,
                scope,
                mode,
                root,
                now,
                if has_genesis { 3 } else { 0 }
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, u32>(2)?)),
        )
        .optional()?;
    entry
        .map(|(bytes, depth, kind)| {
            let kind = match kind {
                0 => RecordKind::Genesis,
                1 => RecordKind::Revision,
                _ => return Err(StorageError::Corrupt),
            };
            Ok(Entry {
                id: Id {
                    kind: Kind::Record,
                    bytes,
                },
                depth,
                kind,
            })
        })
        .transpose()
}

fn settled(conn: &Connection, key: &ScopeKey, root: Id) -> Result<ParentStep> {
    let waiting = conn
        .query_row(
            "SELECT f.record_id,f.depth,a.reason,a.next_at FROM replication_parent_frontier f
         JOIN replication_record_attempts a
           ON a.source_generation=f.source_generation AND a.profile=f.profile
           AND a.knowledge=f.knowledge AND a.genesis=f.genesis AND a.scope=f.scope
           AND a.mode=f.mode AND a.record_id=f.record_id
         WHERE f.source_generation=?1 AND f.profile=?2 AND f.knowledge=?3 AND f.genesis=?4
           AND f.scope=?5 AND f.mode=?6 AND f.root_id=?7 AND f.state=0
         ORDER BY f.depth,f.kind,f.record_id LIMIT 1",
            key.record_params(&root.bytes),
            |row| {
                Ok(ParentStep::Waiting {
                    id: Id {
                        kind: Kind::Record,
                        bytes: row.get(0)?,
                    },
                    depth: row.get(1)?,
                    reason: row.get(2)?,
                    next_attempt_unix: row.get(3)?,
                })
            },
        )
        .optional()?;
    if let Some(waiting) = waiting {
        return Ok(waiting);
    }
    let state: u32 = conn.query_row(
        "SELECT coalesce(min(CASE state WHEN 0 THEN 0 WHEN 3 THEN 0 WHEN 2 THEN 1 ELSE 2 END),2)
         FROM replication_parent_frontier WHERE source_generation=?1 AND profile=?2
         AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6 AND root_id=?7",
        key.record_params(&root.bytes),
        |row| row.get(0),
    )?;
    match state {
        1 => Ok(ParentStep::Rejected),
        2 => Ok(ParentStep::Drained),
        _ => Err(StorageError::Corrupt),
    }
}

pub(super) fn has_frontier(conn: &Connection, key: &ScopeKey, root: Id) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM replication_parent_frontier WHERE source_generation=?1
         AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6 AND root_id=?7)",
        key.record_params(&root.bytes),
        |row| row.get(0),
    )?)
}

pub(super) fn reclaim_drained(tx: &Transaction<'_>, key: &ScopeKey, root: Id) -> Result<()> {
    tx.execute(
        "DELETE FROM replication_parent_frontier WHERE source_generation=?1
         AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6
         AND root_id=?7 AND state=1",
        key.record_params(&root.bytes),
    )?;
    Ok(())
}

pub(super) fn next_retry_for_root(
    conn: &Connection,
    key: &ScopeKey,
    root: Id,
) -> Result<Option<i64>> {
    Ok(conn.query_row(
        "SELECT min(a.next_at) FROM replication_parent_frontier f
         JOIN replication_record_attempts a
           ON a.source_generation=f.source_generation AND a.profile=f.profile
           AND a.knowledge=f.knowledge AND a.genesis=f.genesis AND a.scope=f.scope
           AND a.mode=f.mode AND a.record_id=f.record_id
         WHERE f.source_generation=?1 AND f.profile=?2 AND f.knowledge=?3 AND f.genesis=?4
           AND f.scope=?5 AND f.mode=?6 AND f.root_id=?7 AND f.state=0",
        key.record_params(&root.bytes),
        |row| row.get(0),
    )?)
}

enum Expansion {
    Checked = 1,
    Rejected = 2,
    AwaitingPublisher = 3,
}

fn update(
    tx: &Transaction<'_>,
    key: &ScopeKey,
    root: Id,
    entry: &Entry,
    state: Expansion,
) -> Result<()> {
    let [source, profile, knowledge, genesis, scope, mode, root] = key.record_params(&root.bytes);
    let count = tx.execute(
        "UPDATE replication_parent_frontier SET state=?9 WHERE source_generation=?1
         AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6
         AND root_id=?7 AND record_id=?8 AND state IN (0,3)",
        params![
            source,
            profile,
            knowledge,
            genesis,
            scope,
            mode,
            root,
            entry.id.bytes,
            state as u32
        ],
    )?;
    if count != 1 {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

impl RecordStore {
    /// 一度に高々一件だけ転送し、検査できた親の展開位置を保存する。
    pub fn run_source_parent_step(
        self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        root: Id,
    ) -> std::result::Result<ParentStep, ListedRecordError> {
        self.run_parent_step_with(source, ca, selection, root, false, |_, _| Ok(()))
    }

    pub(super) fn run_parent_step_with(
        mut self,
        source: &SourceRegistration,
        ca: Option<&Path>,
        selection: Selection,
        root: Id,
        reject_wrong_root: bool,
        finish: impl FnOnce(&mut Self, &ParentStep) -> Result<()>,
    ) -> std::result::Result<ParentStep, ListedRecordError> {
        let deadline = Instant::now() + Timeouts::default().total;
        let key = self.source_scope(source, selection)?;
        let ids = complete_listing_ids(&self.conn, &key)?.ok_or(ListedRecordError::NoListing)?;
        if root.kind != Kind::Record || ids.binary_search(&root.bytes).is_err() {
            return Err(ListedRecordError::NotListed);
        }
        let record = self
            .record(root)?
            .ok_or(ListedRecordError::ChildNotStored)?;
        let root_error = match remote_record::check_scope(&record, selection) {
            Ok(()) if record.kind() == RecordKind::Revision => None,
            Ok(()) => Some(ListedRecordError::NotRequiredParent),
            Err(remote_record::Error::ScopeMismatch) => {
                Some(remote_record::Error::ScopeMismatch.into())
            }
            Err(error) => return Err(error.into()),
        };
        if let Some(error) = root_error {
            if reject_wrong_root {
                let result = ParentStep::Rejected;
                finish(&mut self, &result)?;
                return Ok(result);
            }
            return Err(error);
        }

        let version = source_registry::schema_version(&self.conn)?;
        self.listing_write_capacity(version, 256)?;
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        prepare_schema(&tx, version)?;
        let used: usize = tx
            .query_row(
                "SELECT count(*) FROM replication_parent_frontier WHERE source_generation=?1
             AND profile=?2 AND knowledge=?3 AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
                |row| row.get(0),
            )
            .map_err(StorageError::from)?;
        let mut available = MAX_RETAINED_IDS
            .checked_sub(used)
            .ok_or(StorageError::Corrupt)?;
        let added = add(
            &tx,
            &key,
            root,
            &Entry {
                id: root,
                depth: 0,
                kind: RecordKind::Revision,
            },
        )?;
        available = available
            .checked_sub(added)
            .ok_or(StorageError::BudgetExceeded)?;
        tx.commit().map_err(StorageError::from)?;

        let genesis = self.record(selection.genesis)?;
        if let Some(genesis) = &genesis {
            if record.check_genesis(genesis).is_err() {
                let result = ParentStep::Rejected;
                finish(&mut self, &result)?;
                return Ok(result);
            }
        }
        let mut depth_limit = None;
        let mut ids_remaining = listing::MAX_IDS;
        let result = loop {
            let Some(entry) = next(&self.conn, &key, root, genesis.is_some())? else {
                break settled(&self.conn, &key, root)?;
            };
            let limit = *depth_limit.get_or_insert(entry.depth.saturating_add(DEPTH_PER_JOB));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || ids_remaining == 0 || entry.depth >= limit {
                break ParentStep::Partial { depth: entry.depth };
            }
            ids_remaining -= 1;
            let record = if entry.id == root {
                Some(&record)
            } else {
                None
            };
            let loaded;
            let record = match record {
                Some(record) => record,
                None => {
                    loaded = self.record(entry.id)?;
                    let Some(record) = &loaded else {
                        self.fetch_record_with_attempt(
                            source,
                            ca,
                            &key,
                            entry.id,
                            FetchPolicy {
                                expected_kind: Some(entry.kind),
                                deadline: Some(deadline),
                                ..Default::default()
                            },
                        )?;
                        return Ok(ParentStep::Stored {
                            id: entry.id,
                            depth: entry.depth,
                        });
                    };
                    record
                }
            };
            let valid = check_parent(record, selection, entry.kind, genesis.as_ref()).is_ok();
            let parents = if valid {
                record.parents().map_err(remote_record::Error::Record)?
            } else {
                Vec::new()
            };
            let dependencies = if valid && entry.kind == RecordKind::Revision {
                1 + parents.len()
            } else {
                0
            };
            let Some(ids_left) = ids_remaining.checked_sub(dependencies) else {
                break ParentStep::Partial { depth: entry.depth };
            };
            ids_remaining = ids_left;
            if Instant::now() >= deadline {
                break ParentStep::Partial { depth: entry.depth };
            }
            self.listing_write_capacity(PARENT_FRONTIER_SCHEMA_VERSION, 256 * dependencies)?;
            let tx = self.conn.transaction().map_err(StorageError::from)?;
            let mut added = 0;
            if valid && entry.kind == RecordKind::Revision {
                let depth = entry
                    .depth
                    .checked_add(1)
                    .ok_or(StorageError::BudgetExceeded)?;
                let origin = Entry {
                    id: selection.genesis,
                    depth,
                    kind: RecordKind::Genesis,
                };
                added += add(&tx, &key, root, &origin)?;
                for bytes in parents
                    .into_iter()
                    .filter(|bytes| *bytes != selection.genesis.bytes)
                {
                    let id = Id {
                        kind: Kind::Record,
                        bytes,
                    };
                    added += add(
                        &tx,
                        &key,
                        root,
                        &Entry {
                            id,
                            depth,
                            kind: RecordKind::Revision,
                        },
                    )?;
                }
            }
            available = available
                .checked_sub(added)
                .ok_or(StorageError::BudgetExceeded)?;
            let expansion = if !valid {
                Expansion::Rejected
            } else if entry.kind == RecordKind::Revision && genesis.is_none() {
                Expansion::AwaitingPublisher
            } else {
                Expansion::Checked
            };
            update(&tx, &key, root, &entry, expansion)?;
            tx.commit().map_err(StorageError::from)?;
        };
        finish(&mut self, &result)?;
        Ok(result)
    }
}
