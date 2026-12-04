//! 未確認公開された候補Genesisの固定一覧。
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CandidateListing {
    pub knowledge: Id,
    pub page_size: usize,
}

pub(in crate::storage) struct CandidateSnapshot {
    query: CandidateListing,
    token: Token,
    deadline: Instant,
    items: Vec<Candidate>,
    cursors: Vec<Token>,
}

struct Candidate {
    genesis: Id,
    namespace: Token,
    generation: i64,
    epoch: i64,
    revisions: Vec<Token>,
    truncated: bool,
}

impl CandidateSnapshot {
    pub(super) fn bytes(&self) -> usize {
        SNAPSHOT_OVERHEAD
            + self.items.capacity() * std::mem::size_of::<Candidate>()
            + 32 * (self.cursors.capacity()
                + self
                    .items
                    .iter()
                    .map(|item| item.revisions.capacity())
                    .sum::<usize>())
    }

    pub(super) fn is_live(&self, now: Instant) -> bool {
        now < self.deadline
    }

    fn page(&self, cursor: Option<Token>) -> Page {
        let index = match cursor {
            None => 0,
            Some(token) => match self.cursors.iter().position(|&cursor| cursor == token) {
                Some(index) => index + 1,
                None => return Page::Invalid,
            },
        };
        let start = index * self.query.page_size;
        let end = (start + self.query.page_size).min(self.items.len());
        let items: Vec<_> = self.items[start..end]
            .iter()
            .map(|item| {
                let revisions: Vec<_> = item
                    .revisions
                    .iter()
                    .map(|&bytes| {
                        Id {
                            kind: Kind::Record,
                            bytes,
                        }
                        .to_string()
                    })
                    .collect();
                serde_json::json!({
                    "genesis_record_id": item.genesis.to_string(),
                    "trust_anchor": "untrusted",
                    "local_state": {
                        "namespace": encode("ns1_", &item.namespace),
                        "generation": item.generation.to_string(),
                        "scope": "untrusted",
                        "candidate_genesis_id": item.genesis.to_string()
                    },
                    "revision_ids": revisions,
                    "revision_ids_truncated": item.truncated
                })
            })
            .collect();
        Page::Available(
            serde_json::json!({
                "api_version": "lngnb-http-1",
                "knowledge_id": self.query.knowledge.to_string(),
                "items": items,
                "snapshot_id": encode("st1_", &self.token),
                "next_cursor": self.cursors.get(index).map(|cursor| encode("cu1_", cursor))
            })
            .to_string(),
        )
    }
}

impl RecordWriter {
    pub(crate) fn candidate_page(
        &mut self,
        query: CandidateListing,
        token: Option<Token>,
        cursor: Option<Token>,
        gate: DistributionGate,
    ) -> Result<Page> {
        if gate == DistributionGate::Closed
            || self.failed
            || !self.began_clean
            || self.publication_block.is_some()
            || self.store.blob_recovery.needs_review()
        {
            self.candidate_listings.clear();
            self.catalog_listings.clear();
            return Ok(if token.is_some() {
                Page::Invalid
            } else {
                Page::Hidden
            });
        }
        if !(1..=MAX_PAGE_SIZE).contains(&query.page_size) || (cursor.is_some() && token.is_none())
        {
            return Ok(Page::Invalid);
        }
        self.expire_listings();
        let existing = match token {
            Some(token) => match self
                .candidate_listings
                .iter()
                .position(|snapshot| snapshot.query == query && snapshot.token == token)
            {
                Some(index) => Some(index),
                None => return Ok(Page::Invalid),
            },
            None => None,
        };
        let result = (|| {
            let tx = self.store.conn.unchecked_transaction()?;
            let data = sql_inspection::run(&tx, self.store.limits.sql_inspection, || {
                if let Some(index) = existing {
                    let snapshot = &self.candidate_listings[index];
                    for item in &snapshot.items {
                        let Some((namespace, _, epoch)) =
                            self.store
                                .candidate_scope(&tx, query.knowledge, item.genesis)?
                        else {
                            return Ok((None, None));
                        };
                        if namespace != item.namespace || epoch != item.epoch {
                            return Ok((None, None));
                        }
                    }
                    return Ok((
                        snapshot
                            .is_live(Instant::now())
                            .then(|| snapshot.page(cursor)),
                        None,
                    ));
                }
                let Some(snapshot) = self.new_candidate_snapshot(&tx, query)? else {
                    return Ok((Some(Page::Hidden), None));
                };
                Ok((Some(snapshot.page(None)), Some(snapshot)))
            })?;
            tx.commit()?;
            Ok(data)
        })();
        if result.is_err()
            && !matches!(
                result,
                Err(StorageError::BudgetExceeded | StorageError::RandomUnavailable)
            )
        {
            self.failed = true;
        }
        let (page, snapshot) = result?;
        if let Some(snapshot) = snapshot {
            self.candidate_listings.push(snapshot);
        }
        let Some(page) = page else {
            if let Some(index) = existing {
                self.candidate_listings.swap_remove(index);
            }
            return Ok(Page::Invalid);
        };
        Ok(page)
    }

    fn new_candidate_snapshot(
        &self,
        tx: &Transaction<'_>,
        query: CandidateListing,
    ) -> Result<Option<CandidateSnapshot>> {
        let mut scopes = tx.prepare(
            "SELECT DISTINCT visible_scope FROM disclosure_records
             WHERE knowledge_id=?1 AND visible_scope>X'' ORDER BY visible_scope",
        )?;
        let mut scopes = scopes.query([query.knowledge.bytes])?;
        let mut revisions = tx.prepare(
            "SELECT record_id FROM disclosure_records WHERE knowledge_id=?1
             AND visible_scope=?2 AND genesis=?2 AND record_id<>?2
             ORDER BY record_id LIMIT ?3",
        )?;
        let mut items = Vec::new();
        let mut available_ids = self.store.limits.listing_ids as usize;
        let mut available_bytes = None;
        let mut revision_capacity = 0;
        while let Some(scope) = scopes.next()? {
            let genesis = Id {
                kind: Kind::Record,
                bytes: scope.get(0)?,
            };
            let Some((namespace, generation, epoch)) =
                self.store.candidate_scope(tx, query.knowledge, genesis)?
            else {
                continue;
            };
            let available = match available_bytes {
                Some(bytes) => bytes,
                None => *available_bytes.insert(self.remaining_listing_budget()?),
            };
            if available_ids == 0 {
                return Err(StorageError::BudgetExceeded);
            }
            let revision_ids = revisions
                .query_map(
                    params![query.knowledge.bytes, genesis.bytes, MAX_PAGE_SIZE + 1],
                    |row| row.get(0),
                )?
                .collect::<rusqlite::Result<Vec<Token>>>()?;
            let truncated = revision_ids.len() > MAX_PAGE_SIZE;
            let revisions: Vec<_> = revision_ids.into_iter().take(MAX_PAGE_SIZE).collect();
            available_ids = available_ids
                .checked_sub(1 + revisions.len())
                .ok_or(StorageError::BudgetExceeded)?;
            revision_capacity += revisions.capacity();
            items.push(Candidate {
                genesis,
                namespace,
                generation,
                epoch,
                revisions,
                truncated,
            });
            let cursor_count = (items.len() - 1) / query.page_size;
            if SNAPSHOT_OVERHEAD
                + items.capacity() * std::mem::size_of::<Candidate>()
                + 32 * (revision_capacity + cursor_count)
                > available
            {
                return Err(StorageError::BudgetExceeded);
            }
        }
        if items.is_empty() {
            return Ok(None);
        }
        let mut cursors = vec![[0; 32]; (items.len() - 1) / query.page_size];
        getrandom::getrandom(cursors.as_flattened_mut())
            .map_err(|_| StorageError::RandomUnavailable)?;
        Ok(Some(CandidateSnapshot {
            query,
            token: random()?,
            deadline: Instant::now() + TTL,
            items,
            cursors,
        }))
    }
}

impl RecordStore {
    fn candidate_scope(
        &self,
        tx: &Transaction<'_>,
        knowledge: Id,
        genesis: Id,
    ) -> Result<Option<(Token, i64, i64)>> {
        let Some((_, namespace, generation)) = self.current_disclosure(
            tx,
            knowledge,
            FixedRecordScope::Untrusted {
                genesis_id: genesis,
            },
            &genesis.bytes,
        )?
        else {
            return Ok(None);
        };
        let epoch = tx.query_row(
            "SELECT disclosure_epoch FROM record_listing_members
             WHERE knowledge_id=?1 AND genesis=?2 AND visible_scope=?2 LIMIT 1",
            params![knowledge.bytes, genesis.bytes],
            |row| row.get(0),
        )?;
        Ok(Some((namespace, generation, epoch)))
    }
}
