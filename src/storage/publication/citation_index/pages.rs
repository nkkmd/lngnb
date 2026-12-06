//! A4.5: 固定版の引用一覧と、公開縮小で失効する継続ページ。
use super::*;
use crate::storage::listing::{MAX_PAGE_SIZE, Page, SNAPSHOT_OVERHEAD, TTL, Token, encode, random};
use std::mem::size_of;

type Epoch = (Token, i64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CitationQuery {
    pub reference: FixedReference,
    pub direction: CitationDirection,
    pub page_size: usize,
    pub browser: bool,
}

pub(in crate::storage) struct CitationSnapshot {
    query: CitationQuery,
    token: Token,
    expires: Instant,
    target_epoch: Epoch,
    rows: Vec<(PublicCitation, Epoch)>,
    count: Option<u64>,
    cursors: Vec<Token>,
}

impl CitationSnapshot {
    pub(in crate::storage) fn is_live(&self, now: Instant) -> bool {
        now < self.expires
    }

    pub(in crate::storage) fn retained_bytes(&self) -> usize {
        SNAPSHOT_OVERHEAD
            + self.rows.capacity() * size_of::<(PublicCitation, Epoch)>()
            + self.cursors.capacity() * size_of::<Token>()
            + self
                .rows
                .iter()
                .filter_map(|(row, _)| row.intent.as_ref())
                .map(String::capacity)
                .sum::<usize>()
    }

    fn render(&self, cursor: Option<Token>) -> Option<Page> {
        let page = match cursor {
            Some(cursor) => self.cursors.iter().position(|id| *id == cursor)? + 1,
            None => 0,
        };
        let start = page * self.query.page_size;
        let end = (start + self.query.page_size).min(self.rows.len());
        let items: Vec<_> = self.rows[start..end]
            .iter()
            .map(|(row, _)| {
                let (knowledge, genesis, revision) = row.reference.ids();
                serde_json::json!({
                    "knowledge_id": knowledge.to_string(),
                    "genesis_record_id": genesis.to_string(),
                    "revision_record_id": revision.to_string(),
                    "intent": row.intent,
                })
            })
            .collect();
        let (knowledge, genesis, revision) = self.query.reference.ids();
        Some(Page::Available(
            serde_json::json!({
                "api_version": "lngnb-http-1",
                "knowledge_id": knowledge.to_string(),
                "genesis_record_id": genesis.to_string(),
                "revision_record_id": revision.to_string(),
                "items": items,
                "count": self.count.map(|n| n.to_string()),
                "complete": self.count.is_some(),
                "snapshot_id": encode("st1_", &self.token),
                "next_cursor": self.cursors.get(page).map(|id| encode("cu1_", id)),
            })
            .to_string(),
        ))
    }
}

fn public_epoch(
    statement: &mut rusqlite::Statement<'_>,
    reference: FixedReference,
) -> Result<Option<Epoch>> {
    let (knowledge, genesis, revision) = reference.ids();
    Ok(statement
        .query_row(
            params![knowledge.bytes, genesis.bytes, revision.bytes],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

const EPOCH_SQL: &str = "
SELECT g.namespace,coalesce(
 (SELECT max(h.generation) FROM disclosure_history h
   WHERE h.namespace=g.namespace AND h.record_id=r.record_id AND h.visible=0),0)
FROM disclosure_records r JOIN disclosure_generations g
  ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope
WHERE r.knowledge_id=?1 AND r.genesis=?2 AND r.record_id=?3
  AND r.visible_scope=X'' AND r.record_id<>r.genesis";

impl RecordWriter {
    pub(crate) fn citation_page(
        &mut self,
        query: CitationQuery,
        token: Option<Token>,
        cursor: Option<Token>,
        gate: DistributionGate,
        deadline: Option<Instant>,
    ) -> Result<Page> {
        if self.citation_index_blocked(gate) {
            self.citation_listings.clear();
            return Ok(Page::Hidden);
        }
        if !(1..=MAX_PAGE_SIZE).contains(&query.page_size) || (token.is_none() && cursor.is_some())
        {
            return Ok(Page::Invalid);
        }
        self.expire_listings();
        let rows = if token.is_none() {
            let Some(result) =
                self.citation_index(query.reference, query.direction, gate, deadline)?
            else {
                return Ok(Page::Hidden);
            };
            Some(result)
        } else {
            None
        };
        let tx = self.store.conn.unchecked_transaction()?;
        let started = Instant::now();
        let mut budget = self.store.limits.sql_inspection;
        if let Some(deadline) = deadline {
            budget.elapsed = budget
                .elapsed
                .min(deadline.saturating_duration_since(started));
        }
        let result = sql_inspection::run(&tx, budget, || {
            // 照会先の非開示は、継続トークンの状態にかかわらず同じ404にする。
            if self
                .store
                .citation_target(&tx, query.reference, gate)?
                .is_none()
            {
                return Ok((Page::Hidden, None, None));
            }
            let mut stmt = tx.prepare_cached(EPOCH_SQL)?;
            let target_epoch =
                public_epoch(&mut stmt, query.reference)?.ok_or(StorageError::Corrupt)?;
            if let Some(token) = token {
                let Some(index) = self
                    .citation_listings
                    .iter()
                    .position(|saved| saved.query == query && saved.token == token)
                else {
                    return Ok((Page::Invalid, None, None));
                };
                let saved = &self.citation_listings[index];
                if saved.target_epoch != target_epoch {
                    return Ok((Page::Invalid, None, Some(index)));
                }
                for (row, epoch) in &saved.rows {
                    if public_epoch(&mut stmt, row.reference)? != Some(*epoch) {
                        return Ok((Page::Invalid, None, Some(index)));
                    }
                }
                if !saved.is_live(Instant::now()) {
                    return Ok((Page::Invalid, None, Some(index)));
                }
                return Ok((saved.render(cursor).unwrap_or(Page::Invalid), None, None));
            }
            let available = self.remaining_listing_budget()?;
            let CitationIndexResult { items, count } = rows.expect("initial page loads the index");
            let mut rows = Vec::with_capacity(items.len());
            for row in items {
                let epoch = public_epoch(&mut stmt, row.reference)?.ok_or(StorageError::Corrupt)?;
                rows.push((row, epoch));
            }
            let extra = rows.len().saturating_sub(1) / query.page_size;
            let mut snapshot = CitationSnapshot {
                query,
                token: random()?,
                expires: Instant::now() + TTL,
                target_epoch,
                rows,
                count,
                cursors: Vec::with_capacity(extra),
            };
            if snapshot.retained_bytes() > available {
                return Err(StorageError::BudgetExceeded);
            }
            for _ in 0..extra {
                snapshot.cursors.push(random()?);
            }
            let first = snapshot.render(None).expect("first page");
            Ok((first, Some(snapshot), None))
        })?;
        tx.commit()?;
        let (page, new, invalidated) = result;
        if let Some(index) = invalidated {
            self.citation_listings.swap_remove(index);
        }
        if let Some(snapshot) = new {
            self.citation_listings.push(snapshot);
        }
        Ok(page)
    }
}
