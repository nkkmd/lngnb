//! 復元先の一覧の形式・範囲と未完了ページの再利用条件を検査する。
use super::*;
use std::time::Instant;

fn scope_key(row: &rusqlite::Row<'_>, sources: &[i64]) -> Result<ScopeKey> {
    let source_generation = row.get(0)?;
    let profile: String = row.get(1)?;
    let scope: String = row.get(4)?;
    let mode: String = row.get(5)?;
    if !sources.contains(&source_generation) || profile != PROFILE {
        return Err(StorageError::Corrupt);
    }
    let selection = Selection {
        knowledge: Id {
            kind: Kind::Knowledge,
            bytes: row.get(2)?,
        },
        genesis: Id {
            kind: Kind::Record,
            bytes: row.get(3)?,
        },
        scope: listing::Scope::parse(&scope).ok_or(StorageError::Corrupt)?,
        mode: listing::Mode::parse(&mode).ok_or(StorageError::Corrupt)?,
    };
    Ok(ScopeKey {
        source_generation,
        selection,
        scope: selection.scope.as_str(),
        mode: selection.mode.as_str(),
    })
}

// 同一復元操作で親の署名bytesを繰り返し検査する場合も合算する。
struct FetchBudget {
    records: u64,
    bytes: u64,
    deadline: Instant,
}

impl FetchBudget {
    fn read(&mut self, conn: &Connection, bytes: [u8; 32]) -> Result<Option<LocalRecord>> {
        if Instant::now() >= self.deadline || self.records == 0 {
            return Err(StorageError::BudgetExceeded);
        }
        self.records -= 1;
        let id = Id {
            kind: Kind::Record,
            bytes,
        };
        let record = RecordStore::read_record_with_byte_budget(conn, id, self.bytes)?;
        if let Some(record) = &record {
            self.bytes -= record.bytes().len() as u64;
        }
        Ok(record)
    }
}

fn expected_kind(key: &ScopeKey, id: [u8; 32]) -> RecordKind {
    if id == key.selection.genesis.bytes {
        RecordKind::Genesis
    } else {
        RecordKind::Revision
    }
}

// 発行鍵が後着すると以前の探索が不正と判明することがある。
// 履歴上の親参照を確認するため、ここでは署名bytes・範囲・kindを照合する。
fn signed_parents(record: &LocalRecord, key: &ScopeKey) -> Result<Vec<[u8; 32]>> {
    if record.kind() != RecordKind::Revision
        || remote_record::check_scope(record, key.selection).is_err()
    {
        return Ok(Vec::new());
    }
    let mut ids = record.parents().map_err(|_| StorageError::Corrupt)?;
    ids.push(key.selection.genesis.bytes);
    Ok(ids)
}

fn checked_frontier(
    conn: &Connection,
    key: &ScopeKey,
    listed: Option<&[[u8; 32]]>,
    budget: &mut FetchBudget,
) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT root_id,record_id,depth,kind,state FROM replication_parent_frontier
         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
           AND scope=?5 AND mode=?6 ORDER BY root_id,depth,record_id",
    )?;
    let mut rows = stmt.query(key.params())?;
    let mut root = None;
    let mut genesis = None;
    let mut seen = HashSet::new();
    let mut required = HashSet::new();
    let mut edges = HashSet::new();
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= budget.deadline || count >= MAX_RETAINED_IDS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        let current: [u8; 32] = row.get(0)?;
        let id: [u8; 32] = row.get(1)?;
        let depth: u32 = row.get(2)?;
        let kind: u32 = row.get(3)?;
        let state: u32 = row.get(4)?;
        let expected = expected_kind(key, id);
        if depth > MAX_RETAINED_IDS as u32
            || kind != u32::from(expected == RecordKind::Revision)
            || state > 3
            || state == 3 && expected != RecordKind::Revision
        {
            return Err(StorageError::Corrupt);
        }
        if root != Some(current) {
            if !required.is_subset(&seen)
                || listed.is_some_and(|ids| ids.binary_search(&current).is_err())
                || current != id
                || depth != 0
                || expected != RecordKind::Revision
            {
                return Err(StorageError::Corrupt);
            }
            root = Some(current);
            seen.clear();
            required.clear();
            edges.clear();
        } else if depth == 0 || !edges.contains(&(depth, id)) {
            return Err(StorageError::Corrupt);
        }
        if !seen.insert(id) {
            return Err(StorageError::Corrupt);
        }
        // 未取得の親はstate=0でよいが、根と展開・拒否済みの行は実体が必要。
        if depth == 0 || state != 0 {
            let record = budget.read(conn, id)?.ok_or(StorageError::Corrupt)?;
            let scoped = check_parent(&record, key.selection, expected, None).is_ok();
            if (depth == 0 || state != 2) && !scoped {
                return Err(StorageError::Corrupt);
            }
            if scoped && matches!(state, 1 | 2) && expected == RecordKind::Revision {
                if genesis.is_none() {
                    let origin = budget.read(conn, key.selection.genesis.bytes)?;
                    genesis = Some(origin.ok_or(StorageError::Corrupt)?);
                }
                let valid =
                    check_parent(&record, key.selection, expected, genesis.as_ref()).is_ok();
                if valid != (state == 1) {
                    return Err(StorageError::Corrupt);
                }
            } else if scoped && state == 2 {
                return Err(StorageError::Corrupt);
            }
            if scoped && state != 0 {
                for parent in signed_parents(&record, key)? {
                    edges.insert((depth + 1, parent));
                    // state=2は以前state=3だった可能性がある。その場合の
                    // 既存の辺は許容するが、新たな展開済みとは見なさない。
                    if state != 2 {
                        required.insert(parent);
                    }
                }
                if edges.len() > MAX_RETAINED_IDS || required.len() > MAX_RETAINED_IDS {
                    return Err(StorageError::BudgetExceeded);
                }
            }
        }
    }
    if !required.is_subset(&seen) {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

// 手動の直接親取得はfrontier行を作らない。確定一覧から署名参照をたどり、
// 一覧外の再試行先が正当な必要親であることを独立に確認する。
fn checked_attempt_targets(
    conn: &Connection,
    key: &ScopeKey,
    listed: &[[u8; 32]],
    budget: &mut FetchBudget,
) -> Result<()> {
    let attempts = retry::load(conn, key)?;
    let mut missing: HashSet<_> = attempts
        .keys()
        .filter(|id| listed.binary_search(id).is_err())
        .copied()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut queued: HashSet<_> = listed.iter().copied().collect();
    let mut pending = listed.to_vec();
    while let Some(id) = pending.pop() {
        let Some(record) = budget.read(conn, id)? else {
            continue;
        };
        if record.kind() != expected_kind(key, id) {
            continue;
        }
        for parent in signed_parents(&record, key)? {
            missing.remove(&parent);
            if queued.insert(parent) {
                if queued.len() > MAX_RETAINED_IDS {
                    return Err(StorageError::BudgetExceeded);
                }
                pending.push(parent);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
    }
    Err(StorageError::Corrupt)
}

#[derive(PartialEq, Eq)]
pub(in crate::storage) struct CheckedRecordAttempt {
    source_generation: i64,
    selection: Selection,
    record: [u8; 32],
    attempts: u32,
    last: i64,
    next: Option<i64>,
    reason: String,
}

/// 署名参照との照合済みの再試行行を、理由・回数・時刻まで保全する。
pub(in crate::storage) fn checked_record_attempts(
    conn: &Connection,
    sources: &[i64],
    deadline: Instant,
) -> Result<Vec<CheckedRecordAttempt>> {
    if source_registry::schema_version(conn)? < RECORD_RETRY_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,
                a.record_id,a.attempts,a.last_at,a.next_at,a.reason,
                unixepoch(a.last_at,'unixepoch') IS a.last_at,
                l.source_generation IS NOT NULL,
                a.next_at IS NULL OR a.next_at<=unixepoch('9999-12-31T23:59:59Z')+?1
         FROM replication_record_attempts a
         LEFT JOIN replication_listings l USING(source_generation,profile,knowledge,genesis,scope,mode)
         ORDER BY a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,a.record_id",
    )?;
    let mut rows = stmt.query([retry::ABANDONED_ATTEMPT_SECONDS])?;
    let mut checked = Vec::new();
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || checked.len() >= MAX_RETAINED_IDS {
            return Err(StorageError::BudgetExceeded);
        }
        let key = scope_key(row, sources)?;
        let attempt = CheckedRecordAttempt {
            source_generation: key.source_generation,
            selection: key.selection,
            record: row.get(6)?,
            attempts: row.get(7)?,
            last: row.get(8)?,
            next: row.get(9)?,
            reason: row.get(10)?,
        };
        if !row.get::<_, bool>(11)?
            || !row.get::<_, bool>(12)?
            || !row.get::<_, bool>(13)?
            || !retry::valid_saved_attempt(
                attempt.attempts,
                attempt.last,
                attempt.next,
                &attempt.reason,
            )
        {
            return Err(StorageError::Corrupt);
        }
        checked.push(attempt);
    }
    Ok(checked)
}

// 時計逆行だけでは過去の照合結果を不正としない。保存形式と成功の根拠を確認する。
fn checked_observations(conn: &Connection, sources: &[i64], deadline: Instant) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT o.source_generation,o.profile,o.knowledge,o.genesis,o.scope,o.mode,
                o.last_attempt_at,o.clock_floor,o.result,o.reason,l.source_generation IS NOT NULL
         FROM replication_listing_observations o
         LEFT JOIN replication_listings l USING(source_generation,profile,knowledge,genesis,scope,mode)",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || count >= MAX_LISTINGS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        scope_key(row, sources)?;
        let attempted: String = row.get(6)?;
        let floor: String = row.get(7)?;
        let result: String = row.get(8)?;
        let reason: Option<String> = row.get(9)?;
        let has_listing: bool = row.get(10)?;
        if !listing::valid_expiry(&attempted)
            || !listing::valid_expiry(&floor)
            || floor < attempted
            || !observation::valid_saved_result(&result, reason.as_deref())
            || result == "success" && !has_listing
        {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

type PublicScope = (i64, [u8; 32], [u8; 32], String, String);

fn public_scope(key: &ScopeKey) -> PublicScope {
    (
        key.source_generation,
        key.selection.knowledge.bytes,
        key.selection.genesis.bytes,
        key.scope.to_string(),
        key.mode.to_string(),
    )
}

struct DetailedObservation {
    scope: PublicScope,
    source_ref: [u8; 32],
    allowed: bool,
}

fn detailed_observation(
    reason: &str,
    knowledge: [u8; 32],
    generation: i64,
    sources: &[i64],
) -> Result<DetailedObservation> {
    if reason.len() > 256 {
        return Err(StorageError::Corrupt);
    }
    let fields: Vec<_> = reason.split(':').collect();
    let [
        action,
        "v1",
        source,
        profile,
        genesis,
        scope,
        mode,
        reference,
    ] = fields.as_slice()
    else {
        return Err(StorageError::Corrupt);
    };
    let allowed = match *action {
        "source_freshness_disclosed" => true,
        "source_freshness_withdrawn" => false,
        _ => return Err(StorageError::Corrupt),
    };
    let source_generation: i64 = source.parse().map_err(|_| StorageError::Corrupt)?;
    if !sources.contains(&source_generation)
        || source_generation >= generation
        || *profile != PROFILE
    {
        return Err(StorageError::Corrupt);
    }
    let selection = Selection {
        knowledge: Id {
            kind: Kind::Knowledge,
            bytes: knowledge,
        },
        genesis: Id::parse(Kind::Record, genesis).map_err(|_| StorageError::Corrupt)?,
        scope: listing::Scope::parse(scope).ok_or(StorageError::Corrupt)?,
        mode: listing::Mode::parse(mode).ok_or(StorageError::Corrupt)?,
    };
    let key = ScopeKey {
        source_generation,
        selection,
        scope: selection.scope.as_str(),
        mode: selection.mode.as_str(),
    };
    let source_ref: [u8; 32] = data_encoding::BASE32_NOPAD
        .decode(reference.as_bytes())
        .map_err(|_| StorageError::Corrupt)?
        .try_into()
        .map_err(|_| StorageError::Corrupt)?;
    if reason != public_observation::history_reason(&key, &source_ref, allowed) {
        return Err(StorageError::Corrupt);
    }
    Ok(DetailedObservation {
        scope: public_scope(&key),
        source_ref,
        allowed,
    })
}

fn remove_legacy_permission(
    legacy: &mut std::collections::BTreeMap<[u8; 32], usize>,
    knowledge: [u8; 32],
) -> Result<()> {
    let count = legacy.get_mut(&knowledge).ok_or(StorageError::Corrupt)?;
    *count -= 1;
    if *count == 0 {
        legacy.remove(&knowledge);
    }
    Ok(())
}

/// 現在の保存行であり、旧監査がこの個別範囲を証明したという意味ではない。
/// 管理者向けの復元確認にだけ用いる。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPublicObservationReview {
    pub source_generation: i64,
    pub source_name: String,
    pub source_url: String,
    pub profile: &'static str,
    pub selection: Selection,
    pub source_ref: [u8; 32],
}

#[derive(Default, PartialEq, Eq)]
pub(in crate::storage) struct CheckedPublicObservations {
    pub generations: Vec<i64>,
    references: Vec<(i64, [u8; 32])>,
    scopes: Vec<PublicScope>,
    pub legacy_reviews: Vec<LegacyPublicObservationReview>,
}

/// 旧形式はKnowledge単位の差引件数、新形式は個別範囲とsource_refを照合する。
/// 旧許可を詳細監査済みとみなさない。
pub(in crate::storage) fn checked_public_observations(
    conn: &Connection,
    sources: &[i64],
    deadline: Instant,
) -> Result<CheckedPublicObservations> {
    let mut checked = CheckedPublicObservations::default();
    if source_registry::schema_version(conn)? < SCHEMA_VERSION {
        return Ok(checked);
    }
    let namespace = publication_history::namespace_condition(conn)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT h.generation,h.target,h.reason,
                ({namespace}) AND h.old_state='clean' AND h.new_state='clean'
                AND h.rules='lngnb-validation-1'
                AND strftime('%Y-%m-%dT%H:%M:%fZ',h.at,'+0 seconds') IS h.at
         FROM history h JOIN storage_state s ON s.singleton=1
         WHERE h.reason GLOB 'source_freshness_*' ORDER BY h.generation"
    ))?;
    let mut rows = stmt.query([])?;
    let mut legacy = std::collections::BTreeMap::<[u8; 32], usize>::new();
    let mut detailed = std::collections::BTreeMap::<PublicScope, bool>::new();
    let mut detailed_refs = std::collections::BTreeMap::<i64, [u8; 32]>::new();
    let mut grants = 0;
    let mut total = 0usize;
    let mut last_grant = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline
            || checked.generations.len() as u64 >= Limits::default().scan_records
        {
            return Err(StorageError::BudgetExceeded);
        }
        let generation: i64 = row.get(0)?;
        let knowledge: [u8; 32] = row.get(1)?;
        let reason: String = row.get(2)?;
        if !row.get::<_, bool>(3)? || generation <= 0 {
            return Err(StorageError::Corrupt);
        }
        let allowed = match reason.as_str() {
            "source_freshness_disclosed" if detailed.is_empty() => {
                *legacy.entry(knowledge).or_default() += 1;
                true
            }
            "source_freshness_withdrawn" if detailed.is_empty() => {
                remove_legacy_permission(&mut legacy, knowledge)?;
                false
            }
            _ => {
                let change = detailed_observation(&reason, knowledge, generation, sources)?;
                let source = change.scope.0;
                if detailed_refs
                    .insert(source, change.source_ref)
                    .is_some_and(|previous| previous != change.source_ref)
                {
                    return Err(StorageError::Corrupt);
                }
                match detailed.insert(change.scope, change.allowed) {
                    Some(previous) if previous == change.allowed => {
                        return Err(StorageError::Corrupt);
                    }
                    None if !change.allowed => {
                        // 詳細監査以前の許可を取消す場合だけ、旧形式の件数を消費する。
                        remove_legacy_permission(&mut legacy, knowledge)?;
                    }
                    _ => (),
                }
                change.allowed
            }
        };
        if allowed {
            grants += 1;
            total += 1;
            last_grant = generation;
            if total > MAX_LISTINGS as usize {
                return Err(StorageError::Corrupt);
            }
        } else {
            total = total.checked_sub(1).ok_or(StorageError::Corrupt)?;
        }
        checked.generations.push(generation);
    }
    drop(rows);
    drop(stmt);

    let mut stmt = conn.prepare(
        "SELECT source_generation,source_ref FROM replication_public_sources ORDER BY source_generation",
    )?;
    let mut rows = stmt.query([])?;
    let mut references = HashSet::new();
    let mut ids = HashSet::new();
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let source: i64 = row.get(0)?;
        let source_ref: [u8; 32] = row.get(1)?;
        if !sources.contains(&source)
            || source >= last_grant
            || checked.references.len() >= grants
            || !references.insert(source)
            || !ids.insert(source_ref)
        {
            return Err(StorageError::Corrupt);
        }
        if detailed_refs
            .remove(&source)
            .is_some_and(|expected| source_ref != expected)
        {
            return Err(StorageError::Corrupt);
        }
        checked.references.push((source, source_ref));
    }
    if !detailed_refs.is_empty() {
        return Err(StorageError::Corrupt);
    }
    drop(rows);
    drop(stmt);

    let mut stmt = conn.prepare(
        "SELECT a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,
                r.name,r.url,s.source_ref
         FROM replication_public_scopes a
         LEFT JOIN replication_sources r ON r.generation=a.source_generation
         LEFT JOIN replication_public_sources s USING(source_generation)
         ORDER BY a.knowledge,a.genesis,a.scope,a.source_generation,a.mode",
    )?;
    let mut rows = stmt.query([])?;
    let mut per_scope = std::collections::BTreeMap::new();
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || checked.scopes.len() >= MAX_LISTINGS as usize {
            return Err(StorageError::BudgetExceeded);
        }
        let key = scope_key(row, sources)?;
        if !references.contains(&key.source_generation) {
            return Err(StorageError::Corrupt);
        }
        let knowledge = key.selection.knowledge.bytes;
        let genesis = key.selection.genesis.bytes;
        let scope = public_scope(&key);
        match detailed.remove(&scope) {
            Some(true) => (),
            Some(false) => return Err(StorageError::Corrupt),
            None => {
                remove_legacy_permission(&mut legacy, knowledge)?;
                checked.legacy_reviews.push(LegacyPublicObservationReview {
                    source_generation: key.source_generation,
                    source_name: row.get(6)?,
                    source_url: row.get(7)?,
                    profile: PROFILE,
                    selection: key.selection,
                    source_ref: row.get(8)?,
                });
            }
        }
        let scoped = per_scope
            .entry((knowledge, genesis, key.scope))
            .or_insert(0);
        *scoped += 1;
        if *scoped > public_observation::MAX_DISCLOSED_PER_SCOPE {
            return Err(StorageError::Corrupt);
        }
        checked.scopes.push(scope);
    }
    if !legacy.is_empty() || detailed.values().any(|allowed| *allowed) {
        return Err(StorageError::Corrupt);
    }
    Ok(checked)
}

#[derive(PartialEq, Eq)]
pub(in crate::storage) struct CheckedScheduleAttempt {
    source_generation: i64,
    selection: Selection,
    last_clock: i64,
    next_attempt: i64,
    outcome: String,
    record_snapshot: Option<String>,
    phase: CheckedSchedulePhase,
}

#[derive(PartialEq, Eq)]
struct CheckedSchedulePhase {
    parent_index: Option<usize>,
    parent_blocked: bool,
    parent_owned: Option<bool>,
    payload_index: Option<usize>,
    payload_blocked: bool,
    payload_attempts: usize,
    evaluation: bool,
}

impl CheckedScheduleAttempt {
    // 進行位置を裏付ける構造と現在の掲載Recordの保持だけを確認する。
    // 回収済みの親探索台帳や過去の本文取得成功を推測で補完しない。
    fn check_phase(
        &self,
        conn: &Connection,
        key: &ScopeKey,
        relist_pending: bool,
        deadline: Instant,
        remaining: &mut usize,
    ) -> Result<()> {
        let phase = &self.phase;
        let delay = self.next_attempt - self.last_clock;
        if phase.parent_index.is_none() && (phase.parent_blocked || phase.parent_owned.is_some())
            || phase.payload_index.is_none()
                && (phase.payload_blocked || phase.payload_attempts != 0)
            || phase.parent_index.is_some() && (phase.payload_index.is_some() || phase.evaluation)
            || phase.payload_index.is_some() && key.selection.mode != listing::Mode::WithPayloads
        {
            return Err(StorageError::Corrupt);
        }
        if phase.parent_index.is_none() && phase.payload_index.is_none() && !phase.evaluation {
            if self.record_snapshot.is_some()
                && self.outcome == "running"
                && !schedule::valid_step_delay(delay)
            {
                return Err(StorageError::Corrupt);
            }
            return Ok(());
        }
        if self.record_snapshot.is_none() {
            return Err(StorageError::Corrupt);
        }
        // 一覧の件数・掲載IDに依存しない段階条件は候補でも検査する。
        if let Some(index) = phase.parent_index {
            if index > MAX_RETAINED_IDS
                || phase.parent_blocked && index == 0
                || phase.parent_owned.is_some() && index == MAX_RETAINED_IDS
                || self.outcome == "complete"
                    && (index != 0 || phase.parent_blocked || phase.parent_owned.is_some())
                || self.outcome == "running" && phase.parent_owned.is_none()
                || (self.outcome != "partial" || phase.parent_owned.is_none())
                    && !schedule::valid_step_delay(delay)
            {
                return Err(StorageError::Corrupt);
            }
        }
        if let Some(index) = phase.payload_index {
            if index > MAX_RETAINED_IDS
                || phase.payload_blocked && index == 0
                || phase.evaluation && phase.payload_attempts != 0
                || phase.payload_attempts != 0
                    && (index == MAX_RETAINED_IDS
                        || !matches!(self.outcome.as_str(), "running" | "partial")
                        || !schedule::valid_payload_attempt_delay(phase.payload_attempts, delay))
            {
                return Err(StorageError::Corrupt);
            }
        }
        if phase.evaluation
            && (!matches!(self.outcome.as_str(), "running" | "complete")
                || !schedule::valid_step_delay(delay))
        {
            return Err(StorageError::Corrupt);
        }
        // 候補の位置は旧一覧との対応を証明できず、取得再開には使用しない。
        if relist_pending {
            return Ok(());
        }
        let ids = complete_listing_ids(conn, key)?.ok_or(StorageError::Corrupt)?;
        *remaining = remaining
            .checked_sub(ids.len())
            .ok_or(StorageError::BudgetExceeded)?;
        let len = ids.len();
        let is_revision = |index: usize| {
            ids.get(index)
                .is_some_and(|id| *id != key.selection.genesis.bytes)
        };
        if phase
            .parent_index
            .is_some_and(|index| index > len || phase.parent_owned.is_some() && !is_revision(index))
            || phase.payload_index.is_some_and(|index| {
                index > len
                    || phase.evaluation && index != len
                    || phase.payload_attempts != 0 && !is_revision(index)
            })
        {
            return Err(StorageError::Corrupt);
        }
        // 実行側は全掲載Recordを保持してから親探索へ移る。一次データの
        // 正規性は復元の既存保護検査で確認し、ここでは存在だけを確認する。
        let mut present = conn.prepare("SELECT EXISTS(SELECT 1 FROM records WHERE id=?1)")?;
        for id in ids {
            if Instant::now() >= deadline {
                return Err(StorageError::BudgetExceeded);
            }
            if !present.query_row([&id], |row| row.get::<_, bool>(0))? {
                return Err(StorageError::Corrupt);
            }
        }
        Ok(())
    }
}

/// 設定監査と確定一覧の検査後に、定期試行の時刻・結果・取得snapshot・段階を照合する。
/// 時計逆行で時刻を更新せず、旧schemaには存在しないsnapshotを補完しない。
/// 再照合候補では一覧に依存しない条件に限り検査し、元の位置は再利用しない。
pub(in crate::storage) fn checked_schedule_attempts(
    conn: &Connection,
    sources: &[i64],
    unconfirmed: &[UnconfirmedListing],
    deadline: Instant,
) -> Result<Vec<CheckedScheduleAttempt>> {
    let version = source_registry::schema_version(conn)?;
    if version < SOURCE_ATTEMPT_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let snapshot = if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        "a.record_snapshot"
    } else {
        "NULL"
    };
    let parent = if version >= SOURCE_PARENT_PHASE_SCHEMA_VERSION {
        "a.parent_index,a.parent_blocked,a.parent_owned"
    } else {
        "NULL,0,NULL"
    };
    let payload = if version >= SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION {
        "a.payload_index,a.payload_blocked,a.payload_attempts"
    } else {
        "NULL,0,0"
    };
    let evaluation = if version >= SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
        "a.evaluation"
    } else {
        "0"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,
                a.last_clock,a.next_attempt,a.outcome,{snapshot},
                unixepoch(s.configured_at),s.interval_seconds,l.snapshot,
                unixepoch(a.last_clock,'unixepoch') IS a.last_clock,
                {parent},{payload},{evaluation}
         FROM replication_schedule_attempts a
         LEFT JOIN replication_schedules s USING(source_generation,profile,knowledge,genesis,scope,mode)
         LEFT JOIN replication_listings l USING(source_generation,profile,knowledge,genesis,scope,mode)
         ORDER BY a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode"
    ))?;
    let mut rows = stmt.query([])?;
    let mut checked = Vec::new();
    let mut remaining = MAX_RETAINED_IDS;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || checked.len() >= MAX_LISTINGS as usize {
            return Err(StorageError::BudgetExceeded);
        }
        let key = scope_key(row, sources)?;
        let relist_pending = unconfirmed.iter().any(|item| {
            item.source_generation == key.source_generation && item.selection == key.selection
        });
        let last_clock: i64 = row.get(6)?;
        let next_attempt: i64 = row.get(7)?;
        let outcome: String = row.get(8)?;
        let record_snapshot: Option<String> = row.get(9)?;
        let configured: Option<i64> = row.get(10)?;
        let interval: Option<u32> = row.get(11)?;
        let listing_snapshot: Option<String> = row.get(12)?;
        let delay = next_attempt
            .checked_sub(last_clock)
            .ok_or(StorageError::Corrupt)?;
        if !row.get::<_, bool>(13)?
            || last_clock < 0
            || configured.is_none_or(|at| last_clock < at)
            || interval.is_none_or(|seconds| {
                !schedule::valid_attempt_delay(version, &outcome, delay, seconds)
            })
            || outcome == "failed" && record_snapshot.is_some()
            || record_snapshot.as_ref().is_some_and(|snapshot| {
                let unknown_listing_snapshot = relist_pending
                    && listing_snapshot.as_ref().is_some_and(|saved| {
                        super::super::listing::parse_token(saved, "st1_").is_none()
                    });
                super::super::listing::parse_token(snapshot, "st1_").is_none()
                    || !unknown_listing_snapshot && listing_snapshot.as_ref() != Some(snapshot)
            })
        {
            return Err(StorageError::Corrupt);
        }
        let attempt = CheckedScheduleAttempt {
            source_generation: key.source_generation,
            selection: key.selection,
            last_clock,
            next_attempt,
            outcome,
            record_snapshot,
            phase: CheckedSchedulePhase {
                parent_index: row.get(14)?,
                parent_blocked: row.get(15)?,
                parent_owned: row.get(16)?,
                payload_index: row.get(17)?,
                payload_blocked: row.get(18)?,
                payload_attempts: row.get(19)?,
                evaluation: row.get(20)?,
            },
        };
        attempt.check_phase(conn, &key, relist_pending, deadline, &mut remaining)?;
        checked.push(attempt);
    }
    Ok(checked)
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::storage) struct UnconfirmedListing {
    pub source_generation: i64,
    pub selection: Selection,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::storage) struct CheckedRestoreListings {
    pub unconfirmed: Vec<UnconfirmedListing>,
    pub discard_progress: Vec<i64>,
    pub progress_checked_at: Option<String>,
}

const RELIST_STAGING_SCHEMA: &str = "CREATE TABLE restore_relist_candidates (
            source_generation INTEGER NOT NULL,
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            observed_at TEXT NOT NULL CHECK(length(observed_at)=24),
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode),
            FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                REFERENCES replication_listings(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT;
        CREATE TABLE restore_relist_listing_evidence (
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            snapshot TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            observed_at TEXT NOT NULL CHECK(length(observed_at)=24),
            record_ids BLOB NOT NULL,
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT;
        CREATE TABLE restore_relist_observation_evidence (
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            last_attempt_at TEXT NOT NULL,
            clock_floor TEXT NOT NULL CHECK(clock_floor>=last_attempt_at),
            result TEXT NOT NULL CHECK(result IN ('success','failure','incomplete')),
            reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 32),
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT;
        CREATE TABLE restore_relist_progress_evidence (
            id INTEGER PRIMARY KEY,
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            snapshot TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            started_at TEXT NOT NULL,
            page_size INTEGER NOT NULL,
            original_schema_version INTEGER NOT NULL,
            UNIQUE(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT;
        CREATE TABLE restore_relist_page_evidence (
            progress INTEGER NOT NULL REFERENCES restore_relist_progress_evidence(id),
            offset INTEGER NOT NULL,
            cursor TEXT NOT NULL,
            ids BLOB NOT NULL,
            PRIMARY KEY(progress,offset)
        ) STRICT;
        CREATE TABLE restore_relist_frontier_evidence (
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            root_id BLOB NOT NULL CHECK(length(root_id)=32),
            record_id BLOB NOT NULL CHECK(length(record_id)=32),
            depth INTEGER NOT NULL CHECK(depth BETWEEN 0 AND 100000),
            kind INTEGER NOT NULL CHECK(kind IN (0,1)),
            state INTEGER NOT NULL CHECK(state IN (0,1,2,3)),
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode,root_id,record_id)
        ) STRICT;
        CREATE TABLE restore_relist_attempt_evidence (
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            record_id BLOB NOT NULL CHECK(length(record_id)=32),
            attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 4),
            last_at INTEGER NOT NULL CHECK(last_at>=0),
            next_at INTEGER CHECK(next_at IS NULL OR (next_at>=last_at AND attempts<4)),
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 32),
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode,record_id)
        ) STRICT;
        CREATE TABLE restore_relist_schedule_evidence (
            source_generation INTEGER NOT NULL REFERENCES replication_sources(generation),
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            last_clock INTEGER NOT NULL CHECK(last_clock>=0),
            next_attempt INTEGER NOT NULL CHECK(next_attempt>=last_clock),
            outcome TEXT NOT NULL CHECK(outcome IN ('running','partial','complete','failed')),
            record_snapshot TEXT CHECK(record_snapshot IS NULL OR length(record_snapshot)=56),
            parent_index INTEGER CHECK(parent_index IS NULL OR parent_index BETWEEN 0 AND 100000),
            parent_blocked INTEGER CHECK(parent_blocked IN (0,1)),
            parent_owned INTEGER CHECK(parent_owned IN (0,1)),
            payload_index INTEGER CHECK(payload_index IS NULL OR payload_index BETWEEN 0 AND 100000),
            payload_blocked INTEGER CHECK(payload_blocked IN (0,1)),
            payload_attempts INTEGER CHECK(payload_attempts BETWEEN 0 AND 4),
            evaluation INTEGER CHECK(evaluation IN (0,1)),
            original_schema_version INTEGER NOT NULL,
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT;";

// 旧候補は保全範囲を恒久的に識別する。現在の待機状態は別の一対一の
// 行で表し、解決しても旧履歴や候補を削除しない。NULLの組だけが待機中。
const RELIST_RESOLUTION_SCHEMA: &str = "CREATE TABLE restore_relist_resolution (
            source_generation INTEGER NOT NULL,
            profile TEXT NOT NULL,
            knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
            genesis BLOB NOT NULL CHECK(length(genesis)=32),
            scope TEXT NOT NULL CHECK(scope IN ('public','untrusted')),
            mode TEXT NOT NULL CHECK(mode IN ('metadata','with_payloads')),
            resolved_snapshot TEXT,
            resolved_at TEXT,
            CHECK((resolved_snapshot IS NULL AND resolved_at IS NULL)
               OR (resolved_snapshot IS NOT NULL AND length(resolved_snapshot)=56
                   AND resolved_at IS NOT NULL AND length(resolved_at)=24)),
            PRIMARY KEY(source_generation,profile,knowledge,genesis,scope,mode),
            FOREIGN KEY(source_generation,profile,knowledge,genesis,scope,mode)
                REFERENCES restore_relist_candidates(source_generation,profile,knowledge,genesis,scope,mode)
        ) STRICT";

// 初回の58への移行で使った失効判定時点。同期の成功時刻ではない。
const RELIST_REVIEW_CLOCK_SCHEMA: &str = "CREATE TABLE restore_relist_review_clock (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            progress_checked_at TEXT CHECK(progress_checked_at IS NULL OR length(progress_checked_at)=24)
        ) STRICT";

fn check_relist_review_clock_value(version: i64, at: Option<&str>) -> Result<()> {
    if (version >= LISTING_PROGRESS_SCHEMA_VERSION) != at.is_some()
        || at.is_some_and(|value| !listing::valid_expiry(value))
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

// 呼出側で表定義を照合した後に読む。欠損行はNULLの行と区別する。
fn read_relist_review_clock(conn: &Connection, version: i64) -> Result<Option<String>> {
    let saved: Option<Option<String>> = conn
        .query_row(
            "SELECT progress_checked_at FROM restore_relist_review_clock WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let saved = saved.ok_or(StorageError::Corrupt)?;
    check_relist_review_clock_value(version, saved.as_deref())?;
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM restore_relist_review_clock",
        [],
        |row| row.get(0),
    )?;
    if count != 1 {
        return Err(StorageError::Corrupt);
    }
    Ok(saved)
}

// 独立再検査では現在時刻に置き換えず、検査済みの保存時点だけを使う。
pub(in crate::storage) fn checked_relist_review_clock(
    conn: &Connection,
    version: i64,
) -> Result<Option<String>> {
    if !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
        .contains(&version)
        || source_registry::schema_version(conn)? != RELIST_HISTORY_SCHEMA_VERSION
        || state(conn)? != StartupState::NeedsReview
    {
        return Err(StorageError::UnsupportedFormat);
    }
    check_relist_table_definitions(conn, 10, true)?;
    read_relist_review_clock(conn, version)
}

fn relist_schedule_projection(version: i64) -> String {
    let schedule_snapshot = if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        "a.record_snapshot"
    } else {
        "NULL"
    };
    let parent = if version >= SOURCE_PARENT_PHASE_SCHEMA_VERSION {
        "a.parent_index,a.parent_blocked,a.parent_owned"
    } else {
        "NULL,NULL,NULL"
    };
    let payload = if version >= SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION {
        "a.payload_index,a.payload_blocked,a.payload_attempts"
    } else {
        "NULL,NULL,NULL"
    };
    let evaluation = if version >= SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
        "a.evaluation"
    } else {
        "NULL"
    };
    format!(
        "a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,
         a.last_clock,a.next_attempt,a.outcome,{schedule_snapshot} AS record_snapshot,
         {parent},{payload},{evaluation}"
    )
}

// 元の運用台帳からの射影を保存処理と移行前後の再照合で共用する。
fn relist_evidence_selects(version: i64) -> [(&'static str, i64, String); 7] {
    [
        (
            "restore_relist_listing_evidence",
            COMPLETE_LISTING_SCHEMA_VERSION,
            String::from(
                "SELECT l.source_generation,l.profile,l.knowledge,l.genesis,l.scope,l.mode,
                l.snapshot,l.expires_at,l.observed_at,l.record_ids,c.original_schema_version
         FROM replication_listings l JOIN restore_relist_candidates c
              USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_observation_evidence",
            LISTING_OBSERVATION_SCHEMA_VERSION,
            String::from(
                "SELECT o.source_generation,o.profile,o.knowledge,o.genesis,o.scope,o.mode,
                    o.last_attempt_at,o.clock_floor,o.result,o.reason,c.original_schema_version
             FROM replication_listing_observations o JOIN restore_relist_candidates c
                  USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_progress_evidence",
            LISTING_PROGRESS_SCHEMA_VERSION,
            String::from(
                "SELECT p.id,p.source_generation,p.profile,p.knowledge,p.genesis,p.scope,p.mode,
                    p.snapshot,p.expires_at,p.started_at,p.page_size,c.original_schema_version
             FROM replication_listing_progress p JOIN restore_relist_candidates c
                  USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_page_evidence",
            LISTING_PROGRESS_SCHEMA_VERSION,
            String::from(
                "SELECT p.progress,p.offset,p.cursor,p.ids
                 FROM replication_listing_pages p JOIN replication_listing_progress g ON g.id=p.progress
                 JOIN restore_relist_candidates c USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_frontier_evidence",
            PARENT_FRONTIER_SCHEMA_VERSION,
            String::from(
                "SELECT f.source_generation,f.profile,f.knowledge,f.genesis,f.scope,f.mode,
                    f.root_id,f.record_id,f.depth,f.kind,f.state,c.original_schema_version
             FROM replication_parent_frontier f JOIN restore_relist_candidates c
                  USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_attempt_evidence",
            RECORD_RETRY_SCHEMA_VERSION,
            String::from(
                "SELECT a.source_generation,a.profile,a.knowledge,a.genesis,a.scope,a.mode,
                    a.record_id,a.attempts,a.last_at,a.next_at,a.reason,c.original_schema_version
             FROM replication_record_attempts a JOIN restore_relist_candidates c
                  USING(source_generation,profile,knowledge,genesis,scope,mode)",
            ),
        ),
        (
            "restore_relist_schedule_evidence",
            SOURCE_ATTEMPT_SCHEMA_VERSION,
            format!(
                "SELECT {},c.original_schema_version
                 FROM replication_schedule_attempts a JOIN restore_relist_candidates c
                      USING(source_generation,profile,knowledge,genesis,scope,mode)",
                relist_schedule_projection(version),
            ),
        ),
    ]
}

// 移行前にも同じ検査を使う。候補の分類と元schemaは別途検査済みのものを渡す。
/// これは保全表との一致検査であり、旧一覧の正当性や復元成功を証明しない。
pub(in crate::storage) fn check_relist_staging_evidence(
    conn: &Connection,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    check_relist_staging_evidence_prefix(conn, version, report, deadline, 8)
}

fn detached_candidate_definition() -> Result<String> {
    Ok(RELIST_STAGING_SCHEMA
        .split(';')
        .next()
        .ok_or(StorageError::Corrupt)?
        .replace(
            "REFERENCES replication_listings(",
            "REFERENCES restore_relist_listing_evidence(",
        ))
}

// 新規候補保存直後の形式-1の比較用。元の通常版とは追加の外部キーが異なる。
pub(in crate::storage) fn prepare_staging_reference_schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(RELIST_STAGING_SCHEMA)?;
    Ok(())
}

// 比較用の空DBにだけ、初回58で導入済みとなる保全・待機表を作る。
// 同期元への正当な外部キー参照を通常DDLと同じ基準で抽出できるようにする。
pub(in crate::storage) fn prepare_relist_reference_history_schema(
    tx: &Transaction<'_>,
) -> Result<()> {
    let (_, evidence) = RELIST_STAGING_SCHEMA
        .split_once(';')
        .ok_or(StorageError::Corrupt)?;
    tx.execute_batch(&detached_candidate_definition()?)?;
    tx.execute_batch(evidence)?;
    tx.execute_batch(RELIST_RESOLUTION_SCHEMA)?;
    tx.execute_batch(RELIST_REVIEW_CLOCK_SCHEMA)?;
    Ok(())
}

fn check_relist_table_definitions(
    conn: &Connection,
    existing_tables: usize,
    detached: bool,
) -> Result<()> {
    // 指定形式の全表・制約を要求し、未知の追加表やtriggerも拒否する。
    let mut tables = 0;
    for definition in RELIST_STAGING_SCHEMA.split(';').map(str::trim) {
        if definition.is_empty() {
            continue;
        }
        let name = definition
            .strip_prefix("CREATE TABLE ")
            .and_then(|rest| rest.split_whitespace().next())
            .ok_or(StorageError::Corrupt)?;
        let saved: Option<String> = conn
            .query_row(
                "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        let detached_definition;
        let definition = if detached && tables == 0 {
            detached_definition = detached_candidate_definition()?;
            detached_definition.as_str()
        } else {
            definition
        };
        let expected = (tables < existing_tables).then_some(definition);
        if saved.as_deref() != expected {
            return Err(StorageError::UnsupportedFormat);
        }
        tables += 1;
    }
    if existing_tables == 10 {
        for (name, definition) in [
            ("restore_relist_resolution", RELIST_RESOLUTION_SCHEMA),
            ("restore_relist_review_clock", RELIST_REVIEW_CLOCK_SCHEMA),
        ] {
            let saved: Option<String> = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                    [name],
                    |row| row.get(0),
                )
                .optional()?;
            if !detached || saved.as_deref() != Some(definition) {
                return Err(StorageError::UnsupportedFormat);
            }
        }
    }
    let (objects, triggers): (usize, bool) = conn.query_row(
        "SELECT count(*), EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
             AND lower(tbl_name) GLOB 'restore_relist_*')
         FROM main.sqlite_schema WHERE lower(name) GLOB 'restore_relist_*'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if objects != existing_tables || triggers {
        return Err(StorageError::UnsupportedFormat);
    }
    if detached {
        // 表名を別の名前にしたindex・trigger・viewも拒否する。暗黙の
        // UNIQUE/PRIMARY KEY indexは照合済みの表定義から生成される。
        // 外部キーはSQLの表記でなくSQLiteが解釈した参照先で調べる。
        // 許容する三組の列・動作は上の完全な表定義との一致で保証する。
        let dependent: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
                 WHERE type IN ('index','trigger','view') AND sql IS NOT NULL
                   AND (lower(tbl_name) GLOB 'restore_relist_*'
                        OR instr(lower(sql),'restore_relist_')>0))
             OR EXISTS(SELECT 1 FROM main.sqlite_schema s
                 JOIN pragma_foreign_key_list(s.name, 'main') f
                 WHERE s.type='table' AND lower(f.[table]) GLOB 'restore_relist_*'
                   AND NOT ((s.name='restore_relist_candidates'
                             AND lower(f.[table])='restore_relist_listing_evidence')
                         OR (s.name='restore_relist_page_evidence'
                             AND lower(f.[table])='restore_relist_progress_evidence')
                         OR (s.name='restore_relist_resolution'
                             AND lower(f.[table])='restore_relist_candidates')))",
            [],
            |row| row.get(0),
        )?;
        if dependent {
            return Err(StorageError::UnsupportedFormat);
        }
    }
    Ok(())
}

fn check_relist_candidate_rows(
    conn: &Connection,
    version: i64,
    unconfirmed: &[UnconfirmedListing],
    deadline: Instant,
    listing_table: &str,
) -> Result<()> {
    let count: usize = conn.query_row(
        "SELECT count(*) FROM restore_relist_candidates",
        [],
        |row| row.get(0),
    )?;
    if count != unconfirmed.len() {
        return Err(StorageError::Corrupt);
    }
    for item in unconfirmed {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let key = ScopeKey {
            source_generation: item.source_generation,
            selection: item.selection,
            scope: item.selection.scope.as_str(),
            mode: item.selection.mode.as_str(),
        };
        let matched: bool = conn.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM restore_relist_candidates c
             JOIN {listing_table} l USING(source_generation,profile,knowledge,genesis,scope,mode)
             WHERE c.source_generation=?1 AND c.profile=?2 AND c.knowledge=?3 AND c.genesis=?4
               AND c.scope=?5 AND c.mode=?6 AND c.observed_at IS l.observed_at
               AND c.original_schema_version=?7)"
            ),
            params![
                key.source_generation,
                PROFILE,
                key.selection.knowledge.bytes,
                key.selection.genesis.bytes,
                key.scope,
                key.mode,
                version,
            ],
            |row| row.get(0),
        )?;
        if !matched {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

// 分離後の候補と履歴の範囲、元schemaに依存する欠損、旧台帳との分離を再確認する。
// 元行の値そのものは呼出側で元バックアップと全行照合する。
pub(in crate::storage) fn check_detached_relist_evidence(
    conn: &Connection,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    check_relist_table_definitions(conn, 8, true)?;
    check_detached_relist_rows(conn, version, &report.unconfirmed, deadline, false)
}

// 表定義を検査した後に限り呼び出す。元DBとの全行照合は別に行う。
fn check_detached_relist_rows(
    conn: &Connection,
    version: i64,
    unconfirmed: &[UnconfirmedListing],
    deadline: Instant,
    normal_layout: bool,
) -> Result<()> {
    check_relist_candidate_rows(
        conn,
        version,
        unconfirmed,
        deadline,
        "restore_relist_listing_evidence",
    )?;
    if unconfirmed.is_empty() || unconfirmed.len() > MAX_LISTINGS as usize {
        return Err(StorageError::Corrupt);
    }
    for ((table, since, _), active) in relist_evidence_selects(version).into_iter().zip([
        "replication_listings",
        "replication_listing_observations",
        "replication_listing_progress",
        "replication_listing_pages",
        "replication_parent_frontier",
        "replication_record_attempts",
        "replication_schedule_attempts",
    ]) {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        if version < since {
            if conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(StorageError::Corrupt);
            }
            if normal_layout
                && conn.query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {active})"),
                    [],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(StorageError::Corrupt);
            }
            continue;
        }
        if active == "replication_listing_pages" {
            // 元IDの重複使用・孤立ページは許さない。
            if conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM replication_listing_pages a
                   JOIN restore_relist_progress_evidence p ON p.id=a.progress)
                 OR EXISTS(SELECT 1 FROM replication_listing_progress a
                   JOIN restore_relist_progress_evidence p ON p.id=a.id)",
                [],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(StorageError::Corrupt);
            }
            continue;
        }
        let same_scope = "c.source_generation=a.source_generation AND c.profile=a.profile
                 AND c.knowledge=a.knowledge AND c.genesis=a.genesis
                 AND c.scope=a.scope AND c.mode=a.mode";
        if conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} a WHERE a.original_schema_version<>?1
                  OR NOT EXISTS(SELECT 1 FROM restore_relist_candidates c WHERE {same_scope}))
                OR EXISTS(SELECT 1 FROM {active} a JOIN restore_relist_candidates c ON {same_scope})"),
            [version],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(StorageError::Corrupt);
        }
    }
    // 元schema未導入の列を後から補完した履歴は拒否する。
    for (since, predicate) in [
        (
            SOURCE_RECORD_PHASE_SCHEMA_VERSION,
            "record_snapshot IS NOT NULL",
        ),
        (
            SOURCE_PARENT_PHASE_SCHEMA_VERSION,
            "parent_index IS NOT NULL OR parent_blocked IS NOT NULL OR parent_owned IS NOT NULL",
        ),
        (
            SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION,
            "payload_index IS NOT NULL OR payload_blocked IS NOT NULL OR payload_attempts IS NOT NULL",
        ),
        (
            SOURCE_EVALUATION_PHASE_SCHEMA_VERSION,
            "evaluation IS NOT NULL",
        ),
    ] {
        if version < since && conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM restore_relist_schedule_evidence WHERE {predicate})"),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

// namespace更新後は正常範囲の期限切れ進捗が除去されるため、旧台帳全体の
// 一致を要求しない。元バックアップで再分類した候補範囲だけを元の列から
// 射影し、現運用台帳を参照せず独立保全の全行を型・値まで比較する。
pub(in crate::storage) fn check_reviewed_relist_evidence(
    conn: &Connection,
    original: &Connection,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    check_detached_relist_evidence(conn, version, report, deadline)?;
    compare_reviewed_relist_evidence(conn, original, version, report, deadline, false)
}

fn compare_reviewed_relist_evidence(
    conn: &Connection,
    original: &Connection,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
    normal_layout: bool,
) -> Result<()> {
    use rusqlite::types::{Value, ValueRef};

    // 元DBへ表を作らず、元DBから独立に得た候補を値の束縛だけで与える。
    let mut values = Vec::new();
    for item in &report.unconfirmed {
        values.extend([
            Value::Integer(item.source_generation),
            Value::Text(PROFILE.to_owned()),
            Value::Blob(item.selection.knowledge.bytes.to_vec()),
            Value::Blob(item.selection.genesis.bytes.to_vec()),
            Value::Text(item.selection.scope.as_str().to_owned()),
            Value::Text(item.selection.mode.as_str().to_owned()),
            Value::Integer(version),
        ]);
    }
    let placeholders = vec!["(?,?,?,?,?,?,?)"; report.unconfirmed.len()].join(",");
    let candidates = format!(
        "WITH restore_relist_candidates(source_generation,profile,knowledge,genesis,scope,mode,
         original_schema_version) AS (VALUES {placeholders})"
    );
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    for (table, since, select) in relist_evidence_selects(version) {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        if version < since {
            // 未導入表の保全行は上の分離検査で不存在を確認済み。
            continue;
        }
        let columns = original
            .prepare(&format!("{candidates} {select}"))?
            .column_count();
        let order = (1..=columns)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(",");
        // 期限切れの未完了ページと異なり、確定一覧・観測・親探索・取得
        // 再試行・定期再開の正常範囲はnamespace更新で除去しない。
        let active = match (normal_layout, table) {
            (true, "restore_relist_listing_evidence") => Some("replication_listings"),
            (true, "restore_relist_observation_evidence") => {
                Some("replication_listing_observations")
            }
            (true, "restore_relist_frontier_evidence") => Some("replication_parent_frontier"),
            (true, "restore_relist_attempt_evidence") => Some("replication_record_attempts"),
            (true, "restore_relist_schedule_evidence") => Some("replication_schedule_attempts"),
            _ => None,
        };
        let partial = match (normal_layout, table) {
            (true, "restore_relist_progress_evidence") => Some((
                "replication_listing_progress",
                "id",
                format!("p.*,{version}"),
            )),
            (true, "restore_relist_page_evidence") => {
                Some(("replication_listing_pages", "progress", "p.*".to_owned()))
            }
            _ => None,
        };
        let (expected_query, actual_query) = if let Some((active, key, projection)) = &partial {
            // 候補の旧行は全て保全し、正常範囲では元DBから独立に判定した
            // 失効・再利用不能のIDだけを除く。部分ページも同じID集合を使う。
            if report.progress_checked_at.is_none()
                || report.discard_progress.len() > MAX_LISTINGS as usize
            {
                return Err(StorageError::Corrupt);
            }
            let discarded = vec!["?"; report.discard_progress.len()].join(",");
            let retained = format!("SELECT {projection} FROM main.{active} p");
            (
                format!(
                    "{candidates} {retained} WHERE p.{key} NOT IN ({discarded})
                     UNION ALL {select} ORDER BY {order}"
                ),
                format!("SELECT * FROM main.{table} UNION ALL {retained} ORDER BY {order}"),
            )
        } else if let Some(active) = active {
            // 元schema未導入の定期段階列は保全側と同じNULLへ射影する。
            // 運用台帳の新設列自体の初期値は別途検査する。
            let projection = if active == "replication_schedule_attempts" {
                relist_schedule_projection(version)
            } else {
                "*".to_owned()
            };
            let original_rows = format!("SELECT {projection},{version} FROM main.{active} a");
            (
                format!("{original_rows} ORDER BY {order}"),
                format!(
                    "SELECT * FROM main.{table}
                     UNION ALL {original_rows} ORDER BY {order}"
                ),
            )
        } else {
            (
                format!("{candidates} {select} ORDER BY {order}"),
                format!("SELECT * FROM main.{table} ORDER BY {order}"),
            )
        };
        let mut expected = original.prepare(&expected_query)?;
        let mut actual = conn.prepare(&actual_query)?;
        if actual.column_count() != columns || expected.column_count() != columns {
            return Err(StorageError::Corrupt);
        }
        let discarded: Vec<Value> = if partial.is_some() {
            report
                .discard_progress
                .iter()
                .copied()
                .map(Value::Integer)
                .collect()
        } else {
            Vec::new()
        };
        let mut expected_rows = if active.is_some() {
            expected.query([])?
        } else {
            expected.query(rusqlite::params_from_iter(
                values.iter().chain(discarded.iter()),
            ))?
        };
        let mut actual_rows = actual.query([])?;
        loop {
            if Instant::now() >= deadline {
                return Err(StorageError::BudgetExceeded);
            }
            let (a, b) = match (expected_rows.next()?, actual_rows.next()?) {
                (Some(a), Some(b)) => (a, b),
                (None, None) => break,
                _ => return Err(StorageError::Corrupt),
            };
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            for index in 0..columns {
                let a = a.get_ref(index)?;
                let b = b.get_ref(index)?;
                let length = match a {
                    ValueRef::Null => 0,
                    ValueRef::Integer(_) | ValueRef::Real(_) => 8,
                    ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
                };
                bytes = bytes
                    .checked_sub(length)
                    .ok_or(StorageError::BudgetExceeded)?;
                if a != b {
                    return Err(StorageError::Corrupt);
                }
            }
        }
    }
    Ok(())
}

// 41の通常移行は一覧表を再作成する。分離後もこの表を参照する
// 外部キーや未知のtrigger/view/indexがあれば、DDLで書き換えず拒否する。
fn check_early_listing_upgrade(conn: &Connection) -> Result<()> {
    let definition: String = conn.query_row(
        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name='replication_listings'",
        [],
        |row| row.get(0),
    )?;
    let original = SCHEMA
        .trim()
        .trim_end_matches(';')
        .replace("3200000", "320000");
    if definition != original {
        return Err(StorageError::UnsupportedFormat);
    }
    let dependent: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema s
             JOIN pragma_foreign_key_list(s.name) f
             WHERE s.type='table' AND lower(f.[table])='replication_listings')
         OR EXISTS(SELECT 1 FROM main.sqlite_schema
             WHERE type IN ('trigger','view','index') AND sql IS NOT NULL
             AND (lower(tbl_name)='replication_listings'
                  OR instr(lower(sql),'replication_listings')>0))",
        [],
        |row| row.get(0),
    )?;
    if dependent {
        return Err(StorageError::UnsupportedFormat);
    }
    Ok(())
}

// schema 41〜57の手動確認待ち試行領域だけを対象とする。
// 通常利用を許可する処理ではなく、呼出側が必ず巻き戻す。
pub(in crate::storage) fn prepare_relist_normal_layout(
    tx: &Transaction<'_>,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    let version = source_registry::schema_version(tx)?;
    if !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
        .contains(&version)
        || state(tx)? != StartupState::NeedsReview
    {
        return Err(StorageError::UnsupportedFormat);
    }
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(tx, budget, || {
        check_detached_relist_evidence(tx, version, report, deadline)?;
        if version == COMPLETE_LISTING_SCHEMA_VERSION {
            check_early_listing_upgrade(tx)?;
        }
        Ok(())
    })?;
    // 旧公開許可と監査は維持し、派生集計・未導入の定期設定は空のままとする。
    if version < SOURCE_SCHEDULE_SCHEMA_VERSION {
        let (sources, before) = sql_inspection::run(tx, budget, || {
            let sources = source_registry::checked_generations(tx, deadline)?;
            let before = checked_public_observations(tx, &sources, deadline)?;
            Ok((sources, before))
        })?;
        schedule::prepare_schedule_schema(tx, version)?;
        let now = Instant::now();
        let budget =
            SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
        sql_inspection::run(tx, budget, || {
            check_operational_schema(tx, SOURCE_SCHEDULE_SCHEMA_VERSION)?;
            check_detached_coverage_empty(tx, SOURCE_SCHEDULE_SCHEMA_VERSION, deadline)?;
            let after = checked_public_observations(tx, &sources, deadline)?;
            if before != after
                || !checked_schedule_generations(tx, &sources, deadline)?.is_empty()
                || tx
                    .prepare("SELECT 1 FROM replication_schedules LIMIT 1")?
                    .exists([])?
            {
                return Err(StorageError::Corrupt);
            }
            Ok(())
        })?;
    }
    let phase_version = source_registry::schema_version(tx)?;
    if phase_version < SOURCE_EVALUATION_PHASE_SCHEMA_VERSION {
        let now = Instant::now();
        let budget =
            SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
        let (sources, before) = sql_inspection::run(tx, budget, || {
            let sources = source_registry::checked_generations(tx, deadline)?;
            let before = checked_schedule_attempts(tx, &sources, &[], deadline)?;
            Ok((sources, before))
        })?;
        schedule::prepare_schedule_phase_schema(tx, phase_version)?;
        let now = Instant::now();
        let budget =
            SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
        sql_inspection::run(tx, budget, || {
            check_operational_schema(tx, SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)?;
            let after = checked_schedule_attempts(tx, &sources, &[], deadline)?;
            if before != after {
                return Err(StorageError::Corrupt);
            }
            Ok(())
        })?;
    }
    check_relist_review_clock_value(version, report.progress_checked_at.as_deref())?;
    tx.execute_batch(RELIST_REVIEW_CLOCK_SCHEMA)?;
    if tx.execute(
        "INSERT INTO restore_relist_review_clock VALUES(1,?1)",
        [report.progress_checked_at.as_deref()],
    )? != 1
    {
        return Err(StorageError::Corrupt);
    }
    tx.execute_batch(RELIST_RESOLUTION_SCHEMA)?;
    if tx.execute(
        "INSERT INTO restore_relist_resolution
         SELECT source_generation,profile,knowledge,genesis,scope,mode,NULL,NULL
         FROM restore_relist_candidates",
        [],
    )? != report.unconfirmed.len()
    {
        return Err(StorageError::Corrupt);
    }
    tx.pragma_update(None, "user_version", RELIST_HISTORY_SCHEMA_VERSION)?;
    Ok(())
}

// 保存済みの初期状態だけを局所検査する。解決済みの58、通常運用、
// 元バックアップからの全行照合や真正性証明には用いない。
pub(in crate::storage) struct InitialRelistLayout {
    version: i64,
    unconfirmed: Vec<UnconfirmedListing>,
    progress_checked_at: Option<String>,
}

// 呼出側の読取りtransaction・SQL検査予算内で実行する。
// 候補と待機行を信頼せず、保全一覧から局所的に期待する範囲を得る。
pub(in crate::storage) fn check_initial_relist_layout(
    conn: &Connection,
    deadline: Instant,
) -> Result<InitialRelistLayout> {
    if source_registry::schema_version(conn)? != RELIST_HISTORY_SCHEMA_VERSION
        || state(conn)? != StartupState::NeedsReview
    {
        return Err(StorageError::UnsupportedFormat);
    }
    check_relist_table_definitions(conn, 10, true)?;
    source_registry::check_schema(conn, RELIST_HISTORY_SCHEMA_VERSION)?;
    check_operational_schema(conn, RELIST_HISTORY_SCHEMA_VERSION)?;
    // 不整合な旧一覧・旧進捗の値を正当な取得情報として解析し直さない。
    // ただし保全側の行数・bytesを合算して制限する。
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    for (table, _, _) in relist_evidence_selects(RELIST_HISTORY_SCHEMA_VERSION) {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if Instant::now() >= deadline {
                return Err(StorageError::BudgetExceeded);
            }
            records = records.checked_sub(1).ok_or(StorageError::BudgetExceeded)?;
            for index in 0..columns {
                use rusqlite::types::ValueRef;
                let length = match row.get_ref(index)? {
                    ValueRef::Null => 0,
                    ValueRef::Integer(_) | ValueRef::Real(_) => 8,
                    ValueRef::Text(value) | ValueRef::Blob(value) => value.len() as u64,
                };
                bytes = bytes
                    .checked_sub(length)
                    .ok_or(StorageError::BudgetExceeded)?;
            }
        }
    }

    publication_history::check_layout(conn)?;
    let sources = source_registry::checked_generations(conn, deadline)?;
    let mut statement = conn.prepare(
        "SELECT source_generation,profile,knowledge,genesis,scope,mode,
                observed_at,original_schema_version FROM restore_relist_listing_evidence
         ORDER BY source_generation,profile,knowledge,genesis,scope,mode",
    )?;
    let mut rows = statement.query([])?;
    let mut version = None;
    let mut unconfirmed = Vec::new();
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || unconfirmed.len() >= MAX_LISTINGS as usize {
            return Err(StorageError::BudgetExceeded);
        }
        let key = scope_key(row, &sources)?;
        let observed: String = row.get(6)?;
        let saved: i64 = row.get(7)?;
        if !listing::valid_expiry(&observed)
            || !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
                .contains(&saved)
            || version.is_some_and(|old| old != saved)
        {
            return Err(StorageError::Corrupt);
        }
        version = Some(saved);
        unconfirmed.push(UnconfirmedListing {
            source_generation: key.source_generation,
            selection: key.selection,
        });
    }
    let version = version.ok_or(StorageError::Corrupt)?;
    let progress_checked_at = read_relist_review_clock(conn, version)?;
    check_detached_relist_rows(conn, version, &unconfirmed, deadline, true)?;
    check_detached_coverage_empty(conn, RELIST_HISTORY_SCHEMA_VERSION, deadline)?;
    if version < SCHEMA_VERSION
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM replication_public_sources)
                 OR EXISTS(SELECT 1 FROM replication_public_scopes)",
            [],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(StorageError::Corrupt);
    }
    if version < SOURCE_SCHEDULE_SCHEMA_VERSION
        && conn
            .prepare("SELECT 1 FROM replication_schedules LIMIT 1")?
            .exists([])?
    {
        return Err(StorageError::Corrupt);
    }
    for (since, predicate) in [
        (
            SOURCE_RECORD_PHASE_SCHEMA_VERSION,
            "record_snapshot IS NOT NULL",
        ),
        (
            SOURCE_PARENT_PHASE_SCHEMA_VERSION,
            "parent_index IS NOT NULL OR parent_blocked<>0 OR parent_owned IS NOT NULL",
        ),
        (
            SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION,
            "payload_index IS NOT NULL OR payload_blocked<>0 OR payload_attempts<>0",
        ),
        (SOURCE_EVALUATION_PHASE_SCHEMA_VERSION, "evaluation<>0"),
    ] {
        if version < since
            && conn
                .prepare(&format!(
                    "SELECT 1 FROM replication_schedule_attempts WHERE {predicate} LIMIT 1"
                ))?
                .exists([])?
        {
            return Err(StorageError::Corrupt);
        }
    }
    let invalid: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM restore_relist_resolution
                        WHERE resolved_snapshot IS NOT NULL OR resolved_at IS NOT NULL)
             OR EXISTS(SELECT source_generation,profile,knowledge,genesis,scope,mode
                       FROM restore_relist_candidates
                       EXCEPT
                       SELECT source_generation,profile,knowledge,genesis,scope,mode
                       FROM restore_relist_resolution)
             OR EXISTS(SELECT source_generation,profile,knowledge,genesis,scope,mode
                       FROM restore_relist_resolution
                       EXCEPT
                       SELECT source_generation,profile,knowledge,genesis,scope,mode
                       FROM restore_relist_candidates)",
        [],
        |row| row.get(0),
    )?;
    if invalid || conn.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(StorageError::Corrupt);
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(InitialRelistLayout {
        version,
        unconfirmed,
        progress_checked_at,
    })
}

// 元DBの独立分類と局所検査結果の一致を要求してから、全保全・残存行を照合する。
// 局所検査が成功しても、元DBとの照合を省略できない。
pub(in crate::storage) fn check_relist_normal_layout(
    conn: &Connection,
    original: &Connection,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    let local = check_initial_relist_layout(conn, deadline)?;
    let version = source_registry::schema_version(original)?;
    if version != local.version
        || report.unconfirmed != local.unconfirmed
        || report.progress_checked_at != local.progress_checked_at
    {
        return Err(StorageError::Corrupt);
    }
    compare_reviewed_relist_evidence(conn, original, version, report, deadline, true)
}

// 旧版の形式は呼出側が明示する。末尾表の欠損を旧版と自動判定しない。
pub(in crate::storage) fn check_relist_staging_evidence_prefix(
    conn: &Connection,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
    existing_tables: usize,
) -> Result<()> {
    if !matches!(existing_tables, 1 | 2 | 3 | 5 | 7 | 8) {
        return Err(StorageError::UnsupportedFormat);
    }
    if report.unconfirmed.is_empty()
        || report.unconfirmed.len() > MAX_LISTINGS as usize
        || !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
            .contains(&version)
    {
        return Err(StorageError::Corrupt);
    }
    check_relist_table_definitions(conn, existing_tables, false)?;
    check_relist_candidate_rows(
        conn,
        version,
        &report.unconfirmed,
        deadline,
        "replication_listings",
    )?;
    let limits = Limits::default();
    let mut records = limits.scan_records;
    let mut bytes = limits.scan_bytes;
    let mut expected_records = limits.scan_records;
    let mut expected_bytes = limits.scan_bytes;
    for ((table, since, select), columns) in relist_evidence_selects(version)
        .into_iter()
        .zip([
            "record_ids,snapshot,expires_at,observed_at",
            "last_attempt_at,clock_floor,result,reason",
            "snapshot,expires_at,started_at",
            "cursor,ids",
            "root_id,record_id",
            "record_id,reason",
            "outcome,record_snapshot",
        ])
        .take(existing_tables - 1)
    {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let size = columns
            .split(',')
            .map(|column| format!("coalesce(length(CAST({column} AS BLOB)),0)"))
            .collect::<Vec<_>>()
            .join("+");
        // 比較に先立ち、保全側と元台帳側それぞれの全行数・可変長bytesを制限する。
        let measure = |query: &str, rows: &mut u64, bytes: &mut u64| -> Result<u64> {
            let (count, length): (u64, u64) = conn.query_row(
                &format!("SELECT count(*),coalesce(sum({size}),0) FROM ({query})"),
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            *rows = rows
                .checked_sub(count)
                .ok_or(StorageError::BudgetExceeded)?;
            *bytes = bytes
                .checked_sub(length)
                .ok_or(StorageError::BudgetExceeded)?;
            Ok(count)
        };
        let actual = measure(&format!("SELECT * FROM {table}"), &mut records, &mut bytes)?;
        if version < since {
            if actual != 0 {
                return Err(StorageError::Corrupt);
            }
            continue;
        }
        if actual != measure(&select, &mut expected_records, &mut expected_bytes)?
            || conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT * FROM {table} EXCEPT {select})
                          OR EXISTS({select} EXCEPT SELECT * FROM {table})"
                ),
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StorageError::Corrupt);
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}

// 呼出側で通常利用を拒否する形式印と同一transactionで確定する。
pub(in crate::storage) fn stage_restore_relist_candidates(
    tx: &Transaction<'_>,
    report: &CheckedRestoreListings,
    deadline: Instant,
    check_capacity: impl FnOnce(u64) -> Result<()>,
) -> Result<()> {
    extend_restore_relist_evidence(tx, report, deadline, check_capacity, 0)
}

// 既存形式の照合は追加前に呼出側で実施する。既存表は作成も書込みもしない。
pub(in crate::storage) fn extend_restore_relist_evidence(
    tx: &Transaction<'_>,
    report: &CheckedRestoreListings,
    deadline: Instant,
    check_capacity: impl FnOnce(u64) -> Result<()>,
    existing_tables: usize,
) -> Result<()> {
    if !matches!(existing_tables, 0 | 1 | 2 | 3 | 5 | 7) {
        return Err(StorageError::UnsupportedFormat);
    }
    let version = source_registry::schema_version(tx)?;
    if report.unconfirmed.is_empty()
        || report.unconfirmed.len() > MAX_LISTINGS as usize
        || !(COMPLETE_LISTING_SCHEMA_VERSION..=SOURCE_EVALUATION_PHASE_SCHEMA_VERSION)
            .contains(&version)
    {
        return Err(StorageError::Corrupt);
    }
    // 旧一覧・観測・関連取得台帳の保全も有界にし、通常の容量余裕を確保する。
    let mut bytes = 0u64;
    let mut observations = 0usize;
    let mut progresses = 0usize;
    let mut pages = 0usize;
    let mut frontier = 0usize;
    let mut attempts = 0usize;
    let mut schedule_attempts = 0usize;
    // 未導入の列はNULLで保全し、現行schemaの既定値を推測で補わない。
    let schedule_snapshot = if version >= SOURCE_RECORD_PHASE_SCHEMA_VERSION {
        "a.record_snapshot"
    } else {
        "NULL"
    };
    let limits = Limits::default();
    for item in &report.unconfirmed {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let key = ScopeKey {
            source_generation: item.source_generation,
            selection: item.selection,
            scope: item.selection.scope.as_str(),
            mode: item.selection.mode.as_str(),
        };
        let length: u64 = tx.query_row(
            "SELECT length(record_ids)+length(CAST(snapshot AS BLOB))
                    +length(CAST(expires_at AS BLOB))+length(CAST(observed_at AS BLOB))
             FROM replication_listings
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6",
            key.params(),
            |row| row.get(0),
        )?;
        bytes = bytes
            .checked_add(length)
            .ok_or(StorageError::BudgetExceeded)?;
        if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
            let observation_length: Option<u64> = tx
                .query_row(
                    "SELECT length(CAST(last_attempt_at AS BLOB))+length(CAST(clock_floor AS BLOB))
                            +length(CAST(result AS BLOB))+coalesce(length(CAST(reason AS BLOB)),0)
                     FROM replication_listing_observations
                     WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                       AND scope=?5 AND mode=?6",
                    key.params(),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(length) = observation_length {
                observations += 1;
                bytes = bytes
                    .checked_add(length)
                    .ok_or(StorageError::BudgetExceeded)?;
            }
        }
        if version >= LISTING_PROGRESS_SCHEMA_VERSION {
            if let Some(id) = progress_key(tx, &key)? {
                // 意味上の不整合を含む旧進捗も履歴として保全し、再利用しない。
                let length: u64 = tx.query_row(
                    "SELECT length(CAST(snapshot AS BLOB))+length(CAST(expires_at AS BLOB))
                            +length(CAST(started_at AS BLOB))
                     FROM replication_listing_progress WHERE id=?1",
                    [id],
                    |row| row.get(0),
                )?;
                progresses += 1;
                bytes = bytes
                    .checked_add(length)
                    .ok_or(StorageError::BudgetExceeded)?;
                let mut stmt = tx.prepare(
                    "SELECT length(CAST(cursor AS BLOB))+length(ids)
                     FROM replication_listing_pages WHERE progress=?1",
                )?;
                let mut rows = stmt.query([id])?;
                while let Some(row) = rows.next()? {
                    if Instant::now() >= deadline || pages as u64 >= limits.scan_records {
                        return Err(StorageError::BudgetExceeded);
                    }
                    pages += 1;
                    let length: u64 = row.get(0)?;
                    bytes = bytes
                        .checked_add(length)
                        .ok_or(StorageError::BudgetExceeded)?;
                    if bytes > limits.scan_bytes {
                        return Err(StorageError::BudgetExceeded);
                    }
                }
            }
        }
        // 検査済みの親探索・再試行行も合算し、別範囲の台帳は複製しない。
        for (since, sql, count) in [
            (
                PARENT_FRONTIER_SCHEMA_VERSION,
                "SELECT length(root_id)+length(record_id) FROM replication_parent_frontier
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                   AND scope=?5 AND mode=?6",
                &mut frontier,
            ),
            (
                RECORD_RETRY_SCHEMA_VERSION,
                "SELECT length(record_id)+length(CAST(reason AS BLOB)) FROM replication_record_attempts
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                   AND scope=?5 AND mode=?6",
                &mut attempts,
            ),
        ] {
            if version < since {
                continue;
            }
            let mut stmt = tx.prepare(sql)?;
            let mut rows = stmt.query(key.params())?;
            while let Some(row) = rows.next()? {
                if Instant::now() >= deadline || *count as u64 >= limits.scan_records {
                    return Err(StorageError::BudgetExceeded);
                }
                *count += 1;
                let length: u64 = row.get(0)?;
                bytes = bytes
                    .checked_add(length)
                    .ok_or(StorageError::BudgetExceeded)?;
                if bytes > limits.scan_bytes {
                    return Err(StorageError::BudgetExceeded);
                }
            }
        }
        if version >= SOURCE_ATTEMPT_SCHEMA_VERSION {
            let length: Option<u64> = tx
                .query_row(
                    &format!(
                        "SELECT length(CAST(a.outcome AS BLOB))
                                +coalesce(length(CAST({schedule_snapshot} AS BLOB)),0)
                         FROM replication_schedule_attempts a
                         WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
                           AND scope=?5 AND mode=?6"
                    ),
                    key.params(),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(length) = length {
                schedule_attempts += 1;
                bytes = bytes
                    .checked_add(length)
                    .ok_or(StorageError::BudgetExceeded)?;
            }
        }
        let rows = report.unconfirmed.len()
            + observations
            + progresses
            + pages
            + frontier
            + attempts
            + schedule_attempts;
        if bytes > limits.scan_bytes || rows as u64 > limits.scan_records {
            return Err(StorageError::BudgetExceeded);
        }
    }
    // DBとjournalの増加・行/indexの余裕を見込む。
    let rows = report.unconfirmed.len()
        + observations
        + progresses
        + pages
        + frontier
        + attempts
        + schedule_attempts;
    check_capacity(4 * bytes + 4096 * rows as u64)?;
    for definition in RELIST_STAGING_SCHEMA
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .skip(existing_tables)
    {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        tx.execute_batch(definition)?;
    }
    for item in report.unconfirmed.iter().filter(|_| existing_tables == 0) {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let selection = &item.selection;
        if tx.execute(
            "INSERT INTO restore_relist_candidates
             SELECT source_generation,profile,knowledge,genesis,scope,mode,observed_at,?7
             FROM replication_listings
             WHERE source_generation=?1 AND profile=?2 AND knowledge=?3 AND genesis=?4
               AND scope=?5 AND mode=?6",
            params![
                item.source_generation,
                PROFILE,
                selection.knowledge.bytes,
                selection.genesis.bytes,
                selection.scope.as_str(),
                selection.mode.as_str(),
                version,
            ],
        )? != 1
        {
            return Err(StorageError::Corrupt);
        }
    }
    // 確認済み範囲の全保全表を元の値のまま保存する。
    for ((table, since, select), expected) in relist_evidence_selects(version)
        .into_iter()
        .zip([
            report.unconfirmed.len(),
            observations,
            progresses,
            pages,
            frontier,
            attempts,
            schedule_attempts,
        ])
        .skip(existing_tables.saturating_sub(1))
    {
        if version < since {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        if tx.execute(&format!("INSERT INTO {table} {select}"), [])? != expected {
            return Err(StorageError::Corrupt);
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}

// 現専用形式の全証拠を照合した後、旧取得状態を通常の台帳から分離する。
// 呼出側がtransactionの終端を管理する。ここでは通常形式印を設定しない。
pub(in crate::storage) fn detach_relist_ledgers(
    tx: &Transaction<'_>,
    version: i64,
    report: &CheckedRestoreListings,
    deadline: Instant,
) -> Result<()> {
    let now = Instant::now();
    let budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    sql_inspection::run(tx, budget, || {
        check_relist_staging_evidence(tx, version, report, deadline)?;
        let foreign_keys: bool = tx.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
        // 候補表の再作成で、未知の外部キーから別表の行を消さない。
        if !foreign_keys
            || tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema s, pragma_foreign_key_list(s.name) f
                 WHERE s.type='table' AND lower(f.[table])='restore_relist_candidates')",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StorageError::UnsupportedFormat);
        }
        Ok(())
    })?;
    // 元の候補列は照合済みの独立一覧保全表にすべて存在する。
    // 旧一覧への外部キーだけを独立保全表に付け替える。
    let candidate = detached_candidate_definition()?;
    tx.execute_batch("DROP TABLE restore_relist_candidates;")?;
    tx.execute_batch(&candidate)?;
    if tx.execute(
        "INSERT INTO restore_relist_candidates
         SELECT source_generation,profile,knowledge,genesis,scope,mode,observed_at,original_schema_version
         FROM restore_relist_listing_evidence",
        [],
    )? != report.unconfirmed.len()
    {
        return Err(StorageError::Corrupt);
    }
    // 派生集計は呼出側で無効化済み。旧台帳だけを子から順に分離する。
    for (table, evidence, since) in [
        (
            "replication_listing_pages",
            "restore_relist_page_evidence",
            LISTING_PROGRESS_SCHEMA_VERSION,
        ),
        (
            "replication_listing_progress",
            "restore_relist_progress_evidence",
            LISTING_PROGRESS_SCHEMA_VERSION,
        ),
        (
            "replication_parent_frontier",
            "restore_relist_frontier_evidence",
            PARENT_FRONTIER_SCHEMA_VERSION,
        ),
        (
            "replication_record_attempts",
            "restore_relist_attempt_evidence",
            RECORD_RETRY_SCHEMA_VERSION,
        ),
        (
            "replication_schedule_attempts",
            "restore_relist_schedule_evidence",
            SOURCE_ATTEMPT_SCHEMA_VERSION,
        ),
        (
            "replication_listing_observations",
            "restore_relist_observation_evidence",
            LISTING_OBSERVATION_SCHEMA_VERSION,
        ),
        (
            "replication_listings",
            "restore_relist_listing_evidence",
            COMPLETE_LISTING_SCHEMA_VERSION,
        ),
    ] {
        if version < since {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        let expected = sql_inspection::run(tx, budget, || {
            let mut stmt = tx.prepare(
                "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' AND lower(tbl_name)=?1",
            )?;
            let mut rows = stmt.query([table])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(0)?;
                let definition: String = row.get(1)?;
                // 一覧の更新専用triggerだけはDELETEで発火しない。
                let prefix = match (table, name.as_str()) {
                    ("replication_listings", "replication_schedule_listing_changed") => {
                        "CREATE TRIGGER replication_schedule_listing_changed\n AFTER UPDATE OF snapshot,record_ids ON replication_listings\n"
                    }
                    ("replication_listings", "replication_public_record_replace") => {
                        "CREATE TRIGGER replication_public_record_replace\n AFTER UPDATE OF record_ids ON replication_listings\n"
                    }
                    ("replication_listings", "replication_public_payload_replace") => {
                        "CREATE TRIGGER replication_public_payload_replace\n AFTER UPDATE OF record_ids ON replication_listings\n"
                    }
                    _ => return Err(StorageError::UnsupportedFormat),
                };
                if !definition.starts_with(prefix) {
                    return Err(StorageError::UnsupportedFormat);
                }
            }
            Ok(
                tx.query_row(&format!("SELECT count(*) FROM {evidence}"), [], |row| {
                    row.get::<_, usize>(0)
                })?,
            )
        })?;
        let predicate = if table == "replication_listing_pages" {
            "progress IN (SELECT id FROM restore_relist_progress_evidence)"
        } else {
            "EXISTS(SELECT 1 FROM restore_relist_candidates c
              WHERE c.source_generation=active.source_generation AND c.profile=active.profile
                AND c.knowledge=active.knowledge AND c.genesis=active.genesis
                AND c.scope=active.scope AND c.mode=active.mode)"
        };
        let before: u64 = tx.query_row("SELECT total_changes()", [], |row| row.get(0))?;
        let removed = tx.execute(
            &format!("DELETE FROM {table} AS active WHERE {predicate}"),
            [],
        )?;
        // 不明な外部キーの連鎖等による追加変更も拒否する。
        let after: u64 = tx.query_row("SELECT total_changes()", [], |row| row.get(0))?;
        if removed != expected || after.checked_sub(before) != Some(expected as u64) {
            return Err(StorageError::Corrupt);
        }
        let remains = sql_inspection::run(tx, budget, || {
            Ok(tx.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} AS active WHERE {predicate})"),
                [],
                |row| row.get::<_, bool>(0),
            )?)
        })?;
        if remains {
            return Err(StorageError::Corrupt);
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}

/// 確定一覧を期限に関係なく検査する。一覧自身の形式不整合だけを
/// 新一覧への照合候補として分離し、範囲・観測時刻の不明な行は拒否する。
/// 候補も親探索の署名済み参照を検査するが、旧一覧への根・取得先の所属は
/// 証明できないため、この結果だけで復元を許可しない。
pub(in crate::storage) fn checked_restore_listings(
    conn: &Connection,
    sources: &[i64],
    backup_created_at: &str,
    deadline: Instant,
) -> Result<CheckedRestoreListings> {
    checked_restore_listings_at(conn, sources, backup_created_at, deadline, None)
}

// 移行試行では元バックアップと復元先の失効判定に同じ時点を用いる。
// 再利用時の現在時刻による検査を置き換えるものではない。
pub(in crate::storage) fn checked_restore_listings_at(
    conn: &Connection,
    sources: &[i64],
    backup_created_at: &str,
    deadline: Instant,
    progress_checked_at: Option<&str>,
) -> Result<CheckedRestoreListings> {
    let version = source_registry::schema_version(conn)?;
    let mut report = CheckedRestoreListings::default();
    if version < COMPLETE_LISTING_SCHEMA_VERSION {
        return Ok(report);
    }
    let limits = Limits::default();
    let mut budget = FetchBudget {
        records: limits.scan_records,
        bytes: limits.scan_bytes,
        deadline,
    };
    let mut stmt = conn.prepare(
        "SELECT source_generation,profile,knowledge,genesis,scope,mode,
                snapshot,expires_at,observed_at FROM replication_listings
         ORDER BY source_generation,profile,knowledge,genesis,scope,mode",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || count >= MAX_LISTINGS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        let key = scope_key(row, sources)?;
        let snapshot: String = row.get(6)?;
        let expiry: String = row.get(7)?;
        let observed: String = row.get(8)?;
        if !listing::valid_expiry(&observed) {
            return Err(StorageError::Corrupt);
        }
        let ids = if check_listing_header(&snapshot, &expiry, &observed).is_err() {
            None
        } else {
            match load_complete_listing(conn, &key) {
                Ok(Some(saved)) => Some(saved.ids),
                Ok(None) => return Err(StorageError::Corrupt),
                Err(StorageError::Corrupt) => None,
                Err(error) => return Err(error),
            }
        };
        // 再照合候補でも保存済みの親探索の構造と署名済み参照は検査する。
        // 根の一覧所属を検査できない場合は、後続の取得再開を許可しない。
        if version >= PARENT_FRONTIER_SCHEMA_VERSION {
            checked_frontier(conn, &key, ids.as_deref(), &mut budget)?;
        }
        let Some(ids) = ids else {
            report.unconfirmed.push(UnconfirmedListing {
                source_generation: key.source_generation,
                selection: key.selection,
            });
            continue;
        };
        if version >= RECORD_RETRY_SCHEMA_VERSION {
            checked_attempt_targets(conn, &key, &ids, &mut budget)?;
        }
    }
    if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
        checked_observations(conn, sources, deadline)?;
    }
    if version < LISTING_PROGRESS_SCHEMA_VERSION {
        return Ok(report);
    }
    let now = match progress_checked_at {
        Some(at) => at.to_owned(),
        None => clock(conn)?,
    };
    report.progress_checked_at = Some(now.clone());
    let mut stmt = conn.prepare(
        "SELECT source_generation,profile,knowledge,genesis,scope,mode,id
         FROM replication_listing_progress ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || count >= MAX_LISTINGS {
            return Err(StorageError::BudgetExceeded);
        }
        count += 1;
        let id: i64 = row.get(6)?;
        let key = match scope_key(row, sources) {
            Ok(key) => key,
            Err(StorageError::Corrupt) => {
                report.discard_progress.push(id);
                continue;
            }
            Err(error) => return Err(error),
        };
        if report.unconfirmed.iter().any(|item| {
            item.source_generation == key.source_generation && item.selection == key.selection
        }) {
            // 新しいtokenから開始する。旧確定一覧と同じ範囲の部分ページを混ぜない。
            report.discard_progress.push(id);
            continue;
        }
        let saved = match load_progress(conn, id) {
            Ok(saved) => saved,
            Err(StorageError::Corrupt) => {
                report.discard_progress.push(id);
                continue;
            }
            Err(error) => return Err(error),
        };
        let floor: Option<String> = if version >= LISTING_OBSERVATION_SCHEMA_VERSION {
            conn.query_row(
                "SELECT clock_floor FROM replication_listing_observations
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
                   AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
                |row| row.get(0),
            )
            .optional()?
        } else {
            None
        };
        let observed: Option<String> = conn
            .query_row(
                "SELECT observed_at FROM replication_listings
                 WHERE source_generation=?1 AND profile=?2 AND knowledge=?3
                   AND genesis=?4 AND scope=?5 AND mode=?6",
                key.params(),
                |row| row.get(0),
            )
            .optional()?;
        let clock_uncertain = [floor, observed]
            .into_iter()
            .flatten()
            .any(|t| !listing::valid_expiry(&t) || now < t || backup_created_at < t.as_str());
        if !listing::valid_expiry(&now)
            || !listing::valid_expiry(backup_created_at)
            || now.as_str() < backup_created_at
            || now < saved.started_at
            || backup_created_at < saved.started_at.as_str()
            || now >= saved.position.expiry
            || clock_uncertain
            || saved.ids.len() >= MAX_RETAINED_IDS
        {
            report.discard_progress.push(id);
        }
    }
    Ok(report)
}

/// 復元用トランザクションの中だけで未完了ページを除く。
/// 確定一覧・観測・取得済みRecord/Blobは変更しない。
pub(in crate::storage) fn discard_restored_progress(
    tx: &Transaction<'_>,
    ids: &[i64],
    deadline: Instant,
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let trigger: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
         AND lower(tbl_name) IN ('replication_listing_progress','replication_listing_pages'))",
        [],
        |row| row.get(0),
    )?;
    if trigger {
        return Err(StorageError::UnsupportedFormat);
    }
    for id in ids {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        tx.execute(
            "DELETE FROM replication_listing_pages WHERE progress=?1",
            [id],
        )?;
        if tx.execute("DELETE FROM replication_listing_progress WHERE id=?1", [id])? != 1 {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

// 子を先に除く。取得の再開台帳とは異なり、以下は再集計可能なキャッシュだけ。
const RESTORE_COVERAGE_TABLES: [(&str, i64, usize); 11] = [
    (
        "replication_record_coverage_queue",
        RECORD_COVERAGE_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_record_coverage",
        RECORD_COVERAGE_SCHEMA_VERSION,
        MAX_LISTINGS as usize,
    ),
    (
        "replication_payload_coverage_facts",
        PAYLOAD_COVERAGE_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_payload_coverage",
        PAYLOAD_COVERAGE_SCHEMA_VERSION,
        MAX_LISTINGS as usize,
    ),
    (
        "replication_validation_coverage_queue",
        VALIDATION_COVERAGE_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_validation_coverage_evidence",
        VALIDATION_COVERAGE_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_validation_coverage",
        VALIDATION_COVERAGE_SCHEMA_VERSION,
        MAX_LISTINGS as usize,
    ),
    // 公開用集計も旧開示namespaceに束縛される。
    // 子表全体の100万行は復元処理の予算であり、一範囲の集計上限とは別。
    (
        "replication_public_payload_missing",
        PUBLIC_PAYLOAD_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_public_payload_steps",
        PUBLIC_PAYLOAD_SCHEMA_VERSION,
        MAX_LISTINGS as usize,
    ),
    (
        "replication_public_record_queue",
        PUBLIC_RECORD_SCHEMA_VERSION,
        1_000_000,
    ),
    (
        "replication_public_record_steps",
        PUBLIC_RECORD_SCHEMA_VERSION,
        MAX_LISTINGS as usize,
    ),
];

// 分離済み領域では旧namespaceのキャッシュも再生されていないことを確認する。
// 呼出側のSQL予算内で検査する。書込みによる修復は行わない。
pub(in crate::storage) fn check_detached_coverage_empty(
    conn: &Connection,
    version: i64,
    deadline: Instant,
) -> Result<()> {
    for (table, since, _) in RESTORE_COVERAGE_TABLES {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        if version >= since
            && conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StorageError::Corrupt);
        }
    }
    Ok(())
}

/// 旧namespace・入力世代・ファイル属性に束縛した派生集計は再利用しない。
/// 取得済み一次データ、確定一覧、親探索、再試行、観測はこの処理の対象外。
pub(in crate::storage) fn discard_restored_coverage(
    tx: &Transaction<'_>,
    deadline: Instant,
) -> Result<()> {
    let version = source_registry::schema_version(tx)?;
    let now = Instant::now();
    let sql_budget =
        SqlInspectionBudget::default().within(now, deadline.saturating_duration_since(now));
    let counts = sql_inspection::run(tx, sql_budget, || {
        let mut counts = Vec::new();
        for (table, since, max) in RESTORE_COVERAGE_TABLES {
            if version < since {
                continue;
            }
            let trigger: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
                 AND lower(tbl_name)=?1)",
                [table],
                |row| row.get(0),
            )?;
            if trigger {
                return Err(StorageError::UnsupportedFormat);
            }
            let count: usize =
                tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
            if count > max {
                return Err(StorageError::BudgetExceeded);
            }
            counts.push((table, count));
        }
        Ok(counts)
    })?;
    for (table, count) in counts {
        if Instant::now() >= deadline {
            return Err(StorageError::BudgetExceeded);
        }
        if tx.execute(&format!("DELETE FROM {table}"), [])? != count {
            return Err(StorageError::Corrupt);
        }
    }
    if Instant::now() >= deadline {
        return Err(StorageError::BudgetExceeded);
    }
    Ok(())
}
