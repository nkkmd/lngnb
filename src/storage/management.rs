//! ローカルCLIと受理側の完成署名Record・管理設定保存を共通化する。
//! 局所検査・保存確定は、親評価/本文保持/pin/公開/正常停止とは別。
use super::{
    Capacity, EvaluationLimits, PayloadStatus, RecordStore, RecordWriter, Result, StartupState,
    Validation,
};
use crate::{id::Id, record::LocalRecord};

/// ローカル管理専用の完全固定指定。公開APIの開示判断や可変参照解決ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionRequest {
    knowledge: Id,
    genesis: Id,
    revision: Id,
}
/// 保存済みの元bytesと署名された参照宣言。valid/本文保持/公開を証明しない。
#[derive(Debug)]
pub struct SavedRevision {
    pub record: LocalRecord,
    pub references: crate::record::RevisionReferences,
}
impl RevisionRequest {
    pub fn check(knowledge: Id, genesis: Id, revision: Id) -> crate::Result<Self> {
        use crate::id::Kind;
        if knowledge.kind != Kind::Knowledge
            || genesis.kind != Kind::Record
            || revision.kind != Kind::Record
        {
            return Err(crate::Error::InvalidId);
        }
        Ok(Self {
            knowledge,
            genesis,
            revision,
        })
    }
    /// 同じ排他中の既存読取り（最大2 MiB・ID/署名再検査）を利用する。
    /// 未保持・別種別・三ID不一致はNone。別版・別Genesisへ代替しない。
    /// Genesis/親/由来の参照先を読まず、評価確定・writer取得・finish・手動待ち解除を行わない。
    pub fn inspect(self, store: &RecordStore) -> Result<Option<SavedRevision>> {
        let Some(record) = store.record(self.revision)? else {
            return Ok(None);
        };
        if record.kind() != crate::record::RecordKind::Revision {
            return Ok(None);
        }
        let references = record
            .revision_references()
            .map_err(|_| super::StorageError::Corrupt)?;
        if references.knowledge_id != self.knowledge || references.genesis_record_id != self.genesis
        {
            return Ok(None);
        }
        Ok(Some(SavedRevision { record, references }))
    }
}

/// ローカル保存範囲の明示指定。pin・公開範囲・現在候補を選択しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionInventoryRequest {
    knowledge: Id,
    genesis: Id,
}
/// 一回の全体読取り予算。規範上限や保存総量の制限ではない。
#[derive(Debug, Clone, Copy)]
pub struct RevisionInventoryBudget {
    /// 対象外Genesis/Knowledgeも含む走査Record数と元bytesの合計。
    pub records: u64,
    pub record_bytes: u64,
    /// 選択したRevisionの親と由来の宣言数。両者を履歴辺へ混ぜない。
    pub references: u64,
    pub sql_inspection: super::SqlInspectionBudget,
    pub elapsed: std::time::Duration,
}
impl Default for RevisionInventoryBudget {
    fn default() -> Self {
        Self {
            records: 10_000,
            record_bytes: 64 * 1024 * 1024,
            references: 100_000,
            sql_inspection: super::SqlInspectionBudget::default(),
            elapsed: std::time::Duration::from_secs(60),
        }
    }
}
/// この排他・読取りsnapshot内の保存版。世界の完全履歴やvalidな候補集合ではない。
#[derive(Debug)]
pub struct RevisionInventory {
    pub knowledge_id: Id,
    pub genesis_record_id: Id,
    pub generation: i64,
    /// 生Record ID昇順。局所署名の成功だけで発行鍵/祖先の有効性を認定しない。
    pub revisions: Vec<SavedRevision>,
}
/// 親宣言と保存された参照先の直接照合だけ。祖先有効性の判定ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedParentTarget {
    Missing,
    NotRevision,
    DifferentKnowledge,
    DifferentGenesis,
    DifferentPublisher,
    DirectMatch,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedParentLink {
    pub parent_id: Id,
    pub target: SavedParentTarget,
}
/// 保存範囲内の署名された親宣言。親なし/複数親、子の分岐/先端は宣言数で区別する。
/// 子なしは保存範囲内の宣言上の先端だけで、validな現在候補・公開候補ではない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRevisionRelations {
    pub revision_id: Id,
    pub parents: Vec<SavedParentLink>,
    /// このscope内で当該IDを親と宣言する版。署名鍵違いの宣言も消さない。
    pub declared_children: Vec<Id>,
}
#[derive(Debug)]
pub struct SavedRevisionHistory {
    pub inventory: RevisionInventory,
    /// 生Revision ID順、各親/子も生ID順。originsはinventory内の別宣言のまま。
    pub relations: Vec<SavedRevisionRelations>,
}
/// 同じ世代の管理用診断。永続評価・pin・公開・復旧完了の証明ではない。
#[derive(Debug)]
pub struct SavedHistoryAssessment {
    pub generation: i64,
    pub committed: bool,
    /// 既存評価器が参照本文/根拠の照合で観測した保存障害。全領域診断ではない。
    pub storage_fault: bool,
    /// 選択scopeの全保存Revisionと一対一、生ID順。先端やvalidだけへ絞らない。
    pub revisions: Vec<super::Assessment>,
}
#[derive(Debug)]
pub struct DiagnosedRevisionHistory {
    pub history: SavedRevisionHistory,
    pub assessment: SavedHistoryAssessment,
}
struct HistoryRead {
    inventory: RevisionInventory,
    relations: Vec<SavedRevisionRelations>,
    assessment: Option<SavedHistoryAssessment>,
}
impl RevisionInventoryRequest {
    pub fn check(knowledge: Id, genesis: Id) -> crate::Result<Self> {
        use crate::id::Kind;
        if knowledge.kind != Kind::Knowledge || genesis.kind != Kind::Record {
            return Err(crate::Error::InvalidId);
        }
        Ok(Self { knowledge, genesis })
    }
    /// 同じ排他と一つのread transactionで一次Recordを再検査し、宣言の二IDで選別。
    /// 予算不足/破損/SQL失敗では部分集合を返さない。参照先取得・依存評価・本文検査・
    /// writer/finish・起動cursor更新・手動待ち解除なし。既存openの検査も迂回しない。
    pub fn inspect(
        self,
        store: &RecordStore,
        budget: RevisionInventoryBudget,
    ) -> Result<RevisionInventory> {
        Ok(self
            .inspect_inner(store, budget, false, None, || Ok(()))?
            .inventory)
    }
    /// 一覧と親参照先/子の直接関係を同じtransaction・予算内で取得する。
    /// 全祖先評価・本文/既知不正根拠の再検査・現在候補解決は実行しない。
    pub fn inspect_history(
        self,
        store: &RecordStore,
        budget: RevisionInventoryBudget,
    ) -> Result<SavedRevisionHistory> {
        let read = self.inspect_inner(store, budget, true, None, || Ok(()))?;
        Ok(SavedRevisionHistory {
            inventory: read.inventory,
            relations: read.relations,
        })
    }
    /// 同じread transactionで既存の管理用評価器を実行する。全保存集合の評価が
    /// 予算内で完了した場合だけ、選択scopeの全版と一対一の診断を返す。
    /// 一覧と評価の各走査予算は別で、budget.elapsedは両段階と返却準備の合計。
    pub fn inspect_diagnosed(
        self,
        store: &RecordStore,
        budget: RevisionInventoryBudget,
        evaluation: EvaluationLimits,
    ) -> Result<DiagnosedRevisionHistory> {
        let read = self.inspect_inner(store, budget, true, Some(evaluation), || Ok(()))?;
        Ok(DiagnosedRevisionHistory {
            history: SavedRevisionHistory {
                inventory: read.inventory,
                relations: read.relations,
            },
            assessment: read.assessment.ok_or(super::StorageError::Corrupt)?,
        })
    }
    fn inspect_inner(
        self,
        store: &RecordStore,
        budget: RevisionInventoryBudget,
        with_relations: bool,
        evaluation: Option<EvaluationLimits>,
        after_inventory: impl FnOnce() -> Result<()>,
    ) -> Result<HistoryRead> {
        use super::{StorageError, sql_inspection};
        let start = std::time::Instant::now();
        let check = || {
            if start.elapsed() >= budget.elapsed {
                Err(StorageError::BudgetExceeded)
            } else {
                Ok(())
            }
        };
        check()?;
        let tx = store.conn.unchecked_transaction()?;
        let inventory = sql_inspection::run(
            &tx,
            budget.sql_inspection.within(start, budget.elapsed),
            || {
                let generation = store.generation()?;
                let mut revisions = Vec::new();
                let mut targets = std::collections::BTreeMap::new();
                let mut remaining_records = budget.records;
                let mut remaining_bytes = budget.record_bytes;
                let mut remaining_references = budget.references;
                let mut statement =
                    tx.prepare("SELECT id,length(bytes) FROM records ORDER BY id")?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    check()?;
                    remaining_records = remaining_records
                        .checked_sub(1)
                        .ok_or(StorageError::BudgetExceeded)?;
                    let raw: Vec<u8> = row.get(0)?;
                    let id = Id {
                        kind: crate::id::Kind::Record,
                        bytes: raw.try_into().map_err(|_| StorageError::Corrupt)?,
                    };
                    let length: i64 = row.get(1)?;
                    if length <= 0 || length > crate::cbor::MAX_RECORD as i64 {
                        return Err(StorageError::Corrupt);
                    }
                    // 不足を検出してから、元bytesを確保する既存読取りへ進む。
                    remaining_bytes = remaining_bytes
                        .checked_sub(length as u64)
                        .ok_or(StorageError::BudgetExceeded)?;
                    let record = store.record(id)?.ok_or(StorageError::Corrupt)?;
                    if with_relations {
                        targets.insert(
                            id.bytes,
                            (
                                record.identity(),
                                record.genesis().map_err(|_| StorageError::Corrupt)?,
                            ),
                        );
                    }
                    if record.kind() != crate::record::RecordKind::Revision {
                        continue;
                    }
                    let identity = record.identity();
                    if identity.knowledge != self.knowledge.bytes
                        || record.genesis().map_err(|_| StorageError::Corrupt)?
                            != self.genesis.bytes
                    {
                        continue;
                    }
                    // 一Recordの抽出はA2の256親/128由来で有界。累積は追加前に検査。
                    let references = record
                        .revision_references()
                        .map_err(|_| StorageError::Corrupt)?;
                    let count =
                        references.parents.len() + references.origins.as_ref().map_or(0, Vec::len);
                    remaining_references = remaining_references
                        .checked_sub(count as u64)
                        .ok_or(StorageError::BudgetExceeded)?;
                    revisions.push(SavedRevision { record, references });
                }
                check()?;
                let relations = if with_relations {
                    saved_relations(&revisions, &targets, &check)?
                } else {
                    Vec::new()
                };
                Ok((
                    RevisionInventory {
                        knowledge_id: self.knowledge,
                        genesis_record_id: self.genesis,
                        generation,
                        revisions,
                    },
                    relations,
                ))
            },
        )?;
        // 一覧のSQL進捗handlerを外してから評価する。既存評価器のscopeとネストしない。
        check()?;
        after_inventory()?;
        let (inventory, relations) = inventory;
        let assessment = if let Some(mut limits) = evaluation {
            limits.elapsed = limits
                .elapsed
                .min(budget.elapsed.saturating_sub(start.elapsed()));
            let (snapshot, storage_fault) = store.diagnostic_evaluation(limits)?;
            if snapshot.generation != inventory.generation || snapshot.committed {
                return Err(StorageError::Corrupt);
            }
            let mut assessed: std::collections::BTreeMap<_, _> = snapshot
                .records
                .into_iter()
                .map(|r| (r.record_id.bytes, r))
                .collect();
            let mut revisions = Vec::new();
            for saved in &inventory.revisions {
                check()?;
                revisions.push(
                    assessed
                        .remove(&saved.record.id().bytes)
                        .ok_or(StorageError::Corrupt)?,
                );
            }
            Some(SavedHistoryAssessment {
                generation: snapshot.generation,
                committed: snapshot.committed,
                storage_fault,
                revisions,
            })
        } else {
            None
        };
        // commit/rollbackへ進捗handlerを残さず、失敗では部分一覧/診断を返さない。
        check()?;
        tx.commit()?;
        check()?;
        Ok(HistoryRead {
            inventory,
            relations,
            assessment,
        })
    }
}

fn saved_relations(
    revisions: &[SavedRevision],
    targets: &std::collections::BTreeMap<[u8; 32], (crate::record::RecordIdentity, [u8; 32])>,
    check: &impl Fn() -> Result<()>,
) -> Result<Vec<SavedRevisionRelations>> {
    use SavedParentTarget as Target;
    // 全対象は走査件数予算内、親/逆向き子は選択参照予算内。再帰・全祖先探索なし。
    let mut children: std::collections::BTreeMap<_, Vec<Id>> = revisions
        .iter()
        .map(|r| (r.record.id().bytes, Vec::new()))
        .collect();
    let mut relations = Vec::new();
    for revision in revisions {
        check()?;
        let refs = &revision.references;
        let mut parents = Vec::new();
        for parent in &refs.parents {
            check()?;
            let target = match targets.get(&parent.bytes) {
                None => Target::Missing,
                Some((identity, _)) if identity.kind != crate::record::RecordKind::Revision => {
                    Target::NotRevision
                }
                Some((identity, _)) if identity.knowledge != refs.knowledge_id.bytes => {
                    Target::DifferentKnowledge
                }
                Some((_, genesis)) if *genesis != refs.genesis_record_id.bytes => {
                    Target::DifferentGenesis
                }
                Some((identity, _)) if identity.public != revision.record.identity().public => {
                    Target::DifferentPublisher
                }
                Some(_) => Target::DirectMatch,
            };
            parents.push(SavedParentLink {
                parent_id: *parent,
                target,
            });
            if let Some(declared) = children.get_mut(&parent.bytes) {
                declared.push(revision.record.id());
            }
        }
        relations.push(SavedRevisionRelations {
            revision_id: revision.record.id(),
            parents,
            declared_children: Vec::new(),
        });
    }
    for relation in &mut relations {
        check()?;
        relation.declared_children = children
            .remove(&relation.revision_id.bytes)
            .ok_or(super::StorageError::Corrupt)?;
    }
    check()?;
    Ok(relations)
}

/// 内部IPCの要求は完成したRecordの生bytes一つだけ。秘密鍵・パスフレーズは受けない。
pub struct RecordRequest(LocalRecord);
impl RecordRequest {
    pub fn check(bytes: &[u8]) -> crate::Result<Self> {
        LocalRecord::check(bytes, None).map(Self)
    }
    pub fn submit(self, writer: &mut RecordWriter) -> Result<Receipt> {
        store_record(writer, &self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub record_id: Id,
    pub inserted: bool,
}
impl Receipt {
    /// 内部応答: local-only確定1、挿入有無1、Record IDの32bytes。
    /// 元要求のIDとの照合は呼出し側。応答は公開やsession終了の証明ではない。
    pub fn bytes(self) -> [u8; 34] {
        let mut out = [0; 34];
        out[0] = 1;
        out[1] = u8::from(self.inserted);
        out[2..].copy_from_slice(&self.record_id.bytes);
        out
    }
}

/// 検査済み型しか受けず、既存writerの容量/履歴/commit/失敗規則を省略しない。
/// 成功は一件のcommit完了。後段失敗で既存Record/本文を削除しない。
pub fn store_record(writer: &mut RecordWriter, record: &LocalRecord) -> Result<Receipt> {
    Ok(Receipt {
        record_id: record.id(),
        inserted: writer.insert(record)?,
    })
}

/// 管理者の明示した根拠復旧確認。確認文を解釈して復旧/再開を推測しない。
#[derive(PartialEq, Eq)]
pub struct RecoveryReviewRequest {
    expected_generation: i64,
    restored: String,
    unconfirmed: String,
}
impl std::fmt::Debug for RecoveryReviewRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryReviewRequest")
            .field("expected_generation", &self.expected_generation)
            .finish_non_exhaustive()
    }
}
impl RecoveryReviewRequest {
    /// 確認文はそれぞれUTF-8で1〜4096 bytes、空白のみ/NULを拒否。確保前に検査する。
    pub fn check(expected_generation: i64, restored: &str, unconfirmed: &str) -> Result<Self> {
        if expected_generation < 0
            || [restored, unconfirmed]
                .iter()
                .any(|s| s.trim().is_empty() || s.len() > 4096 || s.contains('\0'))
        {
            return Err(super::StorageError::InvalidRecoveryReview);
        }
        Ok(Self {
            expected_generation,
            restored: restored.into(),
            unconfirmed: unconfirmed.into(),
        })
    }
    /// 既存の所有者/root・領域・排他・起動検査を再利用し、同じ排他で既存確認APIへ渡す。
    /// 開始履歴や確認が保存済みの可能性を失敗から推測しない。再試行・writer/finishなし。
    pub fn confirm_stopped(self, path: &std::path::Path) -> Result<super::EvidenceRecoveryReview> {
        RecordStore::open(path, super::Limits::default())?.confirm_evidence_recovery(
            self.expected_generation,
            &self.restored,
            &self.unconfirmed,
            EvaluationLimits::default(),
        )
    }
}

/// ローカル保存だけの別の明示再開要求。受領値だけで資格を付与しない。
#[derive(PartialEq, Eq)]
pub struct LocalResumeRequest {
    review: super::EvidenceRecoveryReview,
    confirmation: String,
}
impl std::fmt::Debug for LocalResumeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalResumeRequest")
            .field("review", &self.review)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalResumeReceipt {
    pub review_generation: i64,
    /// 再開履歴の確定世代。finish後/出力時の現在世代ではない。
    pub resumed_generation: i64,
}
impl LocalResumeRequest {
    /// 呼出しは未確定制限の確認/再適用と未解決障害がないという管理者の明示判断を表す。
    /// 申告を解析して未確認事項の解消を推測しない。所有copy前に検査する。
    pub fn check(review: super::EvidenceRecoveryReview, confirmation: &str) -> Result<Self> {
        if review.source_generation < 0
            || review.source_generation.checked_add(2) != Some(review.recorded_generation)
            || review.checked_evidence > i64::MAX as u64
            || confirmation.trim().is_empty()
            || confirmation.len() > 4096
            || confirmation.contains('\0')
        {
            return Err(super::StorageError::InvalidRecoveryReview);
        }
        Ok(Self {
            review,
            confirmation: confirmation.into(),
        })
    }
    /// 同じ排他で実際の最新履歴・全保存状態・台帳・根拠を既存APIに再照合させる。
    /// ローカルwriterの再開後、他の保存操作をせずfinish。失敗/不確定を再試行しない。
    pub fn resume_stopped(self, path: &std::path::Path) -> Result<LocalResumeReceipt> {
        let writer = RecordStore::open(path, super::Limits::default())?.resume_local_writes(
            self.review,
            &self.confirmation,
            EvaluationLimits::default(),
        )?;
        let resumed_generation = writer.store.generation()?;
        writer.finish()?;
        Ok(LocalResumeReceipt {
            review_generation: self.review.recorded_generation,
            resumed_generation,
        })
    }
}

/// 全4項目を明示した検査済み要求。内部型でありIPCのwire形式ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigRequest(super::AdminConfig);
impl ConfigRequest {
    pub fn check(config: super::AdminConfig) -> Result<Self> {
        if !config.is_valid() {
            return Err(super::StorageError::BudgetExceeded);
        }
        Ok(Self(config))
    }
    pub fn values(self) -> super::AdminConfig {
        self.0
    }
    /// 停止中の正常領域で、既定予算の全起動検査・保存・正常終了までを行う。
    /// 同じ排他を終始保持し、稼働中IPCへ切り替えない。設定値は今回の検査に適用しない。
    /// 途中失敗では保存済みの可能性があり、正常終了や手動待ち解除を推測しない。
    pub fn save_stopped(self, path: &std::path::Path) -> Result<super::AdminConfig> {
        let mut writer = stopped_management_writer(path)?;
        let saved = self.save(&mut writer)?;
        writer.finish()?;
        Ok(saved)
    }
    /// 保存確定だけ。実行時への適用・正常停止・手動待ち解除は行わない。
    pub fn save(self, writer: &mut RecordWriter) -> Result<super::AdminConfig> {
        writer.save_admin_config(self.0)?;
        Ok(self.0)
    }
}

/// 停止中の正常領域を検査し、同じ排他で管理書込みを開始する。
fn stopped_management_writer(path: &std::path::Path) -> Result<RecordWriter> {
    let mut startup = super::LocalStartup::open(path, super::Limits::default())?;
    if startup.needs_review() {
        return Err(super::StorageError::NeedsReview);
    }
    while !startup
        .step(
            EvaluationLimits::default(),
            super::LocalStartupBudget::default(),
        )?
        .checks_complete()
    {}
    startup.into_writer()
}

#[derive(Debug, PartialEq, Eq)]
pub struct AutoPublicationRuleReceipt {
    pub changed: bool,
    pub active_generation: Option<i64>,
}

/// 停止中の規則変更。旧規則を先に適用しないよう、確定評価を起動しない。
pub fn set_auto_publication_stopped(
    path: &std::path::Path,
    knowledge: Id,
    genesis: Id,
    enabled: bool,
    reason: &str,
) -> Result<AutoPublicationRuleReceipt> {
    use super::StorageError;
    use crate::record::PROFILE;

    let store = RecordStore::open(path, super::Limits::default())?;
    if super::cleanup::pending(&store.conn, store.limits.sql_inspection)? {
        return Err(StorageError::CleanupPending);
    }
    let mut writer = store.begin()?;
    match writer.save_auto_publication_rule(PROFILE, knowledge, genesis, enabled, reason) {
        Ok(changed) => {
            let active_generation = writer
                .store
                .auto_publication_generation(PROFILE, knowledge, genesis)?;
            if active_generation.is_some() != enabled {
                return Err(StorageError::Corrupt);
            }
            writer.finish()?;
            Ok(AutoPublicationRuleReceipt {
                changed,
                active_generation,
            })
        }
        Err(
            error @ (StorageError::InvalidAutoPublicationTarget
            | StorageError::Capacity
            | StorageError::BudgetExceeded),
        ) => {
            writer.finish()?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// 正常停止中の領域から期限切れの投稿受付票を一括で整理する。
pub fn prune_submission_receipts(path: &std::path::Path) -> Result<u32> {
    super::receipt::prune_stopped(path, super::Limits::default())
}

/// 正常停止中の領域を分割検査し、排他を維持する。評価は開始しない。
pub(super) fn inspect_stopped_for_cleanup(
    path: &std::path::Path,
    limits: super::Limits,
) -> Result<RecordStore> {
    use super::{StorageError, cleanup, state};

    let store = RecordStore::open_locked(path, limits)?;
    if state(&store.conn)? != StartupState::Clean {
        return Err(StorageError::NeedsReview);
    }
    if cleanup::pending(&store.conn, store.limits.sql_inspection)? {
        return Err(StorageError::CleanupPending);
    }
    let store = inspect_cleanup_store(store)?;
    if store.startup_state()? != StartupState::Clean {
        return Err(StorageError::NeedsReview);
    }
    Ok(store)
}

fn inspect_cleanup_store(store: RecordStore) -> Result<RecordStore> {
    use super::{InspectionBudget, RecordInspection, StorageError};

    let mut inspection = RecordInspection::from_store(store)?;
    loop {
        let progress = match inspection.step(InspectionBudget::default()) {
            Ok(progress) => progress,
            Err(error @ (StorageError::BudgetExceeded | StorageError::Capacity)) => {
                if !inspection.recovery_needs_review() {
                    inspection.pause()?;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if progress.checks_complete {
            break;
        }
    }
    inspection.into_store()
}

pub fn plan_blob_cleanup_stopped(
    path: &std::path::Path,
    blob: Id,
) -> Result<super::CleanupDecision> {
    use super::StorageError;

    if blob.kind != crate::id::Kind::Blob {
        return Err(StorageError::InvalidBlobId);
    }
    let mut writer = inspect_stopped_for_cleanup(path, super::Limits::default())?.begin()?;
    let result = writer.plan_blob_cleanup(blob, super::CleanupBudget::default());
    if result.is_ok()
        || matches!(
            result,
            Err(StorageError::BudgetExceeded | StorageError::Capacity)
        )
    {
        writer.finish()?;
    }
    result
}

/// 未知・取消済み・実行済みの予定は書込みsessionを始めずに拒否する。
pub fn execute_blob_cleanup_stopped(
    path: &std::path::Path,
    plan_id: [u8; 32],
) -> Result<Option<super::CleanupExecution>> {
    use super::StorageError;

    let budget = super::CleanupBudget::default();
    let store = inspect_stopped_for_cleanup(path, super::Limits::default())?;
    if !store.blob_cleanup_plans(budget.plans)?.iter().any(|p| {
        p.plan_id == plan_id && p.cancelled_generation.is_none() && p.completed_generation.is_none()
    }) {
        return Ok(None);
    }
    let mut writer = store.begin()?;
    let result = writer.execute_blob_cleanup(plan_id, budget);
    // 意思確定後の予算不足もあり得る。その場合は停止印を戻さず明示復旧へ渡す。
    if result.is_ok()
        || matches!(
            result,
            Err(StorageError::BudgetExceeded | StorageError::Capacity)
        ) && !super::cleanup::pending(&writer.store.conn, writer.store.limits.sql_inspection)?
    {
        writer.finish()?;
    }
    result.map(Some)
}

/// 未完了の実行意思を、手動確認待ちの領域でも観測できる。
pub fn pending_blob_cleanup_stopped(
    path: &std::path::Path,
) -> Result<Option<super::CleanupExecution>> {
    let store = RecordStore::open_locked(path, super::Limits::default())?;
    pending_blob_cleanup(&store)
}

fn pending_blob_cleanup(store: &RecordStore) -> Result<Option<super::CleanupExecution>> {
    let executions = store.blob_cleanup_executions(super::CleanupBudget::default().plans)?;
    let mut pending = executions
        .into_iter()
        .filter(|r| r.finished_generation.is_none());
    let run = pending.next();
    if pending.next().is_some() {
        return Err(super::StorageError::Corrupt);
    }
    Ok(run)
}

pub fn recover_blob_cleanup_stopped(
    path: &std::path::Path,
    run_id: [u8; 32],
    confirmation: &str,
) -> Result<Option<super::CleanupExecution>> {
    let store = RecordStore::open_locked(path, super::Limits::default())?;
    if pending_blob_cleanup(&store)?.is_none_or(|r| r.run_id != run_id) {
        return Ok(None);
    }
    if super::state(&store.conn)? != StartupState::NeedsReview {
        return Err(super::StorageError::NeedsReview);
    }
    let store = inspect_cleanup_store(store)?;
    store
        .finish_stopped_blob_cleanup(run_id, super::CleanupBudget::default(), confirmation)
        .map(Some)
}

/// 停止中の管理操作。通常保存へ受け入れ、共通の評価を確定してから正常終了する。
pub fn admit_quarantined_stopped(path: &std::path::Path, id: Id) -> Result<Option<bool>> {
    let mut writer = stopped_management_writer(path)?;
    let outcome = writer.admit_quarantined_revision(id, None);
    match outcome {
        Ok(Some(_)) => {
            writer.revalidate(EvaluationLimits::default())?;
        }
        Ok(None) | Err(super::StorageError::Capacity | super::StorageError::BudgetExceeded) => (),
        Err(error) => return Err(error),
    }
    writer.finish()?;
    outcome
}

#[derive(Debug, PartialEq, Eq)]
pub enum SubmissionTokenChange {
    Issue {
        expires_at: Option<u64>,
        knowledge: Option<Vec<[u8; 32]>>,
    },
    Reissue {
        previous: [u8; 32],
        expires_at: Option<u64>,
    },
    Revoke([u8; 32]),
}

pub enum SubmissionTokenOutcome {
    Issued {
        bearer: zeroize::Zeroizing<String>,
        verifier: [u8; 32],
    },
    Revoked,
    UnknownOrRevoked,
}

impl SubmissionTokenChange {
    /// 受付資格を停止中の保存領域で変更し、正常終了を確認してから結果を返す。
    pub fn apply_stopped(self, path: &std::path::Path) -> Result<SubmissionTokenOutcome> {
        use SubmissionTokenOutcome::{Issued, Revoked, UnknownOrRevoked};

        let mut writer = stopped_management_writer(path)?;
        let outcome = match self {
            Self::Issue {
                expires_at,
                knowledge,
            } => {
                let (bearer, verifier) =
                    writer.issue_submission_token(expires_at, knowledge.as_deref())?;
                Issued { bearer, verifier }
            }
            Self::Reissue {
                previous,
                expires_at,
            } => match writer.reissue_submission_token(previous, expires_at)? {
                Some((bearer, verifier)) => Issued { bearer, verifier },
                None => UnknownOrRevoked,
            },
            Self::Revoke(verifier) => {
                if writer.revoke_submission_token(verifier)? {
                    Revoked
                } else {
                    UnknownOrRevoked
                }
            }
        };
        writer.finish()?;
        Ok(outcome)
    }
}

/// 排他中のローカル診断。全件の管理用評価に成功した場合だけ返す。
/// 公開可否・永続評価・復旧確認を表さず、保持実体の件数はopen時の照合結果。
#[derive(Debug)]
pub struct Diagnostic {
    pub generation: i64,
    pub storage_fault: bool,
    pub startup_state: StartupState,
    pub records: usize,
    pub valid: usize,
    pub pending: usize,
    pub invalid: usize,
    pub payload_verified: usize,
    pub payload_missing: usize,
    pub payload_unavailable: usize,
    pub incomplete_staging: usize,
    pub orphaned_blobs: usize,
    pub missing_retained_blobs: usize,
    pub corrupt_retained_blobs: usize,
    pub capacity: Capacity,
}

impl RecordStore {
    /// 既存の同じ排他を使い、writer取得・評価確定・finish・手動待ち解除を行わない。
    /// 予算超過や検査失敗では部分集計を返さない。容量は試料で保存成功保証ではない。
    pub fn diagnose(&self, limits: EvaluationLimits) -> Result<Diagnostic> {
        let (snapshot, storage_fault) = self.diagnostic_evaluation(limits)?;
        let state = self.startup_state()?;
        let capacity = self.capacity()?;
        let recovery = self.blob_recovery();
        let mut diagnostic = Diagnostic {
            generation: snapshot.generation,
            storage_fault,
            startup_state: state,
            records: snapshot.records.len(),
            valid: 0,
            pending: 0,
            invalid: 0,
            payload_verified: 0,
            payload_missing: 0,
            payload_unavailable: 0,
            incomplete_staging: recovery.incomplete_staging.len(),
            orphaned_blobs: recovery.orphaned.len(),
            missing_retained_blobs: recovery.missing.len(),
            corrupt_retained_blobs: recovery.corrupt.len(),
            capacity,
        };
        for record in &snapshot.records {
            match record.validation {
                Validation::Valid => diagnostic.valid += 1,
                Validation::Pending => diagnostic.pending += 1,
                Validation::Invalid => diagnostic.invalid += 1,
            }
            match record.payload_status {
                Some(PayloadStatus::Verified) => diagnostic.payload_verified += 1,
                Some(PayloadStatus::Missing) => diagnostic.payload_missing += 1,
                Some(PayloadStatus::Unavailable) => diagnostic.payload_unavailable += 1,
                None => (),
            }
        }
        Ok(diagnostic)
    }
}

#[cfg(test)]
mod tests;
