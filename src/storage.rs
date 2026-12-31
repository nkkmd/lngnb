//! 工程④: 不変Record/Blobのローカル保存と書込みセッション。
//! 親依存評価は管理用内部機能。pin、配信許可、管理者の復旧確認の代替にはならない。
use crate::{
    cbor::MAX_RECORD,
    id::{Id, Kind},
    record::LocalRecord,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use rustix::{
    fd::{AsRawFd, OwnedFd},
    fs::{self, CWD, FlockOperation, Mode, OFlags},
};
use std::{
    os::unix::fs::MetadataExt,
    path::{Component, Path},
    sync::{Arc, Weak},
};

mod get_rate;

pub const MAX_GET_RATE: u16 = 4096;
pub const PUBLIC_GET_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);
pub const IMPLEMENTATION: &str = "lngnb-rust-sqlite-1";
pub const SCHEMA_VERSION: i64 = 49;
const SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION: i64 = 56;
const SOURCE_EVALUATION_PHASE_SCHEMA_VERSION: i64 = 57;
// 復元履歴付き通常形式の候補。通常起動への接続はまだ行わない。
const RELIST_HISTORY_SCHEMA_VERSION: i64 = 58;
const SOURCE_PARENT_PHASE_SCHEMA_VERSION: i64 = 55;
const SOURCE_RECORD_PHASE_SCHEMA_VERSION: i64 = 54;
const SOURCE_ATTEMPT_SCHEMA_VERSION: i64 = 53;
const SOURCE_SCHEDULE_SCHEMA_VERSION: i64 = 52;
const PUBLIC_RECORD_SCHEMA_VERSION: i64 = 51;
const PUBLIC_PAYLOAD_SCHEMA_VERSION: i64 = 50;
const VALIDATION_COVERAGE_SCHEMA_VERSION: i64 = 48;
const PAYLOAD_COVERAGE_SCHEMA_VERSION: i64 = 47;
const RECORD_COVERAGE_SCHEMA_VERSION: i64 = 46;
const LISTING_OBSERVATION_SCHEMA_VERSION: i64 = 45;
const PARENT_FRONTIER_SCHEMA_VERSION: i64 = 44;
const RECORD_RETRY_SCHEMA_VERSION: i64 = 43;
const LISTING_PROGRESS_SCHEMA_VERSION: i64 = 42;
const COMPLETE_LISTING_SCHEMA_VERSION: i64 = 41;
const REGISTRY_SCHEMA_VERSION: i64 = 40;
const PRE_REGISTRY_SCHEMA_VERSION: i64 = 39;
const DB: &str = "database.sqlite";
const SCHEMA: &str = "
CREATE TABLE storage_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 implementation TEXT NOT NULL,
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 generation INTEGER NOT NULL CHECK(generation>=0),
 state TEXT NOT NULL CHECK(state IN ('clean','running'))
) STRICT;
CREATE TABLE admin_config (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 request_timeout_ms INTEGER CHECK(request_timeout_ms BETWEEN 1 AND 30000),
 max_new_records INTEGER CHECK(max_new_records BETWEEN 1 AND 10000),
 max_diagnostic_records INTEGER CHECK(max_diagnostic_records BETWEEN 1 AND 10000),
 startup_records_per_step INTEGER CHECK(startup_records_per_step BETWEEN 1 AND 10000),
 generation INTEGER CHECK(generation>=0),
 CHECK((generation IS NULL AND request_timeout_ms IS NULL AND max_new_records IS NULL
 AND max_diagnostic_records IS NULL AND startup_records_per_step IS NULL)
 OR (generation IS NOT NULL AND request_timeout_ms IS NOT NULL AND max_new_records IS NOT NULL
 AND max_diagnostic_records IS NOT NULL AND startup_records_per_step IS NOT NULL))
) STRICT;
INSERT INTO admin_config(singleton) VALUES(1);
CREATE TABLE records (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 2097152)
) STRICT;
CREATE TRIGGER records_no_update BEFORE UPDATE ON records BEGIN SELECT RAISE(ABORT,'immutable_record'); END;
CREATE TRIGGER records_no_delete BEFORE DELETE ON records BEGIN SELECT RAISE(ABORT,'immutable_record'); END;
CREATE TABLE quarantine_records (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 2097152),
 payload_id BLOB CHECK(payload_id IS NULL OR length(payload_id)=32),
 declared_length INTEGER CHECK(declared_length IS NULL OR declared_length>=0),
 adopted INTEGER NOT NULL DEFAULT 0 CHECK(adopted IN (0,1)),
 managed_genesis BLOB REFERENCES records(id) CHECK(managed_genesis IS NULL OR (adopted=1 AND payload_id IS NOT NULL)),
 managed_generation INTEGER REFERENCES history(generation),
 CHECK((managed_generation IS NULL)=(managed_genesis IS NULL)),
 CHECK((payload_id IS NULL)=(declared_length IS NULL))
) STRICT;
CREATE TABLE quarantine_admissions (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 genesis_id BLOB NOT NULL REFERENCES records(id),
 FOREIGN KEY(record_id) REFERENCES quarantine_records(id)
) STRICT;
CREATE INDEX quarantine_admissions_by_genesis ON quarantine_admissions(genesis_id,record_id);
CREATE TRIGGER quarantine_admissions_no_update BEFORE UPDATE ON quarantine_admissions
 BEGIN SELECT RAISE(ABORT,'immutable_quarantine_admission'); END;
CREATE TRIGGER quarantine_admissions_no_delete BEFORE DELETE ON quarantine_admissions
 BEGIN SELECT RAISE(ABORT,'immutable_quarantine_admission'); END;
CREATE INDEX managed_quarantine_payload ON quarantine_records(managed_genesis,payload_id) WHERE managed_genesis IS NOT NULL;
CREATE INDEX quarantine_payload ON quarantine_records(payload_id) WHERE payload_id IS NOT NULL;
-- 同一IDが両領域にあっても、分割起動検査では各コピーを別々に検査する。
CREATE INDEX quarantine_inspection_key ON quarantine_records(CAST(id || x'01' AS BLOB));
CREATE VIEW stored_record_sizes AS
 SELECT id AS scan_key,length(bytes) AS size FROM records
 UNION ALL SELECT CAST(id || x'01' AS BLOB),length(bytes) FROM quarantine_records;
CREATE TABLE submission_rate_events (
 mode INTEGER NOT NULL CHECK(mode IN (0,1)),
 source BLOB NOT NULL CHECK((mode=0 AND length(source) IN (4,16)) OR (mode=1 AND length(source)=32)),
 tick INTEGER NOT NULL CHECK(tick>=0)
) STRICT;
CREATE TABLE submission_tokens (
 verifier BLOB PRIMARY KEY CHECK(length(verifier)=32),
 expires_at BLOB CHECK(expires_at IS NULL OR length(expires_at)=8),
 scoped INTEGER NOT NULL CHECK(scoped IN (0,1)),
 revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) STRICT;
CREATE TABLE submission_token_scope (
 verifier BLOB NOT NULL REFERENCES submission_tokens(verifier),
 knowledge BLOB NOT NULL CHECK(length(knowledge)=32),
 PRIMARY KEY(verifier,knowledge)
) STRICT;
CREATE TABLE submission_receipts (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 verifier BLOB NOT NULL CHECK(length(verifier)=32),
 record_id BLOB REFERENCES quarantine_records(id),
 hold_id BLOB UNIQUE REFERENCES temporary_blob_holds(hold_id),
 linked_blob_hold_id BLOB REFERENCES submission_receipts(hold_id),
 linked_blob_retention INTEGER CHECK (linked_blob_retention IN (1,2)),
 received_at INTEGER NOT NULL,
 retired_link_retention INTEGER CHECK(retired_link_retention IN (1,2)),
 retired_link_at INTEGER CHECK(retired_link_at>=0),
 CHECK ((retired_link_retention IS NULL)=(retired_link_at IS NULL)),
 CHECK (retired_link_at IS NULL OR hold_id IS NOT NULL),
 CHECK ((record_id IS NULL) != (hold_id IS NULL)),
 CHECK (linked_blob_hold_id IS NULL OR record_id IS NOT NULL),
 CHECK (linked_blob_retention IS NULL OR linked_blob_hold_id IS NOT NULL)
) STRICT;
CREATE INDEX submission_receipt_blob_link ON submission_receipts(linked_blob_hold_id,linked_blob_retention)
 WHERE linked_blob_hold_id IS NOT NULL;
CREATE INDEX submission_receipt_link_ref ON submission_receipts(linked_blob_hold_id)
 WHERE linked_blob_hold_id IS NOT NULL;
CREATE INDEX submission_record_receipt_expiry ON submission_receipts(received_at,id)
 WHERE record_id IS NOT NULL;
CREATE VIEW blob_receipt_facts AS
 SELECT r.id,r.verifier,h.hold_id,h.blob_id,h.expires_at,
   EXISTS(SELECT 1 FROM blob_cleanup_plans p WHERE p.blob_id=h.blob_id
          AND p.completed_generation>h.generation) AS removed,
   nullif(max(coalesce(r.retired_link_retention,0),coalesce((
     SELECT max(l.linked_blob_retention) FROM submission_receipts l
     WHERE l.linked_blob_hold_id=h.hold_id AND l.linked_blob_retention IS NOT NULL
   ),0)),0) AS retention,
   max(h.expires_at,coalesce(r.retired_link_at,0),coalesce((
     SELECT max(l.received_at) FROM submission_receipts l
     WHERE l.linked_blob_hold_id=h.hold_id AND l.linked_blob_retention IS NOT NULL
   ),0)) AS retention_start
 FROM submission_receipts r JOIN temporary_blob_holds h ON h.hold_id=r.hold_id;
CREATE TABLE record_inspection (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 source_epoch INTEGER NOT NULL CHECK(source_epoch>=0),
 phase TEXT NOT NULL CHECK(phase IN ('idle','records','blobs','complete')),
 cursor BLOB CHECK(cursor IS NULL OR length(cursor) IN (32,33)),
 checked_records INTEGER NOT NULL CHECK(checked_records>=0),
 checked_bytes INTEGER NOT NULL CHECK(checked_bytes>=0),
 checkpoint_generation INTEGER,
 checked_blob_files INTEGER NOT NULL CHECK(checked_blob_files>=0),
 checked_blob_bytes INTEGER NOT NULL CHECK(checked_blob_bytes>=0)
) STRICT;
INSERT INTO record_inspection VALUES(1,0,'idle',NULL,0,0,NULL,0,0);
CREATE TABLE blob_inspection_inventory (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch INTEGER NOT NULL CHECK(epoch>=0),
 blobs_fingerprint TEXT NOT NULL, staging_fingerprint TEXT NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32)
) STRICT;
CREATE TABLE blob_inspection_files (
 area TEXT NOT NULL CHECK(area IN ('blobs','staging')), name TEXT NOT NULL,
 expected_length INTEGER CHECK(expected_length IS NULL OR expected_length>=0),
 size INTEGER CHECK(size IS NULL OR size>=0), fingerprint TEXT,
 result TEXT NOT NULL CHECK(result IN ('pending','verified','orphaned','missing','corrupt','incomplete')),
 examined_bytes INTEGER NOT NULL CHECK(examined_bytes>=0),
 PRIMARY KEY(area,name)
) STRICT;
CREATE TRIGGER record_invalidates_inspection AFTER INSERT ON records BEGIN
 UPDATE record_inspection SET source_epoch=source_epoch+1,
 phase=CASE WHEN phase IN ('records','blobs') THEN 'records' ELSE 'idle' END,
 cursor=NULL,checked_records=0,checked_bytes=0,checkpoint_generation=NULL,checked_blob_files=0,checked_blob_bytes=0;
 DELETE FROM blob_inspection_files; DELETE FROM blob_inspection_inventory;
END;
CREATE TRIGGER quarantine_invalidates_inspection AFTER INSERT ON quarantine_records BEGIN
 UPDATE record_inspection SET source_epoch=source_epoch+1,
 phase=CASE WHEN phase IN ('records','blobs') THEN 'records' ELSE 'idle' END,
 cursor=NULL,checked_records=0,checked_bytes=0,checkpoint_generation=NULL,checked_blob_files=0,checked_blob_bytes=0;
 DELETE FROM blob_inspection_files; DELETE FROM blob_inspection_inventory;
END;
CREATE TABLE blob_objects (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 byte_length INTEGER NOT NULL CHECK(byte_length>=0)
) STRICT;
CREATE TRIGGER objects_no_update BEFORE UPDATE ON blob_objects BEGIN SELECT RAISE(ABORT,'immutable_blob_object'); END;
CREATE TRIGGER objects_no_delete BEFORE DELETE ON blob_objects BEGIN SELECT RAISE(ABORT,'immutable_blob_object'); END;
CREATE TABLE blobs (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 byte_length INTEGER NOT NULL CHECK(byte_length>=0)
) STRICT;
CREATE TRIGGER blob_register_object BEFORE INSERT ON blobs BEGIN
 INSERT OR IGNORE INTO blob_objects(id,byte_length) VALUES(NEW.id,NEW.byte_length);
 SELECT CASE WHEN (SELECT byte_length FROM blob_objects WHERE id=NEW.id)!=NEW.byte_length THEN RAISE(ABORT,'blob_length_changed') END;
END;
CREATE TABLE manual_blob_holds (
 blob_id BLOB PRIMARY KEY NOT NULL REFERENCES blob_objects(id)
) STRICT;
CREATE TABLE temporary_blob_holds (
 hold_id BLOB PRIMARY KEY NOT NULL CHECK(length(hold_id)=32),
 blob_id BLOB NOT NULL REFERENCES blob_objects(id),
 created_at INTEGER NOT NULL CHECK(created_at>=0),
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at<=253402300799),
 generation INTEGER NOT NULL CHECK(generation>=0)
) STRICT;
CREATE TABLE open_blob_charges (
 hold_id BLOB PRIMARY KEY NOT NULL REFERENCES temporary_blob_holds(hold_id),
 source TEXT NOT NULL,
 tick INTEGER NOT NULL CHECK(tick>=0),
 bytes INTEGER NOT NULL CHECK(bytes>=0)
) STRICT;
CREATE INDEX open_charges_by_tick ON open_blob_charges(tick);
CREATE INDEX open_charges_by_source ON open_blob_charges(source,tick);
CREATE INDEX temporary_by_blob ON temporary_blob_holds(blob_id);
CREATE TRIGGER temporary_no_update BEFORE UPDATE ON temporary_blob_holds BEGIN SELECT RAISE(ABORT,'immutable_temporary_promise'); END;
-- 仮保存と隔離参照が重なっても、実在する同一Blobの実長は一度だけ課金する。
CREATE VIEW quarantine_blob_usage AS
 SELECT b.id,b.byte_length FROM blobs b WHERE b.id IN (
 SELECT blob_id FROM temporary_blob_holds
 EXCEPT SELECT payload_id FROM quarantine_records WHERE managed_genesis IS NOT NULL
 UNION SELECT q.payload_id FROM quarantine_records q WHERE q.adopted=1 AND q.payload_id IS NOT NULL AND q.managed_genesis IS NULL
 AND NOT EXISTS(SELECT 1 FROM manual_blob_holds m WHERE m.blob_id=q.payload_id));
CREATE TRIGGER temporary_no_delete BEFORE DELETE ON temporary_blob_holds BEGIN SELECT RAISE(ABORT,'temporary_cleanup_unimplemented'); END;
CREATE TRIGGER blob_invalidates_inspection AFTER INSERT ON blobs BEGIN
 UPDATE record_inspection SET source_epoch=source_epoch+1,
 phase=CASE WHEN phase IN ('records','blobs') THEN 'records' ELSE 'idle' END,
 cursor=NULL,checked_records=0,checked_bytes=0,checkpoint_generation=NULL,checked_blob_files=0,checked_blob_bytes=0;
 DELETE FROM blob_inspection_files; DELETE FROM blob_inspection_inventory;
END;
CREATE TRIGGER blobs_no_update BEFORE UPDATE ON blobs BEGIN SELECT RAISE(ABORT,'immutable_blob'); END;
CREATE TRIGGER blobs_no_delete BEFORE DELETE ON blobs WHEN NOT EXISTS(
 SELECT 1 FROM blob_cleanup_runs r JOIN blob_cleanup_plans p ON p.plan_id=r.plan_id
 WHERE p.blob_id=OLD.id AND r.finished_generation IS NULL AND p.cancelled_generation IS NULL AND p.completed_generation IS NULL
) BEGIN SELECT RAISE(ABORT,'immutable_blob'); END;
CREATE TRIGGER removed_blob_invalidates_state AFTER DELETE ON blobs BEGIN
 UPDATE evaluation_state SET dirty=1,payload_epoch=payload_epoch+1;
 UPDATE record_inspection SET source_epoch=source_epoch+1,
 phase=CASE WHEN phase IN ('records','blobs') THEN 'records' ELSE 'idle' END,
 cursor=NULL,checked_records=0,checked_bytes=0,checkpoint_generation=NULL,checked_blob_files=0,checked_blob_bytes=0;
 DELETE FROM blob_inspection_files; DELETE FROM blob_inspection_inventory;
END;
CREATE TABLE blob_cleanup_plans (
 plan_id BLOB PRIMARY KEY NOT NULL CHECK(length(plan_id)=32),
 blob_id BLOB NOT NULL REFERENCES blob_objects(id),
 byte_length INTEGER NOT NULL CHECK(byte_length>=0),
 planned_at INTEGER NOT NULL CHECK(planned_at BETWEEN 0 AND 253402300799),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint) BETWEEN 1 AND 512),
 planned_generation INTEGER NOT NULL UNIQUE CHECK(planned_generation>=0),
 cancelled_generation INTEGER UNIQUE CHECK(cancelled_generation>planned_generation),
 cancellation TEXT CHECK(cancellation IN ('record_reference','manual_retention','temporary_promise')),
 completed_generation INTEGER UNIQUE CHECK(completed_generation>planned_generation),
 CHECK(cancelled_generation IS NULL OR completed_generation IS NULL),
 CHECK((cancelled_generation IS NULL)=(cancellation IS NULL))
) STRICT;
CREATE INDEX cleanup_plans_by_blob ON blob_cleanup_plans(blob_id,completed_generation);
CREATE UNIQUE INDEX one_pending_blob_cleanup ON blob_cleanup_plans(blob_id) WHERE cancelled_generation IS NULL AND completed_generation IS NULL;
CREATE TRIGGER cleanup_no_delete BEFORE DELETE ON blob_cleanup_plans BEGIN SELECT RAISE(ABORT,'immutable_cleanup_history'); END;
CREATE TRIGGER cleanup_only_cancel BEFORE UPDATE ON blob_cleanup_plans WHEN
 OLD.cancelled_generation IS NOT NULL OR OLD.completed_generation IS NOT NULL OR
 (NEW.cancelled_generation IS NULL AND NEW.completed_generation IS NULL) OR
 (NEW.cancelled_generation IS NOT NULL AND NEW.completed_generation IS NOT NULL) OR
 NEW.plan_id IS NOT OLD.plan_id OR NEW.blob_id IS NOT OLD.blob_id OR NEW.byte_length!=OLD.byte_length OR
 NEW.planned_at!=OLD.planned_at OR NEW.fingerprint!=OLD.fingerprint OR NEW.planned_generation!=OLD.planned_generation
 BEGIN SELECT RAISE(ABORT,'immutable_cleanup_plan'); END;
CREATE TABLE blob_cleanup_runs (
 run_id BLOB PRIMARY KEY NOT NULL CHECK(length(run_id)=32),
 plan_id BLOB NOT NULL UNIQUE REFERENCES blob_cleanup_plans(plan_id),
 started_generation INTEGER NOT NULL UNIQUE CHECK(started_generation>=0),
 finished_generation INTEGER UNIQUE CHECK(finished_generation>started_generation),
 outcome TEXT CHECK(outcome IN ('removed','recovery_removed','recovery_absent')),
 CHECK((finished_generation IS NULL)=(outcome IS NULL))
) STRICT;
CREATE TRIGGER cleanup_run_no_delete BEFORE DELETE ON blob_cleanup_runs BEGIN SELECT RAISE(ABORT,'immutable_cleanup_run'); END;
CREATE TRIGGER cleanup_run_only_finish BEFORE UPDATE ON blob_cleanup_runs WHEN
 OLD.finished_generation IS NOT NULL OR NEW.finished_generation IS NULL OR
 NEW.run_id IS NOT OLD.run_id OR NEW.plan_id IS NOT OLD.plan_id OR NEW.started_generation!=OLD.started_generation
 BEGIN SELECT RAISE(ABORT,'immutable_cleanup_run'); END;
CREATE TABLE blob_failures (
 id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),
 reason TEXT NOT NULL CHECK(reason IN ('transfer_hash_mismatch','transfer_failed')),
 generation INTEGER NOT NULL, at TEXT NOT NULL
) STRICT;
CREATE TABLE evaluation_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 dirty INTEGER NOT NULL CHECK(dirty IN (0,1)),
 generation INTEGER,
 job_started INTEGER NOT NULL CHECK(job_started IN (0,1)),
 input_started INTEGER NOT NULL CHECK(input_started IN (0,1)),
 record_epoch INTEGER NOT NULL CHECK(record_epoch>=0),
 payload_epoch INTEGER NOT NULL CHECK(payload_epoch>=0),
 blob_input_started INTEGER NOT NULL CHECK(blob_input_started IN (0,1))
) STRICT;
INSERT INTO evaluation_state VALUES(1,1,NULL,0,0,0,0,0);
CREATE TABLE evaluation_blob_input (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), record_epoch INTEGER NOT NULL CHECK(record_epoch>=0),
 payload_epoch INTEGER NOT NULL CHECK(payload_epoch>=0), directory TEXT NOT NULL CHECK(length(directory) BETWEEN 1 AND 512),
 digest BLOB NOT NULL CHECK(length(digest)=32), total INTEGER NOT NULL CHECK(total>=0),
 complete INTEGER NOT NULL CHECK(complete IN (0,1)), checkpoint_generation INTEGER NOT NULL CHECK(checkpoint_generation>=0)
) STRICT;
CREATE TABLE evaluation_blob_facts (
 blob_id BLOB PRIMARY KEY NOT NULL CHECK(length(blob_id)=32),
 byte_length INTEGER CHECK(byte_length IS NULL OR byte_length>=0),
 size INTEGER CHECK(size IS NULL OR size>=0), fingerprint TEXT CHECK(fingerprint IS NULL OR length(fingerprint) BETWEEN 1 AND 512),
 transfer TEXT CHECK(transfer IN ('transfer_hash_mismatch','transfer_failed')),
 state TEXT NOT NULL CHECK(state IN ('pending','verified','missing','failed','unavailable')),
 examined_bytes INTEGER NOT NULL CHECK(examined_bytes>=0)
) STRICT;
CREATE TABLE evaluation_input (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch INTEGER NOT NULL CHECK(epoch>=0),
 cursor BLOB CHECK(cursor IS NULL OR length(cursor)=32),
 records INTEGER NOT NULL CHECK(records>=0), bytes INTEGER NOT NULL CHECK(bytes>=0),
 edges INTEGER NOT NULL CHECK(edges>=0), complete INTEGER NOT NULL CHECK(complete IN (0,1)),
 digest BLOB NOT NULL CHECK(length(digest)=32), checkpoint_generation INTEGER NOT NULL CHECK(checkpoint_generation>=0)
) STRICT;
CREATE TABLE evaluation_nodes (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 source_length INTEGER NOT NULL CHECK(source_length BETWEEN 1 AND 2097152),
 summary BLOB NOT NULL CHECK(length(summary) BETWEEN 1 AND 16384)
) STRICT;
CREATE TABLE evaluation_job (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 input BLOB NOT NULL CHECK(length(input)=32),
 digest BLOB NOT NULL CHECK(length(digest)=32),
 total INTEGER NOT NULL CHECK(total>=0),
 complete INTEGER NOT NULL CHECK(complete IN (0,1)),
 checkpoint_generation INTEGER NOT NULL CHECK(checkpoint_generation>=0)
) STRICT;
CREATE TABLE evaluation_work (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 result BLOB NOT NULL CHECK(length(result) BETWEEN 1 AND 1024)
) STRICT;
CREATE TRIGGER record_invalidates_evaluation AFTER INSERT ON records BEGIN UPDATE evaluation_state SET dirty=1,record_epoch=record_epoch+1; END;
CREATE TRIGGER blob_invalidates_evaluation AFTER INSERT ON blobs BEGIN UPDATE evaluation_state SET dirty=1,payload_epoch=payload_epoch+1; END;
CREATE TRIGGER failed_blob_invalidates_evaluation AFTER INSERT ON blob_failures BEGIN UPDATE evaluation_state SET dirty=1,payload_epoch=payload_epoch+1; END;
CREATE TRIGGER changed_blob_failure_invalidates_evaluation AFTER UPDATE ON blob_failures BEGIN UPDATE evaluation_state SET dirty=1,payload_epoch=payload_epoch+1; END;
CREATE TABLE parent_edges (
 child BLOB NOT NULL REFERENCES records(id), parent BLOB NOT NULL CHECK(length(parent)=32),
 PRIMARY KEY(child,parent)
) STRICT;
CREATE INDEX parent_reverse ON parent_edges(parent,child);
CREATE TABLE evaluations (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 validation TEXT NOT NULL CHECK(validation IN ('valid','pending','invalid')),
 payload TEXT CHECK(payload IN ('verified','missing','unavailable')),
 reason TEXT, related BLOB CHECK(related IS NULL OR length(related)=32), payload_reason TEXT,
 payload_blob BLOB CHECK(payload_blob IS NULL OR length(payload_blob)=32),
 declared_length INTEGER CHECK((payload_blob IS NULL AND declared_length IS NULL) OR
   (payload_blob IS NOT NULL AND declared_length IS NOT NULL AND declared_length>=0))
) STRICT;
CREATE INDEX verified_blob_revisions ON evaluations(payload_blob,record_id)
 WHERE validation='valid' AND payload='verified';
CREATE TABLE known_invalid (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 reason TEXT NOT NULL CHECK(reason='declared_length_mismatch'),
 blob_id BLOB NOT NULL REFERENCES blob_objects(id), actual_length INTEGER NOT NULL CHECK(actual_length>=0),
 rules TEXT NOT NULL CHECK(rules='lngnb-validation-1'),
 generation INTEGER NOT NULL, at TEXT NOT NULL
) STRICT;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON known_invalid BEGIN SELECT RAISE(ABORT,'immutable_evidence'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON known_invalid BEGIN SELECT RAISE(ABORT,'immutable_evidence'); END;
CREATE TABLE history (
 generation INTEGER PRIMARY KEY CHECK(generation>=0),
 namespace BLOB NOT NULL CHECK(length(namespace)=32),
 target BLOB, old_state TEXT NOT NULL, new_state TEXT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL, rules TEXT NOT NULL,
 at TEXT NOT NULL
) STRICT;
CREATE TABLE disclosure_records (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES records(id),
 knowledge_id BLOB NOT NULL CHECK(length(knowledge_id)=32),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 visible_scope BLOB CHECK(visible_scope IS NULL OR length(visible_scope) IN (0,32)),
 visible_payload TEXT CHECK(visible_payload IS NULL OR
   (visible_scope IS NOT NULL AND visible_payload IN ('missing','unavailable','verified'))),
 visible_reason TEXT CHECK(visible_reason IS NULL OR (visible_payload IS 'unavailable' AND
   visible_reason IN ('transfer_hash_mismatch','transfer_failed','storage_corruption')))
) STRICT;
CREATE INDEX disclosure_records_by_knowledge ON disclosure_records(knowledge_id,record_id);
CREATE INDEX disclosure_records_by_scope ON disclosure_records(knowledge_id,visible_scope,genesis,record_id)
 WHERE visible_scope IS NOT NULL;
CREATE INDEX disclosure_catalog_scopes ON disclosure_records(visible_scope,knowledge_id,genesis)
 WHERE visible_scope IS NOT NULL;
CREATE TABLE disclosure_generations (
 knowledge_id BLOB NOT NULL CHECK(length(knowledge_id)=32),
 scope_genesis BLOB NOT NULL CHECK(length(scope_genesis) IN (0,32)),
 namespace BLOB NOT NULL UNIQUE CHECK(length(namespace)=32),
 generation INTEGER NOT NULL CHECK(generation>=1),
 PRIMARY KEY(knowledge_id,scope_genesis)
) STRICT;
CREATE TABLE metadata_search_index (
 record_id BLOB PRIMARY KEY NOT NULL REFERENCES disclosure_records(record_id),
 visible_scope BLOB NOT NULL CHECK(length(visible_scope) IN (0,32)),
 namespace BLOB NOT NULL REFERENCES disclosure_generations(namespace) CHECK(length(namespace)=32),
 generation INTEGER NOT NULL CHECK(generation>=1),
 rules TEXT NOT NULL,
 values_json TEXT NOT NULL,
 digest BLOB NOT NULL CHECK(length(digest)=32)
) STRICT;
CREATE TABLE disclosure_heads (
 knowledge_id BLOB NOT NULL, scope_genesis BLOB NOT NULL,
 record_id BLOB NOT NULL REFERENCES records(id),
 PRIMARY KEY(knowledge_id,scope_genesis,record_id),
 FOREIGN KEY(knowledge_id,scope_genesis) REFERENCES disclosure_generations(knowledge_id,scope_genesis)
) STRICT;
CREATE TABLE disclosure_history (
 namespace BLOB NOT NULL REFERENCES disclosure_generations(namespace),
 generation INTEGER NOT NULL CHECK(generation>=1),
 record_id BLOB NOT NULL REFERENCES records(id),
 genesis BLOB NOT NULL CHECK(length(genesis)=32),
 visible INTEGER NOT NULL CHECK(visible IN (0,1)),
 payload TEXT CHECK(payload IS NULL OR (visible=1 AND payload IN ('missing','unavailable','verified'))),
 reason TEXT CHECK(reason IS NULL OR (payload IS 'unavailable' AND
   reason IN ('transfer_hash_mismatch','transfer_failed','storage_corruption'))),
 rules TEXT NOT NULL,
 PRIMARY KEY(namespace,record_id,generation)
) STRICT;
CREATE INDEX disclosure_removals ON disclosure_history(namespace,genesis,generation) WHERE visible=0;
CREATE VIEW record_listing_members AS
 SELECT r.knowledge_id,r.genesis,r.visible_scope,r.record_id,g.namespace,
        COALESCE((SELECT max(h.generation) FROM disclosure_history h
                  WHERE h.namespace=g.namespace AND h.genesis=r.genesis AND h.visible=0),0)
        AS disclosure_epoch
 FROM disclosure_records r JOIN disclosure_generations g
 ON g.knowledge_id=r.knowledge_id AND g.scope_genesis=r.visible_scope;
CREATE TRIGGER disclosure_history_no_update BEFORE UPDATE ON disclosure_history
 BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
CREATE TRIGGER disclosure_history_no_delete BEFORE DELETE ON disclosure_history
 BEGIN SELECT RAISE(ABORT,'immutable_disclosure_history'); END;
CREATE TABLE publication_changes (
 generation INTEGER PRIMARY KEY REFERENCES history(generation),
 record_id BLOB NOT NULL REFERENCES records(id),
 decision TEXT NOT NULL CHECK(decision IN ('approve_public','approve_untrusted','revoke','auto_public')),
 rule_generation INTEGER REFERENCES auto_publication_changes(generation),
 CHECK((decision='auto_public')=(rule_generation IS NOT NULL)),
 CHECK(rule_generation IS NULL OR rule_generation<generation)
) STRICT;
CREATE INDEX history_publication_by_record ON history(target,generation)
 WHERE new_state='publication_saved_local_only';
CREATE TRIGGER publication_changes_no_update BEFORE UPDATE ON publication_changes
 BEGIN SELECT RAISE(ABORT,'immutable_publication_change'); END;
CREATE TRIGGER publication_changes_no_delete BEFORE DELETE ON publication_changes
 BEGIN SELECT RAISE(ABORT,'immutable_publication_change'); END;
CREATE TABLE pin_changes (
 generation INTEGER PRIMARY KEY REFERENCES history(generation),
 old_genesis BLOB REFERENCES records(id),
 new_genesis BLOB REFERENCES records(id),
 CHECK(old_genesis IS NOT new_genesis)
) STRICT;
CREATE INDEX pin_by_genesis ON pin_changes(new_genesis,generation) WHERE new_genesis IS NOT NULL;
CREATE INDEX history_pin_by_knowledge ON history(target,generation)
 WHERE new_state='pin_saved_local_only';
CREATE TRIGGER pin_changes_no_update BEFORE UPDATE ON pin_changes
 BEGIN SELECT RAISE(ABORT,'immutable_pin_change'); END;
CREATE TRIGGER pin_changes_no_delete BEFORE DELETE ON pin_changes
 BEGIN SELECT RAISE(ABORT,'immutable_pin_change'); END;
CREATE TABLE auto_publication_changes (
 generation INTEGER PRIMARY KEY REFERENCES history(generation),
 profile_id TEXT NOT NULL,
 knowledge_id BLOB NOT NULL CHECK(length(knowledge_id)=32),
 genesis_id BLOB NOT NULL REFERENCES records(id),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;
CREATE INDEX auto_publication_scope ON auto_publication_changes(profile_id,knowledge_id,genesis_id,generation);
CREATE TRIGGER auto_publication_changes_no_update BEFORE UPDATE ON auto_publication_changes
 BEGIN SELECT RAISE(ABORT,'immutable_auto_publication_change'); END;
CREATE TRIGGER auto_publication_changes_no_delete BEFORE DELETE ON auto_publication_changes
 BEGIN SELECT RAISE(ABORT,'immutable_auto_publication_change'); END;
CREATE TABLE revision_first_receipts (
 record_id BLOB PRIMARY KEY NOT NULL CHECK(length(record_id)=32),
 rule_generation INTEGER REFERENCES auto_publication_changes(generation)
) STRICT;
CREATE TRIGGER revision_first_receipts_no_update BEFORE UPDATE ON revision_first_receipts
 BEGIN SELECT RAISE(ABORT,'immutable_revision_first_receipt'); END;
CREATE TRIGGER revision_first_receipts_no_delete BEFORE DELETE ON revision_first_receipts
 BEGIN SELECT RAISE(ABORT,'immutable_revision_first_receipt'); END;
CREATE INDEX history_admin_config ON history(generation) WHERE new_state='admin_config_saved_local_only';
CREATE INDEX history_blob_retention ON history(target,generation) WHERE new_state IN ('blob_staged_local_only','blob_retained_local_only');
";

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Sql(rusqlite::Error),
    UnsafePath,
    Busy,
    UnsupportedFormat,
    Corrupt,
    NeedsReview,
    RestoreRelistPending,
    RestoreReviewCommitUnconfirmed(Box<StorageError>),
    RestoreReviewCommittedUnverified(Box<StorageError>),
    RestoreRelistCommitUnconfirmed(Box<StorageError>),
    RestoreRelistCommittedUnverified(Box<StorageError>),
    BudgetExceeded,
    Capacity,
    UnresolvedFailure,
    RandomUnavailable,
    BlobHashMismatch,
    InvalidBlobReceipt,
    InvalidBlobId,
    InvalidPinTarget,
    InvalidAutoPublicationTarget,
    InspectionPending,
    EvaluationInputPending,
    StaleRecoveryReview,
    InvalidRecoveryReview,
    ProtectionChanged,
    CleanupPending,
    SourceNameConflict,
}
impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) | Self::Sql(_) => "storage_unavailable",
            Self::UnsafePath => "unsafe_data_path",
            Self::Busy => "data_area_busy",
            Self::UnsupportedFormat => "unsupported_storage_format",
            Self::Corrupt => "storage_corruption",
            Self::NeedsReview => "manual_review_required",
            Self::RestoreRelistPending => "restore_relist_pending",
            Self::RestoreReviewCommitUnconfirmed(_) => "restore_review_commit_unconfirmed",
            Self::RestoreReviewCommittedUnverified(_) => "restore_review_committed_unverified",
            Self::RestoreRelistCommitUnconfirmed(_) => "restore_relist_commit_unconfirmed",
            Self::RestoreRelistCommittedUnverified(_) => "restore_relist_committed_unverified",
            Self::BudgetExceeded => "policy_limit",
            Self::Capacity => "storage_pressure",
            Self::UnresolvedFailure => "unresolved_storage_failure",
            Self::RandomUnavailable => "random_unavailable",
            Self::BlobHashMismatch => "transfer_hash_mismatch",
            Self::InvalidBlobReceipt => "forbidden",
            Self::InvalidBlobId => "invalid_blob_id",
            Self::InvalidPinTarget => "invalid_pin_target",
            Self::InvalidAutoPublicationTarget => "invalid_auto_publication_target",
            Self::InspectionPending => "startup_inspection_pending",
            Self::EvaluationInputPending => "evaluation_input_pending",
            Self::StaleRecoveryReview => "stale_recovery_review",
            Self::InvalidRecoveryReview => "invalid_recovery_review",
            Self::ProtectionChanged => "protection_snapshot_changed",
            Self::CleanupPending => "blob_cleanup_pending",
            Self::SourceNameConflict => "source_name_conflict",
        })
    }
}
impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sql(e) => Some(e),
            Self::RestoreRelistCommitUnconfirmed(e)
            | Self::RestoreRelistCommittedUnverified(e)
            | Self::RestoreReviewCommitUnconfirmed(e)
            | Self::RestoreReviewCommittedUnverified(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}
impl From<std::io::Error> for StorageError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<rustix::io::Errno> for StorageError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}
impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}
pub type Result<T> = std::result::Result<T, StorageError>;

// 起動検査と評価で同じ変更検出条件を使う。hashの代替にはしない。
fn fingerprint(m: &std::fs::Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.nlink()
    )
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub listing_ids: u32,
    pub listing_snapshots: u32,
    pub listing_bytes: u32,
    pub sql_inspection: SqlInspectionBudget,
    pub scan_records: u64,
    pub scan_bytes: u64,
    pub scan_blob_files: u64,
    pub scan_blob_bytes: u64,
    pub max_blob_bytes: u64,
    pub get_per_second: u16,
    pub get_per_source_per_second: u16,
    pub session_blobs: u64,
    pub session_records: u64,
    pub session_bytes: u64,
    pub reserve_min_bytes: u64,
    pub reserve_percent: u8,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            listing_ids: 100_000,
            listing_snapshots: 1024,
            listing_bytes: 64 * 1024 * 1024,
            sql_inspection: SqlInspectionBudget::default(),
            scan_records: 10_000,
            scan_bytes: 64 * 1024 * 1024,
            scan_blob_files: 10_000,
            scan_blob_bytes: 64 * 1024 * 1024,
            max_blob_bytes: 16 * 1024 * 1024,
            get_per_second: 100,
            get_per_source_per_second: 20,
            session_blobs: 10_000,
            session_records: 10_000,
            session_bytes: 64 * 1024 * 1024,
            reserve_min_bytes: 64 * 1024 * 1024,
            reserve_percent: 2,
        }
    }
}
impl Limits {
    fn check(self) -> Result<Self> {
        if !(1..=MAX_GET_RATE).contains(&self.get_per_second)
            || !(1..=MAX_GET_RATE).contains(&self.get_per_source_per_second)
            || self.sql_inspection.callbacks == 0
            || self.sql_inspection.elapsed.is_zero()
            || self.scan_records == 0
            || self.scan_bytes == 0
            || self.scan_blob_files == 0
            || self.scan_blob_bytes == 0
            || self.session_blobs == 0
            || self.session_records == 0
            || self.session_bytes == 0
            || self.reserve_percent > 100
        {
            return Err(StorageError::BudgetExceeded);
        }
        Ok(self)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupState {
    Clean,
    NeedsReview,
    InspectionPending,
}
#[derive(Debug, Clone, Copy)]
pub struct Capacity {
    pub total: u64,
    pub available: u64,
    pub reserved_floor: u64,
    pub warning_threshold: u64,
    pub warning: bool,
}

fn directory(path: &Path) -> Result<OwnedFd> {
    // 途中のsymlinkも辿らない。..は管理パスでも曖昧さを避けて拒否。
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = fs::openat(CWD, ".", flags, Mode::empty())?;
    for component in path.components() {
        match component {
            Component::RootDir => fd = fs::openat(CWD, "/", flags, Mode::empty())?,
            Component::CurDir => (),
            Component::Normal(name) => fd = fs::openat(&fd, name, flags, Mode::empty())?,
            _ => return Err(StorageError::UnsafePath),
        }
    }
    Ok(fd)
}
fn area_parent(path: &Path) -> Result<(OwnedFd, &std::ffi::OsStr)> {
    let name = path.file_name().ok_or(StorageError::UnsafePath)?;
    let parent = directory(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    Ok((parent, name))
}

fn create_area(parent: &OwnedFd, name: &std::ffi::OsStr) -> Result<OwnedFd> {
    fs::mkdirat(parent, name, Mode::RWXU)?;
    fs::fsync(parent)?;
    let dir = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    check_area(&dir)?;
    Ok(dir)
}

fn area_capacity(dir: &OwnedFd, limits: Limits) -> Result<Capacity> {
    let s = fs::fstatvfs(dir)?;
    let total = s
        .f_blocks
        .checked_mul(s.f_frsize)
        .ok_or(StorageError::Capacity)?;
    let available = s
        .f_bavail
        .checked_mul(s.f_frsize)
        .ok_or(StorageError::Capacity)?;
    let reserved_floor = limits
        .reserve_min_bytes
        .max(((u128::from(total) * u128::from(limits.reserve_percent)).div_ceil(100)) as u64);
    let warning_threshold = (128 * 1024 * 1024).max(total / 10);
    Ok(Capacity {
        total,
        available,
        reserved_floor,
        warning_threshold,
        warning: available <= warning_threshold,
    })
}
fn anchored(fd: &OwnedFd, name: &str) -> std::path::PathBuf {
    Path::new(&format!("/proc/self/fd/{}", fd.as_raw_fd())).join(name)
}
fn check_area(fd: &OwnedFd) -> Result<()> {
    let meta = std::fs::metadata(anchored(fd, "."))?;
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || (meta.uid() != uid && uid != 0) {
        return Err(StorageError::UnsafePath);
    }
    Ok(())
}
fn check_files(fd: &OwnedFd) -> Result<()> {
    for name in [
        "lock",
        DB,
        "database.sqlite-wal",
        "database.sqlite-shm",
        "database.sqlite-journal",
    ] {
        match std::fs::symlink_metadata(anchored(fd, name)) {
            Ok(meta) if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 => {
                return Err(StorageError::UnsafePath);
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
// closeだけでは、同じopen-file-descriptionを一時継承した子プロセスが
// execするまでflockが残る。所有Storeの接続終了後に明示解除してからfdを閉じる。
struct DataLock(OwnedFd);
impl Drop for DataLock {
    fn drop(&mut self) {
        let _ = fs::flock(&self.0, FlockOperation::Unlock);
    }
}
fn lock(fd: &OwnedFd, create: bool) -> Result<DataLock> {
    let mut flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    let lock = fs::openat(fd, "lock", flags, Mode::RUSR | Mode::WUSR)?;
    match fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(DataLock(lock)),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(StorageError::Busy),
        Err(e) => Err(e.into()),
    }
}
fn connection(fd: &OwnedFd, readonly: bool) -> Result<Connection> {
    let flags = if readonly {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    // SQLiteのNOFOLLOWは/proc/self/fd自体もsymlinkとみなすため、
    // NOFOLLOWで辿ったdirectory fdの実パスを使用し、同一inodeを再確認する。
    let path = std::fs::canonicalize(anchored(fd, "."))?;
    let identity = fs::fstat(fd)?;
    let verify_directory = || -> Result<()> {
        let check = directory(&path)?;
        let check = fs::fstat(&check)?;
        if identity.st_dev != check.st_dev || identity.st_ino != check.st_ino {
            return Err(StorageError::UnsafePath);
        }
        Ok(())
    };
    verify_directory()?;
    let conn = Connection::open_with_flags(
        path.join(DB),
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    verify_directory()?;
    check_files(fd)?;
    conn.busy_timeout(std::time::Duration::ZERO)?;
    Ok(conn)
}
fn check_format(conn: &Connection, budget: SqlInspectionBudget) -> Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !matches!(
        version,
        PRE_REGISTRY_SCHEMA_VERSION
            | REGISTRY_SCHEMA_VERSION
            | COMPLETE_LISTING_SCHEMA_VERSION
            | LISTING_PROGRESS_SCHEMA_VERSION
            | RECORD_RETRY_SCHEMA_VERSION
            | PARENT_FRONTIER_SCHEMA_VERSION
            | LISTING_OBSERVATION_SCHEMA_VERSION
            | RECORD_COVERAGE_SCHEMA_VERSION
            | PAYLOAD_COVERAGE_SCHEMA_VERSION
            | VALIDATION_COVERAGE_SCHEMA_VERSION
            | SCHEMA_VERSION
            | PUBLIC_PAYLOAD_SCHEMA_VERSION
            | PUBLIC_RECORD_SCHEMA_VERSION
            | SOURCE_SCHEDULE_SCHEMA_VERSION
            | SOURCE_ATTEMPT_SCHEMA_VERSION
            | SOURCE_RECORD_PHASE_SCHEMA_VERSION
            | SOURCE_PARENT_PHASE_SCHEMA_VERSION
            | SOURCE_PAYLOAD_PHASE_SCHEMA_VERSION
            | SOURCE_EVALUATION_PHASE_SCHEMA_VERSION
    ) {
        return Err(StorageError::UnsupportedFormat);
    }
    source_registry::check_schema(conn, version)?;
    source_listing::check_schema(conn, version)?;
    admin_config::load(conn)?;
    blobs::validate_holds(conn, budget)?;
    let (implementation, namespace, generation, state): (String, Vec<u8>, i64, String) = conn
        .query_row(
            "SELECT implementation,namespace,generation,state FROM storage_state WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    if implementation != IMPLEMENTATION {
        return Err(StorageError::UnsupportedFormat);
    }
    if namespace.len() != 32 || generation < 0 || !["clean", "running"].contains(&state.as_str()) {
        return Err(StorageError::Corrupt);
    }
    let (audit_namespace, audit_state, rules): (Vec<u8>, String, String) = conn.query_row(
        "SELECT namespace,new_state,rules FROM history WHERE generation=?1",
        [generation],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if audit_namespace != namespace
        || audit_storage_state(&audit_state) != state
        || rules != "lngnb-validation-1"
    {
        return Err(StorageError::Corrupt);
    }
    Ok(())
}

fn audit_storage_state(audit_state: &str) -> &str {
    if [
        "admin_config_saved_local_only",
        "publication_saved_local_only",
        "pin_saved_local_only",
        "auto_publication_rule_saved_local_only",
        "submission_receipts_pruned_local_only",
        "payload_managed_local_only",
        "stored_local_only",
        "blob_retained_local_only",
        "blob_staged_local_only",
        "blob_cleanup_planned_local_only",
        "blob_cleanup_cancelled_local_only",
        "blob_cleanup_started_local_only",
        "blob_cleanup_completed_local_only",
        "evaluated_local_only",
        "blob_failure_observed",
        "record_inspection_pending",
        "record_inspection_complete",
        "evaluation_job_pending",
        "evaluation_job_complete",
        "evaluation_input_pending",
        "evaluation_input_complete",
        "evaluation_blob_pending",
        "evaluation_blob_complete",
    ]
    .contains(&audit_state)
    {
        "running"
    } else {
        audit_state
    }
}
fn configure(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    configure_local(conn)
}
fn configure_local(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA read_uncommitted=OFF; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-4096; PRAGMA mmap_size=0;")?;
    let journal: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    if !journal.eq_ignore_ascii_case("wal") {
        return Err(StorageError::UnsupportedFormat);
    }
    for (name, want) in [
        ("synchronous", 2i64),
        ("foreign_keys", 1),
        ("read_uncommitted", 0),
        ("trusted_schema", 0),
        ("cache_size", -4096),
        ("mmap_size", 0),
    ] {
        let actual: i64 = conn.pragma_query_value(None, name, |r| r.get(0))?;
        if actual != want {
            return Err(StorageError::UnsupportedFormat);
        }
    }
    Ok(())
}
fn state(conn: &Connection) -> Result<StartupState> {
    let value: String = conn.query_row(
        "SELECT state FROM storage_state WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    match value.as_str() {
        "clean" => Ok(StartupState::Clean),
        "running" => Ok(StartupState::NeedsReview),
        _ => Err(StorageError::Corrupt),
    }
}
fn audit(
    tx: &Transaction<'_>,
    target: Option<&[u8]>,
    old: &str,
    new: &str,
    reason: &str,
) -> Result<()> {
    audit_with_uid(
        tx,
        target,
        old,
        new,
        reason,
        rustix::process::geteuid().as_raw(),
    )
}
fn audit_with_uid(
    tx: &Transaction<'_>,
    target: Option<&[u8]>,
    old: &str,
    new: &str,
    reason: &str,
    uid: u32,
) -> Result<()> {
    tx.execute("INSERT INTO history(generation,namespace,target,old_state,new_state,actor,reason,rules,at) SELECT generation,namespace,?1,?2,?3,?4,?5,'lngnb-validation-1',strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM storage_state WHERE singleton=1",params![target,old,new,format!("uid:{uid}"),reason])?;
    Ok(())
}
fn advance(tx: &Transaction<'_>) -> Result<()> {
    if tx.execute("UPDATE storage_state SET generation=generation+1 WHERE singleton=1 AND generation<9223372036854775807",[])?!=1 {return Err(StorageError::Corrupt);}
    Ok(())
}
fn transition(conn: &mut Connection, new: &str, reason: &str) -> Result<()> {
    let tx = conn.transaction()?;
    let old: String = tx.query_row(
        "SELECT state FROM storage_state WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    advance(&tx)?;
    tx.execute("UPDATE storage_state SET state=?1 WHERE singleton=1", [new])?;
    audit(&tx, None, &old, new, reason)?;
    tx.commit()?;
    Ok(())
}

/// 排他lockと単一writer接続を所有する。Clone/共有接続/遠隔操作は提供しない。
pub struct RecordStore {
    // Rustのfield drop順で、接続を閉じてからlockとdirectoryを解放する。
    conn: Connection,
    lock: Arc<DataLock>,
    dir: OwnedFd,
    limits: Limits,
    blob_recovery: BlobRecovery,
    records_checked: bool,
}
mod admin_config;
mod backup;
pub use backup::{
    BackupBlob, BackupBudget, BackupSnapshot, BackupVerification, LegacyRelistStagingFormat,
    PreparedRestoreReview, persist_detached_relist_normal_layout,
    persist_relist_staging_detachment, prepare_backup_restore, prepare_backup_restore_for_review,
    rebuild_backup_restore_for_review, upgrade_legacy_relist_staging, verify_backup,
    verify_detached_relist_normal_layout, verify_detached_relist_review_transition,
    verify_detached_relist_staging, verify_initial_relist_local_contents,
    verify_initial_relist_local_layout, verify_relist_staging_detachment,
    verify_reviewed_relist_normal_layout,
};
pub mod admin_transport;
pub mod management;
mod source_listing;
mod source_registry;
pub use admin_config::AdminConfig;
pub use source_listing::LegacyPublicObservationReview;
pub use source_listing::{
    DEFAULT_FRESHNESS_SECONDS, DiscoveryStatus, ListedRecordError, ListedRecordOutcome,
    ListingOutcome, ListingRunError, MAX_RECORD_COVERAGE_STEP_IDS, MAX_RECORD_QUEUE_LIMIT,
    NextListedRecordOutcome, ParentStep, PayloadCoverageProgress, PublicRecordProgress,
    RecordCoverageProgress, RecordQueue, ScheduledListingError, ScheduledListingOutcome,
    SourceSchedule, SourceScheduleStatus, ValidationCoverageProgress,
};
pub use source_registry::{SourceName, SourceRegistration};
// 通常初期化と復元の隔離memory DBで同じ初期schemaのDDLを使う。
// namespace、起動印、監査行、形式印の設定は呼出側で行う。
fn prepare_initial_schema(tx: &Transaction<'_>) -> Result<()> {
    prepare_initial_schema_at(tx, SCHEMA_VERSION)
}

// 旧版の比較用memory DBでも、初期schemaまでの同一DDLを順に使う。
fn prepare_initial_schema_at(tx: &Transaction<'_>, version: i64) -> Result<()> {
    tx.execute_batch(SCHEMA)?;
    for (since, schema) in [
        (REGISTRY_SCHEMA_VERSION, source_registry::SCHEMA),
        (COMPLETE_LISTING_SCHEMA_VERSION, source_listing::SCHEMA),
        (
            LISTING_PROGRESS_SCHEMA_VERSION,
            source_listing::PROGRESS_SCHEMA,
        ),
        (RECORD_RETRY_SCHEMA_VERSION, source_listing::RETRY_SCHEMA),
        (
            PARENT_FRONTIER_SCHEMA_VERSION,
            source_listing::PARENT_SCHEMA,
        ),
        (
            LISTING_OBSERVATION_SCHEMA_VERSION,
            source_listing::OBSERVATION_SCHEMA,
        ),
        (
            RECORD_COVERAGE_SCHEMA_VERSION,
            source_listing::RECORD_COVERAGE_SCHEMA,
        ),
        (
            PAYLOAD_COVERAGE_SCHEMA_VERSION,
            source_listing::PAYLOAD_COVERAGE_SCHEMA,
        ),
        (
            VALIDATION_COVERAGE_SCHEMA_VERSION,
            source_listing::VALIDATION_COVERAGE_SCHEMA,
        ),
        (SCHEMA_VERSION, source_listing::PUBLIC_OBSERVATION_SCHEMA),
    ] {
        if version == COMPLETE_LISTING_SCHEMA_VERSION && since == COMPLETE_LISTING_SCHEMA_VERSION {
            tx.execute_batch(&source_listing::complete_listing_schema_41())?;
        } else if version >= since {
            tx.execute_batch(schema)?;
        }
    }
    Ok(())
}

impl RecordStore {
    /// 新しい最終ディレクトリだけを作る。既存/未完了領域を上書きしない。
    /// 管理CLIの初期化手順は工程⑤で接続する。
    pub fn initialize(path: &Path, limits: Limits) -> Result<Self> {
        let limits = limits.check()?;
        let (parent, name) = area_parent(path)?;
        let dir = create_area(&parent, name)?;
        let lock = lock(&dir, true)?;
        fs::fsync(&lock.0)?;
        let db = fs::openat(
            &dir,
            DB,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        fs::fsync(&db)?;
        fs::fsync(&dir)?;
        drop(db);
        blobs::initialize_directories(&dir)?;
        let mut conn = connection(&dir, false)?;
        configure(&conn)?;
        let tx = conn.transaction()?;
        prepare_initial_schema(&tx)?;
        let mut namespace = [0u8; 32];
        getrandom::getrandom(&mut namespace).map_err(|_| StorageError::RandomUnavailable)?;
        tx.execute(
            "INSERT INTO storage_state VALUES(1,?1,?2,0,'clean')",
            params![IMPLEMENTATION, &namespace],
        )?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        audit(&tx, None, "absent", "clean", "explicit_initialize")?;
        tx.commit()?;
        fs::fsync(&dir)?;
        check_files(&dir)?;
        Ok(Self {
            conn,
            lock: Arc::new(lock),
            dir,
            limits,
            blob_recovery: BlobRecovery::default(),
            records_checked: true,
        })
    }
    /// 欠損DB・未知保存版を作成/移行しない。稼働中印は読取りで解除しない。
    pub fn open(path: &Path, limits: Limits) -> Result<Self> {
        let mut store = Self::open_locked(path, limits)?;
        inspection::validate_aux(&store)?;
        store.check_records()?;
        store.records_checked = true;
        store.blob_recovery = store.scan_blobs()?;
        if store.blob_recovery.needs_review() && state(&store.conn)? == StartupState::Clean {
            transition(&mut store.conn, "running", "blob_recovery_required")?;
        }
        Ok(store)
    }
    fn open_locked(path: &Path, limits: Limits) -> Result<Self> {
        let limits = limits.check()?;
        let dir = directory(path)?;
        check_area(&dir)?;
        check_files(&dir)?;
        let lock = lock(&dir, false)?;
        // 未対応版のDBを設定変更する前にread-onlyで照合する。
        let probe = connection(&dir, true)?;
        check_format(&probe, limits.sql_inspection)?;
        inspection::checkpoint(&probe, limits.sql_inspection)?;
        drop(probe);
        let conn = connection(&dir, false)?;
        configure(&conn)?;
        Ok(Self {
            conn,
            lock: Arc::new(lock),
            dir,
            limits,
            blob_recovery: BlobRecovery::default(),
            records_checked: false,
        })
    }
    fn check_records(&self) -> Result<()> {
        Self::check_stored_records(
            &self.conn,
            self.limits,
            "SELECT scan_key,size FROM stored_record_sizes ORDER BY scan_key",
            || Ok(()),
        )?;
        let check: String = sql_inspection::run(&self.conn, self.limits.sql_inspection, || {
            Ok(self
                .conn
                .query_row("PRAGMA quick_check", [], |r| r.get(0))?)
        })?;
        if check != "ok" {
            return Err(StorageError::Corrupt);
        }
        Ok(())
    }

    // 呼出側の排他保持または読取りtransaction内で全保存コピーを確認する。
    // 列挙SQLは内部の固定SQLに限る。通常起動時と復元局所検査で検査本体を共用する。
    fn check_stored_records(
        conn: &Connection,
        limits: Limits,
        scan_sql: &str,
        check_time: impl Fn() -> Result<()>,
    ) -> Result<()> {
        check_time()?;
        let mut statement = conn.prepare(scan_sql)?;
        let mut rows = statement.query([])?;
        let mut total = 0u64;
        let mut count = 0u64;
        while let Some(row) = rows.next()? {
            check_time()?;
            count = count.checked_add(1).ok_or(StorageError::BudgetExceeded)?;
            let id: Vec<u8> = row.get(0)?;
            let length: i64 = row.get(1)?;
            if length <= 0 || length > MAX_RECORD as i64 {
                return Err(StorageError::Corrupt);
            }
            total = total
                .checked_add(length as u64)
                .ok_or(StorageError::BudgetExceeded)?;
            if count > limits.scan_records || total > limits.scan_bytes {
                return Err(StorageError::BudgetExceeded);
            }
            Self::checked_stored_record(conn, &id)?;
        }
        check_time()
    }
    pub fn startup_state(&self) -> Result<StartupState> {
        if self.blob_recovery.needs_review() || state(&self.conn)? == StartupState::NeedsReview {
            return Ok(StartupState::NeedsReview);
        }
        if !self.records_checked
            || inspection::checkpoint(&self.conn, self.limits.sql_inspection)?.pending()
        {
            return Ok(StartupState::InspectionPending);
        }
        Ok(StartupState::Clean)
    }
    pub fn generation(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT generation FROM storage_state WHERE singleton=1",
            [],
            |r| r.get(0),
        )?)
    }
    // サイズ確認と予算判定後、同じロック下の対象コピーだけを読む。
    fn checked_stored_record(conn: &Connection, scan_key: &[u8]) -> Result<LocalRecord> {
        if let [raw_id @ .., 1] = scan_key {
            if raw_id.len() == 32 {
                let id = Id {
                    kind: Kind::Record,
                    bytes: raw_id.try_into().map_err(|_| StorageError::Corrupt)?,
                };
                let (bytes, blob, length): (Vec<u8>, Option<[u8;32]>, Option<u64>) = conn.query_row(
                    "SELECT bytes,payload_id,declared_length FROM quarantine_records WHERE id=?1",
                    [raw_id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
                )?;
                let record =
                    LocalRecord::check(&bytes, Some(id)).map_err(|_| StorageError::Corrupt)?;
                let payload = record.payload().map_err(|_| StorageError::Corrupt)?;
                if (blob, length) != (payload.map(|p| p.0), payload.map(|p| p.1)) {
                    return Err(StorageError::Corrupt);
                }
                return Ok(record);
            }
        }
        let id = Id {
            kind: Kind::Record,
            bytes: scan_key.try_into().map_err(|_| StorageError::Corrupt)?,
        };
        let bytes: Vec<u8> =
            conn.query_row("SELECT bytes FROM records WHERE id=?1", [scan_key], |row| {
                row.get(0)
            })?;
        LocalRecord::check(&bytes, Some(id)).map_err(|_| StorageError::Corrupt)
    }
    pub fn record(&self, id: Id) -> Result<Option<LocalRecord>> {
        self.record_with_byte_budget(id, MAX_RECORD as u64)
    }

    fn record_with_byte_budget(&self, id: Id, remaining_bytes: u64) -> Result<Option<LocalRecord>> {
        Self::read_record_with_byte_budget(&self.conn, id, remaining_bytes)
    }

    fn read_record_with_byte_budget(
        conn: &Connection,
        id: Id,
        remaining_bytes: u64,
    ) -> Result<Option<LocalRecord>> {
        if id.kind != Kind::Record {
            return Err(StorageError::Corrupt);
        }
        let length: Option<i64> = conn
            .query_row(
                "SELECT length(bytes) FROM records WHERE id=?1",
                [&id.bytes],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(n) = length {
            if n <= 0 || n > MAX_RECORD as i64 {
                return Err(StorageError::Corrupt);
            }
            if n as u64 > remaining_bytes {
                return Err(StorageError::BudgetExceeded);
            }
        }
        let bytes: Option<Vec<u8>> = conn
            .query_row("SELECT bytes FROM records WHERE id=?1", [&id.bytes], |r| {
                r.get(0)
            })
            .optional()?;
        bytes
            .map(|b| LocalRecord::check(&b, Some(id)).map_err(|_| StorageError::Corrupt))
            .transpose()
    }
    pub fn capacity(&self) -> Result<Capacity> {
        area_capacity(&self.dir, self.limits)
    }
    pub fn begin(mut self) -> Result<RecordWriter> {
        match self.startup_state()? {
            StartupState::Clean => (),
            StartupState::NeedsReview => return Err(StorageError::NeedsReview),
            StartupState::InspectionPending => return Err(StorageError::InspectionPending),
        }
        transition(&mut self.conn, "running", "begin_record_session")?;
        let mut writer = RecordWriter::new(self);
        writer.began_clean = true;
        Ok(writer)
    }
}

/// 稼働中印の確定後だけ書く。drop/クラッシュでは正常停止印を残さない。
pub struct RecordWriter {
    store: RecordStore,
    failed: bool,
    began_clean: bool,
    publication_block: Option<Id>,
    listings: Vec<listing::Snapshot>,
    candidate_listings: Vec<listing::CandidateSnapshot>,
    catalog_listings: Vec<listing::CatalogSnapshot>,
    citation_listings: Vec<publication::CitationSnapshot>,
    open_clock: (Option<i64>, std::time::Instant),
    freshness_clock: source_listing::FreshnessClock,
    rate_clock: submission_rate::RateClock,
    get_rate: get_rate::GetRate,
    records: u64,
    bytes: u64,
    reserved: u64,
    backup_blobs: Weak<Vec<BackupBlob>>,
    blobs: u64,
    #[cfg(test)]
    blob_fault: Option<blobs::BlobFault>,
    #[cfg(test)]
    evaluation_pause: bool,
    #[cfg(test)]
    cleanup_cancel_pause: Option<bool>,
}
impl RecordWriter {
    pub(crate) fn admit_public_get(&mut self, source: std::net::IpAddr) -> bool {
        self.get_rate.admit(
            source,
            std::time::Instant::now(),
            self.store.limits.get_per_second as usize,
            self.store.limits.get_per_source_per_second as usize,
        )
    }

    fn new(store: RecordStore) -> Self {
        Self {
            store,
            failed: false,
            began_clean: false,
            publication_block: None,
            listings: Vec::new(),
            candidate_listings: Vec::new(),
            catalog_listings: Vec::new(),
            citation_listings: Vec::new(),
            open_clock: (None, std::time::Instant::now()),
            freshness_clock: source_listing::FreshnessClock::start(),
            rate_clock: submission_rate::RateClock::default(),
            get_rate: get_rate::GetRate::default(),
            records: 0,
            bytes: 0,
            reserved: 0,
            backup_blobs: Weak::new(),
            blobs: 0,
            #[cfg(test)]
            blob_fault: None,
            #[cfg(test)]
            evaluation_pause: false,
            #[cfg(test)]
            cleanup_cancel_pause: None,
        }
    }
    pub fn record(&mut self, id: Id) -> Result<Option<LocalRecord>> {
        let result = self.store.record(id);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub fn insert(&mut self, record: &LocalRecord) -> Result<bool> {
        let result = self.insert_inner(record, "store_record", |_| Ok(()));
        if let Err(ref error) = result {
            if !matches!(error, StorageError::BudgetExceeded | StorageError::Capacity) {
                self.failed = true;
            }
        }
        result
    }
    fn insert_inner(
        &mut self,
        record: &LocalRecord,
        reason: &str,
        register: impl FnOnce(&Transaction<'_>) -> Result<()>,
    ) -> Result<bool> {
        if self.failed {
            return Err(StorageError::UnresolvedFailure);
        }
        if let Some(old) = self.store.record(record.id())? {
            if old.bytes() != record.bytes() {
                self.failed = true;
                return Err(StorageError::Corrupt);
            }
            return Ok(false);
        }
        let bytes = record.bytes().len() as u64;
        if self.records >= self.store.limits.session_records
            || self
                .bytes
                .checked_add(bytes)
                .is_none_or(|n| n > self.store.limits.session_bytes)
        {
            return Err(StorageError::BudgetExceeded);
        }
        // 単一同期writerなので予約は同時に一枠だけ。別の受付と重ねない。
        let reserve = bytes
            .checked_mul(4)
            .and_then(|n| n.checked_add(65536))
            .ok_or(StorageError::Capacity)?;
        let c = self.store.capacity()?;
        if c.available
            <= c.reserved_floor
                .saturating_add(self.reserved)
                .saturating_add(reserve)
        {
            return Err(StorageError::Capacity);
        }
        self.reserved += reserve;
        let result: Result<()> = (|| {
            let tx = self.store.conn.transaction()?;
            auto_publication::capture_first_receipt(&tx, record)?;
            tx.execute(
                "INSERT INTO records(id,bytes) VALUES(?1,?2)",
                params![&record.id().bytes, record.bytes()],
            )?;
            register(&tx)?;
            if let Some((blob, _)) = record.payload().map_err(|_| StorageError::Corrupt)? {
                cleanup::cancel(
                    &tx,
                    &blob,
                    "record_reference",
                    self.store.limits.sql_inspection,
                )
                .inspect_err(|_| self.failed = true)?;
            }
            advance(&tx)?;
            audit(
                &tx,
                Some(&record.id().bytes),
                "absent",
                "stored_local_only",
                reason,
            )?;
            #[cfg(test)]
            cleanup::cancel_point(self.cleanup_cancel_pause, true)?;
            tx.commit()?;
            #[cfg(test)]
            cleanup::cancel_point(self.cleanup_cancel_pause, false)?;
            Ok(())
        })();
        self.reserved -= reserve;
        match result {
            Ok(()) => {
                self.records += 1;
                self.bytes += bytes;
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
    /// 配信等は未実装。書込みと必要履歴が全て正常に終わった時だけ呼べる。
    /// selfを消費するので、正常停止印の後にこのwriterから変更できない。
    pub fn finish(mut self) -> Result<()> {
        if self.failed || cleanup::pending(&self.store.conn, self.store.limits.sql_inspection)? {
            return Err(StorageError::UnresolvedFailure);
        }
        transition(&mut self.store.conn, "clean", "finish_record_session")?;
        self.store
            .conn
            .close()
            .map_err(|(_, e)| StorageError::Sql(e))?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;

#[path = "blob_store.rs"]
mod blobs;
pub use blobs::{BlobRecovery, BlobStored, OpenBlobBudget, TemporaryBlob, TemporaryLimits};

#[path = "evaluation.rs"]
mod evaluation;
pub use evaluation::{
    Assessment, EvaluationBlobBudget, EvaluationBlobProgress, EvaluationInputBudget,
    EvaluationInputProgress, EvaluationJob, EvaluationLimits, EvaluationProgress,
    EvaluationSnapshot, EvaluationStepBudget, EvidenceRecoveryReview, PayloadReason, PayloadStatus,
    QuarantineAssessment, Reason, Validation,
};

#[path = "record_inspection.rs"]
mod inspection;
pub use inspection::{InspectionBudget, InspectionProgress, RecordInspection};

#[path = "local_startup.rs"]
mod startup;
pub use startup::{LocalStartup, LocalStartupBudget, LocalStartupProgress};

#[path = "blob_protection.rs"]
mod protection;
pub use protection::{BlobProtection, BlobProtectionSnapshot, ProtectionBudget, ProtectionVersion};

#[path = "blob_cleanup.rs"]
mod cleanup;
pub use cleanup::{
    BlobCleanupPlan, CleanupBudget, CleanupDecision, CleanupExecution, CleanupOutcome,
};

#[path = "sql_inspection.rs"]
mod sql_inspection;
pub use sql_inspection::SqlInspectionBudget;

#[cfg(test)]
#[path = "storage_filesystem_tests.rs"]
mod filesystem_tests;

mod evaluation_reference;
pub use evaluation_reference::EvaluationReference;
pub(crate) mod listing;
pub use listing::{CatalogIdPage, CatalogRowId};
mod publication;
mod publication_history;
mod search_index;
pub(crate) use publication::CitationQuery;
pub use publication::{
    CitationDirection, CitationIndexResult, DistributionGate, FixedRecordScope,
    ManualPublicationChange, PublicCitation, PublicationAnchor, PublicationPermission,
    RecordPublication, SavedPublicationPermission,
};
pub(crate) use publication::{FixedRecordState, FixedView};

mod auto_publication;
mod pin;

mod managed_payload;
mod receipt;
mod submission_rate;
mod token_ledger;
pub use receipt::{DEFAULT_MAX_RECEIPTS, QuarantinePayload, RecordReceipt, SubmissionReceipt};
pub use submission_rate::{SubmissionRateLimits, SubmissionSource};
