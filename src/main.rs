use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod admin_cli;
#[cfg(target_os = "linux")]
mod admin_server;
#[cfg(target_os = "linux")]
mod admin_socket_cli;
#[cfg(target_os = "linux")]
mod backup_cli;
#[cfg(target_os = "linux")]
mod data_cli;
#[cfg(target_os = "linux")]
mod document_cli;
#[cfg(target_os = "linux")]
mod document_history_cli;
#[cfg(target_os = "linux")]
mod document_inspect_cli;
#[cfg(target_os = "linux")]
mod document_open_cli;
#[cfg(target_os = "linux")]
mod key_cli;
#[cfg(target_os = "linux")]
mod post_cli;
#[cfg(target_os = "linux")]
mod record_cli;
#[cfg(target_os = "linux")]
mod recovery_cli;
#[cfg(target_os = "linux")]
mod resume_cli;

const HELP: &str = "lngnb — 分散図書館・知識基盤（開発初期段階）

使い方:
  lngnb --help
  lngnb --version
  lngnb config show [--data-dir PATH]
  lngnb data init --data-dir PATH
  lngnb data status --data-dir PATH
  lngnb data backup --data-dir PATH --destination PATH [--max-blobs N] [--max-bytes N] [--snapshot-timeout-ms N] [--transfer-timeout-ms N]
  lngnb data recovery-confirm --data-dir PATH --expect-generation N --restored TEXT --unconfirmed TEXT
  lngnb data resume-local --data-dir PATH --source-generation N --review-generation N --checked-evidence N --confirm-restrictions-reapplied --confirmation TEXT
  lngnb admin backup --data-dir PATH --destination ABSOLUTE_PATH [--max-blobs N] [--max-bytes N] [--snapshot-timeout-ms N] [--transfer-timeout-ms N]
  lngnb admin socket-inventory --data-dir PATH
  lngnb admin probe --data-dir PATH
  lngnb admin status --data-dir PATH
  lngnb admin evaluate --data-dir PATH
  lngnb admin config-show --data-dir PATH
  lngnb admin source-register --data-dir PATH --name NAME --url URL [--allow-internal-ip IP]... [--allow-loopback-ip IP]...
  lngnb admin source-show --data-dir PATH --name NAME
  lngnb admin source-probe --data-dir PATH --name NAME [--ca-file PEM]
  lngnb admin source-info --data-dir PATH --name NAME [--ca-file PEM]
  lngnb admin source-records --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--page-size N] [--ca-file PEM]
  lngnb admin source-save-listing --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--page-size N] [--ca-file PEM]
  lngnb admin source-fetch-record --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --record-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--ca-file PEM]
  lngnb admin source-record-queue --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--limit N]
  lngnb admin source-record-coverage-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--limit N]
  lngnb admin source-public-record-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--limit N]
  lngnb admin source-public-payload-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode with_payloads] [--limit N]
  lngnb admin source-validation-coverage-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--limit N]
  lngnb admin source-payload-coverage-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode with_payloads] [--limit N]
  lngnb admin source-fetch-next --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--ca-file PEM]
  lngnb admin source-fetch-parent --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --record-id CHILD_ID --parent-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--ca-file PEM]
  lngnb admin source-parent-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --record-id ROOT_ID [--scope public|untrusted] [--mode metadata|with_payloads] [--ca-file PEM]
  lngnb admin source-fetch-blob --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --record-id REVISION_ID [--scope public|untrusted] [--ca-file PEM]
  lngnb admin source-status-live --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--freshness-seconds N]
  lngnb admin source-schedule-step --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads [--page-size N] [--ca-file PEM]
  lngnb admin source-schedule-run --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads [--page-size N] [--ca-file PEM]
  lngnb admin source-schedule-enable --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads --interval-seconds N
  lngnb admin source-schedule-show --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads
  lngnb admin source-schedule-disable --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads
  lngnb admin source-freshness-allow --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads
  lngnb admin source-freshness-revoke --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public|untrusted --mode metadata|with_payloads
  lngnb admin source-status --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID [--scope public|untrusted] [--mode metadata|with_payloads] [--freshness-seconds N]
  lngnb admin config-save --data-dir PATH --request-timeout-ms N --max-new-records N --max-diagnostic-records N --startup-records-per-step N
  lngnb admin token-issue --data-dir PATH --expires-at UNIX_SECONDS|never (--scope all | --knowledge-id ID [--knowledge-id ID]...)
  lngnb admin token-reissue --data-dir PATH --token-id ID --expires-at UNIX_SECONDS|never
  lngnb admin token-revoke --data-dir PATH --token-id ID
  lngnb admin receipt-prune --data-dir PATH
  lngnb admin blob-cleanup-plan --data-dir PATH --blob-id ID
  lngnb admin blob-cleanup-execute --data-dir PATH --plan-id ID
  lngnb admin blob-cleanup-status --data-dir PATH
  lngnb admin blob-cleanup-recover --data-dir PATH --run-id ID --reason TEXT
  lngnb admin config-change --data-dir PATH --request-timeout-ms N --max-new-records N --max-diagnostic-records N --startup-records-per-step N
  lngnb http dev-serve --data-dir PATH --listen LOOPBACK:PORT
  lngnb admin serve --data-dir PATH [--dev-http-listen LOOPBACK:PORT] [--http-concurrency N] [--http-queue N] [--get-per-second N] [--get-per-source-per-second N] [--https-listen IP:PORT --https-cert PEM --https-key PEM [--https-put open|restricted | --https-blob-put open|restricted] [--https-host HOST[:PORT]] [--https-allow-origin ORIGIN]... [--public-base-url URL [--trusted-proxy-ip IP]...]] [--request-timeout-ms N] [--max-new-records N] [--max-diagnostic-records N] [--startup-records-per-step N] [--startup-record-bytes-per-step N] [--startup-blob-bytes-per-step N] [--startup-blob-targets-per-step N] [--startup-record-edges-per-step N] [--startup-evaluation-records-per-step N] [--sql-inspection-callbacks N] [--sql-inspection-timeout-ms N] [--startup-inspection-timeout-ms N] [--startup-record-input-timeout-ms N] [--startup-blob-input-timeout-ms N] [--startup-evaluation-timeout-ms N]
  lngnb record submit --data-dir PATH --record PATH
  lngnb record post --url HTTPS_URL --state-dir PATH --record PATH --blob PATH [--ca-file PEM] [--token-file PATH]
  lngnb record admit-quarantined --data-dir PATH --record-id ID
  lngnb record auto-publication --data-dir PATH --knowledge-id ID --genesis-id ID --mode enable|disable --reason TEXT
  lngnb record pin --data-dir PATH --knowledge-id ID --genesis-id ID --reason TEXT
  lngnb record unpin --data-dir PATH --knowledge-id ID --reason TEXT
  lngnb record approve-publication --data-dir PATH --record-id ID --mode public|untrusted --reason TEXT
  lngnb record revoke-publication --data-dir PATH --record-id ID --reason TEXT
  lngnb admin evaluation-history --data-dir PATH --evaluation-ref REF --record-id RECORD_ID
  lngnb document open --url URL --reference FIXED_REFERENCE [--ca-file PEM]
  lngnb document history --data-dir PATH --knowledge-id KNOWLEDGE_ID --genesis-id GENESIS_ID
  lngnb document inspect --data-dir PATH --knowledge-id KNOWLEDGE_ID --genesis-id GENESIS_ID --revision-id REVISION_ID
  lngnb document create --data-dir PATH --key-dir PATH --name NAME --expect-key-id KEY_ID --payload PATH --metadata PATH [--citation FIXED_REFERENCE [--citation-intent TEXT]]... [--media-type TYPE] [--max-payload-bytes N]
  lngnb document revise --data-dir PATH --key-dir PATH --name NAME --expect-key-id KEY_ID --payload PATH --metadata PATH --genesis PATH (--parent PATH ... | --no-parents) [--citation FIXED_REFERENCE [--citation-intent TEXT]]... [--media-type TYPE] [--max-payload-bytes N]
  lngnb document derive --data-dir PATH --key-dir PATH --name NAME --expect-key-id KEY_ID --payload PATH --metadata PATH --origin-genesis PATH --origin-revision PATH [--origin-genesis PATH --origin-revision PATH ...] [--citation FIXED_REFERENCE [--citation-intent TEXT]]... [--media-type TYPE] [--max-payload-bytes N]
  lngnb key create --key-dir PATH --name NAME
  lngnb key check --key-dir PATH --name NAME
  lngnb key change-passphrase --key-dir PATH --name NAME
  lngnb key history-passphrase recover-resume-record --key-dir PATH --name NAME --backup-dir PATH --backup-name NAME --resume RECEIPT [--preservation ID PATH NAME]...
  lngnb key history-passphrase release-resume --key-dir PATH --name NAME --backup-dir PATH --backup-name NAME --resume RECEIPT [--preservation ID PATH NAME]...
  lngnb key history-passphrase resume-record --key-dir PATH --name NAME --backup-dir PATH --backup-name NAME --expect-area-id ID --snapshot-hash HASH --expect-key-id KEY_ID [--preservation ID PATH NAME]...
  lngnb key history-passphrase STAGE --key-dir PATH --name NAME --backup-dir PATH --backup-name NAME --resume RECEIPT [OPTIONS]
  lngnb key history-passphrase-rotation STAGE --key-dir PATH --name NAME --backup-dir PATH --backup-name NAME --previous-completed RECEIPT [OPTIONS]
  lngnb key initial-hold --key-dir PATH
  lngnb key recover-initial-hold --key-dir PATH --expect-area-id AREA_ID
  lngnb key initial-history --key-dir PATH --expect-area-id AREA_ID
  lngnb key recover-initial-history --key-dir PATH --expect-area-id AREA_ID --operation-id ID --snapshot-hash HASH
  lngnb key cleanup-start --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME --expect-area-id ID --snapshot-hash HASH --expect-key-id KEY_ID
  lngnb key recover-cleanup-start --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME --expect-key-id KEY_ID --start RECEIPT
  lngnb key cleanup-remove --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME --expect-key-id KEY_ID --start RECEIPT
  lngnb key cleanup-complete-absent --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME --expect-key-id KEY_ID --start RECEIPT
  lngnb key recover-cleanup-completion --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME --expect-key-id KEY_ID --completion RECEIPT
  lngnb key recovery-status --key-dir PATH
  lngnb key check-residue --key-dir PATH --residue NAME
  lngnb key preserve-residue --key-dir PATH --residue NAME --backup-dir PATH --backup-name NAME
  lngnb key restore-residue --key-dir PATH --residue NAME --restore-name NAME --expect-key-id KEY_ID

key は既存の所有者専用0700ディレクトリを使います（自動作成・権限変更なし）。
NAMEは1〜128 bytesのASCII英数字/._-（dot/dotdot・予約prefixを除く）。
パスフレーズは前面の制御端末から非表示入力します。
暗号化鍵とパスフレーズを別々に保全してください。紛失は管理トークンで回復できません。
鍵共用時は漏洩の影響が複数資料に及びます。同一Knowledgeの鍵交代は未対応です。
history-passphrase-rotation は直前の完了控えと別領域の保全先を指定します。
preserve で非上書き保全を作成し、verify-preserved で既存保全を再照合できます。
prepare → exchange → complete → release の順に実行し、出力される控えを保持してください。
exchange / complete は --start と --prepared、release はさらに --completed を指定します。
recover-start / recover-prepared / recover-completed は対象段階までの控えを指定します。
prepare 以降は履歴順に --preservation OPERATION_ID PATH NAME を必要件数指定します。
recovery-status は残存名と上限付き読取りだけを診断します（端末不要）。
check-residue は一覧中の生成形式名を明示し、端末入力で認証復号します。
どちらも書換え・採用・削除、元の対象名・新旧・過去の更新結果の確定は行いません。
preserve-residue は認証した暗号文を別の既存0700領域へ非上書きで保存します。
保全元・残存物は残し、過去の更新確定や残存物の削除許可にはしません。
restore-residue は期待鍵IDと照合し、同じ領域の空いている通常名へ非上書き復元します。
復元先名と期待鍵IDを自動選択せず、全残存物と変更停止を維持します。

config show は設定候補の表示だけを行います。
データ領域の初期化・設定の保存・既存設定の読込み・接続は行いません。
data recovery-confirm は期待世代・復旧内容・未確認事項を指定して根拠を再検査・記録します。手動待ち解除・明示再開は行いません。
data resume-local は最新の実確認履歴と現在の保存状態を再照合し、ローカル保存だけを明示再開して正常停止します。公開・IPCは再開しません。
document history は明示Knowledge/Genesisの全保存版・親子宣言・同世代の管理用評価を表示します（現在候補・公開資格ではありません）。
document open は指定したHTTPSリレーで公開中の固定版を取得し、署名済みCBORを標準出力へ書きます。
document inspect は完全固定の三IDで保存版の親・由来の宣言を確認します（鍵・端末入力不要）。
参照先の取得・依存評価・本文出力・pin/公開判定・復旧解除を行わず、稼働中IPCへ切り替えません。
document create は初期化済みの正常なデータ領域へ新規資料を保存します。
document revise は明示したGenesisと親（最大256件）から同じKnowledgeの新Revisionを保存します。
親なしは --no-parents を明示。起点・親は保存先に必要で、自動取込み・先端選択・由来継承はしません。
document derive は明示した元Genesis/Revisionの組（最大128組）から新Knowledgeを保存します。
由来は親・承認ではありません。元版は自動取込みせず、親・本文・metadata・由来を暗黙継承しません。
元発行鍵と派生先鍵の一致、元版の本文・全祖先の保持は不要です。
metadataは決定的CBOR map。本文予算は既定16 MiB、指定上限は64 MiB未満です。
保存失敗時は一部保存の可能性があるため、再作成せず領域を保全してください。
data init は既存の親ディレクトリの下に新しい保存領域だけを作成します。
既存領域は空でも上書きせず、待受先・投稿モード等の保存は未実装です。
data status は排他中の保存状態・管理用再検査・容量を表示します（公開可否ではありません）。
保持本文の欠損等を新たに検出した場合は停止印と履歴を記録し、自動修復・削除・再開をしません。
record submit は検査済みの完成署名Record一件だけを、認証したローカル管理socketへ送ります。
入力は2 MiB以下の通常file。保存応答不明は終了3で保全し、自動再送・直接保存へ切り替えません。
admin socket-inventory は停止中に固定4名の属性を観測します。不使用・元socket・削除可否は判定しません。
admin probe は保存要求なしでsocket接続先の権限・UIDだけを照合します。受理準備や保存状態は判定しません。
admin serve は前面で管理受理側だけを起動します。SIGINT/SIGTERMで受付停止と進行処理の終結を要求します。
受信/応答の各期限は1〜30000 ms、新規Record上限は1〜10000件で、既定は各上限です。
評価診断のRecord数予算は --max-diagnostic-records で1〜10000件（既定10000）を指定できます。
起動時のRecord局所検査と依存入力収集は --startup-records-per-step で一段階の1〜10000件（既定10000）へ分割できます。
--startup-record-bytes-per-step は両Record段階の一stepのbyte予算（1〜67108864、既定67108864）です。
--startup-blob-bytes-per-step は物理Blob検査と本文評価入力の各stepのhash byte予算（1〜67108864、既定67108864）です。
--startup-blob-targets-per-step は物理Blob一覧と本文評価入力の各stepの対象数（1〜10000、既定10000）です。
未保持Blob等も本文評価の一対象として数えます。
--startup-record-edges-per-step は依存入力収集の各stepの親参照数（1〜100000、既定100000）です。
一Revisionの親参照も収まらなければ不正判定せず受付前に保全停止します。
--startup-evaluation-records-per-step は親評価が各stepで新たに判定するRecord数（1〜32、既定32）です。
入力収集・台帳照合の予算や全対象数の上限は変更しません。
--sql-inspection-callbacks は既存SQL照合群の進捗callback上限（1〜100000、既定100000）です。
設定読込み前から同じ保存sessionへ適用し、起動後のSQL照合にも使います。正確な行数/命令数ではありません。
保存/commit/rollbackへの中断handlerは追加せず、保存対象外です。
--sql-inspection-timeout-ms は同じSQL照合群の時間予算（1〜60000 ms、既定60000）です。
進捗通知時と照合群の前後で確認し、OSのI/O待ちを強制中断する実時間保証ではありません。
設定読込み前から保存sessionへ適用し、起動後にも使います。保存対象外で、省略時は既定へ戻ります。
--startup-evaluation-timeout-ms は親評価stepの準備/台帳照合/依存順序構築/新規判定/保存前確認の時間予算（1〜60000 ms、既定60000）です。
起動全体や新規判定だけの期限ではなく、他段階・診断・SQL予算を変えず、保存対象外です。
--startup-blob-input-timeout-ms は本文評価入力の各stepの時間予算（1〜60000 ms、既定60000）です。
入力準備/台帳・参照一覧照合/hash検査/保存前確認を含み、起動全体・物理Blob検査・親評価の期限ではありません。
--startup-record-input-timeout-ms は依存入力収集の各stepの時間予算（1〜60000 ms、既定60000）です。
入力cache照合/新規収集/保存前の期限確認に使い、起動全体・本文評価入力・親評価の期限ではありません。
--startup-inspection-timeout-ms はRecord局所検査/物理Blob検査の各stepの時間予算（1〜60000 ms、既定60000）です。
起動全体の期限ではなく、OSのI/O・一件の検査・保存を強制中断しません。全検査後だけ受付します。
依存入力収集/本文評価入力/親評価やsession全体のSQL予算を変えず、保存対象外で省略時は既定へ戻ります。
Record/Blobのbyte予算・Blob対象数・Record辺数・親評価件数は保存対象外で、省略時は既定へ戻ります。一件も収まらなければ受付前に保全停止します。
保存対象4項目は項目ごとに起動引数→検査済み保存値→既定値を選び、適用値を起動時に表示します。引数は自動保存しません。
不正保存値を明示引数で補わず、全検査の完了前にはsocketを開きません。
不正通信・保存障害・応答喪失では正常停止にせず、領域とsocketを保持します。
admin status は診断専用socketから実行時の世代・新規保存件数/予算・空き容量だけを取得します。
診断endpointがない旧受理側へは保存経路で再接続せず、保存要求・直接DB読込み・復旧解除をしません。
admin config-show は停止中の保存値だけを照合・表示します。未保存を既定値で補わず、適用値とは区別します。
設定・履歴・起動検査cursor・手動待ちは変更せず、稼働中の排他競合では拒否します。
admin config-save は停止中の正常領域へ4項目すべてを明示保存します。保存値は次のadmin serveで読み込みます。
保存失敗・正常停止未確認は終了3、保存/正常停止後の出力失敗は1です。
稼働中は排他競合で拒否し、IPCへ切り替えません。手動待ち・既存不正設定を自動解除・補完しません。
admin config-change は稼働中の専用socketへ4項目すべてを明示して保存・次操作へ反映します。起動分割件数は次回起動用です。
送信前の失敗は終了1、送信開始後の確定不明は3、保存/適用確認後の出力失敗は1です。自動再送・直接DB保存・旧endpoint接続はしません。
全管理状態・製品リレー起動は未実装です。
保存版・分岐は document history、根拠復旧の確認記録は data recovery-confirm で確認します。pin・公開・製品リレー起動は未実装です。ローカル保存の明示再開は data resume-local を使います。
";

// 工程②は候補表示だけ。永続設定やリレー起動は対応工程で実装する。
#[derive(Debug, PartialEq, Eq)]
struct Config {
    data_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./lngnb-data"),
        }
    }
}

impl Config {
    fn describe(&self) -> String {
        format!(
            "設定候補（未保存・未適用）\ndata_dir: {:?}\n待受方針: loopback\n投稿モード: Restricted\n初期化・設定読込み・保存・接続は行っていません。\n",
            self.data_dir
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Config(Config),
    #[cfg(target_os = "linux")]
    Key(key_cli::Command),
    #[cfg(target_os = "linux")]
    Document(document_cli::Command),
    #[cfg(target_os = "linux")]
    Inspect(document_inspect_cli::Command),
    #[cfg(target_os = "linux")]
    Open(document_open_cli::Command),
    #[cfg(target_os = "linux")]
    History(document_history_cli::Command),
    #[cfg(target_os = "linux")]
    RecoveryConfirm(recovery_cli::Command),
    #[cfg(target_os = "linux")]
    ResumeLocal(resume_cli::Command),
    #[cfg(target_os = "linux")]
    Backup(backup_cli::Command),
    #[cfg(target_os = "linux")]
    Data(data_cli::Command),
    #[cfg(target_os = "linux")]
    Record(record_cli::Command),
    #[cfg(target_os = "linux")]
    Post(post_cli::Command),
    #[cfg(target_os = "linux")]
    Admin(admin_cli::Command),
    #[cfg(target_os = "linux")]
    HttpDevServe(PathBuf, std::net::SocketAddr),
}

#[derive(Debug)]
enum AppError {
    Usage(&'static str),
    Output(io::Error),
    #[cfg(target_os = "linux")]
    Http(&'static str),
    #[cfg(target_os = "linux")]
    Key(key_cli::Error),
    #[cfg(target_os = "linux")]
    Document(document_cli::Error),
    #[cfg(target_os = "linux")]
    Inspect(document_inspect_cli::Error),
    #[cfg(target_os = "linux")]
    History(document_history_cli::Error),
    #[cfg(target_os = "linux")]
    RecoveryConfirm(recovery_cli::Error),
    #[cfg(target_os = "linux")]
    ResumeLocal(resume_cli::Error),
    #[cfg(target_os = "linux")]
    Backup(backup_cli::Error),
    #[cfg(target_os = "linux")]
    Data(data_cli::Error),
    #[cfg(target_os = "linux")]
    Record(record_cli::Error),
    #[cfg(target_os = "linux")]
    Post(post_cli::Error),
    #[cfg(target_os = "linux")]
    Admin(admin_cli::Error),
}

impl AppError {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Output(_) => 1,
            #[cfg(target_os = "linux")]
            Self::Http(_) => 1,
            #[cfg(target_os = "linux")]
            Self::Key(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Document(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Inspect(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::History(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::RecoveryConfirm(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::ResumeLocal(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Backup(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Data(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Record(e) => e.exit_code(),
            #[cfg(target_os = "linux")]
            Self::Post(_) => 1,
            #[cfg(target_os = "linux")]
            Self::Admin(e) => e.exit_code(),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "{message}（使い方: lngnb --help）"),
            #[cfg(target_os = "linux")]
            Self::Http(message) => f.write_str(message),
            Self::Output(_) => f.write_str("標準出力への書込みに失敗しました"),
            #[cfg(target_os = "linux")]
            Self::Key(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Document(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Inspect(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::History(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::RecoveryConfirm(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::ResumeLocal(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Backup(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Data(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Record(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Post(e) => e.fmt(f),
            #[cfg(target_os = "linux")]
            Self::Admin(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(error) => Some(error),
            Self::Usage(_) => None,
            #[cfg(target_os = "linux")]
            Self::Http(_) => None,
            #[cfg(target_os = "linux")]
            Self::Key(_) => None,
            #[cfg(target_os = "linux")]
            Self::Document(_) => None,
            #[cfg(target_os = "linux")]
            Self::Inspect(_) => None,
            #[cfg(target_os = "linux")]
            Self::History(_) => None,
            #[cfg(target_os = "linux")]
            Self::RecoveryConfirm(_) => None,
            #[cfg(target_os = "linux")]
            Self::ResumeLocal(_) => None,
            #[cfg(target_os = "linux")]
            Self::Backup(_) => None,
            #[cfg(target_os = "linux")]
            Self::Data(_) => None,
            #[cfg(target_os = "linux")]
            Self::Record(_) => None,
            #[cfg(target_os = "linux")]
            Self::Post(_) => None,
            #[cfg(target_os = "linux")]
            Self::Admin(_) => None,
        }
    }
}

fn parse(args: &[OsString]) -> Result<Command, AppError> {
    match args {
        [] => Err(AppError::Usage("操作を指定してください")),
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        #[cfg(target_os = "linux")]
        [group, rest @ ..] if group == "key" => key_cli::parse(rest).map(Command::Key),
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "document" && action == "open" => {
            document_open_cli::parse(rest).map(Command::Open)
        }
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "document" && action == "inspect" => {
            document_inspect_cli::parse(rest).map(Command::Inspect)
        }
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "document" && action == "history" => {
            document_history_cli::parse(rest).map(Command::History)
        }
        #[cfg(target_os = "linux")]
        [group, rest @ ..] if group == "document" => {
            document_cli::parse(rest).map(Command::Document)
        }
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "data" && action == "recovery-confirm" => {
            recovery_cli::parse(rest).map(Command::RecoveryConfirm)
        }
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "data" && action == "resume-local" => {
            resume_cli::parse(rest).map(Command::ResumeLocal)
        }
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..]
            if (group == "data" || group == "admin") && action == "backup" =>
        {
            backup_cli::parse(rest, group == "admin").map(Command::Backup)
        }
        #[cfg(target_os = "linux")]
        [group, rest @ ..] if group == "data" => data_cli::parse(rest).map(Command::Data),
        #[cfg(target_os = "linux")]
        [group, action, rest @ ..] if group == "record" && action == "post" => {
            post_cli::parse(rest).map(Command::Post)
        }
        #[cfg(target_os = "linux")]
        [group, rest @ ..] if group == "record" => record_cli::parse(rest).map(Command::Record),
        #[cfg(target_os = "linux")]
        [group, rest @ ..] if group == "admin" => admin_cli::parse(rest).map(Command::Admin),
        #[cfg(target_os = "linux")]
        [group, action, data_flag, path, listen_flag, address]
            if group == "http"
                && action == "dev-serve"
                && data_flag == "--data-dir"
                && !path.is_empty()
                && listen_flag == "--listen" =>
        {
            let address = address
                .to_str()
                .and_then(|value| value.parse::<std::net::SocketAddr>().ok())
                .filter(|address| address.ip().is_loopback())
                .ok_or(AppError::Usage(
                    "待受け先にはループバックIPとポートを指定してください",
                ))?;
            Ok(Command::HttpDevServe(PathBuf::from(path), address))
        }
        [group, action, rest @ ..] if group == "config" && action == "show" => {
            let config = match rest {
                [] => Config::default(),
                [option, path] if option == "--data-dir" && !path.is_empty() => Config {
                    data_dir: PathBuf::from(path),
                },
                _ => return Err(AppError::Usage("config show の引数が不正です")),
            };
            Ok(Command::Config(config))
        }
        // 未知の引数には秘密値が含まれる可能性があるため、値を再出力しない。
        _ => Err(AppError::Usage(
            "未対応のコマンドまたは引数です。製品操作は未実装です",
        )),
    }
}

fn run(args: &[OsString], output: &mut impl Write) -> Result<(), AppError> {
    let text = match parse(args)? {
        Command::Help => HELP.to_owned(),
        Command::Version => format!(
            "lngnb {}（開発版・製品適合試験未完了）\n",
            env!("CARGO_PKG_VERSION")
        ),
        Command::Config(config) => config.describe(),
        #[cfg(target_os = "linux")]
        Command::HttpDevServe(path, address) => return serve_http_dev(&path, address, output),
        #[cfg(target_os = "linux")]
        Command::Key(command) => return key_cli::run(command, output).map_err(AppError::Key),
        #[cfg(target_os = "linux")]
        Command::Document(command) => {
            return document_cli::run(command, output).map_err(AppError::Document);
        }
        #[cfg(target_os = "linux")]
        Command::Open(command) => return document_open_cli::run(command, output),
        #[cfg(target_os = "linux")]
        Command::Inspect(command) => {
            return document_inspect_cli::run(command, output).map_err(AppError::Inspect);
        }
        #[cfg(target_os = "linux")]
        Command::History(command) => {
            return document_history_cli::run(command, output).map_err(AppError::History);
        }
        #[cfg(target_os = "linux")]
        Command::RecoveryConfirm(command) => {
            return recovery_cli::run(command, output).map_err(AppError::RecoveryConfirm);
        }
        #[cfg(target_os = "linux")]
        Command::ResumeLocal(command) => {
            return resume_cli::run(command, output).map_err(AppError::ResumeLocal);
        }
        #[cfg(target_os = "linux")]
        Command::Backup(command) => {
            return backup_cli::run(command, output).map_err(AppError::Backup);
        }
        #[cfg(target_os = "linux")]
        Command::Data(command) => return data_cli::run(command, output).map_err(AppError::Data),
        #[cfg(target_os = "linux")]
        Command::Admin(command) => return admin_cli::run(command, output).map_err(AppError::Admin),
        #[cfg(target_os = "linux")]
        Command::Post(command) => return post_cli::run(command, output).map_err(AppError::Post),
        #[cfg(target_os = "linux")]
        Command::Record(command) => {
            return record_cli::run(command, output).map_err(AppError::Record);
        }
    };
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(AppError::Output)
}

#[cfg(target_os = "linux")]
fn serve_http_dev(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    output: &mut impl Write,
) -> Result<(), AppError> {
    use lngnb::fixed_record_http::{
        DEFAULT_ACTIVE_LIMIT, DEFAULT_WAITING_LIMIT, FixedRecordLoopbackListener, HttpIntake,
    };
    use lngnb::storage::{DistributionGate, Limits, RecordStore, StorageError};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let signals = admin_server::Signals::install()
        .map_err(|_| AppError::Http("終了シグナルを設定できませんでした"))?;
    let mut listener = FixedRecordLoopbackListener::bind(address)
        .map_err(|_| AppError::Http("開発用HTTP待受けを開けませんでした"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|_| AppError::Http("待受けアドレスを取得できませんでした"))?;
    let mut writer = RecordStore::open(path, Limits::default())
        .and_then(RecordStore::begin)
        .map_err(|_| AppError::Http("保存領域の正常起動を確認できませんでした"))?;

    let locked_at = Instant::now();
    let mut intake = HttpIntake::new(DEFAULT_ACTIVE_LIMIT, DEFAULT_WAITING_LIMIT);
    let result = (|| {
        admin_server::wait_for_public_get_window(locked_at);
        if signals.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        writeln!(output, "開発用HTTP待受け http://{local_addr}")
            .and_then(|()| output.flush())
            .map_err(AppError::Output)?;
        while !signals.stop.load(Ordering::SeqCst) {
            intake
                .accept(Some(&listener), None)
                .map_err(|_| AppError::Http("開発用HTTP待受けの受付に失敗しました"))?;
            match listener.serve_admitted(&mut writer, DistributionGate::Open, intake.next_http()) {
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Ok(Some(_)) => (),
                Err(StorageError::Io(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidData
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) => {}
                Err(_) => return Err(AppError::Http("開発用HTTP処理に失敗しました")),
            }
        }
        Ok(())
    })();
    drop(listener);
    drop(intake);
    writer
        .finish()
        .map_err(|_| AppError::Http("保存領域の正常終了を確認できませんでした"))?;
    result
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&args, &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // 診断先も閉じられている場合は、終了コードで失敗を伝える。
            let _ = writeln!(io::stderr().lock(), "エラー: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // R01/R34（工程②の基礎のみ）: 保存設定の読込みや製品試験ではない。
    #[test]
    fn config_is_only_a_candidate() {
        let command = parse(&["config".into(), "show".into()]).unwrap();
        assert_eq!(command, Command::Config(Config::default()));
        let text = Config::default().describe();
        assert!(text.contains("未保存・未適用"));
        assert!(text.contains("loopback"));
        assert!(text.contains("Restricted"));
    }

    #[test]
    fn explicit_path_is_preserved() {
        let path = OsString::from("資料/space and 日本語");
        assert_eq!(
            parse(&[
                "config".into(),
                "show".into(),
                "--data-dir".into(),
                path.clone()
            ])
            .unwrap(),
            Command::Config(Config {
                data_dir: path.into()
            })
        );
    }

    #[test]
    fn invalid_input_does_not_disclose_arguments_or_write_success() {
        for args in [
            vec![],
            vec!["serve"],
            vec!["--help", "secret-value"],
            vec!["config", "show", "--data-dir"],
            vec!["config", "show", "--data-dir", ""],
            vec!["config", "show", "--token", "secret-value"],
            vec!["config", "show", "--data-dir", "a", "--data-dir", "b"],
        ] {
            let args: Vec<_> = args.into_iter().map(OsString::from).collect();
            let mut output = Vec::new();
            let error = run(&args, &mut output).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(!error.to_string().contains("secret-value"));
            assert!(output.is_empty());
        }
    }

    #[test]
    fn output_failure_is_not_success() {
        let mut closed = io::Cursor::new(&mut [0u8; 0][..]);
        let error = run(&["--help".into()], &mut closed).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn flush_failure_is_not_success() {
        struct FailFlush;
        impl Write for FailFlush {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("test"))
            }
        }
        assert_eq!(
            run(&["--version".into()], &mut FailFlush)
                .unwrap_err()
                .exit_code(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_path_is_preserved_and_unknown_argument_is_rejected() {
        use std::os::unix::ffi::OsStringExt;
        let bytes = OsString::from_vec(vec![b'/', 0xff]);
        assert_eq!(
            parse(&[
                "config".into(),
                "show".into(),
                "--data-dir".into(),
                bytes.clone()
            ])
            .unwrap(),
            Command::Config(Config {
                data_dir: bytes.clone().into()
            })
        );
        assert!(parse(&[bytes]).is_err());
    }
}
