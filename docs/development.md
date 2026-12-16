# 開発・検証ガイド

[README](../README.md) · [開発・検証](development.md) · [ローカル操作](local-operations.md) · [管理受理側](admin.md)

この文書は、ビルド・試験の再現手順と内部APIの実装範囲を扱います。現在利用できるCLIは[ローカル操作](local-operations.md)と[管理受理側](admin.md)、工程と未完了事項は[実装計画書の現在地](implementation-plan.md#11-現在地と次の作業)を参照してください。

## ビルドと通常検証

現在のビルド確認対象はLinux x86_64（Ubuntu 24.04）です。RustupとCリンカー（Ubuntuでは`build-essential`）を用意し、取得したリポジトリ内で実行します。Rust 1.85.0・edition 2024を採用し、ツールチェーンと構成を固定しています。依存版はCargo.tomlとCargo.lockで固定しています。初回の依存取得にはネット接続が必要です。独立照合試験にはPython 3.12とvenvを用います（Ubuntuでは`python3-venv`）。TLSの回帰試験は一時証明書の生成にOpenSSL（Ubuntuでは`openssl`）を使用します。[固定RecordのHTTPS待受け](admin.md#固定recordのhttps待受け)のCLI結合試験は、ループバックTCPと管理IPC用のUnixソケットを使用します。取得後のRustビルド・試験はofflineで実行します。

```sh
git clone https://github.com/nkkmd/lngnb.git
cd lngnb
rustup toolchain install 1.85.0 --profile minimal --component rustfmt --component clippy
cargo fetch --locked
python3 -m venv /tmp/lngnb-reference
/tmp/lngnb-reference/bin/pip install -r tests/requirements.txt
export LNGNB_REFERENCE_PYTHON=/tmp/lngnb-reference/bin/python
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --all-targets
cargo build --locked --offline --release
./target/release/lngnb --help
./target/release/lngnb --version
./target/release/lngnb config show
./target/release/lngnb config show --data-dir /path/to/data
```

実行時データや秘密情報はリポジトリ外で管理してください。正式な保存保証・性能評価の対象条件は仕様書に従い、ビルド成功と区別します。WSL2等の対応は未判定です。

## CIと専用ext4検証

自動検査は[CI定義](../.github/workflows/ci.yml)にあります。通常検査の後、[専用ext4スクリプト](../tests/qualify-ext4.sh)で使い捨て96 MiB loop ext4上の必須試験と既存回帰を実行します。通常検査で専用環境待ちになる試験を、未実行のまま合格にはしません。別枠の実行件数や再実行を通常件数へ重複加算しません。

専用検証はLinuxのloop mount、`mkfs.ext4`、非対話sudo等を必要とします。手順・前提はスクリプトを確認し、実デバイスや利用中の保存領域へ置き換えないでください。環境不足やEPERMは未実行・失敗として記録し、権限・製品条件・検査を緩めません。実ENOSPC、I/Oフック、process killの結果を、実デバイスEIOや電源断相当の合格へ読み替えません。

試験の対象commit・環境・設定・実測時間・成否と未実行事項を分けて記録します。正式性能・障害試験の条件と証拠保全は[計画書§6](implementation-plan.md#6-実装ゲートと試験方針)と仕様書§18・付録A12/A15が基準です。コードのビルド成功、対象回帰の成功、工程完了、G1〜G5合格、初期版完成は別々に判定します。

## 保存基盤の内部範囲と制限

局所検査の成功は、親履歴の検査完了・pin採用・公開許可を意味しません。保存機能は内部基盤と接続済みCLIの試験対象であり、公開リレーを含む製品全体の適合を意味しません。Blobの起動時照合では、不完全・孤立・破損・欠損を確認待ちにし、自動削除や公開を行いません。保存RecordとBlobの起動検査は途中から再開でき、未完了の間は通常の書込みへ進めません。起動検査から親評価までを段階的につなぐ内部経路でも、全段階の処理終了前にwriterを返さず、開始時の手動確認待ちを維持します。

管理用の親評価では、Record入力の収集・署名検査、参照本文Blobのファイル単位のhash検査、既定32 Recordずつの判定を分割して再開できます。検査来歴と現在の入力を照合し、完了した入力検査を再利用します。参照一覧・依存情報全体の読込みと順序構築、最後の評価確定には、引き続き集合全体の予算が必要です。詳しい境界は[実装計画書の§5.12〜5.13](implementation-plan.md)に示します。

収集完了・評価の処理終了・依存不足の解消は別々に判定します。不正根拠を再検査できない場合は保留とし、修復後も手動確認待ちを自動解除しません。根拠復旧の再検査と管理者確認を記録する内部機能を追加しています。その成功だけでは再開せず、別の明示操作と現在のデータ・再開台帳の検査を経て、ローカル保存の書込みだけを再開できます。一般配信の再開とは別です。結果はその世代の管理用診断であり、pin・公開資格を付与しません。根拠復旧の確認記録は`data recovery-confirm`、保存範囲の一覧は`document history`へ接続しています。ローカル保存の明示再開は`data resume-local`へ接続しています。管理者が明示する同期元への通信は[管理受理側ガイド](admin.md#同期元の登録)に記載しています。

Blobの明示保持・本文参照・既知不正根拠に加え、期限付き内部仮保存の台帳と保護根拠の診断を追加しています。削除予定の記録・保持変更による取消しに加え、未参照・期限終了の本文を再検査して整理し、中断時に明示復旧する内部経路を追加しています。過去の約束と履歴は保全します。Open Blob受付の照会では本文整理の完了記録を参照します。バックアップのコピー点に含まれるBlobは、転送セッション中の整理から保護します。

保存層の内部操作では、隔離Recordの受付後に `adopt_quarantine_record` で本文参照を採用できます。既存本文のハッシュ・実長を検査し、指定容量内で採用を確定します。後着した本文は `quarantine_payload` で再照合でき、同じBlobに異なる宣言長があればRevisionごとに結果を返します。`evaluate_quarantined_record` は同じ読取りスナップショットで親依存・発行鍵を再評価します。親不足の状態とpin済みGenesisの発行鍵への一致は別々に確認できます。`promote_quarantine_payload` は現在のpinと署名・本文実体を再照合し、Revisionの参照を管理対象へ移します。既定の管理枠はKnowledge・Genesisごとに1 GiBで、同じ本文を一度だけ計上します。pin変更時には旧Genesisに基づく管理区分を解除します。Restricted投稿トークンの照合値・有効期限・Knowledge範囲・失効状態を保存します。発行・再発行は台帳の確定後に秘密を返します。再発行はKnowledge範囲の引継ぎと旧トークンの失効を同時に確定します。PUT回数の内部台帳は単調時計の直近60秒を対象とし、再起動後も前回の残存回数を最大60秒引き継ぎます。Openの24時間容量予算は、再投稿も含め仮保存の確定ごとに実長を消費します。OpenのBlob受付票は期限付き仮保存・容量計上と同時に確定します。明示したHTTPS待受けでOpenの固定長Blob PUTを受け付けます。Open Blobの受付状態をHTTPSで照会できます。発行・再発行・失効を停止中の管理CLIへ接続しています。RestrictedのHTTPS Blob投稿では、受付資格とKnowledge範囲を照合し、トークン別および全体の頻度を計上してから本文を仮保存します。明示設定したHTTPSで、Open／Restrictedの署名済みRecordを隔離保存して受付票を返します。Revisionに提示した本人のBlob受付を、資格と署名済みBlob IDの照合後に新しいRecord受付と同時に保存します。Blobが先に届き、当該受付の本文が整理前なら、本文の再検査、隔離参照の採用、当該Blob受付の保持結果を同じ確定境界に含めます。本文が後着した場合は、新規Blobと待機していた隔離参照の採用を同じトランザクションで確定します。本文ごとの容量計上を共有し、公開状態や他者の参照はBlob受付へ反映しません。先着Blobに受付票を添えないRevisionも、HTTPS待受けの小分けの走査が見つけ、署名・本文のハッシュと実長・隔離容量を再検査して採用します。未採用行はDBに保持し、容量で保留した候補は走査の次巡で再試行します。

`save_auto_publication_rule` は現在pinしている対象の規則を明示的に保存します。`auto_publication_generation` で有効な世代を、`received_auto_publication_generation` でRevisionの初回受信時の適用世代を照会できます。通常保存Revisionは確定評価で規則・pin・停止状態を照合し、自動許可とその適用世代を評価・開示索引と同時に保存します。隔離Revisionの停止中の明示受け入れには `admit_quarantined_revision` を用います。未着本文は管理容量を予約し、後着時の保持は本文の保存と同時に確定します。通常保存の確定評価は共通経路で行います。手順は[ローカル操作ガイド](local-operations.md#httpsで受け付けた隔離revisionを通常保存へ受け入れる)を参照してください。停止中の規則設定は [`record auto-publication`](local-operations.md#後続revisionの自動公開規則を変更する) から実行できます。

コピー点を作る `begin_backup`、保持Blobを転送する `copy_blob`、コピー先のDB・全Blobを照合してmanifestと完了印を確定する `complete` を内部APIとして利用できます。予算と中断時の扱いは[実装計画書の§5.229〜5.230](implementation-plan.md#5229-工程⑨sqliteコピー点と転送中のblob保護)に記載しています。

復元準備の内部APIでは、保存済み管理受理設定の4項目を最新の監査行と照合し、新しい内部namespaceで参照できるようにします。設定値の補完・適用は行わず、不一致の場合は復元処理を拒否します。起動用lockは作成せず、通常起動と一般配信はまだ許可しません。

期限付きBlob保持と現在の隔離本文管理の監査履歴も復元先の内部namespaceへ引き継ぎます。作成時刻・期限・管理世代は元の値を保持し、後着本文の管理判定は照合済みの現pinに従います。整理予定・取消し・完了の履歴も照合して引き継ぎます。旧予定を復元先の削除に再利用せず、未完了の削除意思は復元準備で拒否します。旧予定の取消しは明示の保持変更による通常の処理に限ります。復元先では内部namespaceの更新前に、通常・隔離の全RecordのID・署名と隔離本文の宣言を、既存の保護根拠検査の予算内で照合します。既知不正の対象・規則・宣言矛盾・保持台帳上の実長・元の判定世代を検査し、元の記録を変更しません。不一致や予算不足は復元準備を拒否し、起動用lockを作成しません。完全なバックアップに必要な根拠の欠損は従来どおり照合段階で拒否します。同期元登録は明示されたURL・個別IP許可・登録世代と監査行を復元前後で照合し、新しい内部namespaceから参照できるようにします。登録世代を変えず、接続・名前解決・許可の追加は行いません。定期実行設定、同期進捗・時刻の照合は後続です。

## 鍵管理の内部APIと未接続範囲

ここからは内部APIの説明です。CLIの操作手順は[ローカル操作](local-operations.md#鍵操作)を参照してください。最新の工程区分は[計画書§11](implementation-plan.md#11-現在地と次の作業)、各契約・受入はリンク先の節を参照してください。

### 初期停止と履歴導入

残存暗号文と指定保全先の完全bytes・期待鍵を再照合する非破壊内部APIを追加しています（[計画書§5.93](implementation-plan.md#593-工程⑤残存暗号文と明示保全先の非破壊再照合)）。成功は保存確定・削除資格・停止解除を意味しません。 A案の明示導入・初期停止を保存する内部APIも追加しています（[計画書§5.95](implementation-plan.md#595-工程⑤a案の明示導入初期停止の内部基盤)）。初期停止は明示操作で導入します。 完全markerと期待area_idを照合し、初期停止だけを明示復旧する内部APIも追加しています（[計画書§5.96](implementation-plan.md#596-工程⑤完全markerから初期停止への明示復旧)）。不完全な既存fileは補完せず、停止を維持します。 履歴付き初回Heldの有界検査・明示導入も内部APIへ接続しています（[計画書§5.98](implementation-plan.md#598-工程⑤履歴付き初回heldの有界検査と明示導入)）。履歴欠損や導入一時名を空履歴へ戻さず、初期専用復旧による迂回も拒否します。完全v2と明示した初回履歴が一致する場合に限り、導入中断を明示復旧する内部APIも追加しています（[計画書§5.99](implementation-plan.md#599-工程⑤履歴導入中断の限定的な明示復旧)）。欠損履歴は生成せず、成功後も停止を維持します。CLIの入口は `key initial-hold`、`key recover-initial-hold`、`key initial-history`、`key recover-initial-history` です。

### 整理履歴の検査と開始

鍵履歴の整理開始/完了eventを厳密に検査し、初回rootと全履歴からHeld/Activeを導く読取り診断の内部APIも追加しています（[計画書§5.101](implementation-plan.md#5101-工程⑤後続整理eventの厳密codecと全履歴の読取り診断)）。この読取り診断は認証・保存確定・削除資格・通常変更許可を与えず、追記や整理を実行しません。

元/保全先の保持fd・認証・今回のfsync確認から、全履歴を残した一件の整理開始追記までの内部APIを追加しています（[計画書§5.102](implementation-plan.md#5102-工程⑤保持fd今回の保存確認と一対象の整理開始追記)）。この開始APIは成功後もActiveとして停止を維持し、対象鍵の削除・停止解除を行いません。

控えた旧/新hash・操作IDと、完全な既存snapshot・両暗号文を照合して整理開始の追記中断だけを明示復旧する内部APIも追加しています（[計画書§5.103](implementation-plan.md#5103-工程⑤整理開始の追記中断を限定的に明示復旧する)）。今回の保存確認後もActive/停止を維持し、不完全な候補は補完・自動採用しません。この開始復旧APIは対象鍵を整理せず、停止を維持します。

### 完了追記と一対象の整理

対象をunlinkせず、現在の不在と認証した保全先・開始履歴を再確認して不在完了を追記する内部APIと、その完了追記中断の明示復旧を追加しています（[計画書§5.105](implementation-plan.md#5105-工程⑤対象をunlinkしない不在完了と完了追記の明示復旧)）。既存の完全な完了候補だけを復旧し、不完全候補は補完しません。成功後もHeld・停止を維持し、過去のunlink/fsync成功を推定しません。CLIの入口は `key cleanup-complete-absent` と `key recover-cleanup-completion` です。

保存済みの開始意思に対応する一対象だけを認証・保全照合し、保持fdと今回の保存確認を経て明示整理する内部APIを追加しています（[計画書§5.106](implementation-plan.md#5106-工程⑤一対象の保持fdに束縛した物理整理と正常完了)）。unlink後も元fdの属性・完全暗号文と対象不在を検査し、元directoryの保存確認後だけ正常完了を準備・追記します。中断は不在完了または既存完全候補の明示復旧へ進み、成功後もHeld・通常変更停止を維持します。CLIの入口は `key cleanup-remove` です。

### 論理Ready・再開意思の記録と追記復旧

明示再開eventの厳密codecと、全整理完了参照・全履歴rootから論理Readyを導く検査を追加しています（[計画書§5.109](implementation-plan.md#5109-工程⑤明示再開eventの厳密codecと論理readyの検査)）。Readyも再開の保存確定や認証・通常変更許可ではありません。読取り診断は記録したguardが現存し全identityが一致する範囲だけを扱い、不在を解除成功として受理しません。この読取り診断は追記を行いません。

全整理完了に対応する保全先と現在鍵を保持・認証し、今回のfile/directory fsync後に再開意思一件だけを記録する内部APIも追加しています（[計画書§5.110](implementation-plan.md#5110-工程⑤全保全の資格保持と再開意思一件の追記)）。共有/別領域の保全先をすべて再検査し、漏れ・不一致・資源不足は追記前に拒否します。成功後もguardと通常変更停止を維持します。完全な既存snapshotの三配置だけを扱う追記中断の明示復旧も追加しています（[計画書§5.111](implementation-plan.md#5111-工程⑤guardを保持する再開意思の追記中断の明示復旧)）。復旧も全保全を再認証・今回fsyncし、guardと停止を維持します。

記録guardの解除は別の内部APIを明示的に呼び出します（[計画書§5.112](implementation-plan.md#5112-工程⑤記録guardの明示解除と中断後の保存確認)）。固定Readyと控え、追記一時名の不在、現在鍵と全保全先を確認します。記録guardの解除または正確不在について今回の保存確認を返します。通常鍵更新には別の準備が必要です。

最初のパスフレーズ変更は内部APIで非破壊準備・開始追記・新暗号文の一時保存・準備追記まで扱います（[計画書§5.117](implementation-plan.md#5117-工程⑤新暗号文の一時保存と準備追記)）。準備追記の明示復旧は、控えと完全な履歴候補、記録済みの新暗号文を再認証します。旧通常名、保全先、guardを保持します。記録済み両暗号文の交換と交換後の明示確認は内部APIで扱います（[計画書§5.118](implementation-plan.md#5118-工程⑤鍵の交換と交換中断の明示確認)）。交換後も旧暗号文を一時名で保持します。旧暗号文の整理と正確不在の確認も内部APIで行います（[計画書§5.119](implementation-plan.md#5119-工程⑤交換後の旧暗号文整理と正確不在の確認)）。完了追記と完全候補の明示復旧も内部APIで扱います（[計画書§5.120](implementation-plan.md#5120-工程⑤パスフレーズ更新の完了追記と明示復旧)）。成功後もguardを保持します。固定完了後のguard解除は別の明示APIで扱います（[計画書§5.121](implementation-plan.md#5121-工程⑤更新完了後のguard明示解除)）。CLIの入口は `key history-passphrase` の各段階です。

## 文書の更新先

概要と主要な入口は[README](../README.md)、実際のCLI手順・制限は操作ガイド、規範は[仕様書](specification-v1.0.0.md)、工程・受入条件・現在地は[実装計画書](implementation-plan.md)へ記載します。個別の実行結果やレビュー・統合監査はIssue・PRへ記録します。READMEへ個別実装の経緯を追記せず、対応する文書と計画書の現在地を更新してください。
