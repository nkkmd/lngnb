# 管理受理側ガイド

[README](../README.md) · [開発・検証](development.md) · [ローカル操作](local-operations.md) · [管理受理側](admin.md)

`admin serve`はローカルの管理受理側を起動します。固定Record・BlobのHTTP(S)待受けは起動引数で指定します。停止中の操作と稼働中のIPCは明示的に選び、自動で代替接続しません。資料作成・完成Record送信・保存層の復旧操作は[ローカル操作ガイド](local-operations.md)を参照してください。

以下のコマンドはビルド後、リポジトリのルートから実行します。`/path/to/...`は実際の明示対象に置き換えます。

## 操作を選ぶ

| 状態・目的 | コマンド | 詳細 |
|---|---|---|
| 前面で管理要求を受ける | `admin serve` | [起動と終了](#起動と終了) |
| 起動・保存sessionの処理予算を選ぶ | `admin serve`のoption | [予算の指定](#予算の指定) |
| 停止中に投稿トークンを管理する | `admin token-issue` / `token-reissue` / `token-revoke` | [Restricted投稿トークンの管理](#restricted投稿トークンの管理) |
| 停止中の保存値を確認・保存する | `admin config-show` / `config-save` | [設定の保存と変更](#設定の保存と変更) |
| 停止中に同期元を登録し、一覧と固定Recordを取得する | `admin source-register` / `source-show` / `source-probe` / `source-info` / `source-records` / `source-save-listing` / `source-fetch-record` / `source-record-queue` / `source-record-coverage-step` / `source-payload-coverage-step` / `source-public-payload-step` / `source-public-record-step` / `source-validation-coverage-step` / `source-fetch-next` / `source-fetch-parent` / `source-parent-step` / `source-fetch-blob` / `source-status` | [同期元の登録](#同期元の登録) |
| 稼働中に設定を変更する | `admin config-change` | [稼働中の設定変更](#稼働中の設定変更) |
| 接続先だけを診断する | `admin probe` | [接続先の診断](#接続先の診断) |
| 稼働中の実行時情報を取得する | `admin status` | [実行時情報](#実行時情報) |
| 稼働中の保存・評価を再診断する | `admin evaluate` | [保存と評価の診断](#保存と評価の診断) |
| 停止中に固定socket名の属性を見る | `admin socket-inventory` | [socket属性の観測](#socket属性の観測) |

## 起動と終了

次のコマンドで管理受理側を前面で起動します。

```sh
./target/release/lngnb admin serve --data-dir /path/to/existing-data
```

既存の正常停止領域を明示します。同じ排他のまま分割起動検査・保存Record/Blob照合・管理用親評価を完了してからsocketを開きます。HTTP(S)の要求処理も起動検査が完了してから開始します。手動確認待ち・未完了検査・予算不足・既存socket名を成功にせず、socketの自動採用・削除、初期化、復旧解除はしません。段階ごとの予算は[予算の指定](#予算の指定)で説明します。

この起動の受理側予算を明示できます。

```sh
./target/release/lngnb admin serve --data-dir /path/to/existing-data --request-timeout-ms 5000 --max-new-records 100 --max-diagnostic-records 500 --startup-records-per-step 100
```

保存対象4項目の優先順と引数表記、受付開始の条件は次のとおりです。

指定した予算の適用値をsocketの起動表示に続けて出力します。保存対象4項目は、項目ごとに起動引数→検査済み保存値→既定値の順で選びます。明示引数は自動保存せず、次回の省略時は保存値（未保存なら既定値）へ戻ります。不正な保存値・履歴不一致・読取り失敗は、明示引数や既定値で覆わず受付前に終了3です。同じ排他のまま設定読込みから全起動検査を行い、手動確認待ちは解除しません。既存の`config show`は候補表示のままです。ASCIIの先頭0なし正整数だけを受け付け、0・上限超過・重複指定・符号・空白・小数・不明optionは領域へ触る前に終了2で拒否します。これらのoptionは`admin probe/status/evaluate`には指定できません。通信期限切れや新規件数上限超過は既存の保全停止（終了3）となり、既に保存したRecordを削除せず、手動確認待ちを自動解除しません。値の変更や診断だけを復旧完了とは扱いません。

### 要求の受理と正常終了

別の端末から`record submit`を実行できます。`admin probe`等の要求0bytesでの切断は無操作として扱います。最初のbyte以降の途中frame、不正Record、認証/保存/応答失敗では保守的に受理側を終了し、正常停止を記録しません。入力と領域、残っているsocketを保全して確認してください。一件の保存応答を受け取っても受理側全体の正常終了の証明ではありません。

採用・変更には `lngnb record pin --data-dir PATH --knowledge-id ID --genesis-id ID --reason TEXT`、解除には `lngnb record unpin --data-dir PATH --knowledge-id ID --reason TEXT` を使用します。同じ版の管理受理側に接続します。採用先は指定Knowledgeの保存済みGenesisに限ります。同じ設定の再指定は `changed: false` を返します。変更確定後は再評価が確定するまで固定Recordの配信判定を閉じます。保存確定応答は配信開始を意味しません。確定不明は終了3です。

稼働中の管理受理側と同じ版のCLIで、`lngnb record approve-publication --data-dir PATH --record-id ID --mode public|untrusted --reason TEXT` を使えます。公開区分を明示し、理由の制約と終了コードは取消しと共通です。保存確定後も、配信には検証結果、Genesis pinと公開区分の一致、運用ゲートの条件が適用されます。

稼働中の管理受理側と同じ版のCLIで、`lngnb record revoke-publication --data-dir PATH --record-id ID --reason TEXT` を使えます。理由は空白以外を含むUTF-8で最大1,024バイトです。対象IDと確定応答を照合して成功を表示します。対象が存在しない場合は終了1、引数不正は2、送信後の確定不明は3です。確定不明時の自動再送や直接保存への切替はありません。


前面端末のCtrl-C（SIGINT）または対象プロセスへのSIGTERMで終了を要求します。受付待ちは100 msごとに停止要求を確認し、既に処理中の一要求は終結させます。受信と応答の通信予算は既定では各30秒で、起動検査・保存syscallを即時中断する保証はありません。障害がなければ自分が作成した同一socketだけを閉じて整理・fsyncし、その後の最後の保存操作で正常停止を記録します。socket整理や正常停止commitの失敗は終了3であり、socket整理後に失敗するとsocketが残らない場合もあります。起動途中の取消し・不正通信・保存障害・応答喪失も終了3、signal設定失敗と正常停止後の結果出力失敗は終了1、引数不正は2です。signal設定前の中断やSIGKILL等は通常のsignal終了となり、正常終了やsocket整理は保証しません。常駐化、遠隔停止CLI、公開リレーは未実装です。ローカル保存の明示再開には別操作の`data resume-local`を使います。根拠復旧の確認記録は停止中の`data recovery-confirm`で行います。

## 稼働中のバックアップ

```sh
./target/release/lngnb admin backup --data-dir /path/to/data --destination /existing/parent/new-backup
```

専用の `admin-backup.sock` へ接続します。管理接続の認証に加え、呼出し側には受理側と同じ実効UIDが必要です。出力先にはデータ領域外にある未作成の絶対パスを指定します。

SQLiteのコピー点と保持対象をwriterで確定した後、Blobの転送と照合を別スレッドに渡し、一般配信・書込みの受付を再開します。転送中の対象Blobは整理から保護されます。同時に実行できるバックアップは一件です。正常停止時はバックアップ処理の終結を待ってから正常停止を記録します。

既定の件数・容量・時間予算は[停止中のバックアップ](local-operations.md#停止中のデータをバックアップする)と共通です。稼働中は同じオプションで既定値以下に設定できます。確定応答を受け取ると終了0、未接続や処理拒否は終了1、引数不正は終了2、送信後に確定結果が不明なら終了3です。応答を失っても受理済みの処理は続く場合があります。出力先を確認し、再実行時は別の未作成パスを指定します。

## 設定の保存と変更

### 停止中の保存値確認

停止中の領域に保存された管理設定だけを確認できます。

```sh
./target/release/lngnb admin config-show --data-dir /path/to/existing-data
```

同じ排他の下でread-only SQLite接続と読取りtransactionを使い、保存形式・設定値・履歴を照合して4項目を表示します。未保存は`saved: false`とし、既定値で埋めません。表示は保存値であり、現在の適用値・次回起動の成功・全資料の健全性ではありません。`config show`は従来どおり領域を読まない設定候補表示です。

設定・世代・履歴・起動検査cursor・起動印・手動確認待ちは更新しません。整合した手動待ち領域でも読めますが、稼働中の排他競合・不正設定・履歴不一致・欠損・旧保存版・不正権限は終了1で拒否します。修復・補完・初期化・起動・IPC接続・socket整理へ切り替えません。結果出力失敗も終了1です。SQLiteのWAL/SHM補助ファイルのI/Oはあり得るため、領域内の全ファイルが不変という保証ではありません。不正/重複/余分な引数は領域接触前に終了2です。

### 停止中の設定保存

停止中の正常な領域へ、管理受理側4項目を明示保存できます。

```sh
./target/release/lngnb admin config-save --data-dir /path/to/existing-data --request-timeout-ms 5000 --max-new-records 100 --max-diagnostic-records 500 --startup-records-per-step 100
```

4項目すべてが必須で、省略値の補完や既存値との部分更新はしません。値域・ASCII表記は`admin serve`と同じで、不正/重複/不足引数は領域に触れる前に終了2です。同じ排他の下で既定予算による全起動検査・管理用評価を完了してから、設定/世代/旧新履歴を同じDBへ保存し、最後にローカルsessionの正常停止を記録します。指定値は今回の検査予算を変更せず、この保存操作で起動・適用はしません。次の`admin serve`で読み込みます。`config show`は未保存・未適用の候補表示のままです。

稼働中の排他競合・手動確認待ち・不正な保存値・検査未完了・保存失敗では成功にせず、終了3として領域を保全します。正常終了を確認できない場合は旧値または新値の保存済み/未確定の可能性があり、再保存・再初期化を繰り返さず確認してください。IPCへ代替接続せず、領域/DB/socketの作成・削除、既存設定の自動補完や手動待ち解除もしません。正常な領域の起動検査記録は更新されます。設定保存と正常停止の確認後に結果出力だけが失敗した場合は終了1です。途中のSIGKILL等は通常のsignal終了となり、専用終了コードの通知は保証しません。公開許可・復旧確認・リレー起動の操作ではありません。

### 稼働中の設定変更

稼働中の管理受理側の設定は、停止中の`config-save`とは別操作で変更します。

```sh
./target/release/lngnb admin config-change --data-dir /path/to/existing-data --request-timeout-ms 5000 --max-new-records 100 --max-diagnostic-records 1000 --startup-records-per-step 100
```

4項目すべてを明示し、値域は`config-save`と同じです。専用`admin-config.sock`で認証・値照合を行い、同じ排他・writerで設定・世代・旧新履歴を原子的に保存した後、通信期限・session新規件数上限・診断件数を次操作へ反映します。起動分割件数は次回起動用です。消費済み件数を下回る上限は拒否し、counter・byte上限・非保存の起動/SQL/診断時間予算は変更しません。今回の要求・応答には変更前の通信期限を使います。

送信前の接続・認証失敗は終了1、送信開始後の通信失敗・不正/不一致応答は終了3「確定不明」、保存・適用確認後の出力失敗は終了1で区別します。終了3や中断では保存済みの可能性があります。領域とsocketを保全して確認し、自動再送・直接DB保存・旧endpointへの代替接続・残存物削除はしません。受理側は不正通信・保存失敗・応答喪失で正常停止を禁止します。成功も正常停止・全資料検査・公開・復旧完了ではなく、手動待ちは解除しません。`config-save`は稼働中に自動でこの経路へ切り替えません。

設定4項目の共通保存と、保存成功後に受理側の実行時予算を変更する内部APIを追加しています。通信期限・新規Recordのsession全体上限・診断件数は次操作から、起動分割件数は次回起動に使います。保存済み件数を下回る設定は拒否し、counterはresetしません。失敗では適用を先行させず、正常停止を禁止します。この共通処理は専用管理IPCと`admin config-change`へ接続しています。既存`admin config-save`は停止中の保存だけを行い、その操作中の予算へ適用しません。

## 同期元の登録

停止中の保存領域で、同期元のURLにローカル名を付けて登録します。名前は小文字ASCII英数字と `-` の1〜64文字です。既定の接続方式はHTTPSです。同期元ごとに、内部IPには `--allow-internal-ip` を、開発用ループバックには `--allow-loopback-ip` を個別指定します。平文HTTPを登録する場合は開発用ループバックの明示許可が必要です。許可IPは合計32件、同期元は1,024件までです。

```sh
./target/release/lngnb admin source-register --data-dir /path/to/data --name library --url https://relay.example/library
./target/release/lngnb admin source-show --data-dir /path/to/data --name library
./target/release/lngnb admin source-probe --data-dir /path/to/data --name library
./target/release/lngnb admin source-info --data-dir /path/to/data --name library
```

出力はローカル管理用のJSONです。`registered` は新規登録、`unchanged` は同じ名前と設定の再実行、`saved` は照会を示します。同じ名前の別設定は拒否します。未登録・排他競合・名前の競合では終了1、入力不正では終了2です。保存・照会時のSQLiteやI/Oのエラーでは終了3を返し、保存結果は `source-show` で確認できます。登録はネットワーク接続、pin採用、複製開始から独立しています。

新しく初期化する領域はschema 49です。既存のschema 39は従来の操作で引き続き使え、`source-show` では未登録として扱います。schema 39で初回登録を行うと、設定と来歴を保存するトランザクションでschema 40へ更新します。旧バイナリでも領域を使う予定がある場合は、初回登録の前にリレーを停止し、領域全体を別の場所に保全してください。旧バイナリで確認する場合は、その保全したschema 39の領域を用います。

`source-probe` は接続のたびに登録名を解決し、許可済みの数値IPとポートへ直接接続します。HTTPSでは登録ホスト名またはIPに対して、TLS 1.3の証明書を照合します。内部リレーのCAが必要な場合は `--ca-file PEM` を明示します。DNS解決からTLSの完了までの既定期限は10秒です。`connected` はTCP接続と、HTTPSの場合のTLS検証の成功を表します。HTTP要求は送らず、互換性確認、同期、保存設定の変更は行いません。

`source-info` は同じ接続条件で、登録した基底パスの `/v1/info` を取得します。API版、検証規則版、Recordプロファイル、`pull_listing` と四つの配布上限を照合します。成功時の `compatible` と `limits` は、その応答で確認した同期元の能力と公表上限を表します。同期の実行は別操作です。応答不適合や互換性の不一致は終了1となり、応答が65,536 bytesまたはJSONの深さ16を超える場合は `policy_limit` を表示します。HTTPSで追加CAが必要な場合は `--ca-file PEM` を指定できます。

`source-records` は互換性を確認した後、指定したKnowledgeとGenesisのRecord ID一覧を取得します。既定は `--scope public --mode metadata --page-size 100` です。`--scope untrusted` と `--mode with_payloads` は明示指定でき、ページ件数は指定値とリレーの公表上限の小さい方を使います。

```sh
./target/release/lngnb admin source-records --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID"
```

全ページを同じsnapshotで照合できた場合に、`inspected` とRecord IDの配列を出力します。この操作の範囲は一覧の照会までです。通信失敗、snapshot無効、形式違反、予算超過は終了1となり、途中の配列は出力しません。一回に扱う上限は10,000 ID、JSON本文の合計64 MiB、60秒です。

`source-save-listing` は同じ引数を取り、停止中の保存領域で照合から保存まで排他を保持します。全ページの照合と保存が確定すると、`listing_saved`、`listing_complete: true`、Record IDの配列を出力します。確定一覧は同期元の登録世代、プロファイル、Knowledge、Genesis、scope、modeごとに保存します。照合中や書込み失敗時も前回の確定一覧を保持します。

ページを照合するたびに、同じ範囲の途中状態を保存します。次回の同じ範囲の実行では、期限内なら保存時のページ件数とcursorから続けます。期限切れ、または続きの要求に対するHTTP 409では、新しいsnapshotの先頭から照合します。1実行の上限は10,000 ID、JSON本文合計64 MiB、60秒で、予算内に完了できない場合は `listing_partial`、`listing_complete: false`、`record_id_count`、`snapshot_expires_at`、`elapsed_ms` を出力します。途中のID配列・snapshot・cursorは表示しません。1範囲の保持上限は100,000 ID、確定一覧と途中一覧はそれぞれ最大1,024範囲です。

`source-fetch-record` は停止中の保存領域で、指定範囲の確定一覧に含まれる1件を取得します。`--scope` と `--mode` の既定値はそれぞれ `public` と `metadata` です。確定後にsnapshotが期限切れになっても、その一覧から対象を選べます。取得要求にはscopeとGenesis IDを付け、同期元の現在の配布条件が適用されます。

```sh
./target/release/lngnb admin source-fetch-record --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID" --record-id "$RECORD_ID"
```

受信側で固定ID、プロファイル、署名、Knowledge、Genesisを照合します。RevisionのGenesisをローカルに保持している場合は発行鍵も照合します。保存成功は `record_stored`、既存のRecordの再利用は `record_already_stored` と表示します。未掲載のIDは接続前に拒否します。取得エラーや局所照合の不一致は終了1となります。親の探索や評価、Trust Anchorと公開許可の設定、Blob取得は別の処理です。

`source-record-queue` は停止中の領域を読み、指定した確定一覧の件数、通常保存領域に存在する件数、未取得件数を返します。未取得IDは生バイト順で、`--limit` は1〜500件、既定100件です。続きがあれば `more_missing: true` を返します。

```sh
./target/release/lngnb admin source-record-queue --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID"
./target/release/lngnb admin source-fetch-next --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID"
```

`source-fetch-next` は同じ範囲の未取得IDを先頭から1件選び、固定Record取得と同じ受信側検査を経て保存します。次回は確定一覧と保存済みIDを再照合し、残りから選びます。待機中のIDは飛ばして取得可能な先頭を選びます。確定一覧がなく途中一覧だけの場合は終了1です。`no_missing_listed_records` は確定一覧の全IDが通常保存領域に存在することを表します。親・Blobの取得と検査の完了は別に判定します。両操作のscopeとmodeの既定値は `public` と `metadata` です。

`source-fetch-next` は接続前に試行を保存します。通信障害、HTTP 408・429・5xxは5秒、30秒、120秒の待機を挟んで最大3回再試行できます。HTTP 404、検査不一致、転送上限超過、受信側の保存容量・予算不足などは手動待ちに移します。未取得IDがすべて待機中なら、通信せず `waiting_listed_records` を返します。待機状態は `source-record-queue` の `waiting_count` と上限付きの `waiting_records` に表示します。各行には試行回数、理由、最後の試行時刻と次の許可時刻（Unix秒。手動待ちはnull）が含まれます。

`source-fetch-record` でIDを明示すると待機中でも1回取得できます。保存が確定したときは、その範囲の待機状態も同時に解消します。確定一覧を更新した場合は、引き続き掲載されるIDの待機状態を保持します。


`source-fetch-parent` は同じ停止中の排他下で、確定一覧に掲載され通常保存されたRevisionの署名済み参照を照合します。`--record-id` にその子Revision、`--parent-id` に直接の親Revisionまたは署名されたGenesisを指定します。取得先は登録済みの同じ同期元で、scopeとGenesisの条件は固定Record取得と共通です。

```sh
./target/release/lngnb admin source-fetch-parent --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID" --record-id "$CHILD_ID" --parent-id "$PARENT_ID"
```

保存済みの親はID・署名・種別・取得範囲を再検査して `parent_already_stored` を返します。未保存なら通信前に試行を保存し、受信側で同じ項目を照合して保存したときに `parent_stored` を返します。Genesisを保持している場合はRevisionの発行鍵も照合します。配布停止や取得失敗は試行に記録し、再取得は同じコマンドの明示実行で行います。一覧を更新すると新しい一覧に掲載されないIDの試行は整理されます。1回の操作で進む深さと取得件数は各1、通信期限は60秒、応答本文の上限は情報が64 KiB、Recordが2 MiB以下です。

親不足の判定は受信側の既存の評価で確認できます。停止中の `data status` は再検査の集計を表示し、稼働中の `admin evaluate` も診断で、起動時の検査でローカル評価を確定します。親の保存成功だけでは依存評価の確定や公開許可を表しません。


`source-parent-step` は、確定一覧に載った保存済みRevisionを起点として、署名済みの親を順に探索します。停止中の排他下で、同期元・取得範囲・起点ごとに未探索のIDと探索位置を保存します。同じ引数で続きを実行できます。

```sh
./target/release/lngnb admin source-parent-step --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID" --record-id "$ROOT_ID"
```

一回に進む探索深度は32、照合は10,000 IDまで、処理期限は60秒です。一回の転送は情報応答と固定Record一件までなので、本文合計は64 MiBの上限内です。`parent_search_partial` は上限到達、`parent_stored` は一件の受信保存、`parent_search_drained` は指定起点の探索キューに残りがないことを示します。局所検査で不適合な保存入力があれば `parent_search_rejected` です。全一覧の取得や依存評価の確定は、別の処理で確認します。

Genesisが未着の間にたどった親は、Genesisを保持してから発行鍵を再照合します。取得失敗は固定Record取得と同じ台帳で管理します。再試行できるIDがなく待機中のものがある場合は、先頭のID、深さ、理由、次の試行許可時刻と `parent_search_waiting` を返します。手動待ちの親は、探索で署名と範囲を照合した子とその署名済み親IDを `source-fetch-parent` に明示して再取得できます。確定一覧を更新した場合は署名済みの辺を再照合し、保存済みのRecordは再利用します。

保存形式43以前では、最初の探索位置と同時に保存形式44へ移行します。旧バイナリを使う場合は、操作前に停止中の領域全体を別の場所に保全してください。


`source-fetch-blob` は、`with_payloads` の確定一覧に掲載された保存済みRevisionの署名を根拠として、その本文一件を同じ同期元から取得します。`--record-id` にはRevision IDを指定します。署名のBlob IDと宣言長を受信側で照合し、同期元には現在のscopeとGenesis IDを条件に送ります。

```sh
./target/release/lngnb admin source-fetch-blob --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID" --record-id "$REVISION_ID"
```

保存済み本文のハッシュと長さを照合できれば、通信なしで `blob_already_stored` を返します。取得した本文を検査・保持したときは `blob_stored` です。ローカルの既定は16 MiBで、同期元の公表上限との小さい方を使います。容量と保存予算は通信前に確認します。配布停止、転送上限超過、宣言長やハッシュの不一致では終了1です。ハッシュが合わない転送は本文の失敗観測として記録し、そのバイト列は保持しません。ハッシュが一致して宣言長に反する本文は、受信側でRevisionと子孫を再評価するための根拠として保持します。取得成功は本文モード全体の完了や公開許可を表しません。


`source-status` は停止中に同じ同期元・Knowledge・Genesis・scope・modeの一覧照合の観測を読みます。全ページを照合して保存した最後の成功時刻と、直近試行の時刻・結果・理由を表示します。失敗や途中終了の後も、直前の確定一覧と成功時刻は保持されます。

```sh
./target/release/lngnb admin source-status --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID"
```

鮮度の既定の基準は24時間です。`--freshness-seconds` は表示時にだけ指定でき、同期の実行や公開許可は変更しません。未照合なら `unobserved`、基準内なら `within_threshold`、基準に達すると `recheck_recommended`、時計が記録より戻っていれば `time_uncertain` を返します。ここでの `listing_complete` は確定一覧が存在することを示します。Record・親・Blobの取得や検査の完了は別の状態です。最初の `source-save-listing` の試行記録と同時に、既存の保存領域を形式45へ移行します。旧バイナリで使う予定がある場合は、操作前に停止中の領域全体を別の場所に保全してください。

同じ停止中の読取りで、最新の確定一覧に対する次の状態も表示します。

| 項目 | 判定 |
|---|---|
| `records_complete` | 掲載IDと、ローカルで照合できた署名済み参照から判明するGenesis・必要親を同じ範囲で保持している。`missing_records` は判明した不足IDの件数で、範囲違いは `scope_mismatches` に表示する |
| `payloads_complete` | `with_payloads` で、掲載RevisionのBlobをローカルでハッシュ・宣言長まで確認できた。`missing_payloads` は不足するBlob IDの件数。同じIDは一件とし、未取得の掲載Revisionがあれば件数は `null`。宣言長不一致は `payload_length_mismatches` に表示する。`metadata` では `not_requested` |
| `validation_complete` | 一覧と必要親の現在の確定評価に保留がない。`validation` に有効・不正・保留の内訳を表示する。入力更新後に評価をまだ確定していなければ内訳は `null` |

確定一覧がなければ対象の完了は `null` です。停止中の読取りは1万ID・RecordとBlobそれぞれ64 MiB・合計60秒を上限とします。上限で判定できない軸は `null` とし、`coverage_status` は `record_budget` または `blob_budget` を返します。`blob_budget` には、不正根拠のBlobを再検査する際の予算超過も含みます。状態表示は通信や評価の確定を行わず、pin・公開許可を変更しません。

確定一覧のRecordと必要親が一回の読取り予算に収まらないときは、停止中に以下の操作を繰り返します。

```sh
./target/release/lngnb admin source-record-coverage-step --data-dir /path/to/data --name library --knowledge-id "$KNOWLEDGE_ID" --genesis-id "$GENESIS_ID"
```

同じ `--scope` と `--mode` の確定一覧を使います。一操作で照合するIDは最大1万件、Recordの読取りは最大64 MiB、処理時間は最大60秒です。`--limit` で一操作の処理数を小さくできます。`record_coverage` の `listed_cursor` は一覧のうち照合処理へ進めた数、`checked_records` は親も含めて結果を記録した重複なしのID数です。`finished` は集計の終了を示します。集計終了後の `records_complete` が `false` の場合は、欠落または範囲違いが残っています。`source-status` は進捗を読み取り、一回の診断で判定できない場合には確定したRecord集計を使用します。Blob保持と依存評価には、それぞれの判定が必要です。

確定一覧の差替え、通常保存Recordの追加、保存領域の名前空間の変更後は、新しい入力で集計します。途中の照合位置と集計値は同じトランザクションで保存します。作業中のIDの保存は領域全体で100万件を上限とし、予約容量を確保します。最初の分割集計の保存時に、旧形式の領域をschema 46へ更新します。

確定一覧に掲載されたRevisionが参照するBlobの保持を、停止中に `source-payload-coverage-step` で分割集計します。引数は `source-record-coverage-step` と同じで、modeは `with_payloads` です。一操作に掲載ID最大1万件、RecordとBlobそれぞれ64 MiB、60秒の予算を適用します。同じBlobは一度ハッシュを照合し、参照する各Revisionの宣言長と比較します。最後に保持ファイルのメタデータを照合し、途中で変わったファイルの結果は使用しません。

`payload_coverage` は一覧上の位置と、途中 (`partial`)、現在の結果 (`current`)、検査後のファイル変更 (`stale`)、照合時間の予算到達 (`budget`) を示します。ファイル変更を検出した場合は次の分割操作で再集計します。確定一覧の差替え、Record・Blobの入力世代や保存領域の名前空間の変更でも集計を新しく始めます。集計済みの保持結果は `source-status` から確認でき、単発診断の予算に達した場合にも参照します。保持するBlobの照合結果は領域全体で100万IDを上限とします。初回のBlob分割集計で旧形式をschema 47へ更新します。

停止中の `source-validation-coverage-step` は、確定一覧の掲載Recordと必要親について、現在確定している依存評価を分割して集計します。扱う範囲と引数は `source-record-coverage-step` と同じです。Recordと根拠Blobそれぞれ64 MiB、最大1万ID・60秒の予算で進みます。本文を要求しない `metadata` でも、不正の根拠に使うローカルBlobは再検査します。評価を確定する操作は独立しており、評価待ちは `awaiting_evaluation` と表示します。

`validation_coverage` は、集計の位置と `partial` / `current` / `stale` / `budget` を表示します。根拠ファイルの変更や予算到達で現在の検査を確かめられない場合は未判定です。集計後に必要Recordの欠落や保留が残る場合は検査未完了となり、有効・不正・保留の内訳を表示します。確定評価の世代、保存入力や一覧が切り替わると集計を再開します。初回保存で旧形式をschema 48へ更新します。

稼働中の一覧観測は `admin source-status-live` で照会できます。引数は `source-status` と同じです。明示した同期元・Knowledge・Genesis・scope・modeについて、確定一覧の有無と件数、最後の照合成功、直近試行、鮮度を返します。同じ範囲のRecord・Blob・依存評価も、予算内で確認できた値を返します。依存評価には有効・不正・保留の内訳を含みます。稼働中の経過は起動時のUTCと単調時計から求め、UTCとの整合を確認できない場合は `time_uncertain` を返します。専用の `admin-source-status.sock` でデータ領域の所有者またはrootを認証し、稼働中の同じwriterで記録済みの観測を読みます。照会の処理予算は最大200ミリ秒です。古い受理側や停止中の領域で専用socketに接続できない場合は終了1です。通常の停止中照会には `source-status` を使用します。

一般の `resolve` へ一覧の照合完了と鮮度を表示するには、停止中に `admin source-freshness-allow --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public --mode with_payloads` を実行します。公開区分は `public` または `untrusted`、modeは `metadata` または `with_payloads` を明示します。現在その公開経路で閲覧可能な同じKnowledge・Genesisに限り、同期元に割り当てた不透明IDと最後の一覧照合成功・直近試行・24時間基準の鮮度を表示します。同じ同期元の別modeは別許可です。公開応答には登録名・URL・失敗理由を出しません。同じ引数で `source-freshness-revoke` を実行すると許可を取り消します。この許可は同期開始・pin採用・Record公開の許可から独立します。

許可した範囲では、照合済み一覧のRecord・Genesis・必要親を、同じ公開区分の確定済み評価から確認します。一範囲の処理予算は掲載ID 10,000件で、Record保持と検査完了の確認ではGenesisと必要親も含めて重複なしで10,000件まで扱います。掲載IDや必要親が一括照合の予算を超えた場合は、対応する分割集計で結論が確定するまで未判定とします。公開できない依存や未取得の依存があれば、区別せず完了欄とRecord欠落数を `null` にします。本文は `with_payloads` の一覧に載った公開Revisionを対象とし、確認済みの欠落は同じBlobを重複計上しません。本文の状態を全件確認できないときは欠落数を `null` にします。

掲載IDが10,000件を超える `with_payloads` の明示開示範囲では、停止中に `source-public-payload-step` を実行すると本文の公開用集計を進められます。引数は `source-payload-coverage-step` と同じです。一操作に最大10,000 IDを処理し、`processed_count` と `listed_count` で進捗を示します。10,000件以下の場合は `uses_inline_coverage` を返します。分割集計は全件処理後に限り、一般の `resolve` が本文状態を参照します。公開Recordの開示状態が変わった場合や掲載ID集合の差替え時は、古い集計を失効させます。初めて大規模範囲を集計する操作で保存形式を50へ更新します。

停止中の `source-public-record-step` は、明示開示した確定一覧の掲載Record、Genesis、必要親を、同じ公開区分の確定済み評価に基づいて分割照合します。引数は `source-record-coverage-step` と同じです。一操作で最大10,000 IDを確認し、掲載の処理位置と掲載外の探索キューを保存します。公開可能な根拠が不足すると `unknown` となり、一般の `resolve` ではRecord保持・検査完了を未判定とします。全件と必要親の確認が終わると `complete` です。公開条件・掲載集合の変更や許可取消しで以前の集計を失効させます。初回実行で保存形式を51へ更新します。

稼働中に直接読む上限は128 ID・RecordとBlob各1 MiBです。集計済みの結果は、一覧・入力世代・評価世代・根拠ファイルが現在も一致する場合に参照します。判定できない項目は `null`、本文を要求しないmodeは `not_requested` です。集計中に保存読取りの異常を検出した場合は `coverage_unavailable` を返します。所要時間は処理境界の予算で、OSのI/O待ちを強制中断するものではありません。


### 定期同期の設定

停止中に、有効化する同期元、Knowledge、Genesis、公開区分とmodeを明示します。登録直後の定期設定は無効です。

```sh
./target/release/lngnb admin source-schedule-enable --data-dir PATH --name NAME --knowledge-id ID --genesis-id ID --scope public --mode metadata --interval-seconds 3600
```

`source-schedule-show` と `source-schedule-disable` は同じ対象指定を受け取り、`--interval-seconds` は不要です。間隔は正の32ビット整数秒で、同じ設定を繰り返しても設定時刻は変わりません。最初の有効化で保存形式を52へ更新します。設定は停止中の管理CLIで扱います。

停止中の `source-schedule-step` に同じ対象範囲を指定すると、定期設定と次の許可時刻を照合し、実行期限に達した場合に一覧照合または掲載Recordの取得を一回進めます。必要に応じて `--page-size` と `--ca-file` を指定します。最初の実行は有効化後から可能です。未設定・期限前・時計逆行のときは通信せず、それぞれ `schedule_disabled`、`schedule_not_due`、`time_uncertain` を返します。

通信前に開始を保存し、中断で結果が残らないときは開始から60秒後に再試行できます。処理予算で停止した場合は5秒後から保存済みの一覧位置を再利用できます。一覧照合に失敗した場合は、処理終了時点から設定間隔を空けます。設定の変更・解除で定期試行の待機時刻を消去します。

一覧照合が完了すると、次の有効なステップから同じ確定一覧の掲載Recordを一回に一件ずつ取得します。確認済みのRecordは再取得せず、順序と再試行は `source-fetch-next` と共通です。取得候補がすべて待機中なら `records_waiting` を返します。自動再試行できるRecordがあれば、その最初の許可時刻まで待機します。手動待ちだけが残る場合は設定間隔後に一覧の照合へ戻ります。`listed_records_complete` は掲載分のローカル保持を表します。確定一覧の差替えにより旧一覧の取得位置は失効します。掲載分を保持した後は、Revisionごとに必要親の署名済み参照をたどります。一回の操作と再開の上限は `source-parent-step` と共通で、検査済みの展開位置を再利用します。再試行できる親は許可時刻まで待ち、手動待ち・不適合が残る起点は次へ進めて最後に `parent_search_blocked` と表示します。定期ステップが作成した探索台帳は、その起点が完了すると回収します。全起点の探索完了は `parent_search_complete` です。全起点の探索完了後、`with_payloads` では掲載Revisionが署名したBlobを一操作につき最大一件取得します。保持済みの本文は完全なハッシュと宣言長を照合して再利用します。一時的な通信・HTTP失敗は5秒、30秒、120秒の待機を挟んで同じ参照を最大3回再試行し、取得不能や長さ不一致を保留として次へ進みます。本文の走査中に保持済みBlobを整理すると、次の操作で本文を再照合します。本文の照合を終えると `payloads_complete`、保留が残る場合は `payloads_blocked` を返します。初回実行で保存形式を57へ更新します。

取得段階の後はローカルの依存評価を進めます。処理中は `evaluation_pending`、評価世代の確定時は `evaluation_committed` を返します。次のステップで同じ確定一覧と必要親を照合し、`validation_partial`、`validation_complete`、`validation_incomplete`、`validation_unassessed` を返します。検査完了は有効・不正の判定がそろった状態で、本文取得と全Recordの有効性はそれぞれ別に確認します。親や本文の取得に保留が残った場合も、評価は保持済みの根拠で進めます。この操作でpinや公開許可は追加しません。保存領域を停止したうえで、同じ対象指定で `source-schedule-run` を前面起動すると定期ステップを繰り返します。登録の有効化と実行コマンドの起動が必要です。範囲ごとの許可時刻に従い、待機中は領域の排他を解放します。時刻待ちの再確認は1〜30秒ごとで、進行・相手側エラーの後は5秒空けます。相手側エラーは `schedule_remote_error` として表示し、次回の許可時刻と既存の再試行上限に従います。設定解除や時計逆行を検出すると終了します。稼働中リレーによる領域の占有や保存障害も終了として扱います。SIGINT・SIGTERMを受けた場合は進行中の一操作が終わったところで終了します。


## Restricted投稿トークンの管理

停止中の既存領域で、全起動検査と排他取得を経て投稿資格を変更します。

| 操作 | コマンド引数 |
|---|---|
| 発行 | `admin token-issue --data-dir PATH --expires-at UNIX_SECONDS\|never` に、1件以上の `--knowledge-id ID` または全Knowledgeを許可する `--scope all` を指定 |
| 再発行 | `admin token-reissue --data-dir PATH --token-id ID --expires-at UNIX_SECONDS\|never` |
| 失効 | `admin token-revoke --data-dir PATH --token-id ID` |

期限はUTC基準のUnix秒です。再発行は既存の許可範囲を引き継ぎ、旧トークンの失効と新トークンの登録を同時に確定します。発行と再発行は変更の保存と正常終了を確認後、標準出力に `token_id` と `submission_token` を1回表示します。失効と再発行の指定には、小文字16進64桁の `token_id` を使います。 `submission_token` は秘密として扱い、共有ログやコマンド引数に記録しないでください。

引数不正は終了2、未知・失効済みIDと確定後の出力失敗は終了1、操作の正常終了を確認できない場合は終了3です。終了3では変更済みの可能性があるため、領域を保全して確認します。出力失敗時は変更が保存済みなので、受け取れた出力を保全し、自動で再実行しないでください。RestrictedのHTTPS Blob投稿の設定は次節を参照してください。

## 期限切れの投稿受付票を整理する

```sh
lngnb admin receipt-prune --data-dir /path/to/data
```

正常停止中の保存領域を分割検査し、照会期限が過ぎた受付票を1回に最大1,000件整理し、正常終了後に `pruned_receipts` を表示します。時刻はリレーの時計を使います。期限内のBlob受付に必要な保持結果と最終処理時刻は、関連するRecord受付票の削除と同じトランザクションで引き継ぎます。停止中に再実行すると残りの期限切れ受付票を整理できます。

この操作で回復するのは受付票の枠です。本文の仮保存約束や保持台帳は別の管理対象です。保存または正常終了を確認できない場合は終了3です。

## 期限切れの仮保存本文を個別に整理する

| 操作 | コマンド引数 |
|---|---|
| 削除予定の作成 | `admin blob-cleanup-plan --data-dir PATH --blob-id ID` |
| 削除予定の実行 | `admin blob-cleanup-execute --data-dir PATH --plan-id ID` |
| 未完了の実行を照会 | `admin blob-cleanup-status --data-dir PATH` |
| 中断した実行の復旧 | `admin blob-cleanup-recover --data-dir PATH --run-id ID --reason TEXT` |

正常停止を確認し、同じ領域でバックアップやコピーが進行中の場合は完了を待ってください。予定作成と実行は同じ種類の領域排他を取得し、分割検査後に操作します。予定作成の `decision` は `planned`（予定保存）、`protected`（保持根拠あり）、`unregistered`（保持実体の登録なし）です。予定の `blob_id` と `byte_length` を確認し、実行する場合は小文字16進64桁の `plan_id` を指定します。

実行は仮保存期限、現在の保持根拠、実長、ハッシュとファイル状態を再照合し、削除意思を先に保存します。参照の追加や明示保持で取り消された予定は実行できません。本文の削除・ディレクトリ同期・台帳の確定・正常終了の後に `outcome: removed` を返します。既知不正の根拠や存続中の仮保存約束は物理削除を防ぎます。過去の仮保存約束と受付の来歴は保持します。

中断や終了3ではデータ領域を保全し、`blob-cleanup-status` の `pending` と保存状態を確認してください。照会は未完了の実行意思を表示します。`pending: false` から領域の健全性は判定できません。未完了の `run_id` と確認理由を指定した復旧では、根拠と実体を再照合して、残存ファイルを削除した場合は `recovery_removed`、確定前の削除で既に不在の場合は `recovery_absent` と記録します。復旧後も手動確認待ちを維持します。その他の保存障害も含めて確認したうえで、既存の復旧確認・明示再開の手順に従ってください。

引数不正は終了2です。稼働中・対象外の予定や実行ID・出力失敗は終了1です。保存結果を確認できない場合は終了3です。既定の保護検査・SQL・ハッシュ予算を使い、予算超過時は完了を報告しません。物理本文の整理で隔離本文の実長計上は解放されます。仮保存約束の件数枠は期限到達時から再利用できます。受付票の照会枠と隔離本文の容量枠には引き続きそれぞれの上限が適用されます。

## 固定RecordのHTTPS待受け

`lngnb admin serve --data-dir PATH --https-listen IP:PORT --https-cert CERT.pem --https-key KEY.pem`
で固定Record・Blobの取得とKnowledge状態照会をTLS 1.3・HTTP/1.1で受け付けます。HTTPSを使う場合は3項目を一緒に指定します。
試験用のローカル待受けには `127.0.0.1:0` を指定でき、実際のアドレスは起動時の出力で確認できます。
秘密鍵は実効UIDの所有とし、グループとその他の権限を外します。証明書と鍵の読込みや照合に失敗すると起動を拒否します。

HTTPS待受けは既定で閲覧専用です。投稿を受け付けるには、管理者が `--https-put restricted` を指定します。Blobだけを受け付ける場合は `--https-blob-put restricted` を指定します。匿名投稿を許可する場合は、同じオプションで `open` を指定します。

`GET /v1/info` で有効なAPI版・Recordプロファイル・検証規則・機能と、Record・Blob・一覧の公開上限を確認できます。 `staged_upload` は投稿を明示したHTTPSにだけ表示し、 `receipt_status` はHTTPSで表示します。

待受けのルート `/` から、通常公開の目録・メタデータ検索と固定版の概要を閲覧できます。基底パス付きの公開URLでは、リバースプロキシがそのパスを取り除いて待受けへ接続し、ブラウザーには末尾のスラッシュまで含む公開入口を案内してください。

固定版の画面では署名済みの媒体型と本文の状態を確認できます。保持と公開を照合できた `text/plain` のうち、256 KiB以下で全体が厳密なUTF-8の本文を画面内に表示します。表示の対象外も、公開条件を満たせば「本文をダウンロード」から原bytesを取得できます。ダウンロードは同じ固定版の公開条件を再照合し、ファイル名にBlob IDを使います。

固定版の「親履歴と分岐」では、その版が署名した直接の親を表示します。公開経路から取得できる親を順に開くと、その先の履歴もたどれます。「このリレーの公開候補を見る」から、同じ資料・起点の公開候補を版ごとに確認できます。

固定版の「固定引用」から可搬文字列をコピーできます。`--public-base-url` を設定したHTTPS待受けでは閲覧URLも表示します。基底URLが未設定の場合は可搬文字列だけを表示します。別の既知リレーで同じ版を開くには、そのリレーの目録にある「完全固定参照」欄へ可搬文字列を貼り付けます。公開経路で取得できない場合は404になります。

未確認公開を許可した版は、目録の「起点未確認の資料を開く」から完全固定参照を入力すると閲覧できます。専用画面に起点未確認と表示し、親と本文の取得にも同じ公開範囲を適用します。

閲覧Webでは固定版から「引用先」「引用元」を開けます。このリレーの通常公開範囲の件数と、発行者が署名した引用意図を確認できます。調査が途中の場合は件数が未確定と表示されます。

公開固定版の引用先は `GET /v1/records/{revision_id}/citations`、引用元は `GET /v1/records/{revision_id}/cited-by` で取得できます。両方に `knowledge_id` と `genesis_id` を指定します。引用元の一覧は版単位、件数は資料単位です。調査途中の応答は `complete: false` と `count: null` です。継続ページでは `snapshot_id` と `next_cursor` を使います。公開縮小による409の後は、最初のページから取得し直してください。

Catalogは `GET /v1/catalog` で取得できます。既定は通常公開の現在候補で、一ページ100件、最大500件です。未確認公開を閲覧する場合は `scope=untrusted&genesis_id=ID` を指定します。続きは同じ条件で `snapshot_id` と応答の `next_cursor` を `cursor` に指定します。公開範囲の縮小や期限切れで409になったら初回ページを取り直してください。再評価待ちで最新の状態を確認できない場合は503を返します。

メタデータ検索は `GET /v1/search` を使います。たとえば `q=図書館` をUTF-8でpercent encodeして送ると、公開候補のタイトル・要約・タグを照合します。`knowledge_id`、`information_type`、`resource_type`、`language` の厳密指定だけでも検索できます。`history=true` を指定すると公開されている過去の版も検索します。次ページでは検索条件を維持し、応答の `snapshot_id` と `next_cursor` を使います。

一般GETは直近1秒につき既定で全体100件、TCP接続元ごとに20件を受け付けます。管理IPCと併用するHTTP(S)待受けで枠を共有し、超過時は429と `Retry-After: 1` を返します。 `--get-per-second N` と `--get-per-source-per-second N` で1〜4096の範囲を起動ごとに指定できます。 HTTP(S)の要求処理は、保存領域を排他取得してから少なくとも1秒が経過し、起動検査が済んだ後に始まります。

HTTPとHTTPSは既定32件の同時処理枠と既定128件の待ち行列を共有します。管理サーバー起動時の `--http-concurrency N` で1〜32件、`--http-queue N` で1〜128件に設定できます。同時処理枠にはTLSの開始、ヘッダー受信、受信後の処理待ち、応答送信が含まれます。ヘッダーを受信した要求から、公開判定と保存を一度に一件ずつ行います。待ち行列が満杯になると、超過応答を行う一件の枠が空いている場合に、受理した正常なGETに503と `Retry-After: 1` を返します。この枠も使用中の場合は次の接続を受理するまでOSの待ち行列に委ねます。待ち行列では受理から最長5秒待機し、同時処理枠へ移った時点から通信に別途2秒の期限を適用します。

HTTPSのCORSは既定で無効です。ブラウザの別Originから利用を許す場合は、`--https-allow-origin https://client.example` をOriginごとに指定します。Originはブラウザが送る表記に合わせ、パス・末尾のスラッシュ・既定ポートを含めません。ワイルドカードと `null` は指定できません。許可Originの事前確認には、対象経路で有効なGETまたはPUTと、対応する要求ヘッダーだけを許可します。PUTには投稿の明示有効化が引き続き必要で、RestrictedではBearerトークンとKnowledge範囲を検査します。受付票照会にも本人のBearerが必要です。Cookieによる認証は使いません。

起動引数に `--https-blob-put open` を明示すると、そのHTTPS待受けで `PUT /v1/blobs/{blob_id}` を受け付けます。本文は `application/octet-stream`、Content-Length 必須です。許可Originに一致しないOrigin付き要求、分割転送、Expect、部分転送は受け付けません。TCP接続元ごとの回数と容量を計上し、仮保存と受付票の確定後に202を返します。受付票の秘密は最初の応答で受け取ってください。到着・転送失敗で公開判定が再評価待ちになった場合は稼働中の診断件数上限と処理期限内で再評価します。予算・空き容量不足時は5秒以上空けて再試行し、待機中の新規Blob投稿には503を返します。

RestrictedのBlob投稿は `--https-blob-put restricted` で有効にします。送信時に `Authorization: Bearer <submission_token>` を付けます。Knowledge範囲が指定されたトークンでは `LNGNB-Knowledge-ID` も必須です。トークンが欠落・不正・未知・失効済み・期限切れの場合は401、許可されたKnowledgeを指定しない場合は403を返します。有効な資格での投稿はトークンごとに毎分60回、全体で毎分300回に制限し、超過時は429を返します。本文の形式、仮保存、受付票はOpenと共通です。モードはHTTPS待受けごとに一つ指定します。

Blob投稿で返された `status_url` をPUT先のURLに対して解決し、HTTPSのGETで `Authorization: Bearer <receipt_secret>` を送ると、その受付を照会できます。クエリは使いません。正常再起動後やOpen投稿を無効にした後も照会できます。開発用HTTPでは照会できません。秘密は初回応答だけに含まれます。

保持結果が確定していないBlob受付は、仮保存期限後の7日間に `stage: expired` を返します。期限経過だけでは保存状態は変わりません。受付後に本文整理が確定すると `persisted: false`、`retention: missing` を返します。仮保存で受け付けた本文の保持状態は当該受付の記録に基づきます。資格の欠落・不一致、未知の受付、照会保持期限切れは同じ404です。

保存層で確定したRecordの受付票も同じHTTPSの経路で照会できます。受付確定から7日間は `stage: received`、`persisted: true`、`expires_at: null` を返します。ここでの `retention: retained` は隔離されたRecord本体の保持を表します。 `record_validation` と `publication` は `null` です。

`--https-put open` または `--https-put restricted` を指定すると、Blobに加えて `PUT /v1/records` を受け付けます。`--https-blob-put` はBlob専用で、両オプションは併用できません。Recordの送信には `Content-Type: application/cbor`、`Content-Length`、最大2 MiBの完成署名済みenvelopeを指定します。Restrictedでは本文を読む前にBearerの有効性と頻度枠を確認し、署名済み本文のKnowledge IDを許可範囲と照合します。投稿回数の枠はBlobと共有します。隔離保存と受付の永続確定後に202を返します。同じRecordの再投稿でも受付票は毎回新規です。運用停止中に、受け付けた一件を[明示的に通常保存へ受け入れる](local-operations.md#httpsで受け付けた隔離revisionを通常保存へ受け入れる)ことができます。Revisionを送る際に `LNGNB-Blob-Receipt: <receipt_id>.<receipt_secret>` を指定すると、照会期限内の自分のBlob受付を結び付けられます。秘密と、署名された参照先のBlob IDが一致する場合だけ、新しいRecord受付と一緒に関連付けを保存します。資格の不一致、異なるBlob、Record受付票および照会期限切れは一律403です。そのBlobが先に到着していて、当該受付後に整理されていなければ、保存済みの本文IDと実長を確認し、隔離参照の採用と保持結果をRecord受付と同時に確定します。当該Blob受付だけが `stage: checked` を返し、実長一致なら `retention: retained`、不一致なら判定根拠として `retention: evidence` になります。元の仮保存期限は延長しません。保持結果が仮保存期限後に確定した場合、当該受付はその処理から7日間照会できます。整理済みの受付は再投稿後も `missing` です。Revisionが先に受付済みなら、参照先Blobの初回保存時に待機していた隔離参照を採用します。一致した本文は保持し、宣言長の不一致は判定根拠として保全します。新しいBlob受付は通常の仮保存として返し、保持結果の照会には当該Blob受付票を添えてRevisionを再投稿します。 Blobが先着し、RevisionにBlob受付票が付かない場合も、HTTPS待受けの内部処理で本文を再検査して保持対象に採用します。Recordの202と受付状態はこの処理の成否から独立し、ほかの受付票も更新しません。未処理の参照は再起動後に再走査します。

固定本文は `GET /v1/blobs/{blob_id}` で取得します。通常公開は既定の `scope=public`、未確認公開は `scope=untrusted&genesis_id={genesis_id}` を使います。公開根拠を確認できた本文はダウンロード用のバイナリとして返します。共有本文は、指定した範囲に有効な公開参照が一つでも見つかれば取得できます。一要求で照合する候補は最大100件です。上限内で根拠を確認できなかった場合も、非公開・不存在と同じ404を返します。

ループバック以外でHTTPSを待ち受ける場合は `--https-host HOST[:PORT]` で公開先のホスト名とポートを明示します。ループバックでの試験でも指定できます。省略したポートは443として照合し、DNS名の大文字・小文字と末尾ドット、およびIPv6の表記差を正規化します。不一致の要求にはHTTP 400を返します。転送ヘッダーは照合に使いません。

`--public-base-url` はHTTPS起動時に指定します。基底URLのホスト名とポートをHost照合に使い、`--https-host` も指定する場合は一致が必要です。起動情報に公開API基底を表示します。基底パスは公開URL用で、待受け側の経路は従来どおり `/v1` 配下です。

公開基底URLを指定する場合は、`--trusted-proxy-ip IP` を繰り返してプロキシの接続元IPを登録できます。指定は個別のIPv4またはIPv6アドレスです。起動時に登録数を表示します。この段階では、登録の有無にかかわらず転送ヘッダーをリクエスト処理に使用しません。

管理IPCと開発用ループバックHTTPは併用できます。各HTTPS接続はTLSハンドシェイクから応答送信まで共通の2秒期限で処理し、接続の失敗後も受付を継続します。SIGINT・SIGTERMで受付を停止し、保存セッションを終了します。HTTPS起動時に指定した証明書と秘密鍵を更新した後、管理受理側にSIGHUPを送ると、検証済みの新しい組を後続のHTTPS接続に適用します。再読込みに失敗するとHTTPS待受けを閉じ、失敗を起動時と同じ出力先に記録します。管理IPCと明示設定済みの開発用HTTPは継続します。HTTPSを再開するには設定を修正して管理受理側を正常に再起動します。

前面管理サーバーの開発用ループバックHTTPとHTTPSでは、公開応答を小分けに送信し、その合間に管理IPCを処理します。公開範囲を狭める操作では、対象を確認した後に保留中の公開応答を破棄してから変更を保存します。送信済みのデータは回収できません。

## 予算の指定

保存対象4項目と、それ以外の非保存の処理予算を区別します。設定変更や省略を、手動待ちの解除や検査省略に使うことはできません。

### 保存対象4項目

`--request-timeout-ms`は受信・応答それぞれの通信期限（1〜30,000 ms、既定30,000）、`--max-new-records`は一回の起動で新規挿入するRecord数（1〜10,000件、既定10,000）です。現CLIでは既定上限の引下げだけを認めます。後者は既存の同一Recordの重複送信を数えず、保存済み総件数や起動検査件数の上限を変更しません。通信期限は保存syscallを強制中断せず、受付待ち100 msや送信側`record submit`全体の30秒予算も変更しません。

`--max-diagnostic-records`は`admin evaluate`一回の全件評価に使うRecord数予算（1〜10,000件、既定10,000）です。この起動だけで既定上限の引下げを認め、適用値を`max_diagnostic_records`として起動時に表示します。起動検査・保存受付・`admin status`の実行時情報・Blob走査やbytes/辺/時間予算は変更しません。既存IPCの固定応答へ設定項目を追加せず、この診断clientから受理側設定を変更することもありません。対象が予算を超えれば部分件数を返さず、client終了1・受理側終了3で保全停止します。値の変更や省略で手動確認待ちは解除されません。

`--startup-records-per-step`は起動時のRecord局所検査と依存入力収集で、一回のstepが扱う件数（1〜10,000件、既定10,000）を指定します。小さい値では同じ排他と永続cursorのまま複数stepへ分け、検査対象全体を終えるまで受付socketと起動完了表示を出しません。総Record数の上限や検査省略数ではなく、段階ごとのbytes/辺/時間・Blob検査・親評価予算も変更しません。保存受付や稼働中の評価診断予算とも別です。適用値は`startup_records_per_step`として起動完了時に表示し、この起動の検査へ適用します。途中の破損・失敗・取消しでは正常停止にせず、値を変えても手動待ちは解除しません。

### Recordのbyte予算

`--startup-record-bytes-per-step`は、Record局所検査と依存入力収集の各stepで扱うRecordのbyte予算（1〜67,108,864 bytes、既定64 MiB）です。件数予算と併用し、どちらかに達した正常なstep境界では同じ排他/cursorで次stepへ進みます。検査対象の総byte数やRecord形式の上限、Blob検査・辺・時間・SQL予算は変更しません。単一Recordも収まらなければ検査を飛ばさず、socket/起動完了表示前に終了3で保全停止します。小さい処理予算の不足は署名不正ではなく、設定変更や次回の省略でも手動待ちは解除しません。

このRecord byte予算は起動引数専用で、`admin config-save/config-show`の保存対象4項目へは追加しません。省略時は64 MiBへ戻り、起動完了時に`startup_record_bytes_per_step`を表示します。`config-save/probe/status/evaluate/config-show`への指定は領域接触前に終了2です。

### Blobのbyte予算

`--startup-blob-bytes-per-step`は、物理Blob検査と本文評価入力の各stepで全体hashを確認するbyte予算（1〜67,108,864 bytes、既定64 MiB）です。Blob間のstep境界で分割し、同じ排他と既存の検査台帳で全対象を終えるまでsocket/起動完了を出しません。一つのBlob内部を途中まで検査して完了にせず、一件も収まらなければ終了3で保全停止します。保持本文の欠損・破損を検出した場合も正常起動にせず、既存ファイルを採用・削除・修復しません。

このBlob byte予算も起動引数専用で、保存対象4項目には追加しません。省略時は64 MiBへ戻り、適用値を`startup_blob_bytes_per_step`として起動完了時に表示します。Record・Blob件数/対象数・辺・時間・SQL・全体量・受付/診断予算は変更せず、不足や破損後の設定変更・省略で手動待ちを解除しません。`config-save/probe/status/evaluate/config-show`への指定は領域接触前に終了2です。

### Blobの対象数

`--startup-blob-targets-per-step`は、物理Blob検査の一覧項目数と本文評価入力の対象数を、それぞれのstepで1〜10,000（既定10,000）に指定します。物理検査ではBlob・途中ファイル・欠損等の一覧項目を数え、本文評価では未保持・失敗観測だけのBlobも一対象として数えます。hashするbytesが0でも対象数には計上します。段階間で件数が同じとは限らず、全資料のBlob総数の上限や検査省略数ではありません。

byte予算と併用して同じ排他/台帳で全対象を検査し、全段階完了後だけ`startup_blob_targets_per_step`を表示します。起動引数専用で保存4項目へ追加せず、正常再起動で省略すれば10,000へ戻ります。Record・byte・辺・時間・SQL・全体量・受付/診断予算は変えず、設定変更・省略で手動待ちを解除しません。他の管理操作への指定は接触前に終了2です。

### Recordの親辺数

`--startup-record-edges-per-step`は、依存入力収集の各stepが扱うRevisionの親参照数（1〜100,000、既定100,000）です。既存のRecord件数/byte予算と併用し、正常な境界で同じ排他/cursorを使って次stepへ進みます。総辺数や親参照の規範上限を変えず、親評価そのもののstep、Blob・時間・SQL・受付/診断予算も変えません。一つのRevisionの親参照数も収まらなければ省略せず、終了3で未受付の保全停止とし、署名不正や規範違反にはしません。

起動引数専用で、保存4項目には追加しません。全段階完了後だけ適用値を`startup_record_edges_per_step`として表示し、正常再起動の省略時は100,000へ戻ります。失敗後の設定変更・省略で手動待ちは解除しません。他の管理操作への指定は領域接触前に終了2です。

### 親評価の判定件数

`--startup-evaluation-records-per-step`は、親評価の各stepで新たに判定するRecord数（1〜32、既定32）です。Genesisや、依存不足でpendingとなるRecordも処理件数に含めます。入力収集の`--startup-records-per-step`とは別で、親評価の全対象数・検証規則・入力収集・台帳/cache照合・依存順序構築・時間・SQL予算は変えません。下準備全体の処理量をこの件数で制限するものではありません。

同じ排他/評価台帳で全対象の判定処理が終わるまでsocket/起動完了を出しません。全件を処理しても、依存不足解消・全件valid・公開許可・復旧完了を意味しません。保存失敗では途中結果を成功表示せず、最後の確定checkpointと一次データを保全して正常停止にしません。保存対象外の起動引数で、正常再起動の省略時は32へ戻り、適用値を`startup_evaluation_records_per_step`として表示します。失敗後の変更・省略は手動待ちを解除せず、他の管理操作への指定は接触前に終了2です。

### 局所検査・物理検査のstep時間

`--startup-inspection-timeout-ms`は、Record局所検査と物理Blob検査で共有する各stepの時間予算（1〜60,000 ms、既定60,000）です。件数/byte予算と併用し、既存の安全な境界で分割します。起動全体の制限時間ではなく、OSのI/O待ち、一件の署名/hash検査、checkpoint保存を強制中断する実時間保証ではありません。このstep内のSQL照合は、既存どおりSQL予算とstep残時間の短い方を使います。

同じ排他/永続cursorのまま必要な全検査を完了してから受付し、適用値を`startup_inspection_timeout_ms`として表示します。一件も進められない予算不足等では検査を飛ばさず終了3で保全停止し、署名不正とは呼びません。正常な未完了stepだけを続け、失敗後に既定値で自動再試行しません。設定変更・省略で手動待ちは解除しません。

この値は起動引数専用で保存4項目に追加せず、正常再起動の省略時は60,000へ戻ります。依存入力収集/本文評価入力/親評価の時間予算、保存session全体で使うSQL予算、受付/診断/通信の予算は変更しません。他の管理操作への指定は領域接触前に終了2です。

### 依存入力収集のstep時間

`--startup-record-input-timeout-ms`は、依存入力収集の各stepの時間予算（1〜60,000 ms、既定60,000）です。`EvaluationInputBudget.elapsed`へ渡し、`EvaluationLimits.elapsed`との短い方を使います。保存済みcache/一次Recordのprefix照合、新規Recordの局所検査・依存情報収集、checkpoint保存前の期限確認を含みます。期限不足は当該stepを成功にせず、以前の確定cursorを保全して終了3で停止します。件数/byte/辺数による正常な未完了stepだけを継続します。

起動全体の累積期限、本文評価入力・親評価（依存順序構築を含む）の時間予算ではありません。段階前後の共通file状態照合や、OSのI/O待ち・一件の署名検査・checkpoint保存を強制中断する実時間保証も追加しません。保存sessionのSQL予算・handler scopeは変えず、新しいSQL監視は追加しません。保存4項目・候補表示・稼働中診断/受付予算は不変です。全検査/socket準備後に`startup_record_input_timeout_ms`を表示し、正常再起動の省略時は60,000へ戻ります。他操作/不正/重複指定は接触前終了2、失敗後の変更/省略では手動待ちを解除しません。

### 本文評価入力のstep時間

`--startup-blob-input-timeout-ms`は、本文評価入力の各stepの時間予算（1〜60,000 ms、既定60,000）です。`EvaluationBlobBudget.elapsed`へ渡し、`EvaluationLimits.elapsed`との短い方を使います。収集済みRecord入力・既知根拠・保存済み本文検査台帳の照合、参照一覧生成/stat確認、新しい対象の全体hash検査、保存前の根拠/実体照合を含みます。時間予算はhashだけの期限ではなく、対象数/byte予算による正常な未完了stepだけを同じ排他と台帳で継続します。期限不足では以前の確定進捗を保全し、受付前に終了3で停止します。

物理Blob起動検査や親評価（依存順序構築を含む）、起動全体の累積期限ではありません。段階前後の共通file状態照合やOS I/O・一Blobのhash・保存を強制中断する実時間保証、SQL監視/handler追加はありません。保存4項目・他予算・候補表示は維持します。全検査/socket準備後に`startup_blob_input_timeout_ms`を表示し、正常再起動の省略時は60,000へ戻ります。他操作/不正/重複指定は接触前終了2、失敗後の変更/省略で手動待ちを解除しません。

### 親評価のstep時間

`--startup-evaluation-timeout-ms`は、親評価の各stepの時間予算（1〜60,000 ms、既定60,000）です。保存済み評価台帳・入力cacheの照合、依存順序構築、新しいRecord判定、結果符号化・保存前の根拠照合を含み、新規判定だけの期限ではありません。起動の親評価段階だけで`EvaluationLimits.elapsed`との短い方を使い、局所/物理検査・依存入力・本文評価入力、保存sessionのSQL予算、稼働中診断/受付予算は変更しません。

件数による正常な未完了stepは同じ排他/台帳で続けます。期限不足は受付前に終了3で保全停止し、以前の確定checkpointと一次データを維持します。起動全体の累積期限や、段階前後の共通file状態照合・OS I/O・一件の判定・保存を強制中断する実時間保証ではありません。新しいSQL監視/handlerや保存対象は追加しません。全検査/socket準備後に`startup_evaluation_timeout_ms`を表示し、正常再起動の省略時は60,000へ戻ります。不正/重複/他操作指定は接触前終了2、設定変更/省略で手動待ちは解除しません。

### 保存sessionのSQL照合予算

`--sql-inspection-callbacks`は、既存のSQL読取り照合群ごとの進捗callback上限（1〜100,000、既定100,000）です。SQLiteが概ね1,000 VM命令ごとに呼ぶcallbackを数えます。正確な命令数・行数・実時間の上限ではなく、短いSQLではcallbackが来ない場合もあります。全SQLを監視する設定ではなく、保存・commit・rollbackへ中断handlerを追加しません。このcallback指定ではSQL時間予算やOSのI/O待ち、Record/Blob/親評価等の処理予算は変えません。

設定読込み前から同じ排他/接続の保存sessionへ適用し、起動後の受理・診断・終了処理内の既存SQL照合群にも使います。起動専用ではありません。全起動検査とsocket準備後に`sql_inspection_callbacks`を表示します。保存対象4項目へ追加せず、正常再起動の省略時は既定へ戻ります。他の管理操作への指定は接触前終了2です。

`--sql-inspection-timeout-ms`は、同じSQL読取り照合群ごとの時間予算（1〜60,000 ms、既定60,000）です。設定読込み前から同じ保存sessionへ渡し、起動後の既存照合群にも使います。callback上限と併用し、親ジョブの残り時間がある照合では既存どおりその残り時間以下に制限します。進捗通知時と照合群の前後で期限を確認しますが、OSのI/O待ちを強制中断する実時間保証ではなく、全SQL・保存・commit・rollbackへの監視も追加しません。

全起動検査/socket準備後だけ`sql_inspection_timeout_ms`を表示します。保存対象4項目へ追加せず、正常再起動の省略時は60,000へ戻ります。Record/Blob/親評価の時間予算、通信期限、callback数や件数/byte予算は変えません。他の管理操作への指定は接触前終了2です。予算不足・設定変更・省略は既存手動待ちを解除しません。

SQL予算超過は破損・署名不正とはせず、受付/成功表示を止める既存の失敗経路を使います。先行running印より前のread-only照合で拒否された場合はDBと元の起動状態を維持します。稼働開始・変更開始後の失敗では正常停止を記録せず、手動待ちを保全します。設定変更・省略で既存の手動待ちは解除しません。予算超過後の自動再試行や既定値への切替もしません。

## 稼働中の診断

### 接続先の診断

管理socketの接続先だけを診断できます。

```sh
./target/release/lngnb admin probe --data-dir /path/to/existing-data
```

`record submit`と同じ領域・socketの権限/所有者/同一性と接続先kernel UIDを、最大30秒の接続予算で照合し、要求bytesを送らず切断します。成功はその時点のOS接続診断だけです。相手が要求を受理できるか、lngnbのプロトコルに対応するか、保存領域が正常かは確認しません。公開可否・正常停止・復旧完了も判定しません。接続失敗・診断出力失敗は終了1、引数不正は2です。DB/lockを開かず、領域の作成・設定保存・socket削除・再送・直接保存への切替はしません。接続は相手のbacklogを一枠使い、相手には要求なしの切断として観測されます。手動確認待ちは解除しません。

### 実行時情報

稼働中の管理受理側の実行時情報は、専用socketから取得できます。

```sh
./target/release/lngnb admin status --data-dir /path/to/existing-data
```

`admin-status.sock`の所有者/0600/単一link/同一性と接続先kernel UID（領域所有者/root）を照合し、要求bytesを送らず固定長の診断応答を読みます。取得するのはローカル世代、この保存sessionの新規Record件数・保存bytes、対応する予算、受信/応答期限、空き容量・管理予約・警告だけです。新規件数は重複を除き、保存済み総件数ではありません。容量はその時点の試料で、以降の書込み成功を保証しません。Record/Blobの全量再検査、親不足や公開・pin・同期・履歴全体の診断は含みません。成功は診断応答の取得/照合だけで、資料保存・健全性・公開・正常停止・復旧完了の判定ではありません。

接続から応答まで一つの最大30秒予算で、未知版/長さ/不正値/途中応答を成功にしません。DB/lockを直接開かず、初期化・保存要求・再送・残存物整理・手動待ち解除もしません。失敗や診断出力失敗は終了1、引数不正は2です。旧受理側等で診断endpointがなければ失敗し、`admin.sock`へ代替接続して旧受理側を停止させることはありません。起動済みの同UID/root相手の意図的な偽装やfd譲渡は防御範囲外です。

`admin serve`はRecord用・実行時診断用のsocketも同じ排他の存続中だけ保持します。Record要求の処理中は診断も直列に待機するため、長い進行要求がある場合は診断期限に達することがあります。診断接続のUID/endpoint照合、診断読取り、応答に障害があれば受理側も保全停止して正常停止を記録しません。正常終了では自分が作成した同一socketを整理・fsyncした後にwriter.finishへ進みます。診断socketの既存名・差替え・削除/fsync失敗は成功にせず、異常終了後は残存物を保全します。整理途中の障害では一部の自分のsocketが既に除かれている場合もあります。

### 保存と評価の診断

稼働中の保存・評価診断は別の操作で実行します。

```sh
./target/release/lngnb admin evaluate --data-dir /path/to/existing-data
```

`admin-evaluate.sock`だけへ接続し、所有者/0600/単一link/同一性とkernel UIDを照合した後、要求bytesを送らず固定応答を取得します。同じ排他を保持する受理側が、保持Blob・途中/孤立実体を再走査し、Recordの署名・親依存・参照本文を共通診断で再検査します。保存済み総Record数、valid/pending/invalidと本文verified/missing/unavailable、診断対象の内部世代を表示します。通常の本文未取得と親不足は診断結果として表示でき、署名不正・保存破損と混同しません。評価を永続確定せず、公開・pin・同期・重要履歴全体の診断、復旧確認・再開は行いません。

再走査は保存層の既定10,000実体/64 MiB、評価は最大`--max-diagnostic-records`件（省略時10,000件）・Record 64 MiB・100,000辺・参照本文64 MiBまでで、両処理の経過予算は5秒です。処理境界で期限を検査し、ファイル/DBのsyscallを途中で強制中断する保証はありません。応答通信には受理側の通信期限、接続から応答全体にはclientの30秒予算を適用します。これらは処理予算で、Record形式の規範上限ではありません。既存の`admin status`や`admin.sock`へ代替接続せず、停止中は失敗します。停止中の診断は`data status`を明示してください。

保持実体の欠損/破損/途中/孤立、予算超過、検査/認証/応答失敗では部分集計を返さず、受理側は正常終了を禁止して保全停止（終了3）します。検出結果を管理履歴へ確定したことは意味せず、稼働中印と残存socketを保持して停止中診断・所定の復旧確認へ進みます。clientは取得/照合/出力失敗を終了1、引数不正を2とし、保存要求・自動再送・DB直接読込み・socket削除・手動待ち解除は行いません。遅延やclient取消しでも保全停止する可能性があります。成功後も保存内容は変化し得るため、全資料の恒久的な健全性や公開資格の証明にはしません。

`admin serve`は評価socketも同じ排他の存続中だけ保持し、Record・実行時診断・評価診断を直列化します。正常終了では五つの自分のsocketを同一性確認して整理・fsyncした後、別操作のwriter.finishへ進みます。既存評価socket名・差替えは自動採用/削除せず、失敗時には全残存物を保全してください。

## socket属性の観測

固定管理socket名の属性を停止中に確認できます。

```sh
./target/release/lngnb admin socket-inventory --data-dir /path/to/existing-data
```

同じ排他・directory fdの下で`admin.sock`、`admin-status.sock`、`admin-evaluate.sock`、`admin-config.sock`、`admin-source-status.sock`、`admin-backup.sock`を二度NOFOLLOWで観測し、一致した種類・dev/inode・所有者・権限・link数・長さ/変更時刻だけを表示します。不在はその観測だけの情報で、metadataから利用中/不使用・残存元・削除資格は判定できません。通常file・symlink等も追跡/修正せず、内容は読みません。接続・要求送信・採用・削除・writer/finish・手動待ち解除は行いません。

明示領域が必須で、不正/重複/余分な引数は接触前に終了2。排他競合・領域検査失敗・観測不一致・予算不足は部分結果を出さず終了1、IPCへ切り替えません。観測は固定14回のmetadata取得と処理境界の30秒予算で、既存openのRecord/Blob/SQL検査予算とは別です。OS I/O強制中断や原子的namespace snapshot、返却後の不変は保証しません。表示まで排他を保持し、write/flush失敗も終了1で観測失敗と区別します。

既存openは保持本文の異常等で停止印/履歴を記録し、SQLite WAL/SHMのI/Oもあり得ます。全fileの物理的不変や、表示したstartup_stateによる全起動検査完了・正常停止・公開・復旧完了は保証しません。元socketの明示整理と、鍵残存物整理・鍵領域の停止解除・安全な置換のCLIは未実装です。

### 不使用判定と整理は未実装

ENOENT、接続拒否、排他取得、PID不在、metadata一致だけでは、残存socketの不使用や削除資格を認めません。作成根拠・生存診断も、そのまま整理許可にはなりません。

残存socketの整理条件と、排他取得だけでは保持中の受付fdの不存在を示せない境界を[実装計画書§5.87](implementation-plan.md#587-工程⑤残存socket整理の条件と排他だけでは不使用を示さない回帰)へ整理しています。不使用確認の候補方式と未解決条件は[§5.91](implementation-plan.md#591-工程⑤不使用確認に必要な根拠と候補方式の採否条件)にまとめています。削除API/CLIは未実装で、観測結果から整理を許可しません。

保持中socketの個別inode/cookie照会方式は、[実装計画書§5.88](implementation-plan.md#588-工程⑤inodecookieによる保持socket照会の非破壊方式検証)の試験専用probeで検証します。製品の診断/整理操作ではなく、作成元の永続来歴や削除資格はまだ提供しません。

明示した新規主socketに限る、非永続の作成根拠取得/現在照合の内部APIを追加しています（[計画書§5.89](implementation-plan.md#589-工程⑤明示した新規主socketの非永続作成根拠と現在照合)）。同じ根拠/context/pathに束縛した期限付きkernel個別照会も内部APIへ接続しています（[計画書§5.90](implementation-plan.md#590-工程⑤非永続根拠に束縛した期限付きkernel個別照会)）。補助3socketにも非永続作成根拠・共通生存診断を適用しています（[計画書§5.92](implementation-plan.md#592-工程⑤補助3socketの非永続作成根拠と共通生存診断)）。製品CLI・永続来歴・不使用/削除資格には未接続です。ENOENTは対象不在と診断機能未提供を区別できないため取得不能として拒否し、不在の成功値や整理許可を返しません。

### Knowledge状態照会

`GET /v1/knowledge/{knowledge_id}` は通常公開を既定とし、未確認公開では `scope=untrusted&genesis_id=...` を指定します。応答の `heads` と `local_state` は同じ公開範囲・同じ読取時点に対応します。Genesisだけを公開した範囲では `heads` は空です。公開対象のない範囲は404です。

同じ条件で `GET /v1/knowledge/{knowledge_id}/resolve` を指定すると、候補解決・検証・完全性・鮮度と、応答の評価時刻を返します。検証欄には現在公開できる候補版の本文状態と公開可能な理由が入ります。その本文状態の変更が未確定なら再評価まで503になります。現段階では一般開示する同期元の観測がないため、完全性と鮮度の配列は空です。世界全体の取得完了や欠落ゼロを意味しません。

### 公開Record一覧

`GET /v1/knowledge/{knowledge_id}/records?genesis_id=...` と `GET /v1/records?knowledge_id=...&genesis_id=...` は同じ一覧を返します。未確認公開は `scope=untrusted` を指定します。初回のRecord ID集合を生ID順で固定し、後続ページは同じ範囲・mode・page_sizeに `snapshot_id` と `next_cursor` の値を `cursor` として指定します。期限は10分、既定100件、最大500件です。追加公開は新しい一覧に反映します。公開縮小・期限切れ・再起動等で409/snapshot_invalidを受けたら最初から取得します。両モードとも一覧の値はRecord IDです。本文は別途現在の配信条件で取得します。

### 固定Recordの評価来歴

停止中の領域で `lngnb admin evaluation-history --data-dir PATH --evaluation-ref REF --record-id RECORD_ID` を実行します。固定verificationの応答から評価参照とRecord IDを取得してください。同じ参照は同じ範囲の複数のRecordに共通するため、両方を指定します。JSONには指定世代と、その時点までの対象Recordの最終変更世代、確定済みの本文状態・理由・検証規則が含まれます。公開取消し後も取消し前の参照で当時の状態を確認できます。指定世代に非開示だったRecord、未知の世代、異なる範囲、稼働中の排他競合はエラーで終了します。
