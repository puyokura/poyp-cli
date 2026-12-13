# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3] - 2026-12-13

### 変更点

- プロキシ環境変数に対応した。`https_proxy` / `HTTPS_PROXY` / `http_proxy` / `HTTP_PROXY` / `all_proxy` / `ALL_PROXY` / `no_proxy` / `NO_PROXY` を読み、スキームに応じて使い分ける。
- 認証付きプロキシに対応した。URL の `user:pass@` を読み、`CONNECT` 時に認証ヘッダを送る。
- 解釈できない値は無視して直接接続へフォールバックする。接続できないプロキシは直接接続で迂回せず、エラーとして返す。
- プロキシ資格情報の拒否を「未送信」として分類するようにした。書き込み系で結果不明と誤判定しなかった。
- `doctor` に `proxy` 検査を追加した。資格情報を伏せたまま、有効なプロキシと無効な変数を表示する。

### 新機能

- `all_proxy` による共通指定と、`no_proxy` によるホスト単位の迂回に対応した。
- SOCKS4/SOCKS5 プロキシにも対応した（`socks-proxy` を有効化）。

### 注意点

- 認証情報は `CONNECT` 経路でのみ送る。HTTP プロキシ経由で `http:` の宛先へ認証付きで接続する場合は、プロキシ側が資格情報を要求しない構成が必要になる。
- `no_proxy` の CIDR 表記は解釈しない。該当エントリは一致せず、その宛先はプロキシ経由のままとなる。
- プロキシを経由しても、証明書検証は従来どおり行う。TLS を終端するプロキシでは、そのルート証明書が端末に信頼されている必要がある。

## [0.1.2] - 2026-12-08

### 変更点

- `auth status` に `renewal_blocked` を追加した。更新が実行できない理由を「公開キー未設定」「拒否済み」「応答未解決」で区別し、`renewable` もその判定に従うようにした。以前は送れない状態でも `renewable: true` を返していた。
- 拒否済みのリフレッシュトークンを再送しないようにした。以前は拒否時刻を記録するだけで、認証系コマンドのたびに死んだトークンを送っていた。`auth refresh --force` を付けたときだけ 1 回送る。
- `doctor` に `publishable_key` 検査を追加した。鍵が無いと更新が実行できないことを、状態ファイルの警告としてではなく独立した検査項目として示す。
- MCP のバックグラウンド更新が、既知のブロック要因があるときは送らないようにした。
- リリースワークフローのリリースノートがリリース添付に巻き込まれる経路を修正した。

### 新機能

- `auth status` の `renewal_blocked` により、更新できない理由と復旧手段を 1 コマンドで確認できる。
- `doctor` の `publishable_key` 検査で、更新不能の原因を設定側とトークン側に切り分けられる。

### 注意点

- `auth refresh` は拒否済みトークンに対してはローカルで停止し、HTTP 要求を送らない。送信を強制するのは `--force` のみ。
- 公開キーは引き続き `config.toml` か `POYP_PUBLISHABLE_KEY` で与える。バイナリには埋め込んでいない。

## [0.1.1] - 2026-12-05

### 変更点

- リフレッシュ応答を取りこぼした場合に、旧トークンを再送してセッションを焼く経路を塞いだ。送信前に試行の記録をセッションへ書き、応答が返らなければ次の実行は再送せず停止する。
- リフレッシュの排他制御を追加した。セッションと同じ場所のロックファイルで直列化し、多重実行では 1 回だけ送信する。待った側はローテーション後のセッションを再利用する。
- 失敗の分類を修正した。公開キー未設定や接続失敗は「未送信」として扱い、トークン拒否として記録しない。以前は設定不備でもトークンが拒否済みになり、以後の更新が全て止まった。
- `auth status` に `refresh_unresolved` と `refresh_refused_at` を追加し、曖昧な状態と拒否を区別して出力する。

### 新機能

- `auth refresh --force` を追加した。曖昧な記録が残る場合でも、利用者の明示指示で 1 回だけ再送する。
- MCP サーバー起動中は 60 秒ごとにバックグラウンドで更新する。アイドル状態でもセッションが切れない。

### 注意点

- 曖昧な記録が残ると、`auth refresh --force` または `auth import-adb` を実行するまで更新は止まる。これは意図した動作で、消費済みの可能性があるトークンを再送しないためである。
- ロックは 3 分を超えると陳腐化とみなして回収する。応答の遅い環境では待ち時間が延びる。

## [0.1.0] - 2026-11-29

### 変更点

- 単一の Rust バイナリとして CLI と MCP サーバーを実装した。`poyp <command>` と
  `poyp mcp`（stdio 上の JSON-RPC）が同じ操作カタログを共有する。
- 書き込み系は CLI では端末上で `yes` の完全一致を要求し、MCP では `confirm: true`
  を要求する。`--dry-run` / `dry_run: true` は送信せず計画だけを返す。
- 送信系は自動リトライしない。接続前の失敗は終了コード `3`、送信途中の失敗は
  `4`（結果不明・二重送信防止）として区別する。
- セッション更新を実装した。期限切れまたは残り90秒以内のとき、送信直前に一度だけ
  更新し、新しい access / refresh / 期限を原子的に保存する。更新は要求の失敗に対する
  再試行ではないため、書き込みが再送されることはない。
- `auth import-adb` を追加した。root 化した端末の AsyncStorage から `adb exec-out`
  経由で読み取り、端末側にもホスト側にもファイルを残さない。

### 新機能

- `poyp operations` が操作一覧を認証要否・危険度・実測ステータス付きで出力する。
- `poyp doctor` が設定・状態ファイル・公開経路の到達性・認証境界を点検する。
- `poyp auth refresh` / `--force` / `--dry-run`、`poyp auth import-adb`、
  `poyp auth import-token --stdin`、`poyp auth status --verify`、`poyp auth logout`。
- `--table` による幅計算つきテーブル出力（CJK 幅を考慮し、切り詰めない）。
- 環境変数による上書き: `POYP_CONFIG`、`POYP_STATE`、`POYP_BASE_URL`、
  `POYP_AUTH_URL`、`POYP_PUBLISHABLE_KEY`、`POYP_PACKAGE`、`POYP_ADB`、
  `POYP_DEVICE`。

### 注意点

- 本プロジェクトは非公式の独立実装であり、対象アプリの開発元とは無関係。
  利用は当該アプリの利用規約と適用法に従う。
- 接続先ホスト・公開キー・パッケージ名はバイナリに埋め込んでいない。
  `config.toml` か環境変数で与える必要があり、未設定なら更新は失敗する。
- 広告視聴や端末センサーを必要とする操作は実装していない。理由は
  `poyp operations` が各項目に付して出力する。
- API の応答は時点依存であり、項目名は安定だが値は安定しない。

[0.1.3]: https://github.com/puyokura/poyp-cli/releases/tag/v0.1.3
[0.1.2]: https://github.com/puyokura/poyp-cli/releases/tag/v0.1.2
[0.1.1]: https://github.com/puyokura/poyp-cli/releases/tag/v0.1.1
[0.1.0]: https://github.com/puyokura/poyp-cli/releases/tag/v0.1.0
