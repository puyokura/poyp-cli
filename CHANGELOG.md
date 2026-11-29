# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.1.0]: https://github.com/puyokura/poyp-cli/releases/tag/v0.1.0
