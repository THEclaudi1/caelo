[English](./README.md) | [简体中文](./README_ZH.md) | [日本語](./README_JA.md) | [한국어](./README_KO.md) | [Español](./README_ES.md)

# Caelo

**公開前に認証情報の漏えい、データベースのアクセス設定、AI API のリスクを確認します。**

```bash
npx caelo .
```

プロジェクトのフォルダーで実行します。`.` は現在のフォルダーを指します。別のフォルダーを調べるには `npx caelo ./my-app` を実行してください。

Caelo は Irth Labs が開発する無料のローカルセキュリティ CLI と MCP サーバーです。MIT ライセンスで、Node.js 18 以降が必要です。固定ルールでプロジェクトのファイルを読み取り、ソースコードをアップロードせず、AI モデルも使いません。npx の初回実行では npm パッケージのダウンロードが必要になる場合があります。

![合成デモをスキャンする Caelo](./docs/assets/caelo-demo.gif)

## はじめ方

検出された秘密情報の値は出力時に伏せられます。JSON 形式で出力するには `npx caelo . --json` を実行してください。

### Claude Code

```bash
claude mcp add caelo -- npx -y caelo --mcp
```

### Cursor

`.cursor/mcp.json` に追加します。

```json
{"mcpServers":{"caelo":{"command":"npx","args":["-y","caelo","--mcp"]}}}
```

## チェックと制限

既定のチェックには、対応する API キーの形式、Git で追跡される環境変数ファイル、行レベルセキュリティが有効でない Supabase テーブル、レート制限やタイムアウトが見当たらない AI ルートなどがあります。対応形式や文脈には限界があるため、結果には人の確認が必要です。

Firebase の公開ルールなど、一部の候補チェックは既定で無効です。`CAELO_CANDIDATE_RULES` で有効にできます。全ルールと有効状態は [英語版](./README.md#what-it-checks) を参照してください。

2026 年 12 月 10 日に公開プロジェクト 300 件を対象に行ったブラインドレビューでは、タイムアウト警告は 33/40 件、レート制限警告は 13/15 件が妥当と判断されました。他のチェックは件数が少なく、精度を示せません。測定の説明は `lib/candidate-rules.js` にあります。

終了コードは 0（critical の検出なし）、1（critical を検出）、2（カバレッジ不足または内部エラー）、64（使用方法の誤り）です。検出がなくても安全性の証明にはなりません。アプリ自体は実行しません。

## 参加する

役に立ったら [GitHub でスター](https://github.com/irthlabs/caelo) をお願いします。誤検知や新ルールの提案は Issue テンプレートから送れます。[貢献ガイド](./CONTRIBUTING.md) に従い、合成データのみを使ってください。実際の秘密情報や顧客のコードは含めないでください。

[MIT ライセンス](./LICENSE)。
