[English](./README.md) | [简体中文](./README_ZH.md) | [日本語](./README_JA.md) | [한국어](./README_KO.md) | [Español](./README_ES.md)

# Caelo

**在发布前检查凭据泄露、数据库访问规则和 AI 接口风险。**

```bash
npx caelo .
```

在项目目录中运行此命令。点号 `.` 表示当前目录。要检查其他目录，请运行 `npx caelo ./my-app`。

Caelo 是 Irth Labs 开发的免费本地安全 CLI 和 MCP 服务器，采用 MIT 许可证，需要 Node.js 18 或更新版本。扫描使用固定规则读取项目文件，不上传源代码，也不调用 AI 模型。首次使用 npx 可能需要下载 npm 包。

![Caelo 扫描合成演示项目](./docs/assets/caelo-demo.gif)

## 快速开始

输出会隐藏匹配到的密钥值。要获取 JSON 格式的报告，请运行 `npx caelo . --json`。

### Claude Code

```bash
claude mcp add caelo -- npx -y caelo --mcp
```

### Cursor

将以下设置加入 `.cursor/mcp.json`。

```json
{"mcpServers":{"caelo":{"command":"npx","args":["-y","caelo","--mcp"]}}}
```

## 检查范围与限制

默认检查包括支持的供应商密钥格式、Git 跟踪的环境文件、未启用行级安全的 Supabase 表，以及缺少速率限制或超时设置的 AI 路由。文件、框架和上下文覆盖有限，结果需要人工判断。

Firebase 开放规则等候选检查默认关闭，可用 `CAELO_CANDIDATE_RULES` 开启。候选结果不会被描述为已经确认的漏洞。完整规则及默认状态见 [英文说明](./README.md#what-it-checks)。

2026 年 12 月 10 日对 300 个公共项目进行的盲审中，超时检查有 33/40 条警告被确认，速率限制检查有 13/15 条。样本中的其他检查不足以证明准确率。源码中的测量说明位于 `lib/candidate-rules.js`。

退出码为 0（无严重发现）、1（至少一项严重发现）、2（覆盖不完整或内部错误）、64（用法错误）。没有发现不代表应用安全。静态扫描不会运行你的应用。

## 参与

如果 Caelo 帮到了你，欢迎 [在 GitHub 点星](https://github.com/irthlabs/caelo)。误报、缺陷和新规则建议请使用问题模板。贡献步骤见 [CONTRIBUTING.md](./CONTRIBUTING.md)。请仅提交合成数据，不要包含真实密钥或客户源码。

MIT 许可证，详见 [LICENSE](./LICENSE)。
