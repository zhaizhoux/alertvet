# alertvet

零依赖的 **Prometheus / Alertmanager 配置与告警规则**静态安全、PromQL 陷阱及 SRE 可靠性审计 CLI，纯 Go 1.22+ 单二进制，原生输出 Table、JSON 与 SARIF 2.1.0。

[English](README.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 单二进制，无需运行 Prometheus 实例，CI 毫秒级扫描。
- **14 条安全与可靠性规则（`AV001`–`AV014`）**：覆盖内联密钥、`insecure_skip_verify: true`、明文 `http://` 远端/Webhook、无界正则 `=~".*"`、过短 `rate()` 窗口与告警中误用 `irate()`、缺失 `for:`、重复或命名不规范的 Recording Rule、缺失 `severity`/`summary`/`description`/`runbook_url`、无标签 `absent()`、`scrape_timeout >= scrape_interval`、标题内嵌 `{{ $value }}` 及 Alertmanager 路由隐患。
- **CI 原生集成**：支持 `# alertvet:ignore` 行内/文件级抑制、SARIF 2.1.0（含 CWE 标签）、`--fail-on`、`--ignore`、`--demo` 与标准输入 `-`。

## 安装与快速体验

```bash
go install github.com/zhaizhoux/alertvet/cmd/alertvet@latest
alertvet --demo
```

## 开源协议

MIT
