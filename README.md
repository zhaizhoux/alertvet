# alertvet

Zero-dependency static security, PromQL-pitfall, and SRE reliability linter for **Prometheus & Alertmanager configurations and alerting/recording rules** (`prometheus.yml`, `alerts*.yml`, `rules*.yml`, `alertmanager.yml`) — single Go binary with Table, JSON, and SARIF 2.1.0 output.

[中文文档](README_CN.md)

## Why alertvet?

`promtool check rules` verifies syntax, not production alert hygiene or security. Inline `bearer_token` secrets, `insecure_skip_verify: true`, `http://` remote_write targets, `irate()` flapping alerts, missing `for:` stabilization windows, unbounded `=~".*"` regexes, missing `runbook_url`, and `scrape_timeout >= scrape_interval` slip straight into production. `alertvet` catches all 14 classes offline in CI with zero dependencies.

- **Zero dependencies**: Single Go 1.22+ binary — no Prometheus server or external libraries required.
- **14 security & SRE reliability rules (`AV001`–`AV014`)**: Catches hardcoded credentials, `insecure_skip_verify: true`, plaintext `http://` remote_write/webhooks, unbounded `=~".*"` regexes, short `rate()` windows & `irate()` in alerts, missing `for:`, duplicate or malformed recording rule names, missing `labels.severity`, missing `summary`/`description`/`runbook_url`, unscoped `absent()`, `scrape_timeout >= scrape_interval`, dynamic `{{ $value }}` in alert summaries, and Alertmanager `send_resolved: false` / missing `group_by`.
- **Inline suppressions & CI-native output**: Supports `# alertvet:ignore AV006`, `# alertvet:ignore-file AV013`, Table, JSON, and **SARIF 2.1.0** with CWE tags.

## Install

```bash
go install github.com/zhaizhoux/alertvet/cmd/alertvet@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/alertvet.git
cd alertvet
go build -o alertvet ./cmd/alertvet
```

## Quick Start

```bash
alertvet --demo
alertvet ./monitoring/prometheus/
alertvet --format sarif --fail-on medium alerts.yml > alertvet.sarif
cat alerts.yml | alertvet -
```

### Real CLI Output (`alertvet --demo --fail-on none`)

```text
CRITICAL AV001 demo/prometheus-alerts.yml:7  Hardcoded credential in "bearer_token"; use a `*_file` reference instead
         fix: Use *_file directives (e.g. bearer_token_file, password_file, api_url_file) pointing to 0600 secret mounts.
CRITICAL AV002 demo/prometheus-alerts.yml:9  `insecure_skip_verify: true` disables TLS certificate verification
         fix: Set insecure_skip_verify: false and trust the CA via ca_file.
HIGH     AV003 demo/prometheus-alerts.yml:6  Plaintext `http://` endpoint used in remote/webhook config (`- url: http://metrics.example.invalid/api/v1/write`)
         fix: Use https:// endpoints for remote_write, remote_read, and webhook_configs.
HIGH     AV007 demo/prometheus-alerts.yml:14  Recording rule "api_errors" does not follow `level:metric:operations` convention
         fix: Ensure every alert/record name is unique and name recording rules as `level:metric:operations` (at least two colons).
HIGH     AV004 demo/prometheus-alerts.yml:15  Rule "api_errors" uses unbounded wildcard regex matcher (=~ ".*" / ".+")
         fix: Remove redundant `=~ ".*"` matchers or replace `=~ ".+"` with `!= ""` or an explicit anchored regex.
HIGH     AV005 demo/prometheus-alerts.yml:15  Rule "api_errors" uses short rate() window [15s] (< 1m)
         fix: Use `rate(...[5m])` (at least 4x scrape_interval) instead of `irate()` or sub-minute windows in alerts.
HIGH     AV006 demo/prometheus-alerts.yml:16  Alert "ApiErrorSpike" has no non-zero `for:` stabilization window
         fix: Add a stabilization window such as `for: 5m` to every alerting rule.
HIGH     AV005 demo/prometheus-alerts.yml:17  Alert "ApiErrorSpike" uses irate() which reacts to single-scrape spikes and causes flapping
         fix: Use `rate(...[5m])` (at least 4x scrape_interval) instead of `irate()` or sub-minute windows in alerts.
HIGH     AV006 demo/prometheus-alerts.yml:24  Alert "MissingTargets" has no non-zero `for:` stabilization window
         fix: Add a stabilization window such as `for: 5m` to every alerting rule.
MEDIUM   AV012 demo/prometheus-alerts.yml:3  scrape_timeout (20s) is >= scrape_interval (15s)
         fix: Ensure `scrape_timeout` is strictly less than `scrape_interval` (e.g. timeout 10s, interval 15s).
MEDIUM   AV009 demo/prometheus-alerts.yml:16  Alert "ApiErrorSpike" is missing annotations: description
         fix: Add clear `summary` and `description` annotations to every alerting rule.
MEDIUM   AV010 demo/prometheus-alerts.yml:16  Critical alert "ApiErrorSpike" is missing `annotations.runbook_url`
         fix: Add `runbook_url: https://...` under `annotations:` for critical/page alerts.
MEDIUM   AV008 demo/prometheus-alerts.yml:22  Alert "MissingTargets" is missing `labels.severity`
         fix: Add `labels: { severity: critical|warning|info }` to the alerting rule.
MEDIUM   AV009 demo/prometheus-alerts.yml:22  Alert "MissingTargets" is missing annotations: summary, description
         fix: Add clear `summary` and `description` annotations to every alerting rule.
MEDIUM   AV011 demo/prometheus-alerts.yml:23  Rule "MissingTargets" calls absent() without explicit label matchers
         fix: Scope `absent()` to a specific job or service selector, e.g. `absent(up{job="api"})`.
LOW      AV013 demo/prometheus-alerts.yml:21  Alert "ApiErrorSpike" embeds dynamic `{{ $value }}` in `annotations.summary`
         fix: Move formatted `{{ $value | humanize }}` to `description` and keep `summary` stable.

Summary: 1 file(s) scanned (3 rule(s)), 16 issue(s) (critical=2 high=7 medium=6 low=1)
```

## Rules (`alertvet --list-rules`)

| ID | Severity | Category | CWE | Check |
| --- | --- | --- | --- | --- |
| `AV001` | CRITICAL | secrets | CWE-798 | Hardcoded credential or webhook secret in Prometheus/Alertmanager YAML |
| `AV002` | CRITICAL | tls | CWE-295 | `insecure_skip_verify: true` disables TLS verification |
| `AV003` | HIGH | tls | CWE-319 | Plaintext `http://` URL used for `remote_write`, `remote_read`, or webhook receiver |
| `AV004` | HIGH | promql | CWE-400 | Unbounded wildcard regex (`=~ ".*"` / `".+"`) in PromQL expression |
| `AV005` | HIGH | promql | - | Too-short `rate()` window (`<1m`) or `irate()` used inside alerting rule |
| `AV006` | HIGH | reliability | - | Alerting rule missing `for:` duration (or `for: 0s`) |
| `AV007` | HIGH | hygiene | - | Duplicate alert/record name or recording rule violates `level:metric:operations` convention |
| `AV008` | MEDIUM | routing | - | Alerting rule missing `labels.severity` |
| `AV009` | MEDIUM | ops | - | Alerting rule missing `annotations.summary` or `annotations.description` |
| `AV010` | MEDIUM | ops | - | Critical/page alert missing `annotations.runbook_url` |
| `AV011` | MEDIUM | promql | - | PromQL `absent()` called without explicit label matchers |
| `AV012` | MEDIUM | config | - | `scrape_timeout` is greater than or equal to `scrape_interval` |
| `AV013` | LOW | ops | - | Alert `summary` embeds raw `{{ $value }}` (breaks grouping/deduplication) |
| `AV014` | LOW | routing | - | Alertmanager receiver disables `send_resolved: false` or route lacks `group_by` |

## License

MIT
