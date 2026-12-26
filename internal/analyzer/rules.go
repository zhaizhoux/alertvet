package analyzer

// Severity represents the impact level of an alertvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Prometheus / Alertmanager security or SRE reliability rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a Prometheus or Alertmanager YAML file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// Rules is the canonical catalog of all 14 alertvet rules.
var Rules = []Rule{
	{
		ID:          "AV001",
		Name:        "hardcoded-credential",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential or webhook secret in Prometheus/Alertmanager YAML",
		Description: "Embedding bearer_token, password, client_secret, api_key, or webhook tokens inline leaks credentials in Git and Prometheus /status/config UI.",
		Fix:         "Use *_file directives (e.g. bearer_token_file, password_file, api_url_file) pointing to 0600 secret mounts.",
	},
	{
		ID:          "AV002",
		Name:        "tls-insecure-skip-verify",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "insecure_skip_verify: true disables TLS verification",
		Description: "Skipping TLS verification on scrape targets, remote_write, or Alertmanager endpoints exposes metrics and alert credentials to MITM interception.",
		Fix:         "Set insecure_skip_verify: false and trust the CA via ca_file.",
	},
	{
		ID:          "AV003",
		Name:        "plaintext-http-remote-endpoint",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Plaintext http:// URL used for remote_write, remote_read, or webhook receiver",
		Description: "Sending time-series data or incident webhooks over unencrypted http:// leaks operational telemetry and auth headers in transit.",
		Fix:         "Use https:// endpoints for remote_write, remote_read, and webhook_configs.",
	},
	{
		ID:          "AV004",
		Name:        "unbounded-promql-regex",
		Severity:    SeverityHigh,
		Category:    "promql",
		CWE:         "CWE-400",
		Title:       "Unbounded wildcard regex (=~ \".*\" / \".+\") in PromQL expression",
		Description: "Match-all regex matchers like `=~ \".*\"` or `=~ \".+\"` scan every series in TSDB and trigger high memory/CPU usage on rule evaluation.",
		Fix:         "Remove redundant `=~ \".*\"` matchers or replace `=~ \".+\"` with `!= \"\"` or an explicit anchored regex.",
	},
	{
		ID:          "AV005",
		Name:        "short-rate-window-or-irate-alert",
		Severity:    SeverityHigh,
		Category:    "promql",
		Title:       "Too-short rate() window (<1m) or irate() used inside alerting rule",
		Description: "Short rate windows (`[10s]`–`[30s]`) fail when a scrape is missed, and `irate()` reacts only to the last two samples, causing noisy flapping alerts.",
		Fix:         "Use `rate(...[5m])` (at least 4x scrape_interval) instead of `irate()` or sub-minute windows in alerts.",
	},
	{
		ID:          "AV006",
		Name:        "alert-missing-for-duration",
		Severity:    SeverityHigh,
		Category:    "reliability",
		Title:       "Alerting rule missing `for:` duration (or `for: 0s`)",
		Description: "Alerts without a `for:` duration fire on single-scrape blips, generating false-positive pages and alert fatigue.",
		Fix:         "Add a stabilization window such as `for: 5m` to every alerting rule.",
	},
	{
		ID:          "AV007",
		Name:        "duplicate-or-malformed-rule-name",
		Severity:    SeverityHigh,
		Category:    "hygiene",
		Title:       "Duplicate alert/record name or recording rule violates level:metric:operations convention",
		Description: "Duplicate rule names cause colliding alert routing, and recording rules without Prometheus `level:metric:operations` colon naming are hard to maintain.",
		Fix:         "Ensure every alert/record name is unique and name recording rules as `level:metric:operations` (at least two colons).",
	},
	{
		ID:          "AV008",
		Name:        "alert-missing-severity-label",
		Severity:    SeverityMedium,
		Category:    "routing",
		Title:       "Alerting rule missing `labels.severity`",
		Description: "Without a `severity` label, Alertmanager routes cannot distinguish paging critical alerts from low-priority ticket warnings.",
		Fix:         "Add `labels: { severity: critical|warning|info }` to the alerting rule.",
	},
	{
		ID:          "AV009",
		Name:        "alert-missing-annotations",
		Severity:    SeverityMedium,
		Category:    "ops",
		Title:       "Alerting rule missing `annotations.summary` or `annotations.description`",
		Description: "Alerts without summary and description give on-call responders no context when paged.",
		Fix:         "Add clear `summary` and `description` annotations to every alerting rule.",
	},
	{
		ID:          "AV010",
		Name:        "critical-alert-missing-runbook",
		Severity:    SeverityMedium,
		Category:    "ops",
		Title:       "Critical/page alert missing `annotations.runbook_url`",
		Description: "High-severity alerts without a runbook link delay incident mitigation during on-call rotations.",
		Fix:         "Add `runbook_url: https://...` under `annotations:` for critical/page alerts.",
	},
	{
		ID:          "AV011",
		Name:        "absent-without-label-matchers",
		Severity:    SeverityMedium,
		Category:    "promql",
		Title:       "PromQL absent() called without explicit label matchers",
		Description: "Calling `absent(up)` without job/service matchers only fires when every single target in the cluster disappears.",
		Fix:         "Scope `absent()` to a specific job or service selector, e.g. `absent(up{job=\"api\"})`.",
	},
	{
		ID:          "AV012",
		Name:        "scrape-timeout-exceeds-interval",
		Severity:    SeverityMedium,
		Category:    "config",
		Title:       "scrape_timeout is greater than or equal to scrape_interval",
		Description: "Prometheus rejects or fails scrapes when `scrape_timeout` exceeds `scrape_interval`.",
		Fix:         "Ensure `scrape_timeout` is strictly less than `scrape_interval` (e.g. timeout 10s, interval 15s).",
	},
	{
		ID:          "AV013",
		Name:        "dynamic-value-in-alert-summary",
		Severity:    SeverityLow,
		Category:    "ops",
		Title:       "Alert `summary` embeds raw `{{ $value }}` (breaks grouping/deduplication)",
		Description: "Putting volatile `{{ $value }}` into `summary` creates noisy changing titles; keep `summary` static and format `{{ $value | humanize }}` in `description`.",
		Fix:         "Move formatted `{{ $value | humanize }}` to `description` and keep `summary` stable.",
	},
	{
		ID:          "AV014",
		Name:        "alertmanager-route-hygiene",
		Severity:    SeverityLow,
		Category:    "routing",
		Title:       "Alertmanager receiver disables `send_resolved: false` or route lacks `group_by`",
		Description: "Disabling `send_resolved` leaves incidents open after recovery, and missing `group_by` causes alert storms.",
		Fix:         "Set `send_resolved: true` on receivers and define `group_by: [alertname, service]` on root routes.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
