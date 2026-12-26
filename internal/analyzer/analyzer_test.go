package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestCleanPrometheusRulesZeroFindings(t *testing.T) {
	yml := `global:
  scrape_interval: 15s
  scrape_timeout: 10s

remote_write:
  - url: https://metrics.example.com/api/v1/write
    bearer_token_file: /run/secrets/prom_token
    tls_config:
      insecure_skip_verify: false

groups:
  - name: api.rules
    rules:
      - record: job:http_requests:rate5m
        expr: sum by (job) (rate(http_requests_total[5m]))
      - alert: HighErrorRate
        expr: sum by (job) (rate(http_requests_total{status=~"5.."}[5m])) > 0.05
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "High HTTP 5xx error rate on {{ $labels.job }}"
          description: "Error rate is {{ $value | humanizePercentage }} over the last 5m."
          runbook_url: "https://runbooks.example.com/high-error-rate"
`
	res := AnalyzeContent("alerts.yml", yml, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for clean rules, got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestInsecureConfigAndRulesTriggerAll14Rules(t *testing.T) {
	yml := `global:
  scrape_interval: 15s
  scrape_timeout: 20s

remote_write:
  - url: http://metrics.example.invalid/write
    bearer_token: "demo-token-value-99"
    tls_config:
      insecure_skip_verify: true

route:
  receiver: default

receivers:
  - name: default
    webhook_configs:
      - url: http://hooks.example.invalid/alert
        send_resolved: false

groups:
  - name: broken.rules
    rules:
      - record: bad_recording_name
        expr: rate(http_requests_total{path=~".*"}[15s])
      - alert: FlappyAlert
        expr: irate(http_requests_total[5m]) > 10
        labels:
          severity: critical
        annotations:
          summary: "Error rate spiked to {{ $value }}"
      - alert: FlappyAlert
        expr: absent(up)
        for: 0s
`
	res := AnalyzeContent("prometheus.yml", yml, Options{})
	want := []string{
		"AV001", "AV002", "AV003", "AV004", "AV005", "AV006", "AV007",
		"AV008", "AV009", "AV010", "AV011", "AV012", "AV013", "AV014",
	}
	for _, id := range want {
		if !hasRule(res.Findings, id) {
			t.Errorf("expected rule %s to trigger; findings=%+v", id, res.Findings)
		}
	}
}

func TestDirectoryDiscoveryAndInlineIgnore(t *testing.T) {
	dir := t.TempDir()
	yml := `# alertvet:ignore-file AV009
tls_config:
  insecure_skip_verify: true # alertvet:ignore AV002
`
	if err := os.WriteFile(filepath.Join(dir, "prometheus.yml"), []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %+v", res)
	}
}
