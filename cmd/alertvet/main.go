package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/alertvet/internal/analyzer"
	"github.com/zhaizhoux/alertvet/internal/report"
)

const version = "0.1.0"

const demoProm = `global:
  scrape_interval: 15s
  scrape_timeout: 20s

remote_write:
  - url: http://metrics.example.invalid/api/v1/write
    bearer_token: "demo-token-value-99"
    tls_config:
      insecure_skip_verify: true

groups:
  - name: api.rules
    rules:
      - record: api_errors
        expr: rate(http_requests_total{path=~".*"}[15s])
      - alert: ApiErrorSpike
        expr: irate(http_requests_total{status="500"}[5m]) > 5
        labels:
          severity: critical
        annotations:
          summary: "500 rate spiked to {{ $value }}"
      - alert: MissingTargets
        expr: absent(up)
        for: 0s
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("alertvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above severity: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. AV013,AV014)")
	listRules := fs.Bool("list-rules", false, "Print all built-in rules and exit")
	demo := fs.Bool("demo", false, "Run against a built-in insecure sample Prometheus config & rules")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "alertvet %s — Zero-dependency security & PromQL pitfall linter for Prometheus/Alertmanager\n\n", version)
		fmt.Fprintf(stderr, "Usage:\n  alertvet [flags] [file|dir|- ...]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExamples:\n  alertvet --demo\n  alertvet ./monitoring/prometheus/\n  alertvet --format sarif --fail-on medium alerts.yml\n  cat alerts.yml | alertvet -\n")
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "alertvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			cwe := r.CWE
			if cwe == "" {
				cwe = "-"
			}
			fmt.Fprintf(stdout, "%-5s %-8s %-11s %-8s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, cwe, r.Title)
		}
		return 0
	}

	sev, ok := parseSeverity(*failOn)
	if !ok {
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (expected critical, high, medium, low, or none)\n", *failOn)
		return 2
	}

	ignoreMap := make(map[string]bool)
	for _, id := range strings.Split(*ignore, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			ignoreMap[id] = true
		}
	}
	opts := analyzer.Options{Ignore: ignoreMap}

	var res analyzer.Result
	var err error

	switch {
	case *demo:
		res = analyzer.AnalyzeContent("demo/prometheus-alerts.yml", demoProm, opts)
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		data, readErr := io.ReadAll(stdin)
		if readErr != nil {
			fmt.Fprintf(stderr, "error reading stdin: %v\n", readErr)
			return 2
		}
		res = analyzer.AnalyzeContent("stdin/alerts.yml", string(data), opts)
	default:
		paths := fs.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		res, err = analyzer.AnalyzePaths(paths, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 2
	}

	if res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseSeverity(s string) (analyzer.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return analyzer.SeverityCritical, true
	case "high":
		return analyzer.SeverityHigh, true
	case "medium":
		return analyzer.SeverityMedium, true
	case "low":
		return analyzer.SeverityLow, true
	case "none":
		return "", true
	default:
		return "", false
	}
}
