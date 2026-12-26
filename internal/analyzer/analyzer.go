package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings across all scanned Prometheus/Alertmanager files.
type Result struct {
	FilesScanned int       `json:"files_scanned"`
	RulesScanned int       `json:"rules_scanned"`
	Findings     []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsPromYAML reports whether path looks like a Prometheus or Alertmanager YAML file.
func IsPromYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "prometheus") || strings.Contains(base, "alert") || strings.Contains(base, "rule") {
		return true
	}
	dir := strings.ToLower(filepath.ToSlash(filepath.Dir(path)))
	return strings.Contains(dir, "prometheus") || strings.Contains(dir, "alert") || strings.Contains(dir, "rules")
}

// AnalyzePaths scans files and directories recursively for Prometheus/Alertmanager YAML files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsPromYAML(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.RulesScanned += sub.RulesScanned
		res.Findings = append(res.Findings, sub.Findings...)
	}
	sortFindings(res.Findings)
	return res, nil
}

var (
	secretKeyRe     = regexp.MustCompile(`(?i)^\s*(bearer_token|password|client_secret|api_key|auth_password|auth_secret|routing_key|service_key|bot_token|slack_api_url|webhook_token)\s*:\s*(.+)$`)
	urlCredRe       = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	insecureTLSRe   = regexp.MustCompile(`(?i)^\s*insecure_skip_verify\s*:\s*true\b`)
	remoteURLHTTPRe = regexp.MustCompile(`(?i)^\s*(?:-\s*)?url\s*:\s*["']?http://`)
	unboundedRxRe   = regexp.MustCompile(`=~\s*["'](\.\*|\.\+)["']`)
	shortRateRe     = regexp.MustCompile(`(?i)\b(rate|increase)\s*\([^)]*\[(\d+)(s|ms)\]`)
	irateRe         = regexp.MustCompile(`(?i)\birate\s*\(`)
	absentNoLabelRe = regexp.MustCompile(`(?i)\babsent\s*\(\s*[a-zA-Z_:][a-zA-Z0-9_:]*\s*\)`)
	durRe           = regexp.MustCompile(`^(\d+)(ms|s|m|h|d)$`)
)

type ruleBlock struct {
	isAlert     bool
	name        string
	line        int
	expr        string
	exprLine    int
	forVal      string
	forLine     int
	hasFor      bool
	severity    string
	hasSummary  bool
	summaryVal  string
	summaryLine int
	hasDesc     bool
	hasRunbook  bool
}

// AnalyzeContent parses and audits a Prometheus config, Alertmanager config, or rule file.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var res Result
	res.FilesScanned = 1

	emit := func(ruleID string, line int, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		res.Findings = append(res.Findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	// Track sections for config-level checks
	inRemoteOrWebhook := false
	remoteIndent := -1
	inRoute := false
	routeLine := 0
	routeHasGroupBy := false
	scrapeIntervalSec := -1.0
	scrapeTimeoutSec := -1.0
	scrapeTimeoutLine := 0

	// Parse alert / record rule blocks
	var rules []*ruleBlock
	var cur *ruleBlock
	curIndent := -1
	subSection := "" // labels, annotations, expr

	flushRule := func() {
		if cur != nil {
			rules = append(rules, cur)
			cur = nil
			curIndent = -1
			subSection = ""
		}
	}

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(raw)

		// AV001: Hardcoded credentials
		if m := secretKeyRe.FindStringSubmatch(raw); m != nil {
			key := m[1]
			val := strings.TrimSpace(stripInlineComment(m[2]))
			if isLiteralSecret(val) {
				emit("AV001", lineNo, fmt.Sprintf("Hardcoded credential in %q; use a `*_file` reference instead", key))
			}
		} else if urlCredRe.MatchString(trimmed) {
			emit("AV001", lineNo, "Embedded credentials inside URL userinfo")
		}

		// AV002: insecure_skip_verify: true
		if insecureTLSRe.MatchString(raw) {
			emit("AV002", lineNo, "`insecure_skip_verify: true` disables TLS certificate verification")
		}

		// Track remote_write / remote_read / webhook_configs for AV003
		if strings.HasPrefix(trimmed, "remote_write:") || strings.HasPrefix(trimmed, "remote_read:") || strings.HasPrefix(trimmed, "webhook_configs:") {
			inRemoteOrWebhook = true
			remoteIndent = indent
		} else if inRemoteOrWebhook && indent <= remoteIndent && !strings.HasPrefix(trimmed, "-") {
			inRemoteOrWebhook = false
		}
		if inRemoteOrWebhook && remoteURLHTTPRe.MatchString(raw) && !strings.Contains(trimmed, "http://localhost") && !strings.Contains(trimmed, "http://127.0.0.1") {
			emit("AV003", lineNo, fmt.Sprintf("Plaintext `http://` endpoint used in remote/webhook config (`%s`)", trimmed))
		}

		// Track scrape_interval & scrape_timeout for AV012
		if strings.HasPrefix(trimmed, "scrape_interval:") {
			if sec, ok := parseDurationSec(strings.TrimSpace(strings.TrimPrefix(trimmed, "scrape_interval:"))); ok {
				scrapeIntervalSec = sec
			}
		}
		if strings.HasPrefix(trimmed, "scrape_timeout:") {
			if sec, ok := parseDurationSec(strings.TrimSpace(strings.TrimPrefix(trimmed, "scrape_timeout:"))); ok {
				scrapeTimeoutSec = sec
				scrapeTimeoutLine = lineNo
			}
		}

		// Track Alertmanager route & send_resolved for AV014
		if strings.HasPrefix(trimmed, "route:") && indent == 0 {
			inRoute = true
			routeLine = lineNo
		} else if inRoute && indent == 0 && !strings.HasPrefix(trimmed, "route:") {
			inRoute = false
		}
		if inRoute && strings.HasPrefix(trimmed, "group_by:") {
			routeHasGroupBy = true
		}
		if strings.HasPrefix(trimmed, "send_resolved:") && strings.Contains(strings.ToLower(trimmed), "false") {
			emit("AV014", lineNo, "Alertmanager receiver sets `send_resolved: false`, leaving resolved incidents open")
		}

		// Rule item start (`- alert: Name` or `- record: Name`)
		if strings.HasPrefix(trimmed, "- alert:") {
			flushRule()
			name := cleanYAMLVal(strings.TrimPrefix(trimmed, "- alert:"))
			cur = &ruleBlock{isAlert: true, name: name, line: lineNo}
			curIndent = indent
			continue
		}
		if strings.HasPrefix(trimmed, "- record:") {
			flushRule()
			name := cleanYAMLVal(strings.TrimPrefix(trimmed, "- record:"))
			cur = &ruleBlock{isAlert: false, name: name, line: lineNo}
			curIndent = indent
			continue
		}

		if cur != nil {
			if indent <= curIndent && strings.HasPrefix(trimmed, "-") {
				flushRule()
				continue
			}
			if indent <= curIndent && !strings.HasPrefix(trimmed, "-") {
				flushRule()
				continue
			}

			// Multi-line expr continuation
			if subSection == "expr" && indent > curIndent+2 && !strings.Contains(trimmed, ":") {
				cur.expr += " " + trimmed
				continue
			}
			if subSection == "expr" && indent > curIndent+2 && !isRuleFieldKey(trimmed) {
				cur.expr += " " + trimmed
				continue
			}

			switch {
			case strings.HasPrefix(trimmed, "expr:"):
				val := strings.TrimSpace(strings.TrimPrefix(trimmed, "expr:"))
				cur.exprLine = lineNo
				if val == "|" || val == ">" || val == "|-" || val == ">-" {
					subSection = "expr"
				} else {
					cur.expr = cleanYAMLVal(val)
					subSection = ""
				}
			case strings.HasPrefix(trimmed, "for:"):
				cur.hasFor = true
				cur.forVal = cleanYAMLVal(strings.TrimPrefix(trimmed, "for:"))
				cur.forLine = lineNo
				subSection = ""
			case strings.HasPrefix(trimmed, "labels:"):
				subSection = "labels"
			case strings.HasPrefix(trimmed, "annotations:"):
				subSection = "annotations"
			default:
				if subSection == "labels" && strings.HasPrefix(trimmed, "severity:") {
					cur.severity = strings.ToLower(cleanYAMLVal(strings.TrimPrefix(trimmed, "severity:")))
				} else if subSection == "annotations" {
					if strings.HasPrefix(trimmed, "summary:") {
						cur.hasSummary = true
						cur.summaryVal = cleanYAMLVal(strings.TrimPrefix(trimmed, "summary:"))
						cur.summaryLine = lineNo
					} else if strings.HasPrefix(trimmed, "description:") {
						cur.hasDesc = true
					} else if strings.HasPrefix(trimmed, "runbook_url:") || strings.HasPrefix(trimmed, "runbook:") {
						cur.hasRunbook = true
					}
				}
			}
		}
	}
	flushRule()

	// AV012 check
	if scrapeIntervalSec > 0 && scrapeTimeoutSec >= scrapeIntervalSec {
		emit("AV012", scrapeTimeoutLine, fmt.Sprintf("scrape_timeout (%.0fs) is >= scrape_interval (%.0fs)", scrapeTimeoutSec, scrapeIntervalSec))
	}
	// AV014 root route group_by check
	if routeLine > 0 && !routeHasGroupBy {
		emit("AV014", routeLine, "Alertmanager root `route:` does not specify `group_by`")
	}

	// Evaluate parsed alerting & recording rules
	seenNames := make(map[string]int)
	res.RulesScanned = len(rules)
	for _, r := range rules {
		if prevLine, dup := seenNames[r.name]; dup && r.name != "" {
			emit("AV007", r.line, fmt.Sprintf("Duplicate rule name %q (previously defined at line %d)", r.name, prevLine))
		} else if r.name != "" {
			seenNames[r.name] = r.line
		}

		// PromQL expression checks (AV004, AV005, AV011)
		eLine := r.exprLine
		if eLine == 0 {
			eLine = r.line
		}
		if unboundedRxRe.MatchString(r.expr) {
			emit("AV004", eLine, fmt.Sprintf("Rule %q uses unbounded wildcard regex matcher (=~ \".*\" / \".+\")", r.name))
		}
		if m := shortRateRe.FindStringSubmatch(r.expr); m != nil {
			n, _ := strconv.Atoi(m[2])
			unit := strings.ToLower(m[3])
			if unit == "ms" || (unit == "s" && n < 60) {
				emit("AV005", eLine, fmt.Sprintf("Rule %q uses short %s() window [%s%s] (< 1m)", r.name, m[1], m[2], m[3]))
			}
		}
		if r.isAlert && irateRe.MatchString(r.expr) {
			emit("AV005", eLine, fmt.Sprintf("Alert %q uses irate() which reacts to single-scrape spikes and causes flapping", r.name))
		}
		if absentNoLabelRe.MatchString(r.expr) {
			emit("AV011", eLine, fmt.Sprintf("Rule %q calls absent() without explicit label matchers", r.name))
		}

		if !r.isAlert {
			// Recording rule naming: level:metric:operations (at least 2 colons)
			if strings.Count(r.name, ":") < 2 {
				emit("AV007", r.line, fmt.Sprintf("Recording rule %q does not follow `level:metric:operations` convention", r.name))
			}
			continue
		}

		// Alerting rule checks (AV006, AV008, AV009, AV010, AV013)
		if !r.hasFor || r.forVal == "" || r.forVal == "0" || r.forVal == "0s" || r.forVal == "0m" {
			line := r.line
			if r.forLine > 0 {
				line = r.forLine
			}
			emit("AV006", line, fmt.Sprintf("Alert %q has no non-zero `for:` stabilization window", r.name))
		}
		if r.severity == "" {
			emit("AV008", r.line, fmt.Sprintf("Alert %q is missing `labels.severity`", r.name))
		}
		if !r.hasSummary || !r.hasDesc {
			var missing []string
			if !r.hasSummary {
				missing = append(missing, "summary")
			}
			if !r.hasDesc {
				missing = append(missing, "description")
			}
			emit("AV009", r.line, fmt.Sprintf("Alert %q is missing annotations: %s", r.name, strings.Join(missing, ", ")))
		}
		if (r.severity == "critical" || r.severity == "page" || r.severity == "p1") && !r.hasRunbook {
			emit("AV010", r.line, fmt.Sprintf("Critical alert %q is missing `annotations.runbook_url`", r.name))
		}
		if r.hasSummary && strings.Contains(r.summaryVal, "$value") {
			emit("AV013", r.summaryLine, fmt.Sprintf("Alert %q embeds dynamic `{{ $value }}` in `annotations.summary`", r.name))
		}
	}

	sortFindings(res.Findings)
	return res
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func isRuleFieldKey(trimmed string) bool {
	for _, k := range []string{"expr:", "for:", "labels:", "annotations:", "keep_firing_for:"} {
		if strings.HasPrefix(trimmed, k) {
			return true
		}
	}
	return false
}

func cleanYAMLVal(v string) string {
	v = strings.TrimSpace(stripInlineComment(v))
	return strings.Trim(v, `"'`)
}

func stripInlineComment(v string) string {
	if idx := strings.Index(v, " #"); idx >= 0 {
		return v[:idx]
	}
	return v
}

func isLiteralSecret(v string) bool {
	clean := strings.Trim(strings.TrimSpace(v), `"'`)
	lower := strings.ToLower(clean)
	if clean == "" || strings.HasPrefix(clean, "$") || strings.Contains(clean, "{{") {
		return false
	}
	switch lower {
	case "null", "~", "none", "placeholder", "changeme":
		return false
	}
	return true
}

func parseDurationSec(raw string) (float64, bool) {
	v := cleanYAMLVal(raw)
	m := durRe.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	switch m[2] {
	case "ms":
		return n / 1000.0, true
	case "s":
		return n, true
	case "m":
		return n * 60, true
	case "h":
		return n * 3600, true
	case "d":
		return n * 86400, true
	}
	return 0, false
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		idx := strings.IndexByte(raw, '#')
		if idx < 0 {
			continue
		}
		comment := raw[idx+1:]
		lower := strings.ToLower(comment)
		if pos := strings.Index(lower, "alertvet:ignore-file"); pos >= 0 {
			for _, id := range parseRuleIDs(comment[pos+len("alertvet:ignore-file"):]) {
				fileIg[id] = true
			}
			continue
		}
		if pos := strings.Index(lower, "alertvet:ignore"); pos >= 0 {
			ids := parseRuleIDs(comment[pos+len("alertvet:ignore"):])
			if len(ids) == 0 {
				ids = []string{"*"}
			}
			if lineIg[i+1] == nil {
				lineIg[i+1] = make(map[string]bool)
			}
			for _, id := range ids {
				lineIg[i+1][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func parseRuleIDs(raw string) []string {
	raw = strings.TrimLeft(raw, ":= ")
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "AV") || p == "*" {
			out = append(out, p)
		}
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
