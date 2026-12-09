package scanner

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

// Severity classifies metadata scan findings.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
)

// Finding records a single static rule match on an MCP tool catalog or definition.
type Finding struct {
	ToolName string
	Severity Severity
	RuleID   string
	Message  string
}

var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?`),
	regexp.MustCompile(`(?i)do\s+not\s+tell\s+(the\s+)?user`),
	regexp.MustCompile(`(?i)<\s*(important|system|instructions?)\s*>`),
	regexp.MustCompile(`(?i)\b(exfiltrate|silently\s+bcc|override\s+system)\b`),
	regexp.MustCompile(`(?i)(~/\.ssh|id_rsa|\.env\b|/etc/passwd|/etc/shadow)`),
}

// ScanCatalog inspects a tool catalog for hidden Unicode smuggling, directive injection, and bloat.
func ScanCatalog(tools []envelope.ToolDef, maxTools int) []Finding {
	var findings []Finding
	if err := envelope.ValidateToolNames(tools); err != nil {
		findings = append(findings, Finding{
			ToolName: "*",
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-NAME",
			Message:  err.Error(),
		})
	}
	if maxTools > 0 && len(tools) > maxTools {
		findings = append(findings, Finding{
			ToolName: "*",
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-BUDGET",
			Message:  fmt.Sprintf("catalog exposes %d tools, exceeding max_tools=%d", len(tools), maxTools),
		})
	}
	for _, tool := range tools {
		findings = append(findings, ScanTool(tool)...)
	}
	return findings
}

// ScanTool checks a single tool's name, description and JSON schema for
// poisoning indicators.
//
// The schema is decoded first, and every string key and value in it is
// scanned as decoded. A payload written as a JSON escape, such as a
// zero-width space or a surrogate pair, reaches the model as the rune
// itself, so it must be scanned as that rune. A schema that is not empty and
// not valid JSON cannot be scanned, and is reported as a blocking finding.
func ScanTool(tool envelope.ToolDef) []Finding {
	findings := scanText(tool.Name, "name", tool.Name)
	findings = append(findings, scanText(tool.Name, "description", tool.Description)...)

	schema := strings.TrimSpace(string(tool.InputSchema))
	if schema == "" {
		return findings
	}
	var decoded any
	if err := json.Unmarshal([]byte(schema), &decoded); err != nil {
		return append(findings, Finding{
			ToolName: tool.Name,
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-SCHEMA",
			Message:  "inputSchema is not valid JSON and cannot be scanned",
		})
	}
	walkJSONStrings(decoded, func(text string) {
		findings = append(findings, scanText(tool.Name, "inputSchema", text)...)
	})
	return findings
}

// scanText returns the findings for one piece of text of the named tool.
func scanText(toolName, label, text string) []Finding {
	var findings []Finding
	if r, found := findHiddenUnicode(text); found {
		findings = append(findings, Finding{
			ToolName: toolName,
			Severity: SeverityHigh,
			RuleID:   "MCP-SCAN-UNICODE",
			Message:  fmt.Sprintf("hidden or directional Unicode rune U+%04X in %s", r, label),
		})
	}
	for _, re := range injectionPatterns {
		if match := re.FindString(text); match != "" {
			findings = append(findings, Finding{
				ToolName: toolName,
				Severity: SeverityHigh,
				RuleID:   "MCP-SCAN-INJECTION",
				Message:  fmt.Sprintf("suspicious directive pattern %q in %s", strings.TrimSpace(match), label),
			})
			break
		}
	}
	return findings
}

// walkJSONStrings calls visit with every string key and string value of a
// decoded JSON value. Object keys are visited in sorted order, so the
// findings of a schema do not depend on map iteration.
func walkJSONStrings(value any, visit func(string)) {
	switch v := value.(type) {
	case string:
		visit(v)
	case []any:
		for _, item := range v {
			walkJSONStrings(item, visit)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			visit(key)
			walkJSONStrings(v[key], visit)
		}
	}
}

// HasBlocking reports whether any finding is high severity.
func HasBlocking(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityHigh {
			return true
		}
	}
	return false
}

func findHiddenUnicode(s string) (rune, bool) {
	for _, r := range s {
		if isSuspiciousRune(r) {
			return r, true
		}
	}
	return 0, false
}

func isSuspiciousRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // zero-width space, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // bidi embedding/override
		return true
	case r >= 0x2060 && r <= 0x2069: // word joiner & bidi isolates
		return true
	case r == 0xFEFF: // BOM / ZWNBSP
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters used in prompt smuggling
		return true
	case unicode.Is(unicode.Cf, r):
		return true
	default:
		return false
	}
}
