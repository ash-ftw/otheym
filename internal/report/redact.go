package report

import (
	"regexp"
	"strings"
)

const redacted = "[redacted]"

const secretWord = `(?:token|passw(?:or)?d|passphrase|secret|credential|api[-_]?key|access[-_]?key|private[-_]?key|_auth)`

// tokenFormats identify themselves wherever they appear.
var tokenFormats = []string{
	`\bnpm_[A-Za-z0-9]{30,}`,
	`\bgh[a-z]_[A-Za-z0-9]{30,}`,
	`\bgithub_pat_[A-Za-z0-9_]{30,}`,
	`\bglpat-[A-Za-z0-9_-]{20,}`,
	`\bxox[a-z]-[A-Za-z0-9-]{10,}`,
	`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`,
	`\bsk-[A-Za-z0-9_-]{20,}`,
	`\bAIza[A-Za-z0-9_-]{35}`,
	`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`,
}

var (
	knownTokens = regexp.MustCompile(strings.Join(tokenFormats, "|"))

	urlUser    = regexp.MustCompile(`(://)[^/\s@'"]+@`)
	authScheme = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._~-]{6,}`)
	assignment = regexp.MustCompile(`(?i)([\w.-]*` + secretWord + `[\w.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"'&;,]+)`)
	secretFlag = regexp.MustCompile(`(?i)^--?[\w.:/@-]*` + secretWord + `[\w-]*$`)
)

// tokenMarks holds a part of every format in tokenFormats, except gh[a-z]_.
var tokenMarks = []string{"npm_", "github_pat_", "glpat-", "xox", "AKIA", "ASIA", "sk-", "AIza", "eyJ"}

// mayHoldToken rules out most strings without the slow regular expression. Keep
// in step with tokenFormats, or a token could stay in the report.
func mayHoldToken(s string) bool {
	for _, mark := range tokenMarks {
		if strings.Contains(s, mark) {
			return true
		}
	}
	for i := 0; i+3 < len(s); i++ {
		if s[i] == 'g' && s[i+1] == 'h' && s[i+3] == '_' {
			return true
		}
	}
	return false
}

func redactTokens(s string) string {
	if !mayHoldToken(s) {
		return s
	}
	return knownTokens.ReplaceAllString(s, redacted)
}

// RedactArgs hides likely secrets in a command line. It prefers hiding too much.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	hideNext := false
	for i, a := range args {
		if hideNext && !strings.HasPrefix(a, "-") {
			out[i] = redacted
			hideNext = false
			continue
		}
		hideNext = secretFlag.MatchString(a)
		a = redactTokens(a)
		a = urlUser.ReplaceAllString(a, "${1}"+redacted+"@")
		a = authScheme.ReplaceAllString(a, "${1} "+redacted)
		out[i] = assignment.ReplaceAllString(a, "${1}"+redacted)
	}
	return out
}
