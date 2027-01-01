package report

import (
	"regexp"
	"strings"
)

const redacted = "[redacted]"

const secretWord = `(?:token|passw(?:or)?d|passphrase|secret|credential|api[-_]?key|access[-_]?key|private[-_]?key|_auth)`

var (
	// Formats that identify themselves wherever they appear.
	knownTokens = regexp.MustCompile(strings.Join([]string{
		`\bnpm_[A-Za-z0-9]{30,}`,
		`\bgh[a-z]_[A-Za-z0-9]{30,}`,
		`\bgithub_pat_[A-Za-z0-9_]{30,}`,
		`\bglpat-[A-Za-z0-9_-]{20,}`,
		`\bxox[a-z]-[A-Za-z0-9-]{10,}`,
		`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`,
		`\bsk-[A-Za-z0-9_-]{20,}`,
		`\bAIza[A-Za-z0-9_-]{35}`,
		`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`,
	}, "|"))

	urlUser    = regexp.MustCompile(`(://)[^/\s@'"]+@`)
	authScheme = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._~-]{6,}`)
	assignment = regexp.MustCompile(`(?i)([\w.-]*` + secretWord + `[\w.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"'&;,]+)`)
	secretFlag = regexp.MustCompile(`(?i)^--?[\w.:/@-]*` + secretWord + `[\w-]*$`)
)

func redactTokens(s string) string {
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
