package report

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExitCode(t *testing.T) {
	finding := []Finding{{}}
	for _, tc := range []struct {
		complete bool
		findings []Finding
		install  int
		want     int
	}{
		{true, nil, 0, ExitOK},
		{true, nil, 7, ExitInstallFailed},
		{true, finding, 7, ExitFindings},
		{false, finding, 7, ExitUnreliable},
	} {
		r := Report{Complete: tc.complete, Findings: tc.findings, InstallExitCode: tc.install}
		if got := r.ExitCode(); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
}

func TestRedactArgs(t *testing.T) {
	const s = "S3CRETvalue123"
	npm := "npm_" + strings.Repeat("a1B2", 9)
	for _, args := range [][]string{
		{"--token", s}, {"--token=" + s}, {"-password", s}, {"--//r.example/:_authToken=" + s},
		{"curl", "-H", "Authorization: Bearer " + s}, {"https://user:" + s + "@host/x"},
		{"https://" + s + "@host/x"}, {"sh", "-c", "API_KEY='" + s + "' run"}, {"sh", "-c", `{"secret": "` + s + `"}`},
		{"AWS_SECRET_ACCESS_KEY=" + s},
	} {
		if got := strings.Join(RedactArgs(args), " "); strings.Contains(got, s) || !strings.Contains(got, redacted) {
			t.Errorf("%q became %q", args, got)
		}
	}
	if got := RedactArgs([]string{"echo", "x" + "/" + npm}); strings.Contains(got[1], npm) {
		t.Errorf("npm token kept: %q", got)
	}
	plain := []string{"npm", "install", "left-pad", "--save-dev", "https://a.example/x@1.0", "js-tokens", "git+ssh://host/a"}
	if got := RedactArgs(plain); strings.Join(got, " ") != strings.Join(plain, " ") {
		t.Errorf("ordinary arguments changed: %q", got)
	}
}

// Fails if a format is added to tokenFormats but not to mayHoldToken.
func TestRedactTokensCoversEveryFormat(t *testing.T) {
	long := strings.Repeat("a1B2", 10)
	samples := []string{
		"npm_" + long, "ghp_" + long, "gho_" + long, "github_pat_" + long, "glpat-" + long, "xoxb-" + long,
		"AKIAABCDEFGHIJKLMNOP", "ASIAABCDEFGHIJKLMNOP", "sk-" + long, "AIza" + long[:35], "eyJ" + long + "." + long + "." + long,
	}
	for _, format := range tokenFormats {
		if !slices.ContainsFunc(samples, regexp.MustCompile(format).MatchString) {
			t.Errorf("no sample for %s; add one here", format)
		}
	}
	for _, token := range samples {
		for _, s := range []string{token, "/home/dev/" + token + "/x", "a " + token} {
			if got := redactTokens(s); strings.Contains(got, token) || !strings.Contains(got, redacted) {
				t.Errorf("%q became %q", s, got)
			}
		}
	}
}

func TestPrintEscapesAndRoundTrips(t *testing.T) {
	r := New("test", []string{"npm", "install", "\x1b]0;evil\x07"})
	r.Findings = append(r.Findings, Finding{
		Rule: "sensitive-read", Severity: High, Target: "/x/\x1b[2J\u202e\xff", Process: []string{"npm", "a\nFake line"}, Count: 1,
	})
	r.Redact([]string{"npm", "install", "\x1b]0;evil\x07"})
	data, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, rep := range []*Report{r, loaded} {
		var out bytes.Buffer
		rep.Print(&out)
		if strings.ContainsAny(out.String(), "\x1b\x07\u202e") || !utf8.Valid(out.Bytes()) || strings.Contains(out.String(), "\nFake line") {
			t.Errorf("unescaped output: %q", out.String())
		}
	}
}

func TestWordingNeverClaimsSafety(t *testing.T) {
	var out bytes.Buffer
	New("test", []string{"npm", "ci"}).Print(&out)
	text := out.String()
	if !strings.Contains(text, "No findings observed.") || !strings.Contains(text, Limits[0]) {
		t.Errorf("missing wording: %s", text)
	}
	if strings.Count(strings.ToLower(text), "safe") != 1 {
		t.Errorf("only the limits may use the word safe: %s", text)
	}
}

func TestLoadRejectsOtherJSON(t *testing.T) {
	for _, s := range []string{"", "[]", "{}", `{"a":1}`} {
		if _, err := Load(strings.NewReader(s)); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}
