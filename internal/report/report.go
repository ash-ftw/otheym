// Package report defines the JSON report and prints it for people.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Exit codes. A higher code takes precedence over a lower one.
const (
	ExitOK            = 0
	ExitInstallFailed = 1
	ExitFindings      = 2
	ExitUnreliable    = 3
)

const (
	High   = "high"
	Medium = "medium"
)

// Limits is included in every report, so that a clean one is not read as proof.
var Limits = []string{
	"No findings does not mean a package is safe.",
	"Code that runs only when the package is imported or started later was not observed.",
	"Work handed to another service, and data sent through an allowed host or DNS, cannot be seen.",
	"Otheym only warns. It did not block anything that is listed here.",
}

// Report is the JSON document. It never contains file contents.
type Report struct {
	Otheym            string       `json:"otheym_version"`
	Command           string       `json:"command"`
	Directory         string       `json:"directory,omitempty"`
	Started           time.Time    `json:"started"`
	DurationMS        int64        `json:"duration_ms"`
	InstallExitCode   int          `json:"install_exit_code"`
	Complete          bool         `json:"complete"`
	IncompleteReasons []string     `json:"incomplete_reasons,omitempty"`
	LostEvents        uint64       `json:"lost_events"`
	Warnings          []string     `json:"warnings,omitempty"`
	Findings          []Finding    `json:"findings"`
	Processes         []Process    `json:"processes"`
	Files             []File       `json:"files"`
	Connections       []Connection `json:"connections"`
	Limits            []string     `json:"limits"`
}

// Finding is one action that matched a rule.
type Finding struct {
	Rule        string   `json:"rule"`
	Severity    string   `json:"severity"`
	Process     []string `json:"process"`
	Target      string   `json:"target"`
	Action      string   `json:"action"`
	Count       int      `json:"count"`
	Explanation string   `json:"explanation"`

	// The package whose script did this, if known. Confidence is high or
	// medium. This helps with debugging and proves nothing.
	Package           string `json:"package,omitempty"`
	PackageVersion    string `json:"package_version,omitempty"`
	PackageConfidence string `json:"package_confidence,omitempty"`
}

// Process is one program start. Parent refers to another ID, or is 0.
type Process struct {
	ID        int      `json:"id"`
	Parent    int      `json:"parent"`
	PID       uint32   `json:"pid"`
	Path      string   `json:"path"`
	Args      []string `json:"args"`
	Truncated bool     `json:"truncated,omitempty"`
}

// File is a path that a process opened, created or replaced.
type File struct {
	Process int    `json:"process"`
	Path    string `json:"path"`
	Access  string `json:"access"`
	Count   int    `json:"count"`
}

// Connection is a destination that a process contacted.
type Connection struct {
	Process     int    `json:"process"`
	Protocol    string `json:"protocol"`
	Destination string `json:"destination"`
	// Hosts are the names looked up during the run that gave this address.
	Hosts   []string `json:"hosts,omitempty"`
	Allowed bool     `json:"allowed"`
	Count   int      `json:"count"`
}

// New returns a report that is complete until something marks it otherwise.
func New(version string, command []string) *Report {
	return &Report{
		Otheym: version, Command: strings.Join(command, " "), Complete: true, Limits: Limits,
		Findings: []Finding{}, Processes: []Process{}, Files: []File{}, Connections: []Connection{},
	}
}

// Incomplete records why the run cannot be relied on.
func (r *Report) Incomplete(reason string) {
	r.Complete = false
	r.IncompleteReasons = append(r.IncompleteReasons, reason)
}

// ExitCode applies the documented precedence.
func (r *Report) ExitCode() int {
	switch {
	case !r.Complete:
		return ExitUnreliable
	case len(r.Findings) > 0:
		return ExitFindings
	case r.InstallExitCode != 0:
		return ExitInstallFailed
	}
	return ExitOK
}

// Redact removes tokens from everything that untrusted code can influence.
func (r *Report) Redact(command []string) {
	r.Command = strings.Join(RedactArgs(command), " ")
	r.Directory = redactTokens(r.Directory)
	for i := range r.Processes {
		r.Processes[i].Path = redactTokens(r.Processes[i].Path)
		r.Processes[i].Args = RedactArgs(r.Processes[i].Args)
	}
	for i := range r.Files {
		r.Files[i].Path = redactTokens(r.Files[i].Path)
	}
	for i := range r.Connections {
		c := &r.Connections[i]
		c.Destination = redactTokens(c.Destination)
		for j := range c.Hosts {
			c.Hosts[j] = redactTokens(c.Hosts[j])
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Target = redactTokens(f.Target)
		f.Package = redactTokens(f.Package)
		f.PackageVersion = redactTokens(f.PackageVersion)
		for j := range f.Process {
			f.Process[j] = redactTokens(f.Process[j])
		}
	}
}

// JSON encodes the report.
func (r *Report) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	return append(b, '\n'), err
}

// Load decodes a report written by JSON.
func Load(rd io.Reader) (*Report, error) {
	var r Report
	dec := json.NewDecoder(rd)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("not an Otheym report: %w", err)
	}
	if r.Otheym == "" {
		return nil, fmt.Errorf("not an Otheym report: otheym_version is missing")
	}
	return &r, nil
}

// Print writes the summary. Every string that could come from a package is
// escaped, so that it cannot control the terminal.
func (r *Report) Print(w io.Writer) {
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	p("")
	p("Otheym report")
	p("  Command:   %s", clean(r.Command))
	if r.InstallExitCode == 0 {
		p("  Install:   finished in %.1fs", float64(r.DurationMS)/1000)
	} else {
		p("  Install:   failed with exit code %d", r.InstallExitCode)
	}
	p("  Recorded:  %d program starts, %d files, %d connections", len(r.Processes), len(r.Files), len(r.Connections))

	if !r.Complete {
		p("")
		p("INCOMPLETE: do not rely on this result.")
		for _, reason := range r.IncompleteReasons {
			p("  - %s", clean(reason))
		}
	}
	for i, warning := range r.Warnings {
		if i == 0 {
			p("")
			p("Warnings")
		}
		p("  - %s", clean(warning))
	}

	p("")
	switch n := len(r.Findings); n {
	case 0:
		p("No findings observed.")
	case 1:
		p("1 finding")
	default:
		p("%d findings", n)
	}
	for _, severity := range []string{High, Medium} {
		for _, f := range r.Findings {
			if f.Severity == severity {
				printFinding(p, f)
			}
		}
	}

	p("")
	p("Limits")
	for _, l := range Limits {
		p("  - %s", l)
	}
}

func printFinding(p func(string, ...any), f Finding) {
	times := ""
	if f.Count > 1 {
		times = fmt.Sprintf(" (%d times)", f.Count)
	}
	names := make([]string, len(f.Process))
	for i, n := range f.Process {
		names[i] = clean(n)
	}
	p("")
	p("  [%s] %s: %s%s", clean(f.Severity), clean(f.Rule), clean(f.Target), times)
	p("    %s", clean(f.Explanation))
	if f.Package != "" {
		name, unsure := f.Package, ""
		if f.PackageVersion != "" {
			name += "@" + f.PackageVersion
		}
		if f.PackageConfidence != High {
			unsure = " (probably)"
		}
		p("    Package: %s%s", clean(name), unsure)
	}
	p("    Process: %s", strings.Join(names, " > "))
}

// clean quotes a string that holds control, formatting or invalid characters.
func clean(s string) string {
	for _, c := range s {
		if c == unicode.ReplacementChar || !unicode.IsPrint(c) {
			return strconv.Quote(s)
		}
	}
	return s
}
