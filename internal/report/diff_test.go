package report

import (
	"bytes"
	"strings"
	"testing"
)

// install returns a report of npm running one script in dir.
func install(dir string) *Report {
	r := New("test", []string{"npm", "install", "x"})
	r.Directory = dir
	r.Processes = []Process{
		{ID: 1, PID: 10, Path: "/usr/bin/env", Args: []string{"env", "node", "/usr/bin/npm"}},
		{ID: 2, PID: 10, Path: "/usr/bin/node", Args: []string{"node", "/usr/bin/npm"}},
		{ID: 3, Parent: 2, PID: 11, Path: "/bin/sh", Args: []string{"sh", "-c", "node a.js"}},
	}
	return r
}

func TestCompareIgnoresNoise(t *testing.T) {
	old, new := install("/home/dev/a"), install("/home/dev/b")
	old.Files = []File{
		{Process: 2, Path: "/home/dev/.npm/_logs/1.log", Access: "write"},
		{Process: 3, Path: "/home/dev/a/node_modules/x/build/1.node", Access: "write"},
		{Process: 3, Path: "/tmp/cc1a2b.s", Access: "write"},
		{Process: 3, Path: "/home/dev/.cache/x-v1.2.3-9428-78a6b41f2ed5d.tmp", Access: "write"},
	}
	new.Files = []File{
		{Process: 2, Path: "/home/dev/.npm/_logs/2.log", Access: "write"},
		{Process: 3, Path: "/home/dev/b/node_modules/x/build/2.node", Access: "write"},
		{Process: 3, Path: "/tmp/ccZZ9.s", Access: "write"},
		{Process: 3, Path: "/home/dev/.cache/x-v1.3.0-9999-11a6b41f2ed5d.tmp", Access: "write"},
		{Process: 3, Path: "/usr/lib/new.so", Access: "read"},
	}
	old.Connections = []Connection{{Process: 3, Protocol: "tcp", Destination: "192.0.2.1:443", Hosts: []string{"cdn.example"}}}
	new.Connections = []Connection{{Process: 3, Protocol: "tcp", Destination: "192.0.2.9:443", Hosts: []string{"cdn.example"}}}

	d := Compare(old, new)
	if d.ExitCode() != ExitOK || d.Gone != 0 {
		t.Errorf("got %+v", d)
	}
}

func TestCompareFindsNewBehaviour(t *testing.T) {
	old, new := install("/home/dev/a"), install("/home/dev/b")
	old.Connections = []Connection{{Process: 3, Protocol: "tcp", Destination: "192.0.2.1:443", Hosts: []string{"cdn.example"}}}
	old.Files = []File{{Process: 3, Path: "/home/dev/.old", Access: "read"}}
	new.Processes = append(new.Processes, Process{ID: 4, Parent: 3, PID: 12, Path: "/usr/bin/curl", Args: []string{"curl", "-s", "x"}})
	new.Connections = []Connection{
		// The same address under another name, and the same name on another port.
		{Process: 4, Protocol: "tcp", Destination: "192.0.2.1:443", Hosts: []string{"cdn.example", "evil.example"}},
		{Process: 4, Protocol: "tcp", Destination: "192.0.2.1:4444", Hosts: []string{"cdn.example"}},
	}
	new.Files = []File{
		{Process: 4, Path: "/home/dev/.bashrc", Access: "read-write"},
		{Process: 4, Path: "/home/dev/b/node_modules/@s/other/index.js", Access: "create-or-replace"},
	}
	new.Findings = []Finding{{Rule: "persistence-write", Severity: High, Target: "/home/dev/.bashrc", Count: 1}}

	d := Compare(old, new)
	if len(d.Findings) != 1 || len(d.Connections) != 2 || len(d.Programs) != 1 || len(d.Files) != 2 || d.Gone != 1 {
		t.Errorf("got %+v", d)
	}
	if d.ExitCode() != ExitFindings {
		t.Errorf("exit code %d", d.ExitCode())
	}
	var out bytes.Buffer
	d.Print(&out)
	for _, want := range []string{"evil.example", "192.0.2.1:4444", "curl -s x", "write /home/dev/.bashrc", "@s/other"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

// A finding stays visible even if its target looks like a temporary name.
func TestCompareKeepsEveryFinding(t *testing.T) {
	old, new := install("/a"), install("/a")
	old.Findings = []Finding{{Rule: "sensitive-read", Severity: High, Target: "/tmp/k1/.env"}}
	new.Findings = []Finding{{Rule: "sensitive-read", Severity: High, Target: "/tmp/k2/.env"}}
	if d := Compare(old, new); len(d.Findings) != 1 {
		t.Errorf("got %+v", d.Findings)
	}
	// The same file, read by another package.
	new.Findings = []Finding{{Rule: "sensitive-read", Severity: High, Target: "/tmp/k1/.env", Package: "other"}}
	if d := Compare(old, new); len(d.Findings) != 1 {
		t.Errorf("another package: got %+v", d.Findings)
	}
}

func TestCompareExitCodes(t *testing.T) {
	failed, incomplete := install("/a"), install("/a")
	failed.InstallExitCode = 1
	incomplete.Incomplete("lost events")
	if got := Compare(install("/a"), failed).ExitCode(); got != ExitInstallFailed {
		t.Errorf("failed install: exit code %d", got)
	}
	for _, d := range []*Diff{Compare(incomplete, install("/a")), Compare(install("/a"), incomplete)} {
		if d.ExitCode() != ExitUnreliable {
			t.Errorf("incomplete report: exit code %d", d.ExitCode())
		}
	}
}

func TestReplaceDir(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b": ".", "/a/b/c": "./c", "/a/bc/d": "/a/bc/d", "sh -c /a/b/x /a/b": "sh -c ./x .",
	} {
		if got := replaceDir(in, "/a/b"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestStable(t *testing.T) {
	for in, want := range map[string]string{
		"/c/0b0574-x-v6.0.1-napi-v6.tar.gz.4219-594f8cc696178.tmp": "/c/*-x-v*-napi-v6.tar.gz.*-*.tmp",
		"/tmp/npm-Ab3/x /var/tmp/y":                                "/tmp/*/x /var/tmp/*",
		"/home/dev/facade/.bashrc":                                 "/home/dev/facade/.bashrc",
	} {
		if got := stable(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
