package trace

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ash-ftw/installwitness/internal/policy"
	"github.com/ash-ftw/installwitness/internal/report"
)

func raw(kind Kind, flags uint32, path, args string) []byte {
	b := make([]byte, headerLen)
	le := binary.LittleEndian
	le.PutUint32(b[0:], uint32(kind))
	le.PutUint32(b[4:], flags)
	le.PutUint32(b[8:], 42)
	le.PutUint32(b[12:], 7)
	le.PutUint32(b[52:], uint32(len(path)))
	le.PutUint32(b[56:], uint32(len(args)))
	return append(append(b, path...), args...)
}

func TestParse(t *testing.T) {
	ev, err := Parse(raw(Exec, flagTruncated, "/bin/sh\x00", "sh\x00-c\x00\x00echo\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if ev.PID != 42 || ev.PPID != 7 || ev.Path != "/bin/sh" || !ev.Truncated ||
		!slices.Equal(ev.Args, []string{"sh", "-c", "", "echo"}) {
		t.Errorf("exec = %+v", ev)
	}

	ev, err = Parse(raw(PathChange, flagWrite, ".bashrc\x00dev\x00home\x00", ""))
	if err != nil || ev.Path != "/home/dev/.bashrc" {
		t.Errorf("path = %q, %v", ev.Path, err)
	}

	b := raw(Connect, 0, "", "")
	binary.LittleEndian.PutUint16(b[28:], familyInet)
	binary.LittleEndian.PutUint16(b[30:], 443)
	copy(b[32:], []byte{192, 0, 2, 1})
	if ev, err = Parse(b); err != nil || ev.Dest.String() != "192.0.2.1:443" {
		t.Errorf("dest = %v, %v", ev.Dest, err)
	}

	b = raw(Connect, 0, "\x00hidden", "")
	binary.LittleEndian.PutUint16(b[28:], familyUnix)
	if ev, err = Parse(b); err != nil || ev.Socket != "@hidden" {
		t.Errorf("socket = %q, %v", ev.Socket, err)
	}

	huge := raw(Open, 0, "", "")
	binary.LittleEndian.PutUint32(huge[52:], 0xffffffff)
	for name, bad := range map[string][]byte{"short": make([]byte, 10), "kind": raw(99, 0, "", ""), "length": huge} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(raw(Exec, 0, "/bin/sh\x00", "sh\x00"))
	f.Add(raw(PathChange, flagWrite, "a\x00b\x00", ""))
	f.Add(raw(Connect, 0, "\x00x", ""))
	f.Add(raw(Package, 0, "a\x00", "1.0.0\x00"))
	f.Add(raw(WorkDir, 0, "a\x00node_modules\x00", ""))
	f.Add(raw(DNSReply, 0, string(reply(f, "a.example.", "192.0.2.1")), ""))
	rules := testRules()
	rules.Resolver = func(netip.Addr) bool { return true }
	f.Fuzz(func(t *testing.T, b []byte) {
		// Most random input lacks an address family, which DNS replies need.
		if len(b) >= headerLen && Kind(b[0]) == DNSReply {
			b[28], b[29] = familyInet, 0
		}
		if ev, err := Parse(b); err == nil {
			NewRecorder(rules).Handle(ev)
		}
	})
}

func testRules() Rules {
	p := policy.Default()
	return Rules{
		Sensitive:   policy.NewPathSet(p.SensitivePaths, "/home/dev"),
		Persistence: policy.NewPathSet(p.PersistencePaths, "/home/dev"),
		Sockets:     policy.NewPathSet(p.ServiceSockets, "/home/dev"),
	}
}

// install plays npm (pid 1) starting sh (2), which starts node (3).
func install() *Recorder {
	r := NewRecorder(testRules())
	for _, ev := range []Event{
		{Kind: Exec, PID: 1, PPID: 99, Path: "/usr/bin/npm", Args: []string{"/usr/bin/env", "node", "/usr/bin/npm"}},
		{Kind: Exec, PID: 1, PPID: 99, Path: "/usr/bin/node", Args: []string{"node", "/usr/bin/npm", "install"}},
		{Kind: Fork, PID: 2, PPID: 1},
		{Kind: Exec, PID: 2, PPID: 1, Path: "/bin/sh", Args: []string{"sh", "-c", "node x.js"}},
		{Kind: Fork, PID: 3, PPID: 2},
		{Kind: Exec, PID: 3, PPID: 2, Path: "/usr/bin/node", Args: []string{"node", "x.js"}},
	} {
		r.Handle(ev)
	}
	return r
}

func finish(t *testing.T, r *Recorder) *report.Report {
	t.Helper()
	allow, err := policy.NewAllowlist([]string{"192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	rep := report.New("test", nil)
	r.Finish(allow, rep)
	return rep
}

func TestRules(t *testing.T) {
	read := func(pid uint32, p string) Event { return Event{Kind: Open, PID: pid, Path: p, Read: true} }
	write := func(pid uint32, p string) Event { return Event{Kind: Open, PID: pid, Path: p, Write: true} }
	connect := func(proto uint32, dst string) Event {
		return Event{Kind: Connect, PID: 3, Proto: proto, Dest: netip.MustParseAddrPort(dst)}
	}
	for _, tc := range []struct {
		name string
		ev   Event
		rule string // empty for no finding
	}{
		{"script reads key", read(3, "/home/dev/.ssh/id_rsa"), "sensitive-read"},
		{"script reads npmrc", read(3, "/home/dev/.npmrc"), "sensitive-read"},
		{"npm reads npmrc", read(1, "/home/dev/.npmrc"), ""},
		{"npm reads key", read(1, "/home/dev/.ssh/id_rsa"), "sensitive-read"},
		{"npm unpacks .env", write(1, "/srv/node_modules/a/.env"), ""},
		{"script writes .env", write(3, "/srv/node_modules/a/.env"), "sensitive-write"},
		{"script reads bashrc", read(3, "/home/dev/.bashrc"), ""},
		{"script writes bashrc", write(3, "/home/dev/.bashrc"), "persistence-write"},
		{"script renames over bashrc", Event{Kind: PathChange, PID: 3, Path: "/home/dev/.bashrc", Write: true}, "persistence-write"},
		{"script schedules job", Event{Kind: Exec, PID: 3, PPID: 2, Path: "/usr/bin/crontab", Args: []string{"crontab", "-"}}, "persistence-write"},
		{"script lists jobs", Event{Kind: Exec, PID: 3, PPID: 2, Path: "/usr/bin/crontab", Args: []string{"crontab", "-l"}}, ""},
		{"ordinary file", read(3, "/srv/index.js"), ""},
		{"allowed host", connect(6, "192.0.2.1:443"), ""},
		{"other host", connect(6, "198.51.100.1:443"), "unexpected-connection"},
		{"address selection", connect(17, "198.51.100.1:0"), ""},
		{"docker", Event{Kind: Connect, PID: 3, Socket: "/var/run/docker.sock"}, "service-socket"},
		{"other socket", Event{Kind: Connect, PID: 3, Socket: "/tmp/x"}, ""},
	} {
		r := install()
		r.Handle(tc.ev)
		rep := finish(t, r)
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.Rule)
		}
		if strings.Join(got, ",") != tc.rule {
			t.Errorf("%s: findings = %v, want %q", tc.name, got, tc.rule)
		}
	}
}

func TestProcessChain(t *testing.T) {
	r := install()
	// A detached grandchild keeps its history after its parents exit.
	r.Handle(Event{Kind: Fork, PID: 4, PPID: 3})
	r.Handle(Event{Kind: Exit, PID: 3})
	r.Handle(Event{Kind: Exit, PID: 2})
	r.Handle(Event{Kind: Open, PID: 4, Path: "/home/dev/.netrc", Read: true})
	r.Handle(Event{Kind: Open, PID: 4, Path: "/home/dev/.netrc", Read: true})
	r.NoteLeftovers()
	rep := finish(t, r)
	if len(rep.Findings) != 2 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if want := []string{"npm", "sh", "node"}; !slices.Equal(f.Process, want) || f.Count != 2 {
		t.Errorf("process = %v, count = %d", f.Process, f.Count)
	}
	if rep.Findings[1].Rule != "left-running" {
		t.Errorf("second finding = %+v", rep.Findings[1])
	}
}

func TestIncomplete(t *testing.T) {
	if rep := finish(t, NewRecorder(testRules())); rep.Complete {
		t.Error("a run with no recorded process must be incomplete")
	}
	r := install()
	r.Handle(Event{Kind: Escape, PID: 3})
	if rep := finish(t, r); rep.Complete || len(rep.Findings) != 1 {
		t.Error("a process leaving the group must be reported and make the run incomplete")
	}
}

// reply builds a DNS reply in which the name is an alias for another one.
func reply(t testing.TB, name string, addrs ...string) []byte {
	t.Helper()
	q := dnsmessage.MustNewName(name)
	alias := dnsmessage.MustNewName("alias.cdn.example.")
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: q, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias},
		}},
	}
	for _, s := range addrs {
		r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET}}
		if a := netip.MustParseAddr(s); a.Is4() {
			r.Body = &dnsmessage.AResource{A: a.As4()}
		} else {
			r.Body = &dnsmessage.AAAAResource{AAAA: a.As16()}
		}
		m.Answers = append(m.Answers, r)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHostNames(t *testing.T) {
	resolver := netip.MustParseAddr("127.0.0.53")
	rules := testRules()
	rules.Resolver = func(a netip.Addr) bool { return a == resolver }
	r := NewRecorder(rules)
	r.Handle(Event{Kind: Exec, PID: 1, Path: "/bin/x"})
	dns := func(from netip.Addr, msg []byte) { r.Handle(Event{Kind: DNSReply, Source: from, DNS: msg}) }
	dns(resolver, reply(t, "GitHub.com.", "198.51.100.1", "2001:db8::1"))
	dns(resolver, reply(t, "github.com.", "198.51.100.1"))
	dns(resolver, reply(t, "other.example.", "198.51.100.1"))
	// A script's own DNS server cannot name an address, or allow it.
	dns(netip.MustParseAddr("203.0.113.9"), reply(t, "github.com.", "198.51.100.2"))
	// Names never affect the allowlist, which holds 192.0.2.1.
	dns(resolver, reply(t, "allowed.example.", "192.0.2.1", "198.51.100.3"))
	dns(resolver, reply(t, "cut.example.", "198.51.100.2")[:20])
	for _, dst := range []string{"198.51.100.1:443", "[2001:db8::1]:443", "198.51.100.2:443", "198.51.100.3:443", "192.0.2.1:443"} {
		r.Handle(Event{Kind: Connect, PID: 1, Proto: 6, Dest: netip.MustParseAddrPort(dst)})
	}
	var got []string
	for _, f := range finish(t, r).Findings {
		got = append(got, f.Target)
	}
	want := []string{
		"tcp 198.51.100.1:443, looked up as github.com or other.example",
		"tcp [2001:db8::1]:443, looked up as github.com",
		"tcp 198.51.100.2:443",
		"tcp 198.51.100.3:443, looked up as allowed.example",
	}
	if !slices.Equal(got, want) {
		t.Errorf("targets:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPackage(t *testing.T) {
	const project = "/srv/app"
	type start struct{ dir, name, version string }
	for _, tc := range []struct {
		name  string
		first start // started by npm
		then  start // started by the first one
		want  owner
	}{
		{"install script", start{project + "/node_modules/a", "a", "1.0.0"}, start{}, owner{"a", "1.0.0", report.High}},
		{"scoped", start{project + "/node_modules/@s/a", "@s/a", "2.0.0"}, start{}, owner{"@s/a", "2.0.0", report.High}},
		{"nested", start{project + "/node_modules/b/node_modules/a", "a", "1.0.0"}, start{}, owner{"a", "1.0.0", report.High}},
		{"claims another name", start{project + "/node_modules/evil", "react", "19.0.0"}, start{}, owner{"evil", "", report.Medium}},
		{"own project", start{project, "app", "0.1.0"}, start{}, owner{"app", "0.1.0", report.High}},
		{"other directory", start{"/tmp/x", "a", "1.0.0"}, start{}, owner{"a", "1.0.0", report.Medium}},
		{"no name", start{project + "/node_modules/a/build", "", ""}, start{}, owner{"a", "", report.Medium}},
		{"not a script", start{project, "", ""}, start{}, owner{}},
		{"child changes identity", start{project + "/node_modules/evil", "evil", "1.0.0"},
			start{project + "/node_modules/react", "react", "19.0.0"}, owner{"evil", "1.0.0", report.High}},
	} {
		r := NewRecorder(testRules())
		exec := func(pid, ppid uint32, path string, args []string, s start) {
			r.Handle(Event{Kind: Exec, PID: pid, PPID: ppid, Path: path, Args: args})
			r.Handle(Event{Kind: WorkDir, PID: pid, Path: s.dir})
			r.Handle(Event{Kind: Package, PID: pid, PackageName: s.name, PackageVersion: s.version})
		}
		exec(1, 9, "/usr/bin/node", []string{"node", "/usr/bin/npm"}, start{dir: project, name: "outer"})
		r.Handle(Event{Kind: Fork, PID: 2, PPID: 1})
		exec(2, 1, "/bin/sh", nil, tc.first)
		r.Handle(Event{Kind: Fork, PID: 3, PPID: 2})
		exec(3, 2, "/usr/bin/node", nil, tc.then)
		r.Handle(Event{Kind: Open, PID: 3, Path: "/home/dev/.netrc", Read: true})
		f := finish(t, r).Findings[0]
		if got := (owner{f.Package, f.PackageVersion, f.PackageConfidence}); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
