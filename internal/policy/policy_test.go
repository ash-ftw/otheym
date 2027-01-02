package policy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	p, err := Parse([]byte("version: 1\nsensitive_paths: [\"~/.ssh/**\"]\nallow_hosts: []\non_violation: warn\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.SensitivePaths) != 1 || len(p.AllowHosts) != 0 {
		t.Errorf("keys in the file should replace the defaults: %+v", p)
	}
	if len(p.PersistencePaths) == 0 {
		t.Error("a missing key should keep the default")
	}

	for name, bad := range map[string]string{
		"empty":         "",
		"no version":    "allow_hosts: []",
		"new version":   "version: 2",
		"typo":          "version: 1\nsensitive_path: []",
		"block":         "version: 1\non_violation: block",
		"bad action":    "version: 1\non_violation: shout",
		"relative":      "version: 1\nsensitive_paths: [foo]",
		"bad glob":      "version: 1\nsensitive_paths: [\"/a/[\"]",
		"partial **":    "version: 1\nsensitive_paths: [\"/a/b**\"]",
		"url as host":   "version: 1\nallow_hosts: [\"https://a.example/\"]",
		"bad port":      "version: 1\nallow_hosts: [\"a.example:99999\"]",
		"two documents": "version: 1\n---\nversion: 1",
		"too big":       "version: 1\n#" + strings.Repeat("x", MaxFileSize),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDefaultIsValid(t *testing.T) {
	if err := Default().validate(); err != nil {
		t.Fatal(err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("version: 1\nsensitive_paths: [\"~/.ssh/**\"]\nallow_hosts: [\"[::1]:80\", a.example]"), "/home/dev/.ssh/id")
	f.Fuzz(func(t *testing.T, data []byte, p string) {
		pol, err := Parse(data)
		if err != nil {
			return
		}
		NewPathSet(pol.SensitivePaths, "/home/dev").Match(p)
		if _, err := NewAllowlist(pol.AllowHosts); err != nil {
			t.Fatalf("validated hosts were rejected: %v", err)
		}
	})
}

func TestMatch(t *testing.T) {
	s := NewPathSet([]string{"~/.ssh/**", "~/.netrc", "**/.env", "/etc/cron*/**", "**/docker.sock"}, "/home/dev")
	for path, want := range map[string]bool{
		"/home/dev/.ssh":                true,
		"/home/dev/.ssh/id_rsa":         true,
		"/home/dev/.ssh/a/b":            true,
		"/home/dev/x/../.ssh/id_rsa":    true,
		"/home/dev/.sshx":               false,
		"/home/other/.ssh/id_rsa":       false,
		"/home/dev/.netrc":              true,
		"/home/dev/.netrc/x":            false,
		"/.env":                         true,
		"/srv/app/.env":                 true,
		"/srv/app/.env.example":         false,
		"/etc/cron.d/job":               true,
		"/var/run/docker.sock":          true,
		"docker.sock":                   true,
		"home/dev/.ssh/id_rsa":          false,
		"@abstract":                     false,
		"/home/dev/.ssh/\xff\x1b[31mhi": true,
	} {
		if got := s.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

// The shortcut for names that differ in the first character must never change
// the answer of path.Match.
func TestMatchSegmentsAgreesWithPathMatch(t *testing.T) {
	names := []string{"", "a", "ab", "b", ".env", ".npmrc", "*", "?", "[", "\\", "é", "è", "\xff", "\xc3"}
	patterns := append([]string{"*", "a*", "*b", "?", "?b", "[ab]", "[^a]*", "[a", `\a`, `\*`, ".env*", "é*"}, names...)
	for _, p := range patterns {
		for _, name := range names {
			want, _ := path.Match(p, name)
			if got := matchSegments([]string{p}, []string{name}); got != want {
				t.Errorf("pattern %q, name %q: %v, want %v", p, name, got, want)
			}
		}
	}
}

func TestIndexFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("file identity is only implemented on Linux")
	}
	home := t.TempDir()
	key := filepath.Join(home, ".ssh", "id_rsa")
	write := func(name string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte("dummy"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(s *PathSet, name string) string {
		t.Helper()
		id, pin, ok := pinFile(name)
		if !ok {
			t.Fatalf("cannot identify %s", name)
		}
		pin.Close()
		found, _ := s.Lookup(id)
		return found
	}
	write(key)
	link := filepath.Join(home, "innocent")
	if err := os.Link(key, link); err != nil {
		t.Fatal(err)
	}
	s := NewPathSet([]string{"~/.ssh/**", "**/.env"}, home)
	s.IndexFiles()
	defer s.Close()
	if got := lookup(s, link); got != key {
		t.Errorf("hard link resolved to %q, want %q", got, key)
	}

	// Deleting the file must not let an unrelated one take over its identity.
	if err := errors.Join(os.Remove(key), os.Remove(link)); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		name := filepath.Join(home, "new"+string(rune('A'+i)))
		write(name)
		if got := lookup(s, name); got != "" {
			t.Fatalf("new file was taken for %s", got)
		}
	}
}

func TestAllowlist(t *testing.T) {
	a, err := NewAllowlist([]string{"cdn.example", "api.example:443", "10.0.0.1", "[::1]:8080", "gone.example"})
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{"cdn.example": "192.0.2.1", "api.example": "192.0.2.2"}
	lookup := func(_ context.Context, name string) ([]netip.Addr, error) {
		if s, ok := answers[name]; ok {
			return []netip.Addr{netip.MustParseAddr(s)}, nil
		}
		return nil, errors.New("not found")
	}
	if failed := a.Resolve(context.Background(), lookup); len(failed) != 1 || failed[0] != "gone.example" {
		t.Errorf("failed = %v", failed)
	}
	answers["cdn.example"] = "192.0.2.9"
	a.Resolve(context.Background(), lookup)
	a.AllowResolvers(strings.NewReader("# comment\nnameserver 127.0.0.53\nnameserver\noptions edns0\n"))

	for dst, want := range map[string]bool{
		"192.0.2.1:443":          true, // from the first lookup
		"192.0.2.9:80":           true, // from the second lookup
		"[::ffff:192.0.2.9]:443": true,
		"192.0.2.2:443":          true,
		"192.0.2.2:80":           false,
		"10.0.0.1:1":             true,
		"[::1]:8080":             true,
		"[::1]:8081":             false,
		"127.0.0.53:53":          true,
		"127.0.0.53:80":          false,
		"198.51.100.7:443":       false,
	} {
		if got := a.Allowed(netip.MustParseAddrPort(dst)); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", dst, got, want)
		}
	}
}
