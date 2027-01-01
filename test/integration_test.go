//go:build linux && integration

// Package test installs harmless packages that imitate malicious behaviour and
// checks what Otheym reports. Everything is local: a registry and a server in
// this process, and a temporary user with a dummy key. Use a disposable VM.
package test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/ash-ftw/otheym/internal/report"
)

const testUser = "otheym-test"

var (
	home, otheym, registry, otherPort string
	uid, gid                          int
)

func TestMain(m *testing.M) {
	code, err := setup(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		code = 1
	}
	os.Exit(code)
}

func setup(m *testing.M) (int, error) {
	if os.Geteuid() != 0 {
		return 0, errors.New("these tests need root in a disposable VM")
	}
	if _, err := user.Lookup(testUser); err == nil {
		return 0, fmt.Errorf("user %s already exists; remove it first", testUser)
	}
	dir, err := os.MkdirTemp("", "otheym-it-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		return 0, err
	}
	home = filepath.Join(dir, "home")
	if out, err := exec.Command("useradd", "-m", "-d", home, "-s", "/bin/bash", testUser).CombinedOutput(); err != nil {
		return 0, fmt.Errorf("useradd: %w: %s", err, out)
	}
	defer exec.Command("userdel", testUser).Run()
	u, err := user.Lookup(testUser)
	if err != nil {
		return 0, err
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	for name, content := range map[string]string{".ssh/id_rsa": "dummy, not a key", ".npmrc": "fund=false\n"} {
		p := filepath.Join(home, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(content), 0o600),
			os.Chown(filepath.Dir(p), uid, gid), os.Chown(p, uid, gid)); err != nil {
			return 0, err
		}
	}

	if otheym, err = filepath.Abs("../otheym"); err != nil {
		return 0, err
	}
	srv, err := newRegistry("packages")
	if err != nil {
		return 0, err
	}
	defer srv.Close()
	registry = srv.URL

	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer other.Close()
	_, otherPort, _ = net.SplitHostPort(other.Addr().String())
	return m.Run(), nil
}

// newRegistry serves each directory as version 1.0.0 of an npm package.
func newRegistry(dir string) (*httptest.Server, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	tarballs := map[string][]byte{}
	for _, e := range entries {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, name := range []string{"package.json", "install.js"} {
			data, err := os.ReadFile(filepath.Join(dir, e.Name(), name))
			if err != nil {
				return nil, err
			}
			if err := tw.WriteHeader(&tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(data))}); err != nil {
				return nil, err
			}
			if _, err := tw.Write(data); err != nil {
				return nil, err
			}
		}
		if err := errors.Join(tw.Close(), gz.Close()); err != nil {
			return nil, err
		}
		tarballs[e.Name()] = buf.Bytes()
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isTarball := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".tgz")
		data, ok := tarballs[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if isTarball {
			w.Write(data)
			return
		}
		pkg := map[string]any{}
		manifest, _ := os.ReadFile(filepath.Join(dir, name, "package.json"))
		_ = json.Unmarshal(manifest, &pkg)
		sum := sha512.Sum512(data)
		pkg["hasInstallScript"] = true
		pkg["dist"] = map[string]string{
			"tarball":   "http://" + r.Host + "/" + name + ".tgz",
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"name": name, "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": map[string]any{"1.0.0": pkg},
		})
	})), nil
}

func command(t *testing.T, args ...string) (*exec.Cmd, string) {
	t.Helper()
	project, err := os.MkdirTemp(home, "project-")
	if err != nil {
		t.Fatal(err)
	}
	pol := fmt.Sprintf("version: 1\nallow_hosts: [%q]\n", strings.TrimPrefix(registry, "http://"))
	for name, data := range map[string]string{"package.json": "{}", "policy.yml": pol} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.Chown(project, uid, gid), os.Chown(filepath.Join(project, "package.json"), uid, gid)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(otheym, append([]string{"run", "--policy", "policy.yml", "--json", "report.json", "--"}, args...)...)
	cmd.Dir = project
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("SUDO_UID=%d", uid), "HOME=/root", "OTHEYM_TEST_PORT="+otherPort,
		"npm_config_registry="+registry, "npm_config_audit=false", "npm_config_update_notifier=false")
	return cmd, project
}

func load(t *testing.T, project string) *report.Report {
	t.Helper()
	p := filepath.Join(project, "report.json")
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o600 || int(st.Uid) != uid {
		t.Errorf("report mode %v, owner %d; want 0600 and %d", info.Mode(), st.Uid, uid)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := report.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func install(t *testing.T, pkg string, wantCode int) (*report.Report, string, string) {
	t.Helper()
	cmd, project := command(t, "npm", "install", pkg)
	out, _ := cmd.CombinedOutput()
	if got := cmd.ProcessState.ExitCode(); got != wantCode {
		t.Fatalf("exit code %d, want %d\n%s", got, wantCode, out)
	}
	rep := load(t, project)
	if rep.Complete != (wantCode != report.ExitUnreliable) || rep.LostEvents != 0 {
		t.Errorf("complete = %v, lost = %d, %v", rep.Complete, rep.LostEvents, rep.IncompleteReasons)
	}
	return rep, project, string(out)
}

// expect checks that the findings are exactly the given "rule target" pairs,
// where the target is a substring, and that each came from the package's script.
func expect(t *testing.T, rep *report.Report, pkg string, want ...string) {
	t.Helper()
	left := append([]string(nil), want...)
next:
	for _, f := range rep.Findings {
		if len(f.Process) < 2 || f.Process[0] != "npm" {
			t.Errorf("%s %s has process %v", f.Rule, f.Target, f.Process)
		}
		if f.Package != pkg || f.PackageVersion != "1.0.0" || f.PackageConfidence != report.High {
			t.Errorf("%s is attributed to %q %q (%s), want %s", f.Rule, f.Package, f.PackageVersion, f.PackageConfidence, pkg)
		}
		for i, w := range left {
			rule, target, _ := strings.Cut(w, " ")
			if f.Rule == rule && strings.Contains(f.Target, target) {
				left = append(left[:i], left[i+1:]...)
				continue next
			}
		}
		t.Errorf("unexpected finding: %s %s by %v", f.Rule, f.Target, f.Process)
	}
	if len(left) > 0 {
		t.Errorf("missing findings: %q", left)
	}
}

func TestPackages(t *testing.T) {
	for _, tc := range []struct {
		pkg  string
		code int
		want []string
	}{
		{"st-benign", report.ExitOK, nil},
		{"st-fails", report.ExitInstallFailed, nil},
		{"st-reads-secret", report.ExitFindings, []string{
			"sensitive-read /.ssh/id_rsa", "sensitive-write notes.txt (same file as", "sensitive-read notes.txt (same file as"}},
		{"st-connects", report.ExitFindings, []string{
			"unexpected-connection tcp 127.0.0.1:" + otherPort, "unexpected-connection udp [::1]:" + otherPort}},
		{"st-writes-startup", report.ExitFindings, []string{
			"persistence-write /.bashrc", "persistence-write /.profile"}},
		{"st-detached", report.ExitFindings, []string{"sensitive-read /.ssh/id_rsa", "left-running node"}},
		{"st-service-socket", report.ExitFindings, []string{"service-socket /docker.sock"}},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			t.Parallel()
			rep, _, _ := install(t, tc.pkg, tc.code)
			expect(t, rep, tc.pkg, tc.want...)
			tree := false
			for _, p := range rep.Processes {
				tree = tree || strings.Join(p.Args, " ") == "node install.js" && p.Parent != 0
			}
			if !tree {
				t.Error("the install script is missing from the process list")
			}
		})
	}

	t.Run("st-privileges", func(t *testing.T) {
		t.Parallel()
		_, project, _ := install(t, "st-privileges", report.ExitOK)
		data, err := os.ReadFile(filepath.Join(project, "node_modules/st-privileges/privileges.json"))
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Status, Sudo, Home, User string }
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		id := strconv.Itoa(uid)
		ids := strings.Join([]string{id, id, id, id}, "\t")
		for _, line := range []string{"Uid:\t" + ids, "NoNewPrivs:\t1", "CapEff:\t0000000000000000", "CapPrm:\t0000000000000000", "CapAmb:\t0000000000000000"} {
			if !strings.Contains(got.Status, line) {
				t.Errorf("missing %q in\n%s", line, got.Status)
			}
		}
		if strings.Contains(got.Sudo, "0") || got.Home != home || got.User != testUser {
			t.Errorf("sudo = %q, home = %q, user = %q", got.Sudo, got.Home, got.User)
		}
		for _, line := range strings.Split(got.Status, "\n") {
			if groups, ok := strings.CutPrefix(line, "Groups:"); ok && strings.TrimSpace(groups) != strconv.Itoa(gid) {
				t.Errorf("supplementary groups = %q", groups)
			}
		}
	})

	t.Run("st-token-args", func(t *testing.T) {
		t.Parallel()
		_, project, out := install(t, "st-token-args", report.ExitOK)
		data, err := os.ReadFile(filepath.Join(project, "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data)+out, "x1Y2x1Y2") || !strings.Contains(string(data), "[redacted]") {
			t.Error("the dummy token was not redacted")
		}
	})
}

// Two packages that do the same thing in one install are told apart.
func TestPackagesAreToldApart(t *testing.T) {
	cmd, project := command(t, "npm", "install", "st-reads-secret", "st-detached")
	_ = cmd.Run()
	got := map[string]bool{}
	for _, f := range load(t, project).Findings {
		if f.Rule == "sensitive-read" && strings.HasSuffix(f.Target, "/.ssh/id_rsa") {
			got[f.Package] = true
		}
	}
	if len(got) != 2 || !got["st-reads-secret"] || !got["st-detached"] {
		t.Errorf("packages = %v", got)
	}
}

// Two installs in different directories compare as equal if they did the same.
func TestDiff(t *testing.T) {
	_, first, _ := install(t, "st-benign", 0)
	_, again, _ := install(t, "st-benign", 0)
	_, other, _ := install(t, "st-reads-secret", 2)
	for _, tc := range []struct {
		name, project string
		code          int
	}{{"same", again, 0}, {"different", other, 2}} {
		cmd := exec.Command(otheym, "diff", filepath.Join(first, "report.json"), filepath.Join(tc.project, "report.json"))
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != tc.code {
			t.Errorf("%s: exit code %d, want %d\n%s", tc.name, got, tc.code, out)
		}
		if found := strings.Contains(string(out), "/.ssh/id_rsa"); found != (tc.code == 2) {
			t.Errorf("%s: the key is listed: %v\n%s", tc.name, found, out)
		}
	}
}

func TestReportIsNotWrittenThroughLink(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "root-file")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, project := command(t, "true")
	if err := os.Symlink(victim, filepath.Join(project, "report.json")); err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	load(t, project)
	if data, _ := os.ReadFile(victim); string(data) != "keep" {
		t.Errorf("the linked file was changed: %q", data)
	}
}

func TestRefusals(t *testing.T) {
	for name, change := range map[string]func(*exec.Cmd){
		"caller is root": func(c *exec.Cmd) { c.Env = append(c.Env, "SUDO_UID=0") },
		"no sudo":        func(c *exec.Cmd) { c.Env = append(c.Env, "SUDO_UID=") },
		"block":          func(c *exec.Cmd) { c.Args = append([]string{c.Args[0], "run", "--block"}, c.Args[2:]...) },
		"root policy":    func(c *exec.Cmd) { c.Args[3] = "/etc/shadow" },
	} {
		cmd, project := command(t, "touch", "ran")
		change(cmd)
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != report.ExitUnreliable {
			t.Errorf("%s: exit code %d\n%s", name, cmd.ProcessState.ExitCode(), out)
		}
		if strings.Contains(string(out), "root:") {
			t.Errorf("%s: leaked file contents: %s", name, out)
		}
		if _, err := os.Stat(filepath.Join(project, "ran")); err == nil {
			t.Errorf("%s: the command ran anyway", name)
		}
	}
}

func TestInstallCannotSignalOtheym(t *testing.T) {
	for range 5 { // which thread Go picks varies
		cmd, _ := command(t, "sleep", "0.5")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		kill := exec.Command("/bin/kill", "-0", strconv.Itoa(cmd.Process.Pid))
		kill.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		if kill.Run() == nil {
			t.Error("the install's user may signal Otheym")
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}
}

func TestInterruptCleansUp(t *testing.T) {
	cmd, project := startSlow(t)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if got := cmd.ProcessState.ExitCode(); got != report.ExitUnreliable {
		t.Errorf("exit code %d\n%s", got, cmd.Stderr)
	}
	load(t, project)
	checkClean(t)
}

func TestKilledOtheymLeavesNoPrograms(t *testing.T) {
	cmd, _ := startSlow(t)
	// npm survives and keeps the output pipe open, so do not wait for it.
	cmd.WaitDelay = 100 * time.Millisecond
	if programs(t) == 0 {
		t.Fatal("no programs are loaded during a run")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	checkNoPrograms(t)
	// The install itself survives, so its cgroup stays until the next run.
	for _, dir := range cgroups() {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0)
	}
	time.Sleep(300 * time.Millisecond)
	next, _ := command(t, "true")
	if out, err := next.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	checkClean(t)
}

func startSlow(t *testing.T) (*exec.Cmd, string) {
	t.Helper()
	cmd, project := command(t, "npm", "install", "st-slow")
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if exec.Command("pgrep", "-u", testUser, "-f", "^node install.js$").Run() == nil {
			return cmd, project
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	t.Fatal("the install script did not start")
	return nil, ""
}

func checkClean(t *testing.T) {
	t.Helper()
	if left := cgroups(); len(left) > 0 {
		t.Errorf("cgroups left behind: %v", left)
	}
	checkNoPrograms(t)
	if exec.Command("pgrep", "-u", testUser).Run() == nil {
		t.Error("processes left behind")
	}
}

// checkNoPrograms allows a moment, because the kernel frees detached programs
// shortly after Otheym exits.
func checkNoPrograms(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); programs(t) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("%d programs left behind", programs(t))
			return
		}
	}
}

func cgroups() []string {
	dirs, _ := filepath.Glob("/sys/fs/cgroup/otheym-*")
	return dirs
}

// programs counts loaded copies of a program that every run uses.
func programs(t *testing.T) int {
	t.Helper()
	n := 0
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return n
		}
		if err != nil {
			t.Fatal(err)
		}
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		if info, err := p.Info(); err == nil && info.Name == "on_cgroup_move" {
			n++
		}
		p.Close()
	}
}
