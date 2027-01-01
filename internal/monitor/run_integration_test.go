//go:build linux && integration

package monitor

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/ash-ftw/installwitness/internal/policy"
	"github.com/ash-ftw/installwitness/internal/report"
)

// testUser is any unprivileged account; the commands here change nothing.
func testUser(t *testing.T) *User {
	t.Helper()
	uid, err := strconv.ParseUint(os.Getenv("INSTALLWITNESS_TEST_UID"), 10, 32)
	if err != nil {
		uid = 65534 // nobody
	}
	u, err := lookupUser(uint32(uid))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// eachMode runs a test with both ways of attaching, as far as the kernel has them.
func eachMode(t *testing.T, test func(*testing.T, hookMode)) {
	for _, mode := range []hookMode{hookMulti, hookFentry} {
		t.Run(string(mode), func(t *testing.T) {
			cg, err := newCgroup()
			if err != nil {
				t.Fatal(err)
			}
			defer cg.remove()
			p, err := loadProbe(cg, mode, 0)
			if errors.Is(err, ebpf.ErrNotSupported) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			p.close()
			test(t, mode)
		})
	}
}

// A tiny buffer that nobody reads must produce an incomplete run, never a clean
// report.
func TestIntegrationLostEvents(t *testing.T) { eachMode(t, testLostEvents) }

func testLostEvents(t *testing.T, mode hookMode) {
	rep, err := Run(context.Background(), Options{
		Version: "test", Policy: policy.Default(), User: testUser(t), hooks: mode,
		Command:     []string{"sh", "-c", "for i in $(seq 200); do cat /etc/hostname >/dev/null; done"},
		ringSize:    uint32(os.Getpagesize()),
		beforeDrain: func() { time.Sleep(2 * time.Second) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.LostEvents == 0 || rep.Complete || rep.ExitCode() != report.ExitUnreliable {
		t.Errorf("lost = %d, complete = %v, exit code = %d", rep.LostEvents, rep.Complete, rep.ExitCode())
	}
}

// A process that root moves to another cgroup is still followed and reported.
func TestIntegrationEscape(t *testing.T) { eachMode(t, testEscape) }

func testEscape(t *testing.T, mode hookMode) {
	f, err := os.CreateTemp("", "installwitness-pid-")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	pidFile := f.Name()
	defer os.Remove(pidFile)
	if err := os.Chown(pidFile, int(testUser(t).UID), -1); err != nil {
		t.Fatal(err)
	}
	elsewhere, err := newCgroup()
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.remove()
	moved := make(chan error, 1)
	go func() {
		for range 200 {
			if pid, _ := os.ReadFile(pidFile); len(pid) > 0 {
				moved <- os.WriteFile(elsewhere.dir+"/cgroup.procs", pid, 0)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		moved <- errors.New("the process did not start")
	}()
	rep, err := Run(context.Background(), Options{
		Version: "test", Policy: policy.Default(), User: testUser(t), hooks: mode,
		Command: []string{"sh", "-c", "sh -c 'echo $$ > " + pidFile + "; sleep 1; cat /etc/hostname' & wait"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	if rep.Complete || len(rep.Findings) != 1 || rep.Findings[0].Rule != "left-monitoring" {
		t.Errorf("complete = %v, findings = %+v", rep.Complete, rep.Findings)
	}
	for _, p := range rep.Files {
		if p.Path == "/etc/hostname" {
			return
		}
	}
	t.Error("the moved process was no longer recorded")
}

// serveDNS answers every query for an IPv4 address with the given one.
func serveDNS(t *testing.T, listen string, answer [4]byte) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			m = dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.AResource{A: answer},
				}}
			}
			if out, err := m.Pack(); err == nil {
				conn.WriteTo(out, from)
			}
		}
	}()
}

// Names come from the configured resolver only. The second server plays one
// that a malicious script runs to disguise its address.
func TestIntegrationHostNames(t *testing.T) { eachMode(t, testHostNames) }

func testHostNames(t *testing.T, mode hookMode) {
	serveDNS(t, "127.0.0.77:53", [4]byte{127, 0, 0, 101})
	serveDNS(t, "127.0.0.78:53", [4]byte{127, 0, 0, 102})
	conf := t.TempDir() + "/resolv.conf"
	if err := os.WriteFile(conf, []byte("nameserver 127.0.0.77\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const script = `
		const dns = require("dns"), net = require("net");
		for (const [server, name] of [["127.0.0.77", "real.example"], ["127.0.0.78", "fake.example"]]) {
			const r = new dns.Resolver(); r.setServers([server]);
			r.resolve4(name, (err, a) => { if (err) throw err; net.connect(9, a[0]).on("error", () => {}); });
		}`
	rep, err := Run(context.Background(), Options{
		Version: "test", Policy: policy.Default(), User: testUser(t), hooks: mode,
		Command: []string{"node", "-e", script}, resolvConf: conf,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Target)
	}
	slices.Sort(got)
	want := []string{"tcp 127.0.0.101:9, looked up as real.example", "tcp 127.0.0.102:9", "udp 127.0.0.78:53"}
	if !rep.Complete || rep.InstallExitCode != 0 || !slices.Equal(got, want) {
		t.Errorf("complete = %v, exit = %d, targets = %q, want %q", rep.Complete, rep.InstallExitCode, got, want)
	}
}
