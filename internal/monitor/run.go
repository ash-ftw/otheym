//go:build linux

// Package monitor runs a command inside a monitored cgroup.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/ash-ftw/installwitness/internal/policy"
	"github.com/ash-ftw/installwitness/internal/report"
	"github.com/ash-ftw/installwitness/internal/trace"
)

const (
	// leftoverGrace is how long background processes may run on after the
	// install command, while still being watched.
	leftoverGrace = 2 * time.Second
	// interruptGrace is how long the install may take to stop when asked.
	interruptGrace = 5 * time.Second
	// pollInterval is how often events are read when the buffer is not filling.
	pollInterval = 20 * time.Millisecond
)

// Options configures a run.
type Options struct {
	Version string
	Command []string
	Policy  *policy.Policy
	User    *User

	// For tests.
	ringSize    uint32
	resolvConf  string
	hooks       hookMode
	beforeDrain func()
}

// Run executes the command and reports what it did. An error means that the
// command was not started; later problems mark the report incomplete.
func Run(ctx context.Context, opt Options) (*report.Report, error) {
	u := opt.User
	home := u.Home
	// The kernel reports resolved paths, so match against the real home.
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	rules := trace.Rules{
		Sensitive:   policy.NewPathSet(opt.Policy.SensitivePaths, home),
		Persistence: policy.NewPathSet(opt.Policy.PersistencePaths, home),
		Sockets:     policy.NewPathSet(opt.Policy.ServiceSockets, home),
	}
	rules.Sensitive.IndexFiles()
	rules.Persistence.IndexFiles()
	defer rules.Sensitive.Close()
	defer rules.Persistence.Close()

	allow, err := policy.NewAllowlist(opt.Policy.AllowHosts)
	if err != nil {
		return nil, err
	}
	resolvConf := "/etc/resolv.conf"
	if opt.resolvConf != "" {
		resolvConf = opt.resolvConf
	}
	if f, err := os.Open(resolvConf); err == nil {
		allow.AllowResolvers(f)
		f.Close()
	}
	rules.Resolver = allow.IsResolver
	rep := report.New(opt.Version, opt.Command)
	rep.Warnings = append(rep.Warnings, u.RootRoutes(ctx)...)
	for _, name := range resolve(ctx, allow) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("Allowed host %s could not be resolved before the install, so connections to it may be reported.", name))
	}

	removeStaleCgroups()
	cg, err := newCgroup()
	if err != nil {
		return nil, err
	}
	p, err := loadProbe(cg, opt.hooks, opt.ringSize)
	if err != nil {
		return nil, errors.Join(err, cg.remove())
	}
	defer p.close()

	rec := trace.NewRecorder(rules)
	drained := make(chan error, 1)
	go func() {
		if opt.beforeDrain != nil {
			opt.beforeDrain()
		}
		drained <- drain(p.events, rec)
	}()

	cmd := exec.Command(opt.Command[0], opt.Command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = u.Env()
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	rep.Started = time.Now().UTC()
	if err := u.start(cmd, int(cg.f.Fd())); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot start %s: %w", opt.Command[0], err), cg.remove())
	}
	rep.InstallExitCode = wait(cmd, cg, signals, rep)
	rep.DurationMS = time.Since(rep.Started).Milliseconds()

	problem := func(what string, err error) {
		if err != nil {
			rep.Incomplete(what + ": " + err.Error())
		}
	}
	empty, err := cg.waitEmpty(leftoverGrace)
	problem("cannot tell whether processes are still running", err)
	if !empty {
		time.Sleep(2 * pollInterval) // let recent events arrive
		rec.NoteLeftovers()
		problem("cannot stop leftover processes", cg.kill())
		empty, err = cg.waitEmpty(interruptGrace)
		problem("cannot tell whether processes are still running", err)
		if err == nil && !empty {
			rep.Incomplete("leftover processes did not stop")
		}
	}

	// Every process is gone, so no further events can appear. Detaching is slow,
	// so it runs while the remaining events are read and sorted.
	detached := make(chan error, 1)
	go func() { detached <- p.detach() }()
	problem("cannot read remaining events", p.events.Flush())
	problem("cannot read events", <-drained)
	lost, err := p.lost()
	problem("cannot tell whether events were lost", err)
	rep.LostEvents = lost
	if lost > 0 {
		rep.Incomplete(fmt.Sprintf("%d events were lost", lost))
	}
	if err := cg.remove(); err != nil {
		rep.Warnings = append(rep.Warnings, err.Error())
	}

	resolve(ctx, allow)
	rec.Finish(allow, rep)
	rep.Redact(opt.Command)
	problem("cannot detach the monitoring programs", <-detached)
	return rep, nil
}

func resolve(ctx context.Context, allow *policy.Allowlist) []string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return allow.Resolve(ctx, func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	})
}

func drain(events *ringbuf.Reader, rec *trace.Recorder) error {
	var raw ringbuf.Record
	var firstErr error
	events.SetDeadline(time.Now().Add(pollInterval))
	for {
		err := events.ReadInto(&raw)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			events.SetDeadline(time.Now().Add(pollInterval))
			continue
		}
		if errors.Is(err, ringbuf.ErrFlushed) {
			return firstErr
		}
		if err != nil {
			return errors.Join(firstErr, err)
		}
		ev, err := trace.Parse(raw.RawSample)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		rec.Handle(ev)
	}
}

// wait returns the exit code of the command, and stops it if InstallWitness is asked
// to stop.
func wait(cmd *exec.Cmd, cg *cgroup, signals <-chan os.Signal, rep *report.Report) int {
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	var force <-chan time.Time
	for {
		select {
		case <-done:
			st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if ok && st.Signaled() {
				return 128 + int(st.Signal())
			}
			return cmd.ProcessState.ExitCode()
		case sig := <-signals:
			if force == nil {
				rep.Incomplete("the run was interrupted")
				force = time.After(interruptGrace)
			}
			// Ctrl-C already reaches the whole terminal group.
			if sig != syscall.SIGINT {
				_ = cmd.Process.Signal(sig)
			}
		case <-force:
			_ = cg.kill()
		}
	}
}
