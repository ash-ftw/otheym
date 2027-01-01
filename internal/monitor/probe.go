//go:build linux

package monitor

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:embed installwitness.bpf.o
var object []byte

// hookedFunctions are the kernel functions that reveal file and socket activity.
// The cookie of each is its position counted from 1, as in bpf/installwitness.bpf.c.
var hookedFunctions = []string{
	"security_file_open",
	"security_path_rename",
	"security_path_link",
	"security_path_symlink",
	"security_socket_connect",
	"security_socket_sendmsg",
}

// hookMode is how programs attach to hookedFunctions.
type hookMode string

const (
	// hookAuto uses the fast way if the kernel supports it.
	hookAuto hookMode = ""
	// hookMulti attaches one program to all functions at once.
	hookMulti hookMode = "kprobe.multi"
	// hookFentry attaches one program to each. It works on older kernels, but
	// adds more than a second to every run.
	hookFentry hookMode = "fentry"
)

// probe holds the loaded programs. Nothing is pinned, so the kernel removes
// them if InstallWitness is killed.
type probe struct {
	mode   hookMode
	coll   *ebpf.Collection
	links  []link.Link
	events *ringbuf.Reader
}

// loadProbe attaches the programs. A ringSize of 0 keeps the normal buffer.
func loadProbe(cg *cgroup, mode hookMode, ringSize uint32) (*probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	if mode != hookAuto {
		return loadProbeMode(cg, mode, ringSize)
	}
	// Before 6.7 the kernel does not count kprobe.multi events that it skips,
	// so a loss could go unnoticed.
	if major, minor, err := kernelVersion(); err == nil && (major > 6 || major == 6 && minor >= 7) {
		if p, err := loadProbeMode(cg, hookMulti, ringSize); err == nil {
			return p, nil
		}
	}
	return loadProbeMode(cg, hookFentry, ringSize)
}

func loadProbeMode(cg *cgroup, mode hookMode, ringSize uint32) (_ *probe, err error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	for name, prog := range spec.Programs {
		if prog.AttachType == ebpf.AttachTraceKprobeMulti && mode != hookMulti ||
			prog.AttachType == ebpf.AttachTraceFEntry && mode != hookFentry {
			delete(spec.Programs, name)
		}
	}
	if ringSize != 0 {
		spec.Maps["events"].MaxEntries = ringSize
	}

	p := &probe{mode: mode}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if p.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("the kernel rejected the monitoring programs: %w", err)
	}
	if err = p.coll.Maps["target"].Put(uint32(0), uint32(cg.f.Fd())); err != nil {
		return nil, fmt.Errorf("cannot select the cgroup: %w", err)
	}
	if p.events, err = ringbuf.NewReader(p.coll.Maps["events"]); err != nil {
		return nil, err
	}
	for name, prog := range p.coll.Programs {
		l, err := attach(cg, spec.Programs[name].AttachType, prog)
		if err != nil {
			return nil, fmt.Errorf("cannot attach %s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

func attach(cg *cgroup, kind ebpf.AttachType, prog *ebpf.Program) (link.Link, error) {
	switch kind {
	case ebpf.AttachCGroupInetIngress:
		return link.AttachCgroup(link.CgroupOptions{Path: cg.dir, Attach: kind, Program: prog})
	case ebpf.AttachTraceKprobeMulti:
		cookies := make([]uint64, len(hookedFunctions))
		for i := range cookies {
			cookies[i] = uint64(i + 1)
		}
		return link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: hookedFunctions, Cookies: cookies})
	default:
		return link.AttachTracing(link.TracingOptions{Program: prog})
	}
}

// detach removes the programs, which takes the kernel about 0.1s for each fentry
// program.
func (p *probe) detach() error {
	var errs []error
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	p.links = nil
	return errors.Join(errs...)
}

// lost counts events the kernel could not deliver, including program runs that
// it skipped because the same program was already running on that CPU.
func (p *probe) lost() (uint64, error) {
	var total uint64
	if err := p.coll.Maps["lost"].Lookup(uint32(0), &total); err != nil {
		return 0, err
	}
	for _, prog := range p.coll.Programs {
		stats, err := prog.Stats()
		if err != nil {
			return 0, err
		}
		total += stats.RecursionMisses
	}
	return total, nil
}

func (p *probe) close() {
	_ = p.detach()
	if p.events != nil {
		p.events.Close()
	}
	if p.coll != nil {
		p.coll.Close()
	}
}
