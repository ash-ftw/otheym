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

//go:embed sentinel.bpf.o
var object []byte

// hookedFunctions are the kernel functions the fentry programs attach to.
var hookedFunctions = []string{
	"security_file_open",
	"security_path_rename",
	"security_path_link",
	"security_path_symlink",
	"security_socket_connect",
	"security_socket_sendmsg",
}

// probe holds the loaded programs. Nothing is pinned, so the kernel removes
// them if Sentinel is killed.
type probe struct {
	coll   *ebpf.Collection
	links  []link.Link
	events *ringbuf.Reader
}

// loadProbe attaches the programs. A ringSize of 0 keeps the normal buffer.
func loadProbe(cg *cgroup, ringSize uint32) (_ *probe, err error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	if ringSize != 0 {
		spec.Maps["events"].MaxEntries = ringSize
	}

	p := &probe{}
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
		var l link.Link
		if prog.Type() == ebpf.CGroupSKB {
			l, err = link.AttachCgroup(link.CgroupOptions{Path: cg.dir, Attach: ebpf.AttachCGroupInetIngress, Program: prog})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		if err != nil {
			return nil, fmt.Errorf("cannot attach %s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

// detach removes the programs. The kernel takes about 0.1s for each function.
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
