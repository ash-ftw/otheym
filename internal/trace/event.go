// Package trace turns raw kernel events into a record of an install.
package trace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ash-ftw/installwitness/internal/policy"
)

// Kind is the type of a kernel event. Keep in step with bpf/installwitness.bpf.c.
type Kind uint32

const (
	Fork Kind = iota + 1
	Exec
	Exit
	Open
	PathChange
	Connect
	Escape
	DNSReply
	WorkDir
	Package
)

const (
	flagTruncated = 1 << iota
	flagRead
	flagWrite
)

const (
	headerLen = 64
	dataMax   = 8192
	maxArgs   = 1024

	familyUnix  = 1
	familyInet  = 2
	familyInet6 = 10
)

// Event is one decoded kernel event.
type Event struct {
	Kind      Kind
	PID, PPID uint32
	Truncated bool
	Read      bool
	Write     bool
	File      policy.FileID
	Path      string
	Args      []string
	Proto     uint32
	Dest      netip.AddrPort // set for IP connections
	DNS       []byte         // a DNS message, sent by Source
	Source    netip.Addr
	// The npm_package_* variables of a new program, which may be empty.
	PackageName, PackageVersion string
	Socket                      string // set for Unix socket connections
}

// Parse decodes an event. Paths and arguments come from untrusted code, so the
// lengths are checked and the contents are kept as opaque bytes.
func Parse(b []byte) (Event, error) {
	if len(b) < headerLen {
		return Event{}, errors.New("event is too short")
	}
	le := binary.LittleEndian
	flags := le.Uint32(b[4:])
	ev := Event{
		Kind:      Kind(le.Uint32(b[0:])),
		Truncated: flags&flagTruncated != 0,
		Read:      flags&flagRead != 0,
		Write:     flags&flagWrite != 0,
		PID:       le.Uint32(b[8:]),
		PPID:      le.Uint32(b[12:]),
		File:      policy.FileID{Ino: le.Uint64(b[16:]), Dev: le.Uint32(b[24:])},
		Proto:     le.Uint32(b[48:]),
	}
	family, port := le.Uint16(b[28:]), le.Uint16(b[30:])
	pathLen, argsLen := le.Uint32(b[52:]), le.Uint32(b[56:])
	// The kernel pads the record, so there may be extra bytes at the end.
	data := b[headerLen:]
	if pathLen > dataMax || argsLen > dataMax || int(pathLen+argsLen) > len(data) {
		return Event{}, errors.New("event lengths are out of range")
	}
	path, args := data[:pathLen], data[pathLen:pathLen+argsLen]

	switch ev.Kind {
	case Fork, Exit, Escape:
	case Exec:
		ev.Path = cString(path)
		ev.Args = splitArgs(args)
	case Package:
		ev.PackageName, ev.PackageVersion = cString(path), cString(args)
	case Open, PathChange, WorkDir:
		ev.Path = joinReversed(path)
	case DNSReply:
		ev.DNS = bytes.Clone(path) // the caller reuses its buffer
		switch family {
		case familyInet:
			ev.Source = netip.AddrFrom4([4]byte(b[32:36]))
		case familyInet6:
			ev.Source = netip.AddrFrom16([16]byte(b[32:48])).Unmap()
		default:
			return Event{}, fmt.Errorf("unknown address family %d", family)
		}
	case Connect:
		switch family {
		case familyInet:
			ev.Dest = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[32:36])), port)
		case familyInet6:
			ev.Dest = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[32:48])).Unmap(), port)
		case familyUnix:
			ev.Socket = socketName(path)
		default:
			return Event{}, fmt.Errorf("unknown address family %d", family)
		}
	default:
		return Event{}, fmt.Errorf("unknown event type %d", ev.Kind)
	}
	return ev, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func splitArgs(b []byte) []string {
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil
	}
	args := strings.Split(string(b), "\x00")
	return args[:min(len(args), maxArgs)]
}

// joinReversed builds a path from NUL-terminated names, last component first.
func joinReversed(b []byte) string {
	b = bytes.TrimSuffix(b, []byte{0})
	names := strings.Split(string(b), "\x00")
	slices.Reverse(names)
	return "/" + strings.Join(names, "/")
}

// socketName shows abstract sockets with a leading @, as ss and lsof do.
func socketName(b []byte) string {
	if len(b) > 0 && b[0] == 0 {
		return "@" + string(b[1:])
	}
	return cString(b)
}
