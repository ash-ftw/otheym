package trace

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxNamedAddrs   = 20_000
	maxNamesPerAddr = 4
)

// names remembers which names were looked up to reach an address. It is used
// for display only: many names can share one address, so a name does not prove
// who was contacted.
type names map[netip.Addr][]string

// add reads the answers of a DNS reply. Each address is filed under the name
// that was asked for, not under the aliases it passed through. Anything that is
// not a well-formed successful reply is ignored.
func (n names) add(msg []byte) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return
	}
	q, err := p.Question()
	if err != nil || p.SkipAllQuestions() != nil {
		return
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if name == "" {
		return
	}
	for {
		a, err := p.AnswerHeader()
		if err != nil {
			return
		}
		switch a.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			n.record(netip.AddrFrom4(r.A), name)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			n.record(netip.AddrFrom16(r.AAAA).Unmap(), name)
		default:
			if p.SkipAnswer() != nil {
				return
			}
		}
	}
}

func (n names) record(addr netip.Addr, name string) {
	old, known := n[addr]
	if !known && len(n) >= maxNamedAddrs || len(old) >= maxNamesPerAddr || slices.Contains(old, name) {
		return
	}
	n[addr] = append(old, name)
}
