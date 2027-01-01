package policy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)

type host struct {
	name string     // empty for a literal address
	addr netip.Addr // unset for a name
	port uint16     // 0 allows any port
}

// parseHost accepts "name", "address", "name:port", "1.2.3.4:port" and
// "[::1]:port".
func parseHost(s string) (host, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return host{addr: a.Unmap()}, nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
		return host{addr: ap.Addr().Unmap(), port: ap.Port()}, nil
	}
	h := host{name: s}
	if name, port, ok := strings.Cut(s, ":"); ok {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return host{}, fmt.Errorf("%q has an invalid port", s)
		}
		h = host{name: name, port: uint16(n)}
	}
	if len(h.name) > 253 || !hostName.MatchString(h.name) {
		return host{}, fmt.Errorf("%q is not a host name or address", s)
	}
	return h, nil
}

// LookupFunc resolves a name to addresses.
type LookupFunc func(ctx context.Context, name string) ([]netip.Addr, error)

// Allowlist holds the addresses that connections may go to.
type Allowlist struct {
	hosts []host
	// any holds addresses allowed on every port, ports the restricted ones.
	any   map[netip.Addr]bool
	ports map[netip.AddrPort]bool
	// resolvers are the DNS servers this system is configured to use.
	resolvers map[netip.Addr]bool
}

// NewAllowlist expects hosts from a validated policy.
func NewAllowlist(hosts []string) (*Allowlist, error) {
	a := &Allowlist{any: map[netip.Addr]bool{}, ports: map[netip.AddrPort]bool{}, resolvers: map[netip.Addr]bool{}}
	for _, s := range hosts {
		h, err := parseHost(s)
		if err != nil {
			return nil, err
		}
		if h.name == "" {
			a.add(h.addr, h.port)
			continue
		}
		a.hosts = append(a.hosts, h)
	}
	return a, nil
}

func (a *Allowlist) add(addr netip.Addr, port uint16) {
	addr = addr.Unmap().WithZone("")
	if port == 0 {
		a.any[addr] = true
	} else {
		a.ports[netip.AddrPortFrom(addr, port)] = true
	}
}

// Resolve adds the current addresses of every named host and returns the names
// that could not be resolved. Calling it again keeps earlier addresses, which
// matters because CDN answers change.
func (a *Allowlist) Resolve(ctx context.Context, lookup LookupFunc) (failed []string) {
	for _, h := range a.hosts {
		addrs, err := lookup(ctx, h.name)
		if err != nil || len(addrs) == 0 {
			failed = append(failed, h.name)
			continue
		}
		for _, addr := range addrs {
			a.add(addr, h.port)
		}
	}
	return failed
}

// AllowResolvers permits DNS to the nameservers in a resolv.conf file.
func (a *Allowlist) AllowResolvers(resolvConf io.Reader) {
	sc := bufio.NewScanner(resolvConf)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(f[1]); err == nil {
			a.add(addr, 53)
			a.resolvers[addr.Unmap().WithZone("")] = true
		}
	}
}

// IsResolver reports whether an address came from AllowResolvers.
func (a *Allowlist) IsResolver(addr netip.Addr) bool {
	return a.resolvers[addr.Unmap().WithZone("")]
}

// Allowed reports whether a destination is on the list.
func (a *Allowlist) Allowed(dst netip.AddrPort) bool {
	addr := dst.Addr().Unmap().WithZone("")
	return a.any[addr] || a.ports[netip.AddrPortFrom(addr, dst.Port())]
}
