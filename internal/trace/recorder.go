package trace

import (
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/ash-ftw/installwitness/internal/policy"
	"github.com/ash-ftw/installwitness/internal/report"
)

// Limits on what is kept in memory, since untrusted code can produce events
// without end. Rules are still applied to events beyond maxRecords.
const (
	maxRecords  = 250_000
	maxFindings = 5_000
	maxChain    = 32
)

// Rules are the parts of a policy applied while events arrive.
type Rules struct {
	Sensitive   *policy.PathSet
	Persistence *policy.PathSet
	Sockets     *policy.PathSet
	// Resolver tells whether a DNS server is one the system uses. Replies from
	// others are ignored, or a script could name addresses as it likes.
	Resolver func(netip.Addr) bool
}

type process struct {
	parent *process
	pid    uint32
	id     int // index+1 into Recorder.processes, 0 before the first exec
	name   string
	// forked means the process still runs its parent's program.
	forked  bool
	escaped bool
	dir     string // working directory when the program started
	owner   owner
}

type fileKey struct {
	process int
	path    string
	access  string
}

type connKey struct {
	process int
	proto   uint32
	dest    netip.AddrPort
	socket  string
}

type conn struct {
	connKey
	chain []string
	owner owner
	count int
}

type findingKey struct {
	rule, target, chain string
	owner               owner
}

// Recorder builds the report. It is safe for concurrent use.
type Recorder struct {
	mu    sync.Mutex
	rules Rules

	root      *process
	live      map[uint32]*process
	processes []report.Process

	files     map[fileKey]int
	fileOrder []fileKey
	names     names
	conns     map[connKey]*conn
	connOrder []*conn

	findings     map[findingKey]*report.Finding
	findingOrder []*report.Finding

	overflow  bool
	truncated int
	escapes   int
}

// NewRecorder returns an empty recorder.
func NewRecorder(rules Rules) *Recorder {
	return &Recorder{
		rules:    rules,
		live:     map[uint32]*process{},
		files:    map[fileKey]int{},
		names:    names{},
		conns:    map[connKey]*conn{},
		findings: map[findingKey]*report.Finding{},
	}
}

// Handle records one event and applies the path rules to it.
func (r *Recorder) Handle(ev Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if ev.Kind == Fork {
		parent := r.process(ev.PPID)
		r.live[ev.PID] = &process{parent: parent, pid: ev.PID, id: parent.id, name: parent.name, forked: true, dir: parent.dir, owner: parent.owner}
		return
	}
	if ev.Kind == DNSReply {
		if r.rules.Resolver != nil && r.rules.Resolver(ev.Source) {
			r.names.add(ev.DNS)
		}
		return
	}
	p := r.process(ev.PID)
	switch ev.Kind {
	case Exec:
		r.exec(p, ev)
	case WorkDir:
		p.dir = ev.Path
	case Package:
		if p != r.root && p.owner.name == "" {
			p.owner = r.findOwner(p, ev.PackageName, ev.PackageVersion)
		}
	case Exit:
		delete(r.live, ev.PID)
	case Open:
		r.open(p, ev)
	case PathChange:
		r.pathChange(p, ev)
	case Connect:
		r.connect(p, ev)
	case Escape:
		r.escapes++
		p.escaped = true
		r.add(p, report.Finding{
			Rule: "left-monitoring", Severity: report.High, Target: p.name,
			Explanation: "This process was moved out of the group InstallWitness watches, usually by asking systemd to run it. Work it hands to other services is not visible.",
		})
	}
}

func (r *Recorder) process(pid uint32) *process {
	p := r.live[pid]
	if p == nil {
		p = &process{pid: pid, name: "unknown"}
		r.live[pid] = p
	}
	return p
}

func (r *Recorder) exec(p *process, ev Event) {
	if r.root == nil {
		r.root = p
	}
	if p.parent == nil && p != r.root {
		p.parent = r.live[ev.PPID]
	}
	p.name = programName(ev.Path, ev.Args)
	p.forked = false
	if ev.Truncated {
		r.truncated++
	}
	if len(r.processes) < maxRecords {
		parent := 0
		if p.parent != nil {
			parent = p.parent.id
		}
		r.processes = append(r.processes, report.Process{
			ID: len(r.processes) + 1, Parent: parent, PID: p.pid,
			Path: ev.Path, Args: ev.Args, Truncated: ev.Truncated,
		})
		p.id = len(r.processes)
	} else {
		r.overflow = true
	}

	if path.Base(ev.Path) == "crontab" && !slices.Contains(ev.Args, "-l") {
		r.add(p, report.Finding{
			Rule: "persistence-write", Severity: report.High, Target: ev.Path,
			Explanation: "The install ran crontab, which can schedule a program to run again later.",
		})
	}
}

// programName names npm as npm, although the kernel sees node running a script.
func programName(exe string, args []string) string {
	name := path.Base(exe)
	if name == "node" && len(args) > 1 {
		switch path.Base(args[1]) {
		case "npm", "npm-cli.js":
			return "npm"
		case "npx", "npx-cli.js":
			return "npx"
		}
	}
	return name
}

// isPackageManager is true only for the process InstallWitness itself started. npm
// runs install scripts as children, so a script cannot claim to be npm by
// changing its name.
func (r *Recorder) isPackageManager(p *process) bool {
	return p == r.root && (p.name == "npm" || p.name == "npx")
}

func (r *Recorder) open(p *process, ev Event) {
	access := "read"
	switch {
	case ev.Read && ev.Write:
		access = "read-write"
	case ev.Write:
		access = "write"
	}
	if ev.Path != "" {
		r.addFile(p, ev.Path, access)
	}

	if target, ok := r.match(r.rules.Sensitive, ev); ok && !r.expected(p, ev) {
		if ev.Read {
			r.add(p, report.Finding{
				Rule: "sensitive-read", Severity: report.High, Target: target,
				Explanation: "The install opened a file that can hold credentials or private data for reading.",
			})
		} else if ev.Write {
			r.add(p, sensitiveWrite(target))
		}
	}
	if ev.Write {
		r.checkPersistence(p, ev)
	}
}

func (r *Recorder) pathChange(p *process, ev Event) {
	r.addFile(p, ev.Path, "create-or-replace")
	if target, ok := r.match(r.rules.Sensitive, ev); ok && !r.expected(p, ev) {
		r.add(p, sensitiveWrite(target))
	}
	r.checkPersistence(p, ev)
}

func sensitiveWrite(target string) report.Finding {
	return report.Finding{
		Rule: "sensitive-write", Severity: report.High, Target: target,
		Explanation: "The install tried to change, move or link a file in a place that holds credentials or private data.",
	}
}

func (r *Recorder) checkPersistence(p *process, ev Event) {
	if target, ok := r.match(r.rules.Persistence, ev); ok {
		r.add(p, report.Finding{
			Rule: "persistence-write", Severity: report.High, Target: target,
			Explanation: "The install tried to change a file that can start programs later, such as at login or on a schedule.",
		})
	}
}

// match checks the path first, then the file's identity.
func (r *Recorder) match(set *policy.PathSet, ev Event) (string, bool) {
	if ev.Path != "" && set.Match(ev.Path) {
		return ev.Path, true
	}
	if original, ok := set.Lookup(ev.File); ok {
		if ev.Path == "" {
			return original, true
		}
		return fmt.Sprintf("%s (same file as %s)", ev.Path, original), true
	}
	return "", false
}

// expected covers what npm itself must do: read its own configuration, and
// unpack packages, which may contain files with any name.
func (r *Recorder) expected(p *process, ev Event) bool {
	if !r.isPackageManager(p) {
		return false
	}
	return path.Base(ev.Path) == ".npmrc" ||
		!ev.Read && strings.Contains(ev.Path, "/node_modules/")
}

func (r *Recorder) connect(p *process, ev Event) {
	// The C library connects UDP sockets to port 0 to choose between addresses.
	// Nothing is sent, and nothing can be sent to port 0.
	if ev.Socket == "" && ev.Dest.Port() == 0 {
		return
	}
	k := connKey{process: p.id, proto: ev.Proto, dest: ev.Dest, socket: ev.Socket}
	if c := r.conns[k]; c != nil {
		c.count++
	} else if len(r.conns) < maxRecords {
		c = &conn{connKey: k, chain: chain(p), owner: p.owner, count: 1}
		r.conns[k] = c
		r.connOrder = append(r.connOrder, c)
	} else {
		r.overflow = true
	}
	if ev.Socket != "" && r.rules.Sockets.Match(ev.Socket) {
		r.add(p, report.Finding{
			Rule: "service-socket", Severity: report.High, Target: ev.Socket,
			Explanation: "The install contacted a system service that can run work on its behalf. InstallWitness cannot see what the service then does.",
		})
	}
}

func (r *Recorder) addFile(p *process, name, access string) {
	k := fileKey{process: p.id, path: name, access: access}
	if n, ok := r.files[k]; ok {
		r.files[k] = n + 1
		return
	}
	if len(r.files) >= maxRecords {
		r.overflow = true
		return
	}
	r.files[k] = 1
	r.fileOrder = append(r.fileOrder, k)
}

func (r *Recorder) add(p *process, f report.Finding) {
	f.Process = chain(p)
	r.addFinding(f, p.owner)
}

func (r *Recorder) addFinding(f report.Finding, o owner) {
	k := findingKey{f.Rule, f.Target, strings.Join(f.Process, "\x00"), o}
	if old := r.findings[k]; old != nil {
		old.Count++
		return
	}
	if len(r.findings) >= maxFindings {
		r.overflow = true
		return
	}
	f.Package, f.PackageVersion, f.PackageConfidence = o.name, o.version, o.confidence
	f.Action = "warned"
	f.Count = 1
	r.findings[k] = &f
	r.findingOrder = append(r.findingOrder, &f)
}

// chain lists program names from the install command down to p.
func chain(p *process) []string {
	var names []string
	for ; p != nil && len(names) < maxChain; p = p.parent {
		if !p.forked || p.parent == nil {
			names = append(names, p.name)
		}
	}
	slices.Reverse(names)
	return names
}

// NoteLeftovers reports processes that are still running after the install
// command has finished.
func (r *Recorder) NoteLeftovers() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.live {
		if p == r.root || p.escaped {
			continue
		}
		r.add(p, report.Finding{
			Rule: "left-running", Severity: report.Medium, Target: p.name,
			Explanation: "The install left this process running after it finished. InstallWitness stopped it.",
		})
	}
}

// Finish applies the network rule and copies everything into the report. The
// network rule waits until now so that the allowlist can include addresses
// resolved after the install.
func (r *Recorder) Finish(allow *policy.Allowlist, rep *report.Report) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, c := range r.connOrder {
		out := report.Connection{Process: c.process, Protocol: protoName(c.proto), Count: c.count}
		if c.socket != "" || !c.dest.IsValid() {
			out.Protocol, out.Destination = "unix", c.socket
		} else {
			out.Destination = c.dest.String()
			out.Hosts = slices.Clone(r.names[c.dest.Addr()])
			out.Allowed = allow.Allowed(c.dest)
			if !out.Allowed {
				target := out.Protocol + " " + out.Destination
				if len(out.Hosts) > 0 {
					target += ", looked up as " + strings.Join(out.Hosts, " or ")
				}
				r.addFinding(report.Finding{
					Rule: "unexpected-connection", Severity: report.Medium, Process: c.chain,
					Target:      target,
					Explanation: "The install contacted an address that is not on the list of allowed hosts.",
				}, c.owner)
			}
		}
		rep.Connections = append(rep.Connections, out)
	}
	for _, k := range r.fileOrder {
		rep.Files = append(rep.Files, report.File{Process: k.process, Path: k.path, Access: k.access, Count: r.files[k]})
	}
	rep.Processes = append(rep.Processes, r.processes...)
	for _, f := range r.findingOrder {
		rep.Findings = append(rep.Findings, *f)
	}

	if len(r.processes) == 0 {
		rep.Incomplete("no process was recorded, so monitoring did not work")
	}
	if r.overflow {
		rep.Incomplete("the install produced more activity than InstallWitness can store")
	}
	if r.escapes > 0 {
		rep.Incomplete("a process was moved out of the monitored group")
	}
	if r.truncated > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d command lines were too long to record in full", r.truncated))
	}
}

func protoName(p uint32) string {
	switch p {
	case 6, 262: // 262 is Multipath TCP
		return "tcp"
	case 17:
		return "udp"
	}
	return fmt.Sprintf("ip-protocol-%d", p)
}
