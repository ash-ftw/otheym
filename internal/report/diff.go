package report

import (
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

// maxListed limits each list that Diff.Print shows.
const maxListed = 50

// Diff is what one install did and an earlier one did not.
type Diff struct {
	old, new    *Report
	Findings    []Finding
	Connections []string
	Programs    []string
	Files       []string
	// Gone counts what only the old install did.
	Gone int
}

// Compare lists the behaviour that is new in the second report. What the package
// manager does itself is left out, except for findings and connections.
func Compare(old, new *Report) *Diff {
	a, b := behaviourOf(old), behaviourOf(new)
	d := &Diff{old: old, new: new}
	for _, k := range b.order {
		if _, ok := a.items[k]; ok {
			continue
		}
		switch item := b.items[k]; k.kind {
		case kindFinding:
			d.Findings = append(d.Findings, item.finding)
		case kindConnection:
			d.Connections = append(d.Connections, item.text)
		case kindProgram:
			d.Programs = append(d.Programs, item.text)
		case kindFile:
			d.Files = append(d.Files, item.text)
		}
	}
	for _, k := range a.order {
		if _, ok := b.items[k]; !ok {
			d.Gone++
		}
	}
	return d
}

// ExitCode uses the same numbers as a run.
func (d *Diff) ExitCode() int {
	switch {
	case !d.old.Complete || !d.new.Complete:
		return ExitUnreliable
	case len(d.Findings)+len(d.Connections)+len(d.Programs)+len(d.Files) > 0:
		return ExitFindings
	case d.old.InstallExitCode != 0 || d.new.InstallExitCode != 0:
		return ExitInstallFailed
	}
	return ExitOK
}

// Print writes the comparison for people.
func (d *Diff) Print(w io.Writer) {
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	p("Otheym comparison")
	p("  Old:  %s", clean(d.old.Command))
	p("  New:  %s", clean(d.new.Command))
	for _, r := range []struct {
		name string
		*Report
	}{{"old", d.old}, {"new", d.new}} {
		if !r.Complete {
			p("")
			p("INCOMPLETE: the %s report missed activity, so do not rely on this comparison.", r.name)
		}
		if r.InstallExitCode != 0 {
			p("")
			p("The %s install failed, so it may have stopped before doing everything.", r.name)
		}
	}

	p("")
	if len(d.Findings)+len(d.Connections)+len(d.Programs)+len(d.Files) == 0 {
		p("The new install did nothing that the old one did not.")
	} else {
		p("Only in the new install")
	}
	if len(d.Findings) > 0 {
		p("")
		p("Findings: %d", len(d.Findings))
		for _, severity := range []string{High, Medium} {
			for _, f := range d.Findings {
				if f.Severity == severity {
					printFinding(p, f)
				}
			}
		}
	}
	for _, list := range []struct {
		title string
		items []string
	}{{"Connections", d.Connections}, {"Programs", d.Programs}, {"Files", d.Files}} {
		if len(list.items) == 0 {
			continue
		}
		p("")
		p("%s: %d", list.title, len(list.items))
		for i, item := range list.items {
			if i == maxListed {
				p("  and %d more", len(list.items)-maxListed)
				break
			}
			p("  %s", clean(item))
		}
	}
	if d.Gone > 0 {
		p("")
		p("Only in the old install: %d. Swap the two files to list them.", d.Gone)
	}

	p("")
	p("Limits")
	p("  - Nothing new does not mean a package is safe. The old version may do the same harm.")
	p("  - Connections with the same host name count as the same, whatever the address.")
	p("  - Names that differ only in a version number or a random part count as the same.")
	p("  - Files that scripts only read in system folders and node_modules are left out.")
}

type kind int

const (
	kindFinding kind = iota
	kindConnection
	kindProgram
	kindFile
)

type key struct {
	kind kind
	name string
}

type item struct {
	text    string
	finding Finding
}

// behaviour holds what an install did, under names that stay the same when it is
// repeated in another directory.
type behaviour struct {
	items map[key]item
	order []key
}

func (b *behaviour) add(k key, i item) {
	if _, ok := b.items[k]; !ok {
		b.items[k] = i
		b.order = append(b.order, k)
	}
}

func behaviourOf(r *Report) *behaviour {
	b := &behaviour{items: map[key]item{}}
	local := func(s string) string {
		if len(r.Directory) < 2 {
			return s
		}
		return replaceDir(s, r.Directory)
	}

	for _, f := range r.Findings {
		// Connections are compared below, by host name where there is one.
		if f.Rule != "unexpected-connection" {
			// Only the directory is replaced, so that no finding is hidden
			// because its target looks like a random name.
			b.add(key{kindFinding, f.Rule + "\x00" + f.Package + "\x00" + local(f.Target)}, item{finding: f})
		}
	}

	for _, c := range r.Connections {
		note := ""
		if !c.Allowed {
			note = ", not on the allowlist"
		}
		_, port, err := net.SplitHostPort(c.Destination)
		if err != nil || len(c.Hosts) == 0 {
			b.add(key{kindConnection, c.Protocol + " " + c.Destination + note},
				item{text: c.Protocol + " " + c.Destination + note})
			continue
		}
		for _, h := range c.Hosts {
			b.add(key{kindConnection, c.Protocol + " " + h + " " + port + note},
				item{text: fmt.Sprintf("%s %s, looked up as %s%s", c.Protocol, c.Destination, h, note)})
		}
	}

	manager := managerProcesses(r)
	for _, p := range r.Processes {
		if manager[p.ID] {
			continue
		}
		text := p.Path
		if len(p.Args) > 0 {
			text += " (" + strings.Join(p.Args, " ") + ")"
		}
		b.add(key{kindProgram, stable(local(text))}, item{text: text})
	}
	for _, f := range r.Files {
		if manager[f.Process] {
			continue
		}
		name := local(f.Path)
		if f.Access == "read" && (strings.Contains(name, "/node_modules/") || inSystemDir(name)) {
			continue
		}
		access, shown := "read", f.Path
		if f.Access != "read" {
			// One line for each package whose files change.
			access, name, shown = "write", packageDir(name), packageDir(shown)
		}
		b.add(key{kindFile, access + " " + stable(name)}, item{text: access + " " + shown})
	}
	return b
}

// managerProcesses returns the program starts of the command that Otheym ran. It
// can have several, such as env and then node, all in the same process and without
// a parent.
func managerProcesses(r *Report) map[int]bool {
	ids := map[int]bool{}
	for _, p := range r.Processes {
		if p.Parent == 0 && p.PID == r.Processes[0].PID {
			ids[p.ID] = true
		}
	}
	return ids
}

// replaceDir puts a dot in place of dir, where dir is a whole path or its start.
func replaceDir(s, dir string) string {
	var out strings.Builder
	for {
		i := strings.Index(s, dir)
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		end := i + len(dir)
		out.WriteString(s[:i])
		if end < len(s) && !strings.ContainsRune("/ :;,\"')=", rune(s[end])) {
			out.WriteString(dir) // another directory whose name starts the same
		} else {
			out.WriteString(".")
		}
		s = s[end:]
	}
}

func inSystemDir(name string) bool {
	for _, dir := range []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/proc/", "/sys/", "/dev/", "/etc/ld.so"} {
		if strings.HasPrefix(name, dir) {
			return true
		}
	}
	return false
}

// packageDir shortens a path inside an installed package to the package itself.
func packageDir(name string) string {
	const marker = "/node_modules/"
	i := strings.LastIndex(name, marker)
	if i < 0 {
		return name
	}
	parts := strings.SplitN(name[i+len(marker):], "/", 3)
	n := 1
	if strings.HasPrefix(parts[0], "@") {
		n = 2
	}
	if len(parts) <= n {
		return name
	}
	return name[:i+len(marker)] + strings.Join(parts[:n], "/") + "/"
}

var (
	tempName = regexp.MustCompile(`(/tmp|/var/tmp)/[^/\s"')]+`)
	version  = regexp.MustCompile(`\d+\.\d+\.\d+`)
	// Process IDs, times and hashes. A word such as "facade" is not one.
	random = regexp.MustCompile(`\b([0-9]{3,}|[0-9a-f]{6,})\b`)
)

// stable replaces the parts of a name that change from run to run.
func stable(s string) string {
	s = tempName.ReplaceAllString(s, "$1/*")
	s = version.ReplaceAllString(s, "*")
	return random.ReplaceAllStringFunc(s, func(word string) string {
		if strings.ContainsAny(word, "0123456789") {
			return "*"
		}
		return word
	})
}
