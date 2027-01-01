package trace

import (
	"strings"

	"github.com/ash-ftw/installwitness/internal/report"
)

// owner is the package that a process works for.
type owner struct {
	name, version, confidence string
}

// findOwner decides which package a process that just started a program works
// for. Only the first answer in a line of processes counts, and children inherit
// it, so package code cannot change its attribution afterwards.
//
// npm_package_name comes from the package's own package.json and can claim
// anything. The directory is chosen by npm, so it wins if the two disagree.
func (r *Recorder) findOwner(p *process, name, version string) owner {
	dir := packageFromDir(p.dir)
	fromNPM := p.parent != nil && r.isPackageManager(p.parent)
	switch {
	case dir != "" && dir == name && fromNPM:
		return owner{name, version, report.High}
	case dir != "" && dir == name:
		return owner{name, version, report.Medium}
	case dir != "":
		// The version belongs to the other name, so it is left out.
		return owner{dir, "", report.Medium}
	case name != "" && fromNPM && p.dir == r.root.dir:
		// A script of the project in which the install runs.
		return owner{name, version, report.High}
	case name != "":
		return owner{name, version, report.Medium}
	}
	return owner{}
}

// packageFromDir returns the innermost package that a directory belongs to.
func packageFromDir(dir string) string {
	const marker = "/node_modules/"
	i := strings.LastIndex(dir, marker)
	if i < 0 {
		return ""
	}
	parts := strings.SplitN(dir[i+len(marker):], "/", 3)
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) < 2 {
			return ""
		}
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}
