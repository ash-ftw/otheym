package policy

import (
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"strings"
)

// Limits for IndexFiles. Browser profiles can be very large, so files beyond
// these are recognised by their path only.
const (
	maxIndexed = 4000
	maxVisited = 20000
)

// FileID identifies a file whatever path is used to reach it.
type FileID struct {
	Dev uint32
	Ino uint64
}

// PathSet matches paths against patterns, and existing files by identity.
type PathSet struct {
	patterns [][]string
	files    map[FileID]string
	pins     []io.Closer
}

// NewPathSet expands ~ to home.
func NewPathSet(patterns []string, home string) *PathSet {
	s := &PathSet{files: map[FileID]string{}}
	for _, p := range patterns {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			p = strings.TrimSuffix(home, "/") + "/" + rest
		}
		s.patterns = append(s.patterns, strings.Split(strings.TrimPrefix(p, "/"), "/"))
	}
	return s
}

// Match reports whether a path matches. A relative path can only match a
// pattern that starts with **.
func (s *PathSet) Match(p string) bool {
	rooted := strings.HasPrefix(p, "/")
	segs := strings.Split(strings.TrimPrefix(path.Clean(p), "/"), "/")
	for _, pattern := range s.patterns {
		if (rooted || pattern[0] == "**") && matchSegments(pattern, segs) {
			return true
		}
	}
	return false
}

// matchSegments lets ** stand for zero or more components, so "~/.ssh/**" also
// matches the directory itself.
func matchSegments(pattern, segs []string) bool {
	for i, p := range pattern {
		if p == "**" {
			if i == len(pattern)-1 {
				return true
			}
			for j := i; j <= len(segs); j++ {
				if matchSegments(pattern[i+1:], segs[j:]) {
					return true
				}
			}
			return false
		}
		if i >= len(segs) {
			return false
		}
		// path.Match is slow, and most names already differ in the first character.
		if p != "" && strings.IndexByte(`*?[\`, p[0]) < 0 && (segs[i] == "" || segs[i][0] != p[0]) {
			return false
		}
		if ok, _ := path.Match(p, segs[i]); !ok {
			return false
		}
	}
	return len(segs) == len(pattern)
}

// IndexFiles remembers the identity of files that exist now and match a pattern
// with a fixed starting directory. They are then recognised through hard links,
// bind mounts and renames too. Patterns starting with ** are skipped, because
// indexing them would mean walking the whole disk. Call Close when done.
func (s *PathSet) IndexFiles() {
	for _, pattern := range s.patterns {
		n := 0
		for n < len(pattern) && !strings.ContainsAny(pattern[n], "*?[\\") {
			n++
		}
		if n == 0 {
			continue
		}
		root := "/" + strings.Join(pattern[:n], "/")
		seen := 0
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if seen++; seen > maxVisited || len(s.pins) >= maxIndexed {
				return filepath.SkipAll
			}
			if !matchSegments(pattern, strings.Split(strings.TrimPrefix(p, "/"), "/")) {
				return nil
			}
			if id, pin, ok := pinFile(p); ok {
				s.files[id] = p
				s.pins = append(s.pins, pin)
			}
			return nil
		})
	}
}

// Lookup returns the original path of an indexed file.
func (s *PathSet) Lookup(id FileID) (string, bool) {
	p, ok := s.files[id]
	return p, ok
}

// Close releases the files held by IndexFiles.
func (s *PathSet) Close() {
	for _, pin := range s.pins {
		pin.Close()
	}
	s.pins = nil
}
