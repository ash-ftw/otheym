//go:build linux

package monitor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type cgroup struct {
	dir string
	f   *os.File
}

// newCgroup creates a cgroup and locks it until exit, so that another InstallWitness
// does not remove it as a stale one while it is still empty. Another one may do
// so just before the lock is taken, and then this tries again.
func newCgroup() (*cgroup, error) {
	var err error
	for range 20 {
		var c *cgroup
		if c, err = tryNewCgroup(); err == nil {
			return c, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil, fmt.Errorf("cannot create a cgroup: %w", err)
}

func tryNewCgroup() (*cgroup, error) {
	dir, err := os.MkdirTemp(cgroupRoot, "installwitness-")
	if err != nil {
		return nil, err
	}
	c := &cgroup{dir: dir}
	if c.f, err = os.Open(dir); err == nil {
		err = unix.Flock(int(c.f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err == nil {
		// The lock also succeeds on a directory that was just removed.
		_, err = os.Stat(dir)
	}
	if err != nil {
		return nil, errors.Join(err, c.remove())
	}
	return c, nil
}

func (c *cgroup) populated() (bool, error) {
	data, err := os.ReadFile(filepath.Join(c.dir, "cgroup.events"))
	return strings.Contains(string(data), "populated 1"), err
}

// waitEmpty returns whether every process left within the time limit.
func (c *cgroup) waitEmpty(limit time.Duration) (bool, error) {
	for deadline := time.Now().Add(limit); ; time.Sleep(10 * time.Millisecond) {
		busy, err := c.populated()
		if err != nil || !busy {
			return !busy, err
		}
		if time.Now().After(deadline) {
			return false, nil
		}
	}
}

func (c *cgroup) kill() error {
	return os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0)
}

func (c *cgroup) remove() error {
	if c.f != nil {
		c.f.Close()
	}
	var err error
	for range 100 {
		if err = unix.Rmdir(c.dir); err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("cannot remove %s: %w", c.dir, err)
}

// removeStaleCgroups cleans up after an InstallWitness that was killed. A running one
// holds a lock on its cgroup, and the kernel refuses to remove a cgroup that
// still has processes.
func removeStaleCgroups() {
	old, _ := filepath.Glob(filepath.Join(cgroupRoot, "installwitness-*"))
	for _, dir := range old {
		f, err := os.Open(dir)
		if err != nil {
			continue
		}
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			_ = unix.Rmdir(dir)
		}
		f.Close()
	}
}
