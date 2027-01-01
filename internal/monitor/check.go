//go:build linux

package monitor

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

const cgroupRoot = "/sys/fs/cgroup"

// CheckResult is one line of `installwitness check`.
type CheckResult struct {
	Name   string
	Detail string
	OK     bool
	// Optional results do not stop monitoring.
	Optional bool
}

// Requirements tests what every run needs, without loading anything.
func Requirements() []CheckResult {
	var out []CheckResult
	add := func(name string, err error, detail string) {
		if err != nil {
			detail = err.Error()
		}
		out = append(out, CheckResult{Name: name, Detail: detail, OK: err == nil})
	}

	release, err := checkKernel()
	add("Linux 5.15 or later", err, release)
	add("x86_64", ifErr(runtime.GOARCH != "amd64", "this build is for "+runtime.GOARCH), runtime.GOARCH)
	add("cgroup v2", checkCgroup(), cgroupRoot)
	add("Kernel type information (BTF)", checkBTF(), "all monitored functions found")
	return out
}

// Check verifies kernel support. It only loads the BPF programs when it runs as
// root, since loading them is the one test that proves they work.
func Check() []CheckResult {
	out := Requirements()
	if os.Geteuid() == 0 {
		load := CheckResult{Name: "Monitoring programs load", OK: true}
		if mode, err := tryLoad(); err != nil {
			load.Detail, load.OK = err.Error(), false
		} else {
			load.Detail = "loaded, attached with " + string(mode) + " and removed"
		}
		out = append(out, load)
	} else {
		out = append(out, CheckResult{Name: "Monitoring programs load", Detail: "not tested; run with sudo", Optional: true})
	}

	lsm := CheckResult{Name: "BPF LSM (only for future blocking)", Optional: true}
	if data, err := os.ReadFile("/sys/kernel/security/lsm"); err != nil {
		lsm.Detail = "unknown: " + err.Error()
	} else if lsm.OK = slices.Contains(strings.Split(strings.TrimSpace(string(data)), ","), "bpf"); lsm.OK {
		lsm.Detail = "active"
	} else {
		lsm.Detail = "not active; warnings still work"
	}
	return append(out, lsm)
}

func ifErr(bad bool, msg string) error {
	if bad {
		return errors.New(msg)
	}
	return nil
}

func kernelRelease() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

func kernelVersion() (major, minor int, err error) {
	release, err := kernelRelease()
	if err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return 0, 0, fmt.Errorf("cannot read kernel version %q", release)
	}
	return major, minor, nil
}

func checkKernel() (string, error) {
	major, minor, err := kernelVersion()
	if err != nil {
		return "", err
	}
	release, err := kernelRelease()
	if err == nil && (major < 5 || major == 5 && minor < 15) {
		err = fmt.Errorf("kernel %s is too old", release)
	}
	return release, err
}

func checkCgroup() error {
	var st unix.Statfs_t
	if err := unix.Statfs(cgroupRoot, &st); err != nil {
		return err
	}
	return ifErr(st.Type != unix.CGROUP2_SUPER_MAGIC, cgroupRoot+" is not a cgroup v2 mount")
}

func checkBTF() error {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	for _, name := range hookedFunctions {
		var fn *btf.Func
		if err := kernel.TypeByName(name, &fn); err != nil {
			return fmt.Errorf("kernel function %s: %w", name, err)
		}
	}
	return nil
}

func tryLoad() (hookMode, error) {
	if err := checkCgroup(); err != nil {
		return "", err
	}
	cg, err := newCgroup()
	if err != nil {
		return "", err
	}
	defer cg.remove()
	p, err := loadProbe(cg, hookAuto, 0)
	if err != nil {
		return "", err
	}
	p.close()
	return p.mode, nil
}
