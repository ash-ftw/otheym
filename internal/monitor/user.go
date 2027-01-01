//go:build linux

package monitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The kernel checks the main thread's identity when one process signals another.
// Keeping the main goroutine on that thread stops Go from using it in As, which
// would let an install script kill InstallWitness.
func init() { runtime.LockOSThread() }

// User is the unprivileged user who called sudo.
type User struct {
	Name   string
	UID    uint32
	GID    uint32
	Groups []uint32
	Home   string
	Shell  string
}

// InvokingUser finds the user who ran sudo. It refuses root, because the
// install must never run with root rights.
func InvokingUser() (*User, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root is needed to load the monitoring programs; run it with sudo")
	}
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if err != nil || uid == 0 || uid == 1<<32-1 {
		return nil, errors.New("run this with sudo from a normal user account; InstallWitness does not run installs as root")
	}
	return lookupUser(uint32(uid))
}

func lookupUser(uid uint32) (*User, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("cannot list the groups of %s: %w", u.Username, err)
	}
	out := &User{Name: u.Username, UID: uid, GID: uint32(gid), Home: u.HomeDir, Shell: loginShell(u.Username)}
	for _, s := range ids {
		id, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, err
		}
		out.Groups = append(out.Groups, uint32(id))
	}
	if !filepath.IsAbs(out.Home) {
		return nil, fmt.Errorf("user %s has no home directory", u.Username)
	}
	return out, nil
}

func loginShell(name string) string {
	data, _ := os.ReadFile("/etc/passwd")
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) == 7 && f[0] == name && f[6] != "" {
			return f[6]
		}
	}
	return "/bin/sh"
}

// Env returns the current environment with the identity set by sudo replaced by
// the user's own.
func (u *User) Env() []string {
	identity := map[string]string{"HOME": u.Home, "USER": u.Name, "LOGNAME": u.Name, "SHELL": u.Shell}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := identity[k]; ok || strings.HasPrefix(k, "SUDO_") || k == "MAIL" {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range identity {
		env = append(env, k+"="+v)
	}
	return env
}

// RootRoutes describes ways in which the user's own rights lead to root.
func (u *User) RootRoutes(ctx context.Context) []string {
	var out []string
	if g, err := user.LookupGroup("docker"); err == nil {
		if gid, err := strconv.ParseUint(g.Gid, 10, 32); err == nil && slices.Contains(u.Groups, uint32(gid)) {
			out = append(out, "You are in the docker group. An install script can use Docker to become root, outside InstallWitness's view.")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, _ := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-l", "-U", u.Name).Output()
	if strings.Contains(string(list), "NOPASSWD") {
		out = append(out, "You can run at least one command with sudo without a password. InstallWitness disables sudo inside the install, but a script that gets another service to run its commands could still become root.")
	}
	return out
}

// As runs fn on a thread that has permanently become the user, so that file
// access uses the user's permissions. The thread is discarded afterwards.
func (u *User) As(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		// Never unlocked: Go ends the thread together with the goroutine.
		runtime.LockOSThread()
		done <- func() error {
			if err := becomeOnThisThread(u); err != nil {
				return fmt.Errorf("cannot switch to user %s: %w", u.Name, err)
			}
			return fn()
		}()
	}()
	return <-done
}

// becomeOnThisThread uses raw system calls, which affect one thread. The
// functions in package syscall change the whole process.
func becomeOnThisThread(u *User) error {
	var groups *uint32
	if len(u.Groups) > 0 {
		groups = &u.Groups[0]
	}
	if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, uintptr(len(u.Groups)), uintptr(unsafe.Pointer(groups)), 0); e != 0 {
		return e
	}
	gid, uid := uintptr(u.GID), uintptr(u.UID)
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, gid, gid, gid); e != 0 {
		return e
	}
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uid, uid, uid); e != 0 {
		return e
	}
	return nil
}

// ReadFile reads a file with the user's permissions.
func (u *User) ReadFile(name string, limit int64) (data []byte, err error) {
	err = u.As(func() error {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, limit+1))
		return err
	})
	return data, err
}

// WriteFile replaces a file with the user's permissions, readable only by them.
// Renaming over the name means an existing link there is not followed.
func (u *User) WriteFile(name string, data []byte) error {
	return u.As(func() error {
		tmp, err := os.CreateTemp(filepath.Dir(name), ".installwitness-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.Write(data)
		if err := errors.Join(err, tmp.Close()); err != nil {
			return err
		}
		return os.Rename(tmp.Name(), name)
	})
}

// CheckWritable fails early if a report could not be written later.
func (u *User) CheckWritable(name string) error {
	return u.As(func() error {
		if info, err := os.Stat(name); err == nil && info.IsDir() {
			return fmt.Errorf("%s is a directory", name)
		}
		tmp, err := os.CreateTemp(filepath.Dir(name), ".installwitness-*")
		if err != nil {
			return err
		}
		return errors.Join(tmp.Close(), os.Remove(tmp.Name()))
	})
}

// start launches the command as the user, inside the cgroup, and unable to
// regain privileges through setuid programs such as sudo.
func (u *User) start(cmd *exec.Cmd, cgroupFD int) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: u.UID, Gid: u.GID, Groups: u.Groups},
		UseCgroupFD: true,
		CgroupFD:    cgroupFD,
	}
	done := make(chan error, 1)
	go func() {
		// The child inherits no_new_privs from the thread that forks it. It
		// cannot be cleared, so this thread is never reused.
		runtime.LockOSThread()
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			done <- fmt.Errorf("cannot set no_new_privs: %w", err)
			return
		}
		done <- cmd.Start()
	}()
	return <-done
}
