package policy

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// pinFile identifies a regular file and keeps a handle to it. While the handle
// is open, the kernel cannot give the inode number to a new file if this one is
// deleted. O_PATH does not open the contents. Links are followed, so a dotfile
// that is a symlink is identified by the file it points to.
func pinFile(name string) (FileID, io.Closer, bool) {
	fd, err := unix.Open(name, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return FileID{}, nil, false
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return FileID{}, nil, false
	}
	// The kernel's internal form, which the BPF programs report.
	dev := unix.Major(st.Dev)<<20 | unix.Minor(st.Dev)
	return FileID{Dev: dev, Ino: st.Ino}, f, true
}
