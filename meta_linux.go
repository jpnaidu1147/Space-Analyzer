package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

func skip(f os.FileInfo) bool { return false }
func metadata(r *Entry, f os.FileInfo, security bool) {
	st := f.Sys().(*syscall.Stat_t)
	r.Accessed = st.Atim.Sec
	r.Owner = fmt.Sprint(st.Uid)
	r.ACL = f.Mode().String()
	r.ID = fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	r.Links = int64(st.Nlink)
	if !r.Dir {
		r.Disk = st.Blocks * 512
	}
}

func moveExclusive(src, dst string) error {
	return unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
}
