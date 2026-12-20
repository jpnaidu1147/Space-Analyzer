package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

func skip(f os.FileInfo) bool {
	return f.Sys().(*syscall.Win32FileAttributeData).FileAttributes&1024 != 0
}

var kernel = windows.NewLazySystemDLL("kernel32.dll")
var first = kernel.NewProc("FindFirstStreamW")
var next = kernel.NewProc("FindNextStreamW")

func metadata(r *Entry, f os.FileInfo, security bool) {
	st := f.Sys().(*syscall.Win32FileAttributeData)
	r.Created = st.CreationTime.Nanoseconds() / 1e9
	r.Accessed = st.LastAccessTime.Nanoseconds() / 1e9
	r.Flags = int64(st.FileAttributes)
	p := r.Path
	if !strings.HasPrefix(p, `\\?\`) {
		if strings.HasPrefix(p, `\\`) {
			p = `\\?\UNC\` + p[2:]
		} else {
			p = `\\?\` + p
		}
	}
	if security {
		sd, e := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if e == nil {
			r.ACL = sd.String()
			if sid, _, e := sd.Owner(); e == nil && sid != nil {
				r.Owner = sid.String()
				if a, d, _, e := sid.LookupAccount(""); e == nil {
					r.Owner = d + `\` + a
				}
			}
		} else {
			r.Error = e.Error()
		}
	}
	if r.Dir {
		return
	}
	ptr, _ := windows.UTF16PtrFromString(p)
	h, e := windows.CreateFile(ptr, 0, 7, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		r.Error = e.Error()
		return
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) == nil {
		r.Links = int64(info.NumberOfLinks)
		if r.Links > 1 {
			r.ID = fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
		}
	}
	var standard struct {
		Allocation, End int64
		Links, Flags    uint32
	}
	if windows.GetFileInformationByHandleEx(h, 1, (*byte)(unsafe.Pointer(&standard)), uint32(unsafe.Sizeof(standard))) == nil {
		r.Disk = standard.Allocation
	}
	if security {
		var data struct {
			Size int64
			Name [296]uint16
		}
		sh, _, firstErr := first.Call(uintptr(unsafe.Pointer(ptr)), 0, uintptr(unsafe.Pointer(&data)), 0)
		if sh == ^uintptr(0) {
			r.Error = firstErr.Error()
		} else {
			defer windows.FindClose(windows.Handle(sh))
			for {
				name := windows.UTF16ToString(data.Name[:])
				if name != "::$DATA" {
					r.Streams += fmt.Sprintf("%s (%d) ", name, data.Size)
				}
				ok, _, nextErr := next.Call(sh, uintptr(unsafe.Pointer(&data)))
				if ok == 0 {
					if nextErr != windows.ERROR_HANDLE_EOF {
						r.Error = nextErr.Error()
					}
					break
				}
			}
		}
	}
}

func moveExclusive(src, dst string) error {
	a, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	return windows.MoveFile(a, b)
}
