package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// All mutating operations use a fresh stat and a non-overwriting rename.
// Link substitutions preserve the original beside the new entry for recovery.
func change(s *Report, q Request) ([]string, error) {
	var plan []string
	var re *regexp.Regexp
	var e error
	if q.Action == "rename" {
		re, e = regexp.Compile(q.Pattern)
		if e != nil {
			return nil, e
		}
	}
	var keeper *Entry
	var targets []string
	names := map[string]bool{}
	for _, i := range q.Selection {
		if i < 0 || i >= len(s.Rows) {
			return nil, fmt.Errorf("Invalid selection")
		}
		r := s.Rows[i]
		f, e := os.Lstat(r.Path)
		if r.Remote || r.Dir || e != nil || !f.Mode().IsRegular() || skip(f) || f.Size() != r.Size || f.ModTime().UnixNano() != r.Stamp {
			return nil, fmt.Errorf("File unavailable or changed: %s", r.Path)
		}
		var dst string
		switch q.Action {
		case "move":
			if !filepath.IsAbs(q.Destination) {
				return nil, fmt.Errorf("Use an absolute destination")
			}
			dst = filepath.Join(q.Destination, r.Name)
		case "rename":
			name := re.ReplaceAllString(r.Name, q.Destination)
			if name == r.Name {
				continue
			}
			if name == "" || strings.ContainsAny(name, "/\\:") || strings.TrimRight(name, ". ") != name || !filepath.IsLocal(name) {
				return nil, fmt.Errorf("Unsafe filename %q", name)
			}
			dst = filepath.Join(filepath.Dir(r.Path), name)
		case "hardlink", "symlink":
			if len(r.Hash) != 64 || r.Alias || r.Links != 1 {
				return nil, fmt.Errorf("Select independent SHA-256 duplicates")
			}
			fresh := &Entry{Path: r.Path, Size: r.Size}
			metadata(fresh, f, true)
			if fresh.Links != 1 || fresh.Streams != "" || fresh.Error != "" || fresh.ACL == "" || inspectFile(fresh, "sha256", "") != nil || fresh.Hash != r.Hash {
				return nil, fmt.Errorf("Cannot verify %s", r.Path)
			}
			if keeper == nil {
				keeper = fresh
				plan = append(plan, "Keep "+r.Path)
				continue
			}
			if keeper.Hash != fresh.Hash || keeper.Owner != fresh.Owner || keeper.ACL != fresh.ACL {
				return nil, fmt.Errorf("Contents or permissions differ")
			}
			dst = keeper.Path
		case "recycle":
			if runtime.GOOS != "windows" || strings.HasPrefix(r.Path, `\\`) {
				return nil, fmt.Errorf("Recycle requires a local Windows drive")
			}
			dst = "Recycle Bin"
		default:
			return nil, fmt.Errorf("Unknown operation")
		}
		if q.Action == "move" || q.Action == "rename" {
			k := strings.ToLower(dst)
			if _, e = os.Lstat(dst); !os.IsNotExist(e) || names[k] {
				return nil, fmt.Errorf("Destination exists or unavailable: %s", dst)
			}
			names[k] = true
		}
		plan = append(plan, r.Path+" → "+dst)
		targets = append(targets, r.Path, dst)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("No changes")
	}
	if q.Preview {
		return plan, nil
	}
	for i := 0; i < len(targets); i += 2 {
		src, dst := targets[i], targets[i+1]
		switch q.Action {
		case "move", "rename":
			e = moveExclusive(src, dst)
		case "recycle":
			cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($env:SPACE_FILE,'OnlyErrorDialogs','SendToRecycleBin','ThrowException')`)
			cmd.Env = append(os.Environ(), "SPACE_FILE="+src)
			e = cmd.Run()
		default:
			backup := src + ".space-backup-" + rand.Text()
			if e = moveExclusive(src, backup); e != nil {
				return plan, e
			}
			if q.Action == "hardlink" {
				e = os.Link(dst, src)
			} else {
				e = os.Symlink(dst, src)
			}
			if e != nil {
				if restore := moveExclusive(backup, src); restore != nil {
					return plan, fmt.Errorf("%v; restore original from %s", e, backup)
				}
			}
		}
		if e != nil {
			return plan, e
		}
	}
	return plan, nil
}
