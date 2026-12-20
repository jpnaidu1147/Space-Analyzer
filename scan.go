package main

import (
	"crypto/md5"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed inventory.ps1
var inventory string

type Entry struct {
	Stamp                                                                 int64
	Path, Parent, Name, Ext, Owner, ACL, ID, Streams, Hash, Error         string
	Size, Disk, Files, Folders, Modified, Created, Accessed, Links, Flags int64
	Dir, Alias, Remote                                                    bool
}
type Report struct {
	Token  string
	Rows   []*Entry
	Errors []string
}

func (s *Report) warn(e error) { s.Errors = append(s.Errors, e.Error()) }

func scan(roots []string, security bool) *Report {
	s := new(Report)
	seen := map[string]bool{}
	var queue []string
	for _, p := range roots {
		if strings.HasPrefix(p, "rclone:") || strings.HasPrefix(p, "mtp:") || strings.HasPrefix(p, "outlook:") {
			if !seen[p] {
				s.remote(p)
				seen[p] = true
			}
			continue
		}
		a, e := filepath.Abs(p)
		if e != nil {
			s.warn(e)
			continue
		}
		queue = append(queue, a)
	}
	type result struct {
		row      *Entry
		children []string
		err      error
	}
	jobs := make(chan string)
	done := make(chan result)
	for range 12 {
		go func() {
			for p := range jobs {
				f, e := os.Lstat(p)
				if e != nil {
					done <- result{err: e}
					continue
				}
				if !f.Mode().IsRegular() && !f.IsDir() || skip(f) {
					done <- result{err: fmt.Errorf("Skipped link or special file: %s", p)}
					continue
				}
				r := &Entry{Path: p, Name: f.Name(), Dir: f.IsDir(), Modified: f.ModTime().Unix(), Stamp: f.ModTime().UnixNano(), Disk: -1}
				if !r.Dir {
					r.Size = f.Size()
					r.Files = 1
					r.Ext = strings.ToLower(filepath.Ext(f.Name()))
				} else {
					r.Disk = 0
				}
				metadata(r, f, security)
				res := result{row: r}
				if r.Dir {
					items, e := os.ReadDir(p)
					res.err = e
					for _, d := range items {
						res.children = append(res.children, filepath.Join(p, d.Name()))
					}
				}
				done <- res
			}
		}()
	}
	active := 0
	for len(queue) > 0 || active > 0 {
		var out chan string
		var p string
		if len(queue) > 0 {
			p = queue[0]
			if seen[p] {
				queue = queue[1:]
				continue
			}
			out = jobs
		}
		select {
		case out <- p:
			seen[p] = true
			queue = queue[1:]
			active++
		case v := <-done:
			active--
			if v.err != nil {
				s.warn(v.err)
			}
			if v.row != nil {
				if v.row.Error != "" {
					s.warn(fmt.Errorf("%s: %s", v.row.Path, v.row.Error))
				}
				s.Rows = append(s.Rows, v.row)
			}
			queue = append(queue, v.children...)
		}
	}
	close(jobs)
	index := map[string]*Entry{}
	sort.Slice(s.Rows, func(i, j int) bool { return s.Rows[i].Path < s.Rows[j].Path })
	ids := map[string]bool{}
	for _, r := range s.Rows {
		index[r.Path] = r
		if !r.Dir && r.ID != "" {
			r.Alias = ids[r.ID]
			ids[r.ID] = true
		}
	}
	for i := len(s.Rows) - 1; i >= 0; i-- {
		r := s.Rows[i]
		parent := filepath.Dir(r.Path)
		if r.Remote {
			parent = r.Parent
		}
		if d := index[parent]; d != nil && d != r {
			r.Parent = parent
			d.Files += r.Files
			d.Folders += r.Folders
			if r.Dir {
				d.Folders++
			}
			if !r.Alias {
				d.Size += r.Size
				if r.Disk < 0 {
					d.Disk = -1
				} else if d.Disk >= 0 {
					d.Disk += r.Disk
				}
			}
		}
	}
	return s
}

func (s *Report) remote(base string) {
	kind, root, _ := strings.Cut(base, ":")
	var cmd *exec.Cmd
	if kind == "rclone" {
		if !strings.Contains(root, ":") || strings.HasPrefix(root, "-") {
			s.warn(fmt.Errorf("Expected rclone:remote:path"))
			return
		}
		cmd = exec.Command("rclone", "lsjson", "--recursive", "--", root)
	} else {
		cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", inventory)
		cmd.Env = append(os.Environ(), "SPACE_KIND="+kind, "SPACE_SOURCE="+root)
	}
	b, e := cmd.Output()
	if e != nil {
		s.warn(fmt.Errorf("%s: %w", root, e))
		return
	}
	var items []struct {
		Path    string
		Size    int64
		IsDir   bool
		ModTime time.Time
	}
	if e = json.Unmarshal(b, &items); e != nil {
		s.warn(e)
		return
	}

	dirs := map[string]bool{base: true}
	s.Rows = append(s.Rows, &Entry{Path: base, Name: root, Dir: true, Remote: true, Disk: -1})
	for _, v := range items {
		parent := base
		parts := strings.Split(v.Path, "/")
		for i, name := range parts {
			p := parent + "/" + name
			if !dirs[p] {
				r := &Entry{Path: p, Parent: parent, Name: name, Remote: true, Disk: -1, Dir: i < len(parts)-1 || v.IsDir}
				if i == len(parts)-1 && !v.ModTime.IsZero() {
					r.Modified = v.ModTime.Unix()
				}
				if r.Dir {
					dirs[p] = true
				} else {
					r.Size = v.Size
					r.Files = 1
					r.Ext = strings.ToLower(filepath.Ext(name))
				}
				s.Rows = append(s.Rows, r)
			}
			parent = p
		}
	}
}

func (s *Report) inspect(algorithm, content string) {
	counts := map[int64]int{}
	for _, r := range s.Rows {
		if !r.Alias && !r.Dir && !r.Remote {
			counts[r.Size]++
		}
	}
	jobs := make(chan *Entry)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range 4 {
		wg.Go(func() {
			for r := range jobs {
				if e := inspectFile(r, algorithm, content); e != nil {
					r.Error = e.Error()
					mu.Lock()
					s.warn(fmt.Errorf("%s: %w", r.Path, e))
					mu.Unlock()
				}
			}
		})
	}
	for _, r := range s.Rows {
		if !r.Dir && !r.Remote && (content != "" || (!r.Alias && counts[r.Size] > 1)) {
			jobs <- r
		}
	}
	close(jobs)
	wg.Wait()
}

func inspectFile(r *Entry, algorithm, content string) error {
	f, e := os.Open(r.Path)
	if e != nil {
		return e
	}
	defer f.Close()
	if content != "" {
		_, e = io.Copy(&matcher{target: content, row: r}, f)
		return e
	}
	h := sha256.New()
	if algorithm == "md5" {
		h = md5.New()
	}
	n, e := io.Copy(h, f)
	if e != nil {
		return e
	}
	if n != r.Size {
		return fmt.Errorf("size changed")
	}
	r.Hash = fmt.Sprintf("%x", h.Sum(nil))
	return nil
}

type matcher struct {
	target, tail string
	row          *Entry
}

func (m *matcher) Write(b []byte) (int, error) {
	v := m.tail + string(b)
	if strings.Contains(v, m.target) {
		m.row.Hash = "match"
	}
	m.tail = v[max(0, len(v)-len(m.target)+1):]
	return len(b), nil
}
