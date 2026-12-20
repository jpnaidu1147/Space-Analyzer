package main

import (
	"archive/zip"
	"crypto/rand"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

//go:embed index.html
var page []byte

type Request struct {
	Pattern                                 string
	Preview                                 bool
	Roots                                   []string
	Security                                bool
	Algorithm, Content, Action, Destination string
	Selection                               []int
}

func analyze(q Request) *Report {
	s := scan(q.Roots, q.Security)
	if q.Algorithm != "" || q.Content != "" {
		s.inspect(q.Algorithm, q.Content)
	}
	return s
}

func main() {
	gui := flag.Bool("gui", false, "Open dashboard with scan paths")
	output := flag.String("out", "", "Report filename (.json, .csv, .xml, .xlsx, .txt)")
	pattern := flag.String("filter", "", "File path regular expression")
	security := flag.Bool("security", false, "Read owners, ACLs and streams")
	hash := flag.String("hash", "", "sha256 or md5")
	limit := flag.Int64("alert", 0, "Exit 2 if selected bytes reach this value")
	content := flag.String("content", "", "Search for literal bytes")
	flag.Parse()
	if *hash != "" && *hash != "md5" && *hash != "sha256" || *hash != "" && *content != "" {
		check(fmt.Errorf("Choose md5, sha256 or a separate content search"))
	}
	if flag.NArg() == 0 || *gui {
		serve()
		return
	}
	re, e := regexp.Compile(*pattern)
	check(e)
	s := analyze(Request{Roots: flag.Args(), Security: *security, Algorithm: *hash, Content: *content})
	var total int64
	counted := map[string]bool{}
	rows := s.Rows[:0]
	for _, r := range s.Rows {
		if (*pattern != "" || *content != "") && (r.Dir || !re.MatchString(r.Path) || *content != "" && r.Hash != "match") {
			continue
		}
		rows = append(rows, r)
		if !r.Dir && (r.ID == "" || !counted[r.ID]) {
			counted[r.ID] = true
			total += r.Size
		}
	}
	s.Rows = rows
	w := os.Stdout
	if *output != "" {
		w, e = os.Create(*output)
		check(e)
	}
	check(writeReport(w, filepath.Ext(*output), s))
	if w != os.Stdout {
		check(w.Close())
	}
	for _, v := range s.Errors {
		fmt.Fprintln(os.Stderr, v)
	}
	if len(s.Errors) > 0 {
		os.Exit(1)
	}
	if *limit > 0 && total >= *limit {
		fmt.Fprintln(os.Stderr, "Storage threshold reached:", total)
		os.Exit(2)
	}
}
func check(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func writeReport(w io.Writer, ext string, s *Report) error {
	switch strings.ToLower(ext) {
	case ".xlsx":
		return excel(w, s)
	case ".xml":
		return xml.NewEncoder(w).Encode(s)
	case ".csv", ".txt":
		c := csv.NewWriter(w)
		if ext == ".txt" {
			c.Comma = '\t'
		}
		c.Write([]string{"Path", "Bytes", "Allocated", "Files", "Folders", "Owner", "Modified Unix", "Hash", "Alias"})
		for _, r := range s.Rows {
			c.Write([]string{r.Path, fmt.Sprint(r.Size), fmt.Sprint(r.Disk), fmt.Sprint(r.Files), fmt.Sprint(r.Folders), r.Owner, fmt.Sprint(r.Modified), r.Hash, fmt.Sprint(r.Alias)})
		}
		c.Flush()
		return c.Error()
	default:
		return json.NewEncoder(w).Encode(s)
	}
}
func serve() {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	check(e)
	key := rand.Text()
	url := "http://" + l.Addr().String()
	fmt.Println("Open", url+"/#"+key, "in your browser. Close this console to quit.")
	var current *Report
	var mu sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Host != l.Addr().String() {
			http.Error(w, "Bad host", 403)
			return
		}
		if r.URL.Path == "/" && r.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
			return
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != key || r.Header.Get("Origin") != url {
			http.Error(w, "Forbidden", 403)
			return
		}
		var q Request
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&q) != nil {
			http.Error(w, "Invalid request", 400)
			return
		}
		if q.Action == "initial" {
			json.NewEncoder(w).Encode(flag.Args())
			return
		}
		if q.Action == "browse" && runtime.GOOS == "windows" {
			b, e := exec.Command("powershell.exe", "-NoProfile", "-STA", "-Command", `[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); Add-Type -AssemblyName System.Windows.Forms; $d=New-Object Windows.Forms.FolderBrowserDialog; if($d.ShowDialog() -eq 'OK'){$d.SelectedPath}`).Output()
			if e != nil {
				http.Error(w, e.Error(), 500)
				return
			}
			json.NewEncoder(w).Encode(strings.TrimSpace(string(b)))
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if q.Action != "" {
			if current == nil || r.Header.Get("X-Scan") != current.Token {
				http.Error(w, "Scan changed. Rescan first.", 409)
				return
			}
			if q.Action == "excel" {
				w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
				if e := excel(w, current); e != nil {
					http.Error(w, e.Error(), 500)
				}
				return
			}
			if q.Action != "copy" && q.Action != "zip" {
				plan, e := change(current, q)
				if e != nil {
					http.Error(w, e.Error(), 400)
					return
				}
				json.NewEncoder(w).Encode(plan)
				return
			}
			if e := operate(current, q); e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			fmt.Fprint(w, "{}")
			return
		}
		current = analyze(q)
		current.Token = rand.Text()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(current)
	})
	if runtime.GOOS == "windows" {
		check(exec.Command("rundll32", "url.dll,FileProtocolHandler", url+"/#"+key).Start())
	}
	check(http.Serve(l, handler))
}

func operate(s *Report, q Request) error {
	if !filepath.IsAbs(q.Destination) {
		return fmt.Errorf("Choose an absolute destination")
	}
	var z *zip.Writer
	var dest *os.File
	if q.Action == "zip" {
		var e error
		dest, e = os.OpenFile(q.Destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer dest.Close()
		z = zip.NewWriter(dest)
	} else if q.Action != "copy" {
		return fmt.Errorf("Unknown operation")
	}
	names := map[string]bool{}
	for _, i := range q.Selection {
		if i < 0 || i >= len(s.Rows) {
			return fmt.Errorf("Invalid row")
		}
		r := s.Rows[i]
		k := strings.ToLower(r.Name)
		if r.Dir || r.Remote || names[k] {
			return fmt.Errorf("Invalid or repeated filename %s", r.Name)
		}
		names[k] = true
		if e := copyOne(r, z, q.Destination); e != nil {
			return e
		}
	}
	if z != nil {
		return z.Close()
	}
	return nil
}
func copyOne(r *Entry, z *zip.Writer, d string) error {
	f, e := os.Open(r.Path)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() != r.Size || st.ModTime().UnixNano() != r.Stamp {
		return fmt.Errorf("File changed: %s", r.Path)
	}
	var w io.Writer
	if z != nil {
		w, e = z.Create(r.Name)
	} else {
		var out *os.File
		out, e = os.OpenFile(filepath.Join(d, r.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e == nil {
			defer out.Close()
			w = out
		}
	}
	if e != nil {
		return e
	}
	_, e = io.Copy(w, f)
	return e
}
