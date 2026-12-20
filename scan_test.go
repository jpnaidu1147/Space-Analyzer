package main

import (
	"archive/zip"
	"bytes"
	"github.com/xuri/excelize/v2"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
func TestTotals(t *testing.T) {
	p := fixture(t)
	d := filepath.Join(p, "nested")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(p, "a"), filepath.Join(d, "linked")); err != nil {
		t.Fatal(err)
	}
	s := analyze(Request{Roots: []string{p, d}, Algorithm: "sha256"})
	r := s.Rows[0]
	if len(s.Errors) != 0 || r.Files != 3 || r.Folders != 1 || r.Size != 12 || !s.Rows[4].Alias || s.Rows[1].Hash == "" || s.Rows[1].Hash != s.Rows[2].Hash {
		t.Fatalf("%+v %v", r, s.Errors)
	}
}
func TestContent(t *testing.T) {
	r := new(Entry)
	m := matcher{target: "sample", row: r}
	m.Write([]byte("sa"))
	m.Write([]byte("mple"))
	if r.Hash != "match" {
		t.Fatal(r)
	}
}
func TestExports(t *testing.T) {
	s := scan([]string{fixture(t)}, false)
	for _, ext := range []string{".xml", ".csv", ".txt", ".json", ".xlsx"} {
		var b bytes.Buffer
		if e := writeReport(&b, ext, s); e != nil || b.Len() == 0 {
			t.Fatal(ext, e)
		}
		if ext == ".xlsx" {
			f, e := excelize.OpenReader(&b)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			if v, e := f.GetCellValue("Sheet1", "B2"); e != nil || v != "12" {
				t.Fatal(v, e)
			}
		}
	}
}
func TestActions(t *testing.T) {
	p := fixture(t)
	s := analyze(Request{Roots: []string{p}, Algorithm: "sha256"})
	q := Request{Action: "zip", Selection: []int{1, 2}, Destination: filepath.Join(p, "test.zip")}
	if e := operate(s, q); e != nil {
		t.Fatal(e)
	}
	if e := operate(s, q); e == nil {
		t.Fatal("overwrote archive")
	}
	z, e := zip.OpenReader(q.Destination)
	if e != nil {
		t.Fatal(e)
	}
	defer z.Close()
	if len(z.File) != 2 {
		t.Fatal(z.File)
	}
	q.Action = "rename"
	q.Pattern = "a"
	q.Destination = "b"
	if _, e := change(s, q); e == nil {
		t.Fatal("accepted collision")
	}
	q.Destination = "../outside"
	if _, e := change(s, q); e == nil {
		t.Fatal("accepted escape")
	}
	q.Action = "hardlink"
	if _, e := change(s, q); e != nil {
		t.Fatal(e)
	}
	a, _ := os.Stat(s.Rows[1].Path)
	b, _ := os.Stat(s.Rows[2].Path)
	if !os.SameFile(a, b) {
		t.Fatal("files not linked")
	}
	backups, _ := filepath.Glob(filepath.Join(p, "b.space-backup-*"))
	if len(backups) != 1 {
		t.Fatal("missing backup")
	}
}
