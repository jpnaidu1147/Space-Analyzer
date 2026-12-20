package main

import (
	"github.com/xuri/excelize/v2"
	"io"
	"strconv"
)

func excel(w io.Writer, s *Report) error {
	f := excelize.NewFile()
	defer f.Close()
	stream, e := f.NewStreamWriter("Sheet1")
	if e != nil {
		return e
	}
	if e = stream.SetColWidth(1, 1, 65); e != nil {
		return e
	}
	if e = stream.SetColWidth(2, 10, 19); e != nil {
		return e
	}
	if e = stream.SetRow("A1", []interface{}{"Path", "Size", "Allocated", "Files", "Folders", "Owner", "Modified Unix", "Hash", "Alias", "Error"}); e != nil {
		return e
	}
	for i, r := range s.Rows {
		if e = stream.SetRow("A"+strconv.Itoa(i+2), []interface{}{r.Path, r.Size, r.Disk, r.Files, r.Folders, r.Owner, r.Modified, r.Hash, r.Alias, r.Error}); e != nil {
			return e
		}
	}
	if e = stream.Flush(); e != nil {
		return e
	}
	return f.Write(w)
}
