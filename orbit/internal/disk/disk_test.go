package disk

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReportAndFloor(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "data.db"), make([]byte, 1000), 0o600)
	os.WriteFile(filepath.Join(dir, "data.db-wal"), make([]byte, 500), 0o600)
	os.WriteFile(filepath.Join(dir, "auxiliary.db"), make([]byte, 200), 0o600)
	w := Watch(dir, 1, time.Hour)
	r := w.Report()
	if r.DataBytes != 1700 || r.Files["data.db"] != 1500 || r.Files["auxiliary.db"] != 200 {
		t.Fatalf("sizes: %+v", r)
	}
	if r.FreeBytes <= 0 || r.TotalBytes < r.FreeBytes || w.Low() {
		t.Fatalf("free space: %+v", r)
	}
	// a floor above the whole disk: low
	if w2 := Watch(dir, r.TotalBytes+1, time.Hour); !w2.Low() {
		t.Fatal("want low when the floor is above the disk size")
	}
}
