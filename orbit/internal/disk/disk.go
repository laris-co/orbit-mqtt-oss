// Package disk watches how much room orbit's data takes and how much the disk has left, so
// orbit stops adding history before it can fill the disk.
//
// What orbit writes, and what bounds each:
//   - data.db: users, rules, MCP calls (days + 50,000 rows), CPU/memory minutes (days), client
//     history (days + row caps).
//   - auxiliary.db: PocketBase's request log (ORBIT_LOG_DAYS; successful requests are not logged).
//
// When the free space on the data directory's disk is under the floor (ORBIT_DISK_MIN_FREE_MB,
// default 1024), Low is true: orbit stops storing client events and says so in orbit_stats and on
// the Overview page. Logins and topic checks never depend on it.
package disk

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// Report is the storage part of orbit_stats.
type Report struct {
	Dir        string           `json:"dir"`
	DataBytes  int64            `json:"data_bytes"`
	Files      map[string]int64 `json:"files"`
	FreeBytes  int64            `json:"free_bytes"`
	TotalBytes int64            `json:"total_bytes"`
	MinFree    int64            `json:"min_free_bytes"`
	Low        bool             `json:"low"`
	Checked    time.Time        `json:"checked"`
}

// Watcher measures dir now and every interval after.
type Watcher struct {
	dir     string
	minFree int64
	last    atomic.Pointer[Report]
}

// Watch starts measuring dir; minFree is the floor in bytes.
func Watch(dir string, minFree int64, every time.Duration) *Watcher {
	w := &Watcher{dir: dir, minFree: minFree}
	w.measure()
	go func() {
		for range time.Tick(every) {
			w.measure()
		}
	}()
	return w
}

// Report returns the last measurement.
func (w *Watcher) Report() *Report { return w.last.Load() }

// Low is true while the disk has less free space than the floor. A disk that cannot be measured
// is not low: orbit keeps working as before.
func (w *Watcher) Low() bool { r := w.last.Load(); return r != nil && r.Low }

func (w *Watcher) measure() {
	r := &Report{Dir: w.dir, Files: map[string]int64{}, MinFree: w.minFree, Checked: time.Now().UTC()}
	entries, _ := os.ReadDir(w.dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			r.DataBytes += info.Size()
			// data.db, data.db-wal and data.db-shm count as data.db
			name := e.Name()
			for _, suffix := range []string{"-wal", "-shm"} {
				if len(name) > len(suffix) && name[len(name)-len(suffix):] == suffix {
					name = name[:len(name)-len(suffix)]
				}
			}
			if filepath.Ext(name) == ".db" {
				r.Files[name] += info.Size()
			}
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(w.dir, &st); err == nil {
		r.FreeBytes = int64(st.Bavail) * int64(st.Bsize)
		r.TotalBytes = int64(st.Blocks) * int64(st.Bsize)
		r.Low = r.FreeBytes < w.minFree
	}
	w.last.Store(r)
}
