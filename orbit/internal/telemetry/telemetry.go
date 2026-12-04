// Package telemetry times the things orbit does, by name: every HTTP route, and the functions
// inside them that can be slow (a password check, loading rules, writing the ACL file, an MCP
// tool). It answers "what is slow, and how often is it called?" without a tracing service:
// counts and times live in this process and start again at zero when orbit restarts.
//
//	defer telemetry.Time("login.password")()
package telemetry

import (
	"sort"
	"sync"
	"time"
)

// bounds are the upper edges of the time buckets; percentiles are read from them, so they are
// exact only to the bucket ("p95 ≤ 2.5 ms").
var bounds = []time.Duration{
	50 * time.Microsecond, 100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond,
	time.Millisecond, 2500 * time.Microsecond, 5 * time.Millisecond, 10 * time.Millisecond,
	25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond,
	500 * time.Millisecond, time.Second, 5 * time.Second, 30 * time.Second,
}

const maxNames = 300 // names come from code and route patterns, never from a request

type timer struct {
	count, errors int64
	total, max    time.Duration
	buckets       [17]int64 // len(bounds) + 1: the last is "slower than every bound"
	last          time.Time
	min, inMin    int64 // the minute being counted and its count
	perMin        int64 // calls in the last full minute
}

// Registry holds the timers. The zero value is not usable: use New, or the package functions.
type Registry struct {
	mu    sync.Mutex
	start time.Time
	t     map[string]*timer
}

func New() *Registry { return &Registry{start: time.Now(), t: map[string]*timer{}} }

var std = New()

// Time starts a timer for name; call the returned function when the work is done.
func Time(name string) func() {
	t0 := time.Now()
	return func() { std.Record(name, time.Since(t0), false) }
}

// Record adds one call of name that took d. failed counts it as an error too.
func Record(name string, d time.Duration, failed bool) { std.Record(name, d, failed) }

// Snapshot is every timer of the default registry.
func Snapshot() Report { return std.Snapshot() }

func (r *Registry) Record(name string, d time.Duration, failed bool) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.t[name]
	if t == nil {
		if len(r.t) >= maxNames {
			return
		}
		t = &timer{}
		r.t[name] = t
	}
	t.count++
	if failed {
		t.errors++
	}
	t.total += d
	if d > t.max {
		t.max = d
	}
	i := sort.Search(len(bounds), func(i int) bool { return d <= bounds[i] })
	t.buckets[i]++
	t.last = now
	switch m := now.Unix() / 60; {
	case m == t.min:
		t.inMin++
	case m == t.min+1:
		t.perMin, t.min, t.inMin = t.inMin, m, 1
	default:
		t.perMin, t.min, t.inMin = 0, m, 1
	}
}

// Row is one name. Times are milliseconds. P50, P95 and P99 are bucket edges: "at most this".
type Row struct {
	Name    string    `json:"name"`
	Count   int64     `json:"count"`
	Errors  int64     `json:"errors"`
	PerMin  int64     `json:"per_min"` // calls in the last full minute
	AvgMs   float64   `json:"avg_ms"`
	P50Ms   float64   `json:"p50_ms"`
	P95Ms   float64   `json:"p95_ms"`
	P99Ms   float64   `json:"p99_ms"`
	MaxMs   float64   `json:"max_ms"`
	TotalMs float64   `json:"total_ms"` // all the time spent in it: the busiest by time sorts first
	Last    time.Time `json:"last"`
}

type Report struct {
	Since time.Time `json:"since"`
	Rows  []Row     `json:"rows"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func (t *timer) quantile(q float64) float64 {
	want := int64(float64(t.count)*q + 0.5)
	if want < 1 {
		want = 1
	}
	var seen int64
	for i, n := range t.buckets {
		if seen += n; seen >= want {
			if i < len(bounds) && bounds[i] < t.max {
				return ms(bounds[i])
			}
			return ms(t.max) // the last bucket, or a bucket the slowest call sits in
		}
	}
	return ms(t.max)
}

// Snapshot returns every timer, the one with the most total time first.
func (r *Registry) Snapshot() Report {
	now := time.Now().Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Report{Since: r.start, Rows: make([]Row, 0, len(r.t))}
	for name, t := range r.t {
		row := Row{Name: name, Count: t.count, Errors: t.errors, AvgMs: ms(t.total / time.Duration(t.count)),
			P50Ms: t.quantile(.5), P95Ms: t.quantile(.95), P99Ms: t.quantile(.99), MaxMs: ms(t.max), TotalMs: ms(t.total), Last: t.last}
		switch now {
		case t.min:
			row.PerMin = t.perMin
		case t.min + 1:
			row.PerMin = t.inMin
		}
		out.Rows = append(out.Rows, row)
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		if out.Rows[i].TotalMs != out.Rows[j].TotalMs {
			return out.Rows[i].TotalMs > out.Rows[j].TotalMs
		}
		return out.Rows[i].Name < out.Rows[j].Name
	})
	return out
}
