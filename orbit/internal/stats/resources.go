package stats

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// MetricsTopic is where the optional telegraf service publishes (outputs.mqtt, data_format json):
// per container CPU and memory (inputs.docker) and the host's CPU, memory and load.
const MetricsTopic = "orbit/metrics/#"

// Usage is the last CPU and memory reading of one container, or of the host.
type Usage struct {
	Name       string    `json:"name"`
	CPU        float64   `json:"cpu_percent"`            // a container: of one core (200 = two cores busy); the host: of all cores
	MemMB      float64   `json:"mem_mb"`                 // used
	MemLimitMB float64   `json:"mem_limit_mb,omitempty"` // the container's limit, or the host's total
	MemPct     float64   `json:"mem_percent"`
	Load1      float64   `json:"load1,omitempty"`         // host only
	DiskGB     float64   `json:"disk_gb,omitempty"`       // host only: / used
	DiskTotGB  float64   `json:"disk_total_gb,omitempty"` // host only
	DiskPct    float64   `json:"disk_percent,omitempty"`  // host only
	CPUs       int       `json:"cpus,omitempty"`          // host only
	At         time.Time `json:"at"`
}

// Point is one reading in a history: unix seconds, CPU percent, memory MB.
type Point struct {
	T   int64   `json:"t"`
	CPU float64 `json:"cpu"`
	Mem float64 `json:"mem"`
}

// Resources is what orbit_stats and the web UI show.
type Resources struct {
	Host       *Usage  `json:"host,omitempty"`
	Containers []Usage `json:"containers"`
}

const histLen = 360 // 1 h at telegraf's 10 s interval

type usageHist struct {
	Usage
	hist []Point
	// this minute so far, for the stored history
	min            int64
	sumCPU, sumMem float64
	n              int
}

// Minute is one finished minute of one name: averages, for the stored history.
type Minute struct {
	Name     string
	T        int64 // unix seconds, start of the minute
	CPU, Mem float64
}

// add counts a reading into its minute and returns the previous minute when a new one starts.
func (u *usageHist) add(name string, p Point) (done Minute, ok bool) {
	m := p.T / 60 * 60
	if u.n > 0 && m != u.min {
		done, ok = Minute{name, u.min, round1(u.sumCPU / float64(u.n)), round1(u.sumMem / float64(u.n))}, true
		u.sumCPU, u.sumMem, u.n = 0, 0, 0
	}
	u.min = m
	u.sumCPU += p.CPU
	u.sumMem += p.Mem
	u.n++
	return
}

type telegrafMetric struct {
	Name      string             `json:"name"`
	Tags      map[string]string  `json:"tags"`
	Fields    map[string]float64 `json:"fields"`
	Timestamp int64              `json:"timestamp"`
}

func (h *Hub) seeMetric(payload []byte) {
	var m telegrafMetric
	if json.Unmarshal(payload, &m) != nil || m.Fields == nil {
		return
	}
	at := time.Unix(m.Timestamp, 0)
	if m.Timestamp == 0 {
		at = time.Now()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	get := func(name string) *usageHist {
		u := h.res[name]
		if u == nil {
			if len(h.res) >= 200 {
				return nil
			}
			u = &usageHist{Usage: Usage{Name: name}}
			h.res[name] = u
		}
		return u
	}
	switch m.Name {
	case "docker_container_cpu":
		if m.Tags["cpu"] != "cpu-total" {
			return
		}
		if u := get(m.Tags["container_name"]); u != nil {
			u.CPU, u.At = m.Fields["usage_percent"], at
		}
	case "docker_container_mem":
		if u := get(m.Tags["container_name"]); u != nil {
			u.MemMB, u.MemLimitMB, u.MemPct, u.At = m.Fields["usage"]/1048576, m.Fields["limit"]/1048576, m.Fields["usage_percent"], at
			p := Point{at.Unix(), round1(u.CPU), round1(u.MemMB)}
			u.hist = appendPoint(u.hist, p)
			if d, ok := u.add(u.Name, p); ok {
				h.minutes = append(h.minutes, d)
			}
		}
	case "cpu":
		if m.Tags["cpu"] == "cpu-total" {
			h.host.CPU, h.host.At = 100-m.Fields["usage_idle"], at
		}
	case "mem":
		h.host.MemMB, h.host.MemLimitMB, h.host.MemPct, h.host.At = m.Fields["used"]/1048576, m.Fields["total"]/1048576, m.Fields["used_percent"], at
		p := Point{at.Unix(), round1(h.host.CPU), round1(h.host.MemMB)}
		h.host.hist = appendPoint(h.host.hist, p)
		if d, ok := h.host.add("host", p); ok {
			h.minutes = append(h.minutes, d)
		}
	case "disk":
		h.host.DiskGB, h.host.DiskTotGB, h.host.DiskPct = round1(m.Fields["used"]/1073741824), round1(m.Fields["total"]/1073741824), round1(m.Fields["used_percent"])
	case "system":
		h.host.Load1, h.host.CPUs = m.Fields["load1"], int(m.Fields["n_cpus"])
	}
}

func appendPoint(hist []Point, p Point) []Point {
	hist = append(hist, p)
	if len(hist) > histLen {
		hist = hist[len(hist)-histLen:]
	}
	return hist
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// Resources returns the last reading of the host and of each container, by name. Containers not
// heard from in 2 minutes (stopped, removed) are left out.
func (h *Hub) Resources() Resources {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.resourcesLocked()
}

func (h *Hub) resourcesLocked() Resources {
	r := Resources{Containers: []Usage{}}
	if !h.host.At.IsZero() {
		u := h.host.Usage
		u.Name = "host"
		r.Host = &u
	}
	for _, u := range h.res {
		if time.Since(u.At) < 2*time.Minute {
			r.Containers = append(r.Containers, u.Usage)
		}
	}
	sort.Slice(r.Containers, func(i, j int) bool { return r.Containers[i].Name < r.Containers[j].Name })
	return r
}

// History returns up to an hour of readings per container, and for the host under "host".
func (h *Hub) History() map[string][]Point {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string][]Point{}
	if len(h.host.hist) > 0 {
		out["host"] = append([]Point(nil), h.host.hist...)
	}
	for name, u := range h.res {
		if time.Since(u.At) < 2*time.Minute {
			out[name] = append([]Point(nil), u.hist...)
		}
	}
	return out
}

// LogResources writes one line of CPU and memory every interval, while telegraf is feeding.
func (h *Hub) LogResources(every time.Duration, logf func(string, ...any)) {
	go func() {
		for range time.Tick(every) {
			r := h.Resources()
			if r.Host == nil && len(r.Containers) == 0 {
				continue
			}
			var b strings.Builder
			if r.Host != nil {
				fmt.Fprintf(&b, "host cpu=%.0f%% mem=%.0f/%.0fMB load1=%.2f disk=%.0f%%", r.Host.CPU, r.Host.MemMB, r.Host.MemLimitMB, r.Host.Load1, r.Host.DiskPct)
			}
			for _, c := range r.Containers {
				fmt.Fprintf(&b, " | %s cpu=%.1f%% mem=%.0fMB", c.Name, c.CPU, c.MemMB)
			}
			logf("resources: %s", b.String())
		}
	}()
}

// TakeMinutes returns the finished minutes not yet stored, and forgets them.
func (h *Hub) TakeMinutes() []Minute {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.minutes
	h.minutes = nil
	if len(m) > 10000 { // the store has been failing for a long time: keep the newest
		m = m[len(m)-10000:]
	}
	return m
}
