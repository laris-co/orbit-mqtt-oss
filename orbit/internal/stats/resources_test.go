package stats

import (
	"testing"
	"time"
)

func TestSeeMetric(t *testing.T) {
	h := NewHub(nil, 10)
	for _, m := range []string{
		`{"name":"docker_container_cpu","tags":{"container_name":"orbit-test-orbit-1","cpu":"cpu-total"},"fields":{"usage_percent":12.5},"timestamp":1764820000}`,
		`{"name":"docker_container_cpu","tags":{"container_name":"orbit-test-orbit-1","cpu":"cpu0"},"fields":{"usage_percent":99},"timestamp":1764820000}`,
		`{"name":"docker_container_mem","tags":{"container_name":"orbit-test-orbit-1"},"fields":{"usage":20971520,"limit":1073741824,"usage_percent":1.95},"timestamp":1764820000}`,
		`{"name":"cpu","tags":{"cpu":"cpu-total"},"fields":{"usage_idle":75},"timestamp":1764820000}`,
		`{"name":"mem","tags":{},"fields":{"used":2147483648,"total":8589934592,"used_percent":25},"timestamp":1764820000}`,
		`{"name":"system","tags":{},"fields":{"load1":0.5,"n_cpus":4},"timestamp":1764820000}`,
		`not json`,
	} {
		h.seeMetric([]byte(m))
	}
	h.mu.Lock()
	c := h.res["orbit-test-orbit-1"]
	host := h.host
	h.mu.Unlock()
	if c == nil || c.CPU != 12.5 || c.MemMB != 20 || c.MemLimitMB != 1024 || len(c.hist) != 1 {
		t.Fatalf("container: %+v", c)
	}
	if host.CPU != 25 || host.MemMB != 2048 || host.MemPct != 25 || host.Load1 != 0.5 || host.CPUs != 4 {
		t.Fatalf("host: %+v", host.Usage)
	}
}

func TestTopicRate(t *testing.T) {
	var tp Topic
	base := time.Unix(1764820000/60*60, 0) // start of a minute
	for i := 0; i < 30; i++ {
		tp.count(base.Add(time.Duration(i) * time.Second))
	}
	if r := tp.rate(base.Add(59 * time.Second)); r != 0 {
		t.Fatalf("first minute not finished, rate %d", r)
	}
	if r := tp.rate(base.Add(61 * time.Second)); r != 30 {
		t.Fatalf("after the minute: %d, want 30", r)
	}
	tp.count(base.Add(65 * time.Second))
	if tp.PerMin != 30 || tp.rate(base.Add(70*time.Second)) != 30 {
		t.Fatalf("second minute: %+v", tp)
	}
	if r := tp.rate(base.Add(200 * time.Second)); r != 0 {
		t.Fatalf("silent for minutes: %d", r)
	}
}
