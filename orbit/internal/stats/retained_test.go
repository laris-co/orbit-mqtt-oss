package stats

import (
	"strings"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type msg struct {
	topic    string
	payload  string
	retained bool
}

func (m msg) Duplicate() bool   { return false }
func (m msg) Qos() byte         { return 0 }
func (m msg) Retained() bool    { return m.retained }
func (m msg) Topic() string     { return m.topic }
func (m msg) MessageID() uint16 { return 0 }
func (m msg) Payload() []byte   { return []byte(m.payload) }
func (m msg) Ack()              {}

var _ mqtt.Message = msg{}

func TestRetainedStaleAndActive(t *testing.T) {
	h := NewHub(nil, 0)
	h.WatchTopics = true
	h.connected.Store(true)
	h.watchAt = time.Now().Add(-time.Hour)
	h.seeTopic(msg{"claude/m1/a", "old", true})  // stored, nobody publishes: stale
	h.seeTopic(msg{"claude/m1/b", "old", true})  // stored, then a live message: active
	h.seeTopic(msg{"claude/m1/b", "new", false}) // (the live copy)
	h.seeTopic(msg{"sensors/x", "v", false})     // live only: nothing stored
	h.seeTopic(msg{"gone/x", "v", true})
	h.seeTopic(msg{"gone/x", "", true}) // an empty stored copy is no stored copy

	r := h.Retained("", "", 0, 0)
	if r.Stored != 2 || r.Stale != 1 || r.Active != 1 {
		t.Fatalf("stored %d stale %d active %d", r.Stored, r.Stale, r.Active)
	}
	if s := h.Retained("claude/#", "stale", 0, 0); len(s.Topics) != 1 || s.Topics[0].Topic != "claude/m1/a" || s.Topics[0].State != "stale" {
		t.Fatalf("stale under claude/#: %+v", s.Topics)
	}
	if len(r.Roots) != 1 || r.Roots[0].Root != "claude/m1" || r.Roots[0].Stale != 1 {
		t.Fatalf("roots: %+v", r.Roots)
	}

	for _, c := range []struct{ filter, want string }{
		{"", "name a filter"}, {"$SYS/#", "$ topics"},
	} {
		if _, err := h.ClearRetained(c.filter, "stale", 0, 0, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("filter %q: %v, want %q", c.filter, err, c.want)
		}
	}
	got, err := h.ClearRetained("claude/#", "stale", 0, 0, true)
	if err != nil || len(got) != 1 || got[0] != "claude/m1/a" {
		t.Fatalf("dry run: %v %v", got, err)
	}
	if _, err := h.ClearRetained("claude/#", "", 0, 1, true); err == nil || !strings.Contains(err.Error(), "more than max 1") {
		t.Fatalf("max: %v", err)
	}
	h.watchAt = time.Now()
	if _, err := h.ClearRetained("claude/#", "stale", 0, 0, false); err == nil || !strings.Contains(err.Error(), "wait") {
		t.Fatalf("right after a restart everything looks stale; clearing must wait: %v", err)
	}
}
