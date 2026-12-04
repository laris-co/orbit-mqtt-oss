package stats

import (
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// The first burst on # was cut: orbit saw one stored message under site/#, the broker holds three,
// and one orbit believed stored is gone. A complete scan of the filter puts the list right.
func TestScanCompletesTheList(t *testing.T) {
	h := NewHub(nil, 0)
	h.WatchTopics = true
	h.connected.Store(true)
	h.watchAt = time.Now().Add(-time.Hour)
	h.seeTopic(msg{"site/a", "1", true})
	h.seeTopic(msg{"site/gone", "1", true})
	h.seeTopic(msg{"site/live", "old", true})
	h.seeTopic(msg{"site/live", "new", false})
	h.seeTopic(msg{"other/x", "1", true})

	got := map[string]mqtt.Message{
		"site/a":    msg{"site/a", "1", true},
		"site/b":    msg{"site/b", "2", true},
		"site/c":    msg{"site/c", "3", true},
		"site/live": msg{"site/live", "old", true},
	}
	h.applyScan("site/#", got, true)
	r := h.Retained("site/#", "", 0, 0)
	if r.Stored != 4 || r.Stale != 3 || r.Active != 1 {
		t.Fatalf("stored %d stale %d active %d: %+v", r.Stored, r.Stale, r.Active, r.Topics)
	}
	for _, x := range r.Topics {
		if x.Topic == "site/gone" {
			t.Fatal("site/gone is not stored on the broker any more")
		}
		if x.Topic == "site/live" && x.Payload != "new" {
			t.Fatalf("a topic with live messages keeps its newest payload, got %q", x.Payload)
		}
	}
	if all := h.Retained("", "", 0, 0); all.Stored != 5 {
		t.Fatalf("other/x is outside the filter and stays: stored %d", all.Stored)
	}

	// a scan the broker may have cut says nothing about what it did not hold
	h.seeTopic(msg{"site/z", "1", true})
	h.applyScan("site/#", got, false)
	if r := h.Retained("site/#", "", 0, 0); r.Stored != 5 {
		t.Fatalf("an incomplete scan removed a topic: stored %d", r.Stored)
	}
}

func TestScanSkipsWhatIsNotAFilter(t *testing.T) {
	h := NewHub(nil, 0)
	for _, f := range []string{"", "#", "substring", "$SYS/#"} {
		if d := h.scanRetained(f); d.n != 0 || d.note != "" {
			t.Fatalf("%q: %+v", f, d)
		}
	}
	if d := h.scanRetained("site/#"); d.n != 0 { // no broker: nothing to ask
		t.Fatalf("%+v", d)
	}
}
