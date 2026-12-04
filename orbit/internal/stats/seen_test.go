package stats

import (
	"testing"
	"time"
)

// A restart must not reset "silent for": the times come back from the database.
func TestRetainedIdleAcrossRestart(t *testing.T) {
	now := time.Now()
	h := NewHub(nil, 0)
	h.WatchTopics = true
	h.connected.Store(true)
	h.watchAt = now
	h.LoadSeen([]SeenRow{
		{Topic: "dev/old/state", Known: now.Add(-48 * time.Hour).Unix(), Last: now.Add(-13 * time.Hour).Unix()},
		{Topic: "dev/never/state", Known: now.Add(-20 * time.Hour).Unix()},
		{Topic: "dev/busy/state", Known: now.Add(-48 * time.Hour).Unix(), Last: now.Add(-time.Hour).Unix()},
	})
	for _, topic := range []string{"dev/old/state", "dev/never/state", "dev/busy/state", "dev/new/state"} {
		h.seeTopic(msg{topic, "v", true}) // the stored copies, as after a restart
	}
	h.seeTopic(msg{"dev/busy/state", "v2", false})

	r := h.Retained("", "", 12*time.Hour, 0)
	if len(r.Topics) != 2 || r.Topics[0].Topic != "dev/never/state" || r.Topics[1].Topic != "dev/old/state" {
		t.Fatalf("silent 12 h, longest first: %+v", r.Topics)
	}
	if r.Topics[0].LastSeen != nil || r.Topics[0].KnownSince == nil || r.Topics[1].LastSeen == nil || r.Topics[1].IdleSeconds < 13*3600-5 {
		t.Fatalf("times: %+v", r.Topics)
	}
	if r.Stored != 2 {
		t.Fatalf("counts follow the idle filter: %+v", r)
	}
	if all := h.Retained("", "", 0, 0); all.Stored != 4 {
		t.Fatalf("no idle: all four, got %d", all.Stored)
	}
	got, err := h.ClearRetained("dev/#", "", 12*time.Hour, 0, true)
	if err != nil || len(got) != 2 {
		t.Fatalf("dry run with idle: %v %v", got, err)
	}

	// what changed is handed out once: the new topic and the busy one (its time moved 10+ min)
	rows := h.TakeSeen(false)
	seen := map[string]SeenRow{}
	for _, x := range rows {
		seen[x.Topic] = x
	}
	if len(rows) != 2 || seen["dev/new/state"].Known == 0 || seen["dev/busy/state"].Last < now.Unix()-5 {
		t.Fatalf("to save: %+v", rows)
	}
	if again := h.TakeSeen(false); len(again) != 0 {
		t.Fatalf("nothing changed since: %+v", again)
	}
	h.seeTopic(msg{"dev/busy/state", "v3", false}) // seconds later: not worth a write
	if again := h.TakeSeen(false); len(again) != 0 {
		t.Fatalf("a busy topic is saved at most every 10 min: %+v", again)
	}

	if d, err := ParseIdle("2d"); err != nil || d != 48*time.Hour {
		t.Fatalf("2d: %v %v", d, err)
	}
	if _, err := ParseIdle("soon"); err == nil {
		t.Fatal("want an error for a bad duration")
	}
}
