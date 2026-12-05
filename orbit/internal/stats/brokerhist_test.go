package stats

import (
	"testing"
	"time"
)

func TestTakeBrokerMinute(t *testing.T) {
	h := NewHub(nil, 0)
	if _, ok := h.TakeBrokerMinute(time.Now()); ok {
		t.Fatal("no broker reading yet: want no minute")
	}
	set := func(rx, tx, drop string) {
		h.mu.Lock()
		h.sys["messages/received"], h.sys["messages/sent"], h.sys["bytes/received"] = rx, tx, "1000"
		h.sys["publish/messages/dropped"], h.sys["clients/connected"] = drop, "42"
		h.sysAt = time.Now()
		h.mu.Unlock()
	}
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	set("100", "200", "0")
	if _, ok := h.TakeBrokerMinute(t0); ok {
		t.Fatal("first reading: a rate needs two")
	}
	set("700", "1400", "3")
	m, ok := h.TakeBrokerMinute(t0.Add(time.Minute))
	if !ok || m.In != 10 || m.Out != 20 || m.Dropped != 3 || m.Conn != 42 || m.T != t0.Unix() {
		t.Fatalf("minute: ok=%v %+v", ok, m)
	}
	set("5", "5", "0") // broker restarted: totals went down
	if _, ok := h.TakeBrokerMinute(t0.Add(2 * time.Minute)); ok {
		t.Fatal("after a restart: want a gap, not a negative rate")
	}
	if _, ok := h.TakeBrokerMinute(t0.Add(3 * time.Minute)); !ok {
		t.Fatal("the minute after a restart has a rate again")
	}
}

func TestKickRefusesOrbitsOwnAndEmpty(t *testing.T) {
	h := NewHub(nil, 0)
	h.url, h.id = "tcp://127.0.0.1:1", Identity{User: "orbit-sys-x", Pass: "p"}
	for _, id := range []string{"", "  ", "orbit-sys-x", "orbit-anything"} {
		if _, err := h.Kick(id); err == nil {
			t.Fatalf("kick %q: want refused", id)
		}
	}
}

func TestOrbitsOwnConnectIsNotAClient(t *testing.T) {
	h := NewHub(nil, 0)
	h.id = Identity{User: "orbit-sys-ab", Pass: "p"}
	h.SeeLog("New client connected from 172.19.0.2:1 as dev1 (p2, c1, k30, u'orbit-sys-ab').")
	if c, _ := h.Clients("dev1", "", 0); len(c) != 0 || h.Online() != 0 {
		t.Fatalf("orbit's own connection listed as a client: %+v", c)
	}
}
