package stats

import "testing"

// The lines are Mosquitto 2.0.18's own, as it publishes them on $SYS/broker/log/N.
func TestSeeLogKeepsWhoIsOnline(t *testing.T) {
	h := NewHub(nil, 0)
	state := func(id, user string) string {
		c, _ := h.Clients(id, "", 0)
		for _, x := range c {
			if x.ClientID == id && x.Username == user {
				return x.State + "|" + x.Ended
			}
		}
		return "absent"
	}

	h.SeeLogin("early", "sensor", "ok") // logged in before orbit read the log
	if got := state("early", "sensor"); got != "|" {
		t.Fatalf("seen through auth only: %q, want not known", got)
	}

	h.SeeLog("1764831600: New connection from 172.19.0.1:40112 on port 1883.")
	h.SeeLog("1764831600: New client connected from 172.19.0.1:40112 as node 7 (p2, c1, k60, u'sensor').")
	h.SeeLog("1764831601: New client connected from 10.0.0.9:5555 as anon (p5, c0, k15).")
	if h.Online() != 2 || state("node 7", "sensor") != "online|" || state("anon", "") != "online|" {
		t.Fatalf("after two connects: online %d, %q, %q", h.Online(), state("node 7", "sensor"), state("anon", ""))
	}
	c, _ := h.Clients("node 7", "online", 0)
	if len(c) != 1 || c[0].Addr != "172.19.0.1:40112" || c[0].MQTT != "3.1.1" || c[0].Keepalive != 60 || c[0].Session != "clean" || c[0].Since.IsZero() {
		t.Fatalf("connect details: %+v", c)
	}

	if a, _ := h.Clients("anon", "online", 0); len(a) != 1 || a[0].Session != "kept" || a[0].MQTT != "5" {
		t.Fatalf("c0 = kept session: %+v", a)
	}

	for line, want := range map[string]string{
		"Client node 7 has exceeded timeout, disconnecting.": "has exceeded timeout, disconnecting",
		"Client anon closed its connection.":                 "closed its connection",
		"Client early disconnected.":                         "disconnected", // no connect line seen: found by client id
	} {
		h.SeeLog("1764831700: " + line)
		id := map[bool]string{true: "node 7", false: "anon"}[line[7] == 'n']
		user := map[string]string{"node 7": "sensor", "anon": ""}[id]
		if line[7] == 'e' {
			id, user = "early", "sensor"
		}
		if got := state(id, user); got != "offline|"+want {
			t.Errorf("%s: %q, want offline|%s", line, got, want)
		}
	}
	if h.Online() != 0 {
		t.Fatalf("online %d after every disconnect", h.Online())
	}

	// every other way a connection ends
	for _, line := range []string{
		"Socket error on client x, disconnecting.", "Bad socket read/write on client x: Unknown error.",
		"Client x disconnected, not authorised.", "Client x disconnected due to protocol error.",
		"Expiring client x due to timeout.", "Client x already connected, closing old connection.",
	} {
		h.SeeLog("New client connected from 1.2.3.4:1 as x (p2, c1, k60, u'u').")
		h.SeeLog(line)
		if got := state("x", "u"); h.Online() != 0 || got[:8] != "offline|" {
			t.Errorf("%s: online %d, state %q", line, h.Online(), got)
		}
	}

	// the same client id connects again with no disconnect line between: one online entry
	h.SeeLog("New client connected from 1.2.3.4:1 as x (p2, c1, k60, u'u').")
	h.SeeLog("New client connected from 1.2.3.4:2 as x (p2, c1, k60, u'other').")
	if h.Online() != 1 || state("x", "other") != "online|" || state("x", "u") != "offline|replaced by a new connection" {
		t.Fatalf("takeover: online %d, %q, %q", h.Online(), state("x", "other"), state("x", "u"))
	}

	// orbit lost the broker and found it again: nobody is known to be online
	h.forgetOnline()
	if h.Online() != 0 || state("x", "other") != "|" {
		t.Fatalf("after losing the broker: online %d, %q", h.Online(), state("x", "other"))
	}
	for _, f := range []string{"online", "offline", "unknown"} {
		c, _ := h.Clients("", f, 0)
		for _, x := range c {
			if x.State != map[string]string{"online": "online", "offline": "offline", "unknown": ""}[f] {
				t.Errorf("state filter %s returned %q", f, x.State)
			}
		}
	}
	h.SeeLog("Saving in-memory database to /mosquitto/data//mosquitto.db.") // not about a client
}
