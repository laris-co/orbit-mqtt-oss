package store

import (
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/tests"
)

func TestClientHistory(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err := EnsureClients(app); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	save := func(rows []ClientRow, ev []ClientEvent) {
		t.Helper()
		if err := SaveClients(app, rows, ev); err != nil {
			t.Fatal(err)
		}
	}
	save([]ClientRow{
		{ClientID: "c1", Username: "sensor", First: 100, Last: 200, LoginsOK: 1, Connects: 1, Addr: "1.2.3.4:5"},
		{ClientID: "c2", Username: "sensor", First: 150, Last: 150, LoginsBad: 3},
		{ClientID: "x", Username: "ghost", First: 10, Last: 10, LoginsBad: 1},
	}, []ClientEvent{
		{T: now.UnixMilli(), ClientID: "c1", Username: "sensor", Kind: "connect", Detail: "1.2.3.4:5 MQTT 3.1.1"},
		{T: now.Add(-30 * 24 * time.Hour).UnixMilli(), ClientID: "c1", Username: "sensor", Kind: "login_ok"},
	})
	// a later batch adds to the counts and keeps the address when the batch has none
	save([]ClientRow{{ClientID: "c1", Username: "sensor", First: 300, Last: 300, Connects: 1, Drops: 1, Ended: "has exceeded timeout, disconnecting"}}, nil)

	rows, err := ClientsOf(app, "sensor", 0)
	if err != nil || len(rows) != 2 || rows[0].ClientID != "c1" {
		t.Fatalf("clients of sensor: %+v %v", rows, err)
	}
	if c := rows[0]; c.First != 100 || c.Last != 300 || c.Connects != 2 || c.Drops != 1 || c.LoginsOK != 1 || c.Addr != "1.2.3.4:5" || c.Ended == "" {
		t.Fatalf("c1 after two batches: %+v", c)
	}
	act, err := Activity(app)
	if err != nil || len(act) != 2 || act[0].Username != "sensor" || act[0].ClientIDs != 2 || act[0].LoginsBad != 3 || act[0].Connects != 2 {
		t.Fatalf("activity: %+v %v", act, err)
	}

	if err := PruneClientEvents(app, 14*24*time.Hour, 0, 0); err != nil {
		t.Fatal(err)
	}
	ev, _ := ClientEvents(app, "sensor", "", "", 0)
	if len(ev) != 1 || ev[0].Kind != "connect" {
		t.Fatalf("events after pruning the 30 day old one: %+v", ev)
	}
	if ev, _ := ClientEvents(app, "", "c1", "login_ok", 0); len(ev) != 0 {
		t.Fatalf("kind filter: %+v", ev)
	}
	all, _ := ClientsOf(app, "", 0)
	if len(all) != 1 || all[0].ClientID != "c1" {
		t.Fatalf("client ids that only ever failed, long ago, are pruned (c2, x): %+v", all)
	}
}

func TestClientHistoryRowCaps(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err := EnsureClients(app); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var rows []ClientRow
	var events []ClientEvent
	for i := 0; i < 50; i++ {
		rows = append(rows, ClientRow{ClientID: "c" + string(rune('A'+i)), Username: "u", First: now.Unix(), Last: now.Unix() + int64(i), Connects: 1})
		events = append(events, ClientEvent{T: now.UnixMilli() + int64(i), ClientID: "c", Username: "u", Kind: "connect"})
	}
	if err := SaveClients(app, rows, events); err != nil {
		t.Fatal(err)
	}
	if err := PruneClientEvents(app, time.Hour, 10, 5); err != nil {
		t.Fatal(err)
	}
	ev, _ := ClientEvents(app, "", "", "", 0)
	all, _ := ClientsOf(app, "", 0)
	if len(ev) != 10 || len(all) != 5 {
		t.Fatalf("after caps of 10 events and 5 client ids: %d events, %d client ids", len(ev), len(all))
	}
	if ev[0].T != now.UnixMilli()+49 {
		t.Fatalf("the newest event must stay: %+v", ev[0])
	}
}
