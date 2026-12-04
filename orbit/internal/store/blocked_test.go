package store

import (
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/tests"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/blocked"
)

func TestBlocked(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err := EnsureBlocked(app); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	old := time.Now().UTC().AddDate(0, 0, -40).Format("2006-01-02")
	rows := []blocked.Row{{Day: today, Username: "sensor1", Rule: "a/#", Kind: "publish", N: 5}, {Day: today, Username: "x", Rule: "b/#", Kind: "deliver", N: 1}, {Day: old, Username: "sensor1", Rule: "a/#", Kind: "publish", N: 9}}
	if err := AddBlocked(app, rows); err != nil {
		t.Fatal(err)
	}
	if err := AddBlocked(app, rows[:1]); err != nil {
		t.Fatal(err)
	}
	got, err := Blocked(app, "", 1)
	if err != nil || len(got) != 2 || got[0].Username != "sensor1" || got[0].N != 10 {
		t.Fatalf("today, counts added up: %+v %v", got, err)
	}
	if one, _ := Blocked(app, "x", 1); len(one) != 1 {
		t.Fatalf("one login: %+v", one)
	}
	if all, _ := Blocked(app, "", 60); len(all) != 3 {
		t.Fatalf("60 days: %+v", all)
	}
	if err := PruneBlocked(app, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if all, _ := Blocked(app, "", 60); len(all) != 2 {
		t.Fatalf("after pruning 30 days: %+v", all)
	}
}
