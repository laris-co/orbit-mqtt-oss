package store

import (
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/tests"
)

func TestMetricsStore(t *testing.T) {
	app, err := tests.NewTestApp() // a throwaway copy of PocketBase's own test data dir
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err = EnsureMetrics(app); err != nil {
		t.Fatal(err)
	}
	// the middle of the last full hour: in the first two minutes of an hour, "now - 120" and
	// "now - 60" fell into different hour buckets and this test failed
	now := time.Now().Unix()/3600*3600 - 1800
	rows := []MetricRow{
		{"host", now - 120, 10, 1000}, {"host", now - 60, 30, 3000},
		{"host", now - 60, 20, 2000}, // same minute again: replaced
		{"host", now - 30*86400, 99, 9}, {"orbit-1", now - 60, 1, 20},
	}
	if err := SaveMetrics(app, rows); err != nil {
		t.Fatal(err)
	}
	if err := PruneMetrics(app, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}

	got, err := MetricsSince(app, time.Unix(now-3600, 0), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "host" || got[0].CPU != 15 || got[0].Mem != 1500 || got[1].Name != "orbit-1" {
		t.Fatalf("got %+v", got)
	}
}
