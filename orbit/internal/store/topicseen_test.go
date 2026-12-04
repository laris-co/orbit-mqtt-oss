package store

import (
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/tests"
)

func TestTopicSeen(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	if err := EnsureTopicSeen(app); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if err := SaveTopicSeen(app, []TopicSeen{{"a", now - 100, 0}, {"b", now - 100, now - 50}, {"old", now - 200*86400, now - 100*86400}}); err != nil {
		t.Fatal(err)
	}
	// known keeps its first value, last only moves forward
	if err := SaveTopicSeen(app, []TopicSeen{{"a", now, now - 10}, {"b", now, now - 80}}); err != nil {
		t.Fatal(err)
	}
	rows, _ := LoadTopicSeen(app)
	got := map[string]TopicSeen{}
	for _, r := range rows {
		got[r.Topic] = r
	}
	if len(rows) != 3 || got["a"].Known != now-100 || got["a"].Last != now-10 || got["b"].Last != now-50 {
		t.Fatalf("rows: %+v", rows)
	}
	if err := PruneTopicSeen(app, 90*24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if rows, _ := LoadTopicSeen(app); len(rows) != 2 {
		t.Fatalf("after the 90 day prune: %+v", rows)
	}
	if err := PruneTopicSeen(app, 90*24*time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	if rows, _ := LoadTopicSeen(app); len(rows) != 1 || rows[0].Topic != "a" {
		t.Fatalf("row cap keeps the one touched last: %+v", rows)
	}
}
