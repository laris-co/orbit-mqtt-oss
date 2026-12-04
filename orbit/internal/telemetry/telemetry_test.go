package telemetry

import (
	"fmt"
	"testing"
	"time"
)

func TestRecordAndSnapshot(t *testing.T) {
	r := New()
	for i := 0; i < 98; i++ {
		r.Record("fast", 80*time.Microsecond, false)
	}
	r.Record("fast", 3*time.Millisecond, false)
	r.Record("fast", 40*time.Millisecond, true)
	r.Record("slow", 2*time.Second, false)

	s := r.Snapshot()
	if len(s.Rows) != 2 || s.Rows[0].Name != "slow" {
		t.Fatalf("most total time first: %+v", s.Rows)
	}
	f := s.Rows[1]
	if f.Count != 100 || f.Errors != 1 || f.P50Ms != 0.1 || f.P95Ms != 0.1 || f.P99Ms != 5 || f.MaxMs != 40 {
		t.Fatalf("fast: %+v", f)
	}
	if got := s.Rows[0]; got.P50Ms != 2000 || got.P99Ms != 2000 || got.MaxMs != 2000 || got.AvgMs != 2000 {
		t.Fatalf("one call: every percentile is that call, not a bucket edge above it: %+v", got)
	}
}

func TestNamesAreCapped(t *testing.T) {
	r := New()
	for i := 0; i < maxNames+50; i++ {
		r.Record(fmt.Sprint("n", i), time.Millisecond, false)
	}
	if n := len(r.Snapshot().Rows); n != maxNames {
		t.Fatalf("%d names kept, want %d", n, maxNames)
	}
}

func TestTimeMeasures(t *testing.T) {
	done := Time("telemetry-test")
	time.Sleep(2 * time.Millisecond)
	done()
	for _, row := range Snapshot().Rows {
		if row.Name == "telemetry-test" && row.Count == 1 && row.MaxMs >= 2 {
			return
		}
	}
	t.Fatal("the timed call is not in the snapshot")
}
