package ratelimit

import (
	"testing"
	"time"
)

func TestFailuresBlockAndExpire(t *testing.T) {
	now := time.Unix(1000, 0)
	f := NewFailures(3, time.Minute)
	f.Now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if f.Blocked("a") {
			t.Fatalf("blocked after %d failures", i)
		}
		f.Fail("a")
	}
	if !f.Blocked("a") {
		t.Fatal("not blocked after 3 failures")
	}
	if f.Blocked("b") {
		t.Fatal("other user blocked")
	}
	now = now.Add(time.Minute)
	if f.Blocked("a") {
		t.Fatal("still blocked after the window")
	}
}

func TestResetClears(t *testing.T) {
	f := NewFailures(2, time.Minute)
	f.Fail("a")
	f.Reset("a")
	f.Fail("a")
	if f.Blocked("a") {
		t.Fatal("reset did not clear")
	}
}
