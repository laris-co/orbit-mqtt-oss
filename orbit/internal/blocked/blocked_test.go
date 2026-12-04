package blocked

import (
	"testing"
	"time"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

func TestRuleAndCounts(t *testing.T) {
	rules := []acl.Rule{{Pattern: "homeassistant/#", Access: acl.Deny}, {Pattern: "+/+/sensor/+/state", Access: acl.Deny}, {Pattern: "own/%u/#", Access: acl.Deny}, {Pattern: "#", Access: acl.ReadWrite}}
	for topic, want := range map[string]string{
		"DustBoy2025/NC-720/sensor/pm_10__external_/state": "+/+/sensor/+/state",
		"homeassistant/sensor/x/config":                    "homeassistant/#",
		"own/nat/x":                                        "own/%u/#",
		"DustBoy2025/NC-720/status":                        NoRule,
	} {
		if got := Rule(rules, "nat", topic); got != want {
			t.Errorf("%s: rule %q, want %q", topic, got, want)
		}
	}

	c := New()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c.Add(now, "nat", "a/b/sensor/x/state", acl.AccWrite, "+/+/sensor/+/state", 5)
	c.Add(now, "nat", "a/c/sensor/x/state", acl.AccWrite, "+/+/sensor/+/state", 2)
	c.Add(now, "nat", "a/b/sensor/x/state", acl.AccWrite, "+/+/sensor/+/state", 1)
	c.Add(now, "reader", "a/b/status", acl.AccRead, NoRule, 4)
	c.AddOther(now, 3)
	s := c.Snapshot("", 10)
	if s.Total["publish"] != 8 || s.Total["deliver"] != 4 || s.Total["other"] != 3 {
		t.Fatalf("totals: %+v", s.Total)
	}
	if len(s.Topics) != 3 || s.Topics[0].Topic != "a/b/sensor/x/state" || s.Topics[0].N != 6 {
		t.Fatalf("topics, most refused first: %+v", s.Topics)
	}
	if only := c.Snapshot("reader", 10); len(only.Topics) != 1 {
		t.Fatalf("one login: %+v", only.Topics)
	}
	rows := c.Take()
	sum := map[string]int64{}
	for _, r := range rows {
		if r.Day != "2026-12-04" {
			t.Fatalf("day: %+v", r)
		}
		sum[r.Username+"|"+r.Rule+"|"+r.Kind] += r.N
	}
	if len(rows) != 3 || sum["nat|+/+/sensor/+/state|publish"] != 8 || sum["reader|"+NoRule+"|deliver"] != 4 {
		t.Fatalf("rows for the database: %+v", rows)
	}
	if again := c.Take(); len(again) != 0 {
		t.Fatalf("taken once: %+v", again)
	}
	// a flood of different topics cannot grow the list without end
	for i := 0; i < maxTopics+50; i++ {
		c.Add(now, "nat", "flood/"+time.Duration(i).String(), acl.AccWrite, NoRule, 1)
	}
	if n := len(c.Snapshot("", 0).Topics); n != maxTopics {
		t.Fatalf("topics kept: %d, want the cap %d", n, maxTopics)
	}
}
