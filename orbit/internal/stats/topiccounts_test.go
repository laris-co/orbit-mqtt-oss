package stats

import (
	"testing"
	"time"
)

func TestTopicCounts(t *testing.T) {
	h := NewHub(nil, 0)
	h.seeTopic(msg{"a/stored-only", "1", true})  // stored, no live message: stale
	h.seeTopic(msg{"a/stored-live", "1", true})  // stored, then live: stored, active
	h.seeTopic(msg{"a/stored-live", "2", false}) //
	h.seeTopic(msg{"a/live", "x", false})        // live only: active
	h.seeTopic(msg{"a/old", "x", false})         // live, but long ago: not active
	old := time.Now().Add(-ActiveFor - time.Second)
	h.topics["a/old"].LastLive = &old

	h.mu.Lock()
	c := h.topicCountsLocked(time.Now())
	h.mu.Unlock()
	if c != (TopicCounts{Total: 4, Active: 2, Stored: 2, Stale: 1}) {
		t.Fatalf("%+v", c)
	}
}
