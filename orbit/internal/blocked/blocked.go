// Package blocked keeps count of what the broker refused: publishes (dropped at the door),
// deliveries (a message a subscriber may not read) and subscriptions.
//
// The broker's plugin counts every refusal, cached answers too, and posts the totals every 10 s
// (POST /goauth/denied). Orbit names the rule behind each one and adds it to a row per day, login,
// rule and kind in data.db (orbit_blocked, kept ORBIT_BLOCKED_DAYS). In memory it also keeps the
// topics refused most since it started, at most maxTopics of them.
package blocked

import (
	"sort"
	"sync"
	"time"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

// NoRule is the "rule" of a refusal no deny rule explains: nothing allows the topic.
const NoRule = "(no rule allows it)"

// Kind names an access number the way people say it.
func Kind(acc int) string {
	switch acc {
	case acl.AccWrite:
		return "publish"
	case acl.AccRead:
		return "deliver"
	case acl.AccSubscribe:
		return "subscribe"
	}
	return "other"
}

// Rule finds the deny rule that covers topic for user, or NoRule.
func Rule(rules []acl.Rule, user, topic string) string {
	for _, r := range rules {
		if r.Access == acl.Deny && acl.Covers(acl.Expand(r.Pattern, user, ""), topic) {
			return r.Pattern
		}
	}
	return NoRule
}

// Row is one counter: a day, a login, a rule and a kind.
type Row struct {
	Day      string `json:"day" db:"day"` // YYYY-MM-DD, UTC
	Username string `json:"username" db:"username"`
	Rule     string `json:"rule" db:"rule"`
	Kind     string `json:"kind" db:"kind"`
	N        int64  `json:"n" db:"n"`
}

// Topic is one refused topic since orbit started.
type Topic struct {
	Username string    `json:"username"`
	Topic    string    `json:"topic"`
	Kind     string    `json:"kind"`
	Rule     string    `json:"rule"`
	N        int64     `json:"n"`
	Last     time.Time `json:"last"`
}

const maxTopics = 5000

type topicKey struct{ user, topic, kind string }

// Counter holds the running totals.
type Counter struct {
	mu      sync.Mutex
	since   time.Time
	total   map[string]int64 // by kind, since start
	pending map[Row]int64    // not yet written to the database (N unused in the key)
	topics  map[topicKey]*Topic
	other   int64 // refusals the broker or orbit had no room to name
}

// New starts counting now.
func New() *Counter {
	return &Counter{since: time.Now(), total: map[string]int64{}, pending: map[Row]int64{}, topics: map[topicKey]*Topic{}}
}

// Add counts n refusals of one topic for user. rule is from Rule.
func (c *Counter) Add(now time.Time, user, topic string, acc int, rule string, n int64) {
	kind := Kind(acc)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total[kind] += n
	c.pending[Row{Day: now.UTC().Format("2006-01-02"), Username: user, Rule: rule, Kind: kind}] += n
	k := topicKey{user, topic, kind}
	t := c.topics[k]
	if t == nil {
		if len(c.topics) >= maxTopics {
			return
		}
		t = &Topic{Username: user, Topic: topic, Kind: kind}
		c.topics[k] = t
	}
	t.N += n
	t.Rule, t.Last = rule, now.UTC()
}

// AddOther counts refusals that came without a name (the broker saw too many different ones).
func (c *Counter) AddOther(now time.Time, n int64) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.other += n
	c.total["other"] += n
	c.pending[Row{Day: now.UTC().Format("2006-01-02"), Username: "", Rule: "(too many different topics to name)", Kind: "other"}] += n
}

// Take returns the counts to add to the database and forgets them.
func (c *Counter) Take() []Row {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Row, 0, len(c.pending))
	for k, n := range c.pending {
		k.N = n
		out = append(out, k)
	}
	c.pending = map[Row]int64{}
	return out
}

// Live is the part of a report that comes from memory.
type Live struct {
	Since  time.Time        `json:"since"`
	Total  map[string]int64 `json:"total"` // by kind since Since
	Topics []Topic          `json:"topics"`
}

// Snapshot returns the totals since start and the topics refused most, under an optional
// username, at most limit.
func (c *Counter) Snapshot(username string, limit int) Live {
	c.mu.Lock()
	out := Live{Since: c.since.UTC(), Total: map[string]int64{}, Topics: []Topic{}}
	for k, v := range c.total {
		out.Total[k] = v
	}
	for _, t := range c.topics {
		if username == "" || t.Username == username {
			out.Topics = append(out.Topics, *t)
		}
	}
	c.mu.Unlock()
	sort.Slice(out.Topics, func(i, j int) bool {
		if out.Topics[i].N != out.Topics[j].N {
			return out.Topics[i].N > out.Topics[j].N
		}
		return out.Topics[i].Topic < out.Topics[j].Topic
	})
	if limit > 0 && len(out.Topics) > limit {
		out.Topics = out.Topics[:limit]
	}
	return out
}
