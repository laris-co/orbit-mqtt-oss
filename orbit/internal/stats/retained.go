package stats

import (
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

// RetainedReport is the retained messages the broker holds, as far as orbit has seen.
//
// Mosquitto keeps no time for a retained message. What orbit can tell is whether any live message
// has come on the topic since it subscribed (WatchingFor ago): "active" if one has, "stale" if the
// stored copy is all there is. A device that reports once a day looks stale for most of a day, so
// read WatchingFor before clearing.
type RetainedReport struct {
	Watching    bool      `json:"watching"`
	WatchSince  time.Time `json:"watch_since"`
	WatchingFor string    `json:"watching_for"`
	Stored      int       `json:"stored"`
	Stale       int       `json:"stale"`
	Active      int       `json:"active"`
	Bytes       int       `json:"bytes"` // payload bytes of the stored messages (each cut at 256 in Topics)
	Topics      []Topic   `json:"topics"`
	Roots       []Root    `json:"roots"` // stored messages by first two topic levels, most first
	// Scanned: with an MQTT filter orbit asks the broker for exactly that filter, so the list is
	// complete (the broker cuts the first burst on # at its queue limit). ScanNote says when it is not.
	Scanned  int    `json:"scanned"`
	ScanNote string `json:"scan_note,omitempty"`
}

// Root counts stored messages under the first two topic levels.
type Root struct {
	Root   string `json:"root"`
	Stored int    `json:"stored"`
	Stale  int    `json:"stale"`
}

// match is an MQTT filter (+, #) when it has one, otherwise a substring.
func match(filter, topic string) bool {
	if filter == "" {
		return true
	}
	if strings.ContainsAny(filter, "+#") {
		return acl.Covers(filter, topic)
	}
	return strings.Contains(topic, filter)
}

// Retained lists stored retained messages under filter, state "stale", "active" or "" (both).
// With idle > 0, only those with no live message for at least that long: counted from the last
// live message orbit ever saw on the topic, or from when orbit first knew the topic. These times
// are kept in the database, so idle works across restarts.
func (h *Hub) Retained(filter, state string, idle time.Duration, limit int) RetainedReport {
	sc := h.scanRetained(filter)
	h.mu.Lock()
	r := RetainedReport{Watching: h.WatchTopics && h.connected.Load(), WatchSince: h.watchAt, Scanned: sc.n, ScanNote: sc.note}
	roots := map[string]*Root{}
	now := time.Now()
	for _, t := range h.topics {
		if !t.Stored || !match(filter, t.Topic) {
			continue
		}
		st := t.state()
		c := *t
		age, known := h.idle(&c, now)
		if idle > 0 && (!known || age < idle) {
			continue
		}
		r.Stored++
		r.Bytes += t.Bytes
		k := t.Topic
		if p := strings.SplitN(k, "/", 3); len(p) > 2 {
			k = p[0] + "/" + p[1]
		}
		if roots[k] == nil {
			roots[k] = &Root{Root: k}
		}
		roots[k].Stored++
		if st == "stale" {
			r.Stale++
			roots[k].Stale++
		} else {
			r.Active++
		}
		if state == "" || state == st {
			c.State = st
			r.Topics = append(r.Topics, c)
		}
	}
	h.mu.Unlock()
	if !r.WatchSince.IsZero() {
		r.WatchingFor = time.Since(r.WatchSince).Round(time.Second).String()
	}
	// idle asked: the longest silent first; otherwise by name
	sort.Slice(r.Topics, func(i, j int) bool {
		if idle > 0 && r.Topics[i].IdleSeconds != r.Topics[j].IdleSeconds {
			return r.Topics[i].IdleSeconds > r.Topics[j].IdleSeconds
		}
		return r.Topics[i].Topic < r.Topics[j].Topic
	})
	if limit > 0 && len(r.Topics) > limit {
		r.Topics = r.Topics[:limit]
	}
	for _, v := range roots {
		r.Roots = append(r.Roots, *v)
	}
	sort.Slice(r.Roots, func(i, j int) bool {
		if r.Roots[i].Stored != r.Roots[j].Stored {
			return r.Roots[i].Stored > r.Roots[j].Stored
		}
		return r.Roots[i].Root < r.Roots[j].Root
	})
	if len(r.Roots) > 50 {
		r.Roots = r.Roots[:50]
	}
	if r.Topics == nil {
		r.Topics = []Topic{}
	}
	return r
}

// MinWatchForStale is how long orbit must have watched before it clears "stale" messages: right
// after a restart every stored message looks stale.
const MinWatchForStale = 10 * time.Minute

// ClearRetained removes the stored message of every topic under filter in state ("stale" or
// "active"; "" = both) by publishing an empty retained message, as MQTT says. With dryRun it only
// lists them. At most max topics; filter must not be empty. idle > 0 narrows to topics silent for
// at least that long (see Retained).
func (h *Hub) ClearRetained(filter, state string, idle time.Duration, max int, dryRun bool) ([]string, error) {
	if strings.TrimSpace(filter) == "" {
		return nil, errors.New("name a filter (an MQTT filter like claude/# or a substring): clearing every retained message at once is refused")
	}
	if strings.HasPrefix(filter, "$") {
		return nil, errors.New("$ topics belong to the broker")
	}
	r := h.Retained(filter, state, idle, 0)
	if !r.Watching {
		return nil, errors.New("orbit is not watching the broker's topics (ORBIT_BROKER, ORBIT_WATCH_TOPICS)")
	}
	// with idle the answer comes from stored times, not from this run's watching
	if idle < MinWatchForStale && state != "active" && time.Since(r.WatchSince) < MinWatchForStale && !dryRun {
		return nil, errors.New("orbit has watched for " + r.WatchingFor + ": wait " + MinWatchForStale.String() + " before clearing stale messages, a quiet device needs time to show it is alive")
	}
	var out []string
	for _, t := range r.Topics {
		if strings.HasPrefix(t.Topic, "$") {
			continue
		}
		out = append(out, t.Topic)
	}
	if max <= 0 {
		max = 1000
	}
	if len(out) > max {
		return nil, errors.New("the filter matches " + itoa(len(out)) + " stored messages, more than max " + itoa(max) + ": narrow it or raise max")
	}
	if dryRun {
		return out, nil
	}
	for _, topic := range out {
		h.mu.Lock()
		if t := h.topics[topic]; t != nil {
			t.clearing = true
		}
		h.mu.Unlock()
		tok := h.mqc.Publish(topic, 1, true, []byte{})
		if !tok.WaitTimeout(10*time.Second) || tok.Error() != nil {
			return out, errors.New("publishing to " + topic + " failed: the ones before it are cleared")
		}
		h.mu.Lock()
		if t := h.topics[topic]; t != nil {
			t.Stored = false
		}
		h.mu.Unlock()
	}
	h.forgetScans()
	return out, nil
}

func itoa(n int) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
