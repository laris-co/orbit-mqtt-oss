package stats

import "time"

// seenRec is one topic's key/value: when orbit first knew it and when the last live message came.
type seenRec struct {
	known, last int64 // unix seconds; last 0 = no live message yet
	saved       int64 // the value of last that was handed out for saving
	dirty       bool
}

// SeenRow is a seenRec for the database.
type SeenRow struct {
	Topic       string
	Known, Last int64
}

// seenSaveEvery: a busy topic's time is written at most this often. Good enough for "idle for
// hours", and it keeps a broker with 20,000 topics from writing 20,000 rows a minute.
const seenSaveEvery = 10 * 60

// markSeen notes a message on topic. h.mu is held.
func (h *Hub) markSeen(topic string, now time.Time, live bool) {
	r := h.seen[topic]
	if r == nil {
		if len(h.seen) >= maxTopics {
			return
		}
		r = &seenRec{known: now.Unix(), dirty: true}
		h.seen[topic] = r
	}
	if live {
		r.last = now.Unix()
		if r.last-r.saved >= seenSaveEvery {
			r.dirty = true
		}
	}
}

// LoadSeen takes what the database kept, at start.
func (h *Hub) LoadSeen(rows []SeenRow) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, x := range rows {
		if len(h.seen) >= maxTopics {
			return
		}
		h.seen[x.Topic] = &seenRec{known: x.Known, last: x.Last, saved: x.Last}
	}
}

// TakeSeen returns the rows that changed since the last call. With all, every row whose time moved
// (for a clean stop).
func (h *Hub) TakeSeen(all bool) []SeenRow {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []SeenRow
	for topic, r := range h.seen {
		if r.dirty || (all && r.last != r.saved) {
			out = append(out, SeenRow{Topic: topic, Known: r.known, Last: r.last})
			r.dirty, r.saved = false, r.last
		}
	}
	return out
}

// ForgetSeen drops topics from memory that the database pruned: not known or seen since cut.
func (h *Hub) ForgetSeen(cut time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for topic, r := range h.seen {
		if r.known < cut.Unix() && r.last < cut.Unix() {
			delete(h.seen, topic)
		}
	}
}

// idle fills LastSeen, KnownSince and IdleSeconds of t. h.mu is held. ok is false when orbit
// keeps no record for the topic (more than maxTopics topics).
func (h *Hub) idle(t *Topic, now time.Time) (age time.Duration, ok bool) {
	r := h.seen[t.Topic]
	if r == nil {
		return 0, false
	}
	known := time.Unix(r.known, 0).UTC()
	t.KnownSince = &known
	from := r.known
	if r.last > 0 {
		last := time.Unix(r.last, 0).UTC()
		t.LastSeen = &last
		from = r.last
	}
	age = now.Sub(time.Unix(from, 0))
	if age < 0 {
		age = 0
	}
	t.IdleSeconds = int64(age / time.Second)
	return age, true
}

// ParseIdle reads "12h", "90m", "2d" or "" (none) as a duration.
func ParseIdle(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if n := len(s); s[n-1] == 'd' {
		d, err := time.ParseDuration(s[:n-1] + "h")
		return d * 24, err
	}
	return time.ParseDuration(s)
}
