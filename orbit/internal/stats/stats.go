// Package stats answers "how busy is the broker, and who is being refused?".
//
//   - Counters: logins and ACL answers, counted by orbit itself since it started.
//   - Broker: Mosquitto's own $SYS/broker/# numbers (clients, messages, bytes, load). Orbit reads them
//     over MQTT with a login made up at start and kept only in memory (Identity), so there is no
//     stored secret and nothing for an admin to manage. go-auth asks orbit about that login like any
//     other, and orbit answers "superuser".
//   - Rate limit: the usernames locked out right now.
//
// Mosquitto does not count traffic per client, so per-device bytes are not here.
package stats

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/blocked"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/ratelimit"
)

// Identity is orbit's own MQTT login, for reading $SYS.
type Identity struct{ User, Pass string }

// NewIdentity makes a random login that lives only in this process.
func NewIdentity() Identity {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return Identity{User: "orbit-sys-" + hex.EncodeToString(b[:4]), Pass: hex.EncodeToString(b[4:])}
}

// Is reports whether username/password is this identity (constant time on the password).
func (id Identity) Is(user, pass string) bool {
	return id.User != "" && user == id.User && subtle.ConstantTimeCompare([]byte(pass), []byte(id.Pass)) == 1
}

// Hub holds every number orbit can report.
type Hub struct {
	Start    time.Time
	Fails    *ratelimit.Failures
	FailsMax int
	// Storage, when set, returns the storage part of the snapshot (internal/disk).
	Storage func() any
	// Blocked counts what the broker refused (internal/blocked); nil = not counted.
	Blocked *blocked.Counter

	LoginOK, LoginDenied, LoginLocked atomic.Int64
	ACLAllow, ACLDeny                 atomic.Int64

	mu        sync.Mutex
	sys       map[string]string
	sysAt     time.Time
	connected atomic.Bool
	mqc       mqtt.Client // orbit's own login on the broker: reads $SYS and #, clears retained
	url       string      // the broker, for the short per-filter reads of retained messages (scan.go)
	id        Identity
	scans     map[string]scanDone
	watchAt   time.Time // when the # subscription last started: "stale" means since then

	// WatchTopics: also subscribe to # and keep the last message of each topic, for the web UI.
	// Every message is then delivered to orbit too: turn it off on a very busy broker.
	WatchTopics   bool
	topics        map[string]*Topic
	seen          map[string]*seenRec // topic -> first known, last live message; saved by the server
	clients       map[string]*Client
	online        map[string]*Client     // by client id: connected now, per the broker's log
	pending       map[string]*HistoryRow // client history not yet saved
	events        []HistoryEvent
	eventsDropped int64

	// CPU and memory fed by the optional telegraf service on orbit/metrics/#.
	res     map[string]*usageHist
	host    usageHist
	minutes []Minute // finished minutes waiting for the store
	msgs    atomic.Int64

	brokerPrev *brokerTotals // the totals at the last TakeBrokerMinute
}

// Topic is the last message seen on one topic.
type Topic struct {
	Topic    string `json:"topic"`
	Payload  string `json:"payload"` // at most 256 bytes, then "…"
	Bytes    int    `json:"bytes"`
	QoS      byte   `json:"qos"`
	Retained bool   `json:"retained"` // the last message came as the broker's stored copy
	Count    int64  `json:"count"`
	// Stored: the broker holds a retained message here, as far as orbit has seen. MQTT 3.1.1 flags
	// a message as retained only when it was stored before orbit subscribed, so a stored message
	// that no live message has followed since orbit started watching is "stale".
	Stored   bool       `json:"stored"`
	Live     int64      `json:"live"`                // messages since orbit subscribed (not stored copies)
	LastLive *time.Time `json:"last_live,omitempty"` // the newest of them
	State    string     `json:"state"`               // active, stale (stored, no live message), or live (nothing stored)
	// LastSeen is the last live message orbit ever saw here, and KnownSince when orbit first saw the
	// topic; both are kept in the database, so they outlive a restart. IdleSeconds counts from
	// LastSeen, or from KnownSince when no live message has come. Filled by Retained.
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	KnownSince  *time.Time `json:"known_since,omitempty"`
	IdleSeconds int64      `json:"idle_seconds,omitempty"`
	PerMin      int64      `json:"per_min"` // messages in the last full minute
	Last        time.Time  `json:"last"`

	min, inMin int64 // the minute being counted, and its count so far
	clearing   bool  // orbit sent an empty retained message here
}

// count adds one message at now and keeps PerMin as the last full minute's count.
func (t *Topic) count(now time.Time) {
	m := now.Unix() / 60
	switch {
	case m == t.min:
		t.inMin++
	case m == t.min+1:
		t.PerMin, t.min, t.inMin = t.inMin, m, 1
	default: // first message, or a gap of a minute or more
		t.PerMin, t.min, t.inMin = 0, m, 1
	}
}

// rate is PerMin as of now: zero once a whole minute has passed without a message.
func (t Topic) rate(now time.Time) int64 {
	m := now.Unix() / 60
	switch m {
	case t.min:
		return t.PerMin
	case t.min + 1:
		return t.inMin
	}
	return 0
}

const maxTopics = 50000 // a busy broker keeps 20,000+ retained topics

func (h *Hub) seeTopic(m mqtt.Message) {
	h.msgs.Add(1)
	p := m.Payload()
	text := string(p)
	if len(p) > 256 {
		text = string(p[:256]) + "…"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.topics[m.Topic()]
	if t == nil {
		if len(h.topics) >= maxTopics {
			return
		}
		t = &Topic{Topic: m.Topic()}
		h.topics[m.Topic()] = t
	}
	now := time.Now()
	t.Payload, t.Bytes, t.QoS, t.Retained, t.Last = text, len(p), m.Qos(), m.Retained(), now
	t.Count++
	h.markSeen(m.Topic(), now, !m.Retained())
	if m.Retained() {
		t.Stored = len(p) > 0 // an empty retained message removes the stored one
	} else {
		t.Live++
		t.LastLive = &now
		t.count(now)
		if len(p) == 0 && t.Stored && t.clearing { // our own clear coming back
			t.Stored, t.clearing = false, false
		}
	}
}

func (t *Topic) state() string {
	switch {
	case t.Stored && t.Live == 0:
		return "stale"
	case t.Stored:
		return "active"
	}
	return "live"
}

// Topics returns the topics seen, newest first, filtered by a substring, at most limit.
func (h *Hub) Topics(filter string, limit int) (out []Topic, total int, seen int64) {
	h.mu.Lock()
	now := time.Now()
	for _, t := range h.topics {
		if filter == "" || strings.Contains(t.Topic, filter) {
			c := *t
			c.PerMin = t.rate(now)
			c.State = t.state()
			out = append(out, c)
		}
	}
	total = len(h.topics)
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total, h.msgs.Load()
}

// Busiest returns the topics with the most messages in the last full minute, at most limit.
func (h *Hub) Busiest(limit int) []Topic {
	all, _, _ := h.Topics("", 0)
	sort.SliceStable(all, func(i, j int) bool { return all[i].PerMin > all[j].PerMin })
	n := 0
	for n < len(all) && all[n].PerMin > 0 && (limit <= 0 || n < limit) {
		n++
	}
	return all[:n]
}

// NewHub starts counting now.
func NewHub(fails *ratelimit.Failures, max int) *Hub {
	return &Hub{Start: time.Now(), Fails: fails, FailsMax: max, sys: map[string]string{}, topics: map[string]*Topic{}, seen: map[string]*seenRec{}, clients: map[string]*Client{}, online: map[string]*Client{}, res: map[string]*usageHist{}}
}

// WatchBroker subscribes to $SYS/broker/# at url (tcp://broker:1883) and keeps reconnecting.
func (h *Hub) WatchBroker(url string, id Identity, logf func(string, ...any)) {
	opts := mqtt.NewClientOptions().AddBroker(url).SetClientID(id.User).
		SetUsername(id.User).SetPassword(id.Pass).
		SetAutoReconnect(true).SetConnectRetry(true).SetConnectRetryInterval(5 * time.Second).
		SetOnConnectHandler(func(c mqtt.Client) {
			h.connected.Store(true)
			h.forgetOnline()
			c.Subscribe("$SYS/broker/#", 0, func(_ mqtt.Client, m mqtt.Message) {
				if strings.HasPrefix(m.Topic(), "$SYS/broker/log/") { // log_dest topic: connects and disconnects
					h.SeeLog(string(m.Payload()))
					return
				}
				h.mu.Lock()
				h.sys[strings.TrimPrefix(m.Topic(), "$SYS/broker/")] = string(m.Payload())
				h.sysAt = time.Now()
				h.mu.Unlock()
			})
			c.Subscribe(MetricsTopic, 0, func(_ mqtt.Client, m mqtt.Message) { h.seeMetric(m.Payload()) })
			if h.WatchTopics {
				h.mu.Lock()
				h.watchAt = time.Now()
				for _, t := range h.topics { // the broker sends every stored message again
					t.Stored, t.Live, t.LastLive = false, 0, nil
				}
				h.mu.Unlock()
				c.Subscribe("#", 0, func(_ mqtt.Client, m mqtt.Message) { h.seeTopic(m) })
			}
		}).
		SetConnectionLostHandler(func(_ mqtt.Client, err error) {
			h.connected.Store(false)
			logf("stats: lost the broker: %v", err)
		})
	h.mu.Lock()
	h.url, h.id = url, id
	h.mu.Unlock()
	h.mqc = mqtt.NewClient(opts)
	h.mqc.Connect() // with ConnectRetry this returns at once and keeps trying
}

// Snapshot is what orbit_stats and GET /api/orbit/stats return.
type Snapshot struct {
	Since     time.Time                          `json:"since"`
	Logins    struct{ OK, Denied, Locked int64 } `json:"logins"`
	ACL       struct{ Allow, Deny int64 }        `json:"acl"`
	RateLimit struct {
		WrongLoginsPerMinute int      `json:"wrong_logins_per_minute"`
		LockedNow            []string `json:"locked_now"`
	} `json:"rate_limit"`
	Broker struct {
		Watching bool              `json:"watching"`
		Updated  *time.Time        `json:"updated,omitempty"`
		Traffic  map[string]string `json:"traffic"`
	} `json:"broker"`
	// Resources is CPU and memory per container and for the host, when telegraf feeds it.
	Resources *Resources `json:"resources,omitempty"`
	// Storage is the size of orbit's data and the free space on its disk (internal/disk).
	Storage any `json:"storage,omitempty"`
	// Blocked is what the broker refused since orbit started, by kind: publish, deliver, subscribe.
	Blocked map[string]int64 `json:"blocked,omitempty"`
	// Topics counts what orbit has seen on # (the dashboard's topic tiles).
	Topics TopicCounts `json:"topics"`
	// Dropped counts messages thrown away: refused by the ACL since orbit started, plus Mosquitto's
	// own queue drops since the broker started.
	Dropped int64 `json:"dropped"`
}

// ActiveFor is how recent a live message must be for a topic to count as active.
const ActiveFor = 2 * time.Minute

// TopicCounts: Total topics orbit knows; Active had a live message (not a stored copy) in the
// last ActiveFor; Stored hold a retained message as orbit has seen; Stale are stored with no live
// message since orbit started watching.
type TopicCounts struct {
	Total  int `json:"total"`
	Active int `json:"active"`
	Stored int `json:"stored"`
	Stale  int `json:"stale"`
}

func (h *Hub) topicCountsLocked(now time.Time) TopicCounts {
	c := TopicCounts{Total: len(h.topics)}
	for _, t := range h.topics {
		if t.LastLive != nil && now.Sub(*t.LastLive) < ActiveFor {
			c.Active++
		}
		if t.Stored {
			c.Stored++
			if t.Live == 0 {
				c.Stale++
			}
		}
	}
	return c
}

// traffic is the $SYS subset worth showing; Mosquitto publishes them every sys_interval seconds.
var traffic = []string{
	"uptime", "version",
	"clients/connected", "clients/maximum", "clients/total", "subscriptions/count",
	"messages/received", "messages/sent", "bytes/received", "bytes/sent",
	"load/messages/received/1min", "load/messages/sent/1min",
	"load/bytes/received/1min", "load/bytes/sent/1min", "load/connections/1min",
	"store/messages/count", "store/messages/bytes", "heap/current",
	"retained messages/count", "clients/disconnected", "publish/messages/dropped",
}

// Snapshot reads every number at once.
func (h *Hub) Snapshot() Snapshot {
	var s Snapshot
	s.Since = h.Start
	s.Logins.OK, s.Logins.Denied, s.Logins.Locked = h.LoginOK.Load(), h.LoginDenied.Load(), h.LoginLocked.Load()
	s.ACL.Allow, s.ACL.Deny = h.ACLAllow.Load(), h.ACLDeny.Load()
	s.RateLimit.WrongLoginsPerMinute = h.FailsMax
	s.RateLimit.LockedNow = h.Fails.Locked()
	if h.Storage != nil {
		s.Storage = h.Storage()
	}
	if h.Blocked != nil {
		s.Blocked = h.Blocked.Snapshot("", 1).Total
	}
	s.Broker.Watching = h.connected.Load()
	s.Broker.Traffic = map[string]string{}
	h.mu.Lock()
	for _, k := range traffic {
		if v, ok := h.sys[k]; ok {
			s.Broker.Traffic[k] = v
		}
	}
	if !h.sysAt.IsZero() {
		t := h.sysAt
		s.Broker.Updated = &t
	}
	if r := h.resourcesLocked(); r.Host != nil || len(r.Containers) > 0 {
		s.Resources = &r
	}
	s.Topics = h.topicCountsLocked(time.Now())
	s.Dropped = int64(sysNum(h.sys, "publish/messages/dropped")) + s.Blocked["publish"]
	h.mu.Unlock()
	return s
}
