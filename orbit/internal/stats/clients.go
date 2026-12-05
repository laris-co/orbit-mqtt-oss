package stats

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Client is one MQTT client id as orbit saw it: the logins it tried and the topics it was checked
// on (through go-auth, whose 60 s cache hides repeat questions), and whether it is connected now.
//
// Mosquitto 2.0 has no per-client list. "Connected now" comes from its own log instead: with
// `log_dest topic` every connect and disconnect line is published on $SYS/broker/log/N, which orbit
// already reads. State is empty for a client that connected before orbit started watching: orbit
// has seen neither its connect nor its disconnect line.
type Client struct {
	ClientID  string    `json:"clientid"`
	Username  string    `json:"username"`
	State     string    `json:"state"`               // online, offline, or "" (not known)
	Since     time.Time `json:"since"`               // when State last changed; zero when not known
	Addr      string    `json:"addr,omitempty"`      // where the last connection came from
	MQTT      string    `json:"mqtt,omitempty"`      // 3.1, 3.1.1 or 5
	Keepalive int       `json:"keepalive,omitempty"` // seconds
	Session   string    `json:"session,omitempty"`   // clean (a new session each connect) or kept (the broker keeps it)
	Ended     string    `json:"ended,omitempty"`     // how the last connection ended, in the broker's words
	Login     string    `json:"login"`               // ok, wrong, locked: the last answer
	Logins    int64     `json:"logins"`
	Denied    int64     `json:"denied"`
	LastTopic string    `json:"last_topic,omitempty"`
	LastAcc   string    `json:"last_access,omitempty"`
	LastACL   bool      `json:"last_allowed"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

const maxClients = 5000

// History is what changed since the last TakeHistory, for orbit_clients and orbit_client_events.
type History struct {
	Rows   []HistoryRow
	Events []HistoryEvent
}

// HistoryRow holds the counts added since the last take (not totals).
type HistoryRow struct {
	ClientID, Username, Addr, Ended      string
	First, Last                          time.Time
	LoginsOK, LoginsBad, Connects, Drops int64
}

// HistoryEvent is one login answer, connect or disconnect.
type HistoryEvent struct {
	T                        time.Time
	ClientID, Username, Kind string
	Detail                   string
}

const maxPending = 50000 // events kept between saves; beyond it they are dropped (counted)

func (h *Hub) delta(clientID, user string) *HistoryRow {
	if h.pending == nil {
		h.pending = map[string]*HistoryRow{}
	}
	key := clientID + "\x00" + user
	d := h.pending[key]
	if d == nil {
		d = &HistoryRow{ClientID: clientID, Username: user, First: time.Now()}
		h.pending[key] = d
	}
	d.Last = time.Now()
	return d
}

func (h *Hub) event(clientID, user, kind, detail string) {
	if len(h.events) >= maxPending {
		h.eventsDropped++
		return
	}
	h.events = append(h.events, HistoryEvent{time.Now(), clientID, user, kind, detail})
}

// TakeHistory returns the changes since the last call and forgets them.
func (h *Hub) TakeHistory() History {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := History{Events: h.events}
	for _, d := range h.pending {
		out.Rows = append(out.Rows, *d)
	}
	h.pending, h.events = nil, nil
	return out
}

// drop: the broker ended the connection for the client (not a clean disconnect).
func drop(why string) bool {
	return why != "disconnected" && why != "disconnected, not authorised" && why != "replaced by a new connection" && !strings.HasPrefix(why, "already connected")
}

func (h *Hub) client(clientID, user string) *Client {
	key := clientID + "\x00" + user
	c := h.clients[key]
	if c == nil {
		if len(h.clients) >= maxClients {
			return nil
		}
		c = &Client{ClientID: clientID, Username: user, First: time.Now()}
		h.clients[key] = c
	}
	c.Last = time.Now()
	return c
}

var (
	logStamp   = regexp.MustCompile(`^\d+: `)
	logConnect = regexp.MustCompile(`^New client connected from (\S+) as (.+) \(p(\d+), c(\d), k(\d+)(?:, u'(.*)')?\)\.$`)
	// every way Mosquitto 2.0 says a connection is over; the client id may hold spaces
	logGone = []*regexp.Regexp{
		regexp.MustCompile(`^Client (.+) (disconnected\.|disconnected, .+|disconnected due to .+|closed its connection\.|has exceeded timeout, disconnecting\.|already connected, closing old connection\.)$`),
		regexp.MustCompile(`^(?:Socket error on|Bad socket read/write on) client (.+?)(, disconnecting\.|: .+)$`),
		regexp.MustCompile(`^Expiring client (.+) (due to timeout\.)$`),
	}
	mqttVersion = map[string]string{"1": "3.1", "2": "3.1.1", "3": "3.1", "4": "3.1.1", "5": "5"}
)

// SeeLog reads one line of the broker's log ($SYS/broker/log/N) and keeps who is connected.
// Lines about anything else are ignored.
func (h *Hub) SeeLog(line string) {
	line = strings.TrimSpace(logStamp.ReplaceAllString(line, ""))
	if m := logConnect.FindStringSubmatch(line); m != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.id.User != "" && m[6] == h.id.User { // orbit's own login (reading $SYS, or a kick): not a client
			return
		}
		if old, ok := h.online[m[2]]; ok { // the same client id again: the broker closed the old one
			h.end(old, "replaced by a new connection")
		}
		c := h.client(m[2], m[6])
		if c == nil {
			return
		}
		c.State, c.Since, c.Addr, c.MQTT, c.Ended = "online", c.Last, m[1], mqttVersion[m[3]], ""
		c.Session = map[string]string{"1": "clean", "0": "kept"}[m[4]]
		c.Keepalive, _ = strconv.Atoi(m[5])
		h.online[m[2]] = c
		d := h.delta(m[2], m[6])
		d.Connects++
		d.Addr = m[1]
		h.event(m[2], m[6], "connect", m[1]+" MQTT "+c.MQTT)
		return
	}
	for _, re := range logGone {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		why := strings.TrimSuffix(strings.TrimLeft(m[2], ",: "), ".")
		h.mu.Lock()
		defer h.mu.Unlock()
		if c, ok := h.online[m[1]]; ok {
			h.end(c, why)
			return
		}
		// connected before orbit watched: the line has no username, so every login seen with
		// this client id and not known to be online is now known to be offline
		for _, c := range h.clients {
			if c.ClientID == m[1] && c.State == "" {
				h.end(c, why)
			}
		}
		return
	}
}

func (h *Hub) end(c *Client, why string) {
	d := h.delta(c.ClientID, c.Username)
	d.Ended = why
	if drop(why) {
		d.Drops++
	}
	h.event(c.ClientID, c.Username, "disconnect", why)
	c.State, c.Since, c.Ended = "offline", time.Now(), why
	c.Last = c.Since
	if h.online[c.ClientID] == c {
		delete(h.online, c.ClientID)
	}
}

// forgetOnline is for a broker that orbit lost and found again: it may have restarted, so nobody
// is known to be connected until the log says so.
func (h *Hub) forgetOnline() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, c := range h.online {
		c.State, c.Since = "", time.Time{}
		delete(h.online, id)
	}
}

// Online is how many clients orbit knows are connected now. The broker's own count
// ($SYS clients/connected) is higher while clients that connected before orbit watched are still on.
func (h *Hub) Online() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.online)
}

// OnlineByUser counts the client ids connected now per username.
func (h *Hub) OnlineByUser() map[string]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]int{}
	for _, c := range h.online {
		out[c.Username]++
	}
	return out
}

// SeeLogin records a login answer: ok, wrong or locked.
func (h *Hub) SeeLogin(clientID, user, answer string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.client(clientID, user); c != nil {
		c.Login = answer
		if answer == "ok" {
			c.Logins++
		} else {
			c.Denied++
		}
	}
	if h.clients[clientID+"\x00"+user] == nil {
		return // over maxClients (a scanner trying names): not kept, in memory or in the database
	}
	d := h.delta(clientID, user)
	if answer == "ok" {
		d.LoginsOK++
	} else {
		d.LoginsBad++
	}
	kind := map[string]string{"ok": "login_ok", "wrong": "login_wrong", "locked": "login_locked"}[answer]
	if kind == "" {
		kind = "login_refused"
	}
	h.event(clientID, user, kind, answer)
}

// SeeACL records an ACL answer (acc: 1 read, 2 write, 4 subscribe).
func (h *Hub) SeeACL(clientID, user, topic string, acc int, allowed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.client(clientID, user); c != nil {
		c.LastTopic, c.LastACL = topic, allowed
		c.LastAcc = map[int]string{1: "read", 2: "write", 4: "subscribe"}[acc]
	}
}

// Clients returns the clients seen, newest first, filtered by a substring of the client id or
// username and by state ("online", "offline", "unknown"; "" = all), at most limit.
func (h *Hub) Clients(filter, state string, limit int) (out []Client, total int) {
	if state == "unknown" {
		state = ""
	} else if state == "" {
		state = "*"
	}
	h.mu.Lock()
	for _, c := range h.clients {
		if state != "*" && c.State != state {
			continue
		}
		if filter == "" || strings.Contains(c.ClientID, filter) || strings.Contains(c.Username, filter) {
			out = append(out, *c)
		}
	}
	total = len(h.clients)
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}
