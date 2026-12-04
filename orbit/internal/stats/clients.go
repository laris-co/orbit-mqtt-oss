package stats

import (
	"sort"
	"strings"
	"time"
)

// Client is one MQTT client id as orbit saw it through go-auth: the logins it tried and the
// topics it was checked on. Mosquitto 2.0 does not publish a per-client list, so this is
// "seen", not "connected now"; go-auth's 60 s cache hides repeat ACL questions.
type Client struct {
	ClientID  string    `json:"clientid"`
	Username  string    `json:"username"`
	Login     string    `json:"login"` // ok, wrong, locked: the last answer
	Logins    int64     `json:"logins"`
	Denied    int64     `json:"denied"`
	LastTopic string    `json:"last_topic,omitempty"`
	LastAcc   string    `json:"last_access,omitempty"`
	LastACL   bool      `json:"last_allowed"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

const maxClients = 5000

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
// username, at most limit.
func (h *Hub) Clients(filter string, limit int) (out []Client, total int) {
	h.mu.Lock()
	for _, c := range h.clients {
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
