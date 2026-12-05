package stats

import (
	"errors"
	"strconv"
	"strings"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// BrokerMinute is one minute of the broker's own numbers, for the stored history the Overview
// draws over 1 h to 30 d (Mosquitto keeps no history of its own). Counts are read at the end of
// the minute; In, Out and BytesIn are per second over the minute; Dropped is per minute.
type BrokerMinute struct {
	T                int64 // unix seconds, start of the minute
	Conn, Subs, Ret  float64
	Topics, Active   float64
	In, Out, BytesIn float64
	Dropped          float64
}

// brokerTotals are the running totals a rate is the change of.
type brokerTotals struct {
	at                 time.Time
	rx, tx, brx, dropd float64
}

// Dropped is every message the broker threw away since orbit started counting: publishes the ACL
// refused (from go-auth's checks, see blocked) plus what Mosquitto itself dropped because a
// client's queue was full ($SYS publish/messages/dropped, counted since the broker started).
func (h *Hub) droppedLocked() float64 {
	n := sysNum(h.sys, "publish/messages/dropped")
	if h.Blocked != nil {
		n += float64(h.Blocked.Snapshot("", 1).Total["publish"])
	}
	return n
}

func sysNum(m map[string]string, k string) float64 {
	v, err := strconv.ParseFloat(strings.Fields(m[k] + " 0")[0], 64)
	if err != nil {
		return 0
	}
	return v
}

// TakeBrokerMinute reads the broker's numbers now and returns the minute that just ended. The
// first call after start, after a broker restart (totals went down) or without a broker reading
// returns false: a rate needs two readings.
func (h *Hub) TakeBrokerMinute(now time.Time) (BrokerMinute, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sysAt.IsZero() {
		return BrokerMinute{}, false
	}
	cur := brokerTotals{at: now, rx: sysNum(h.sys, "messages/received"), tx: sysNum(h.sys, "messages/sent"),
		brx: sysNum(h.sys, "bytes/received"), dropd: h.droppedLocked()}
	prev := h.brokerPrev
	h.brokerPrev = &cur
	if prev == nil || cur.rx < prev.rx || cur.tx < prev.tx || cur.dropd < prev.dropd {
		return BrokerMinute{}, false
	}
	dt := now.Sub(prev.at).Seconds()
	if dt < 1 {
		return BrokerMinute{}, false
	}
	tc := h.topicCountsLocked(now)
	return BrokerMinute{
		T:    now.Truncate(time.Minute).Add(-time.Minute).Unix(),
		Conn: sysNum(h.sys, "clients/connected"), Subs: sysNum(h.sys, "subscriptions/count"),
		Ret: sysNum(h.sys, "retained messages/count"), Topics: float64(tc.Total), Active: float64(tc.Active),
		In: (cur.rx - prev.rx) / dt, Out: (cur.tx - prev.tx) / dt, BytesIn: (cur.brx - prev.brx) / dt,
		Dropped: (cur.dropd - prev.dropd) / dt * 60,
	}, true
}

// Kick ends the connection of one client id. Mosquitto 2.0 has no admin call for that, so orbit
// connects once with the same client id and a clean session, which MQTT says ends the old
// connection (and with it a kept session), then leaves at once. A device that reconnects by itself
// comes back; disable its login to keep it out. Returns whether orbit knew the client as online.
func (h *Hub) Kick(clientID string) (bool, error) {
	h.mu.Lock()
	url, id := h.url, h.id
	_, online := h.online[clientID]
	h.mu.Unlock()
	switch {
	case strings.TrimSpace(clientID) == "":
		return false, errors.New("name a client id")
	case url == "" || id.User == "":
		return false, errors.New("orbit is not connected to the broker (ORBIT_BROKER)")
	case clientID == id.User || strings.HasPrefix(clientID, "orbit-"):
		return false, errors.New("that client id is orbit's own")
	}
	c := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(url).SetClientID(clientID).
		SetUsername(id.User).SetPassword(id.Pass).SetCleanSession(true).
		SetAutoReconnect(false).SetConnectTimeout(10 * time.Second))
	t := c.Connect()
	if !t.WaitTimeout(15*time.Second) || t.Error() != nil {
		return online, errors.New("the broker refused orbit's connection: " + errString(t.Error()))
	}
	c.Disconnect(250)
	h.mu.Lock()
	h.event(clientID, "", "kick", "ended by an admin")
	h.mu.Unlock()
	return online, nil
}

func errString(err error) string {
	if err == nil {
		return "timed out"
	}
	return err.Error()
}
