package stats

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// The broker sends every stored message when orbit subscribes to #, and drops what does not fit
// its queue (max_queued_messages): with more stored messages than that, orbit knows only a part
// of them, a different part after each restart. So a question about one filter is asked again,
// to the broker, with that filter alone: a short second connection that subscribes, takes the
// stored messages and leaves.

// ScanLimit is the size from which a scan may itself have been cut by the broker's queue.
// Mosquitto's default max_queued_messages. This repo's mosquitto.conf sets 10000; a broker with the
// default cuts at about 1,190, so the warning starts at the lower number.
const ScanLimit = 1000

const (
	scanEvery = 30 * time.Second       // one scan per filter in this time: the web UI polls
	scanQuiet = 700 * time.Millisecond // no stored message for this long: the broker is done
	scanMax   = 8 * time.Second
)

type scanDone struct {
	at   time.Time
	n    int
	note string
}

var scanSeq atomic.Int64

// scanRetained reads the stored messages under an MQTT filter straight from the broker and sets
// Stored on every topic under it: true for those the broker sent, false for the rest. A substring
// filter, an empty one and "#" are not scanned (they are the whole first burst again).
func (h *Hub) scanRetained(filter string) scanDone {
	filter = strings.TrimSpace(filter)
	if filter == "#" || !strings.ContainsAny(filter, "+#") || strings.HasPrefix(filter, "$") {
		return scanDone{}
	}
	h.mu.Lock()
	url, id := h.url, h.id
	if last, ok := h.scans[filter]; ok && time.Since(last.at) < scanEvery {
		h.mu.Unlock()
		return last
	}
	h.mu.Unlock()
	if url == "" || !h.WatchTopics || !h.connected.Load() {
		return scanDone{}
	}

	var mu sync.Mutex
	got := map[string]mqtt.Message{}
	last := time.Now()
	opts := mqtt.NewClientOptions().AddBroker(url).
		SetClientID(id.User + "-scan-" + itoa(int(scanSeq.Add(1)))).
		SetUsername(id.User).SetPassword(id.Pass).
		SetCleanSession(true).SetAutoReconnect(false).SetConnectTimeout(5 * time.Second)
	c := mqtt.NewClient(opts)
	if tok := c.Connect(); !tok.WaitTimeout(6*time.Second) || tok.Error() != nil {
		return scanDone{note: "could not ask the broker for this filter: the list is what orbit saw on #"}
	}
	defer c.Disconnect(100)
	tok := c.Subscribe(filter, 0, func(_ mqtt.Client, m mqtt.Message) {
		if !m.Retained() { // a live message: the watcher on # counts it
			return
		}
		mu.Lock()
		got[m.Topic()] = m
		last = time.Now()
		mu.Unlock()
	})
	if !tok.WaitTimeout(6*time.Second) || tok.Error() != nil {
		return scanDone{note: "could not ask the broker for this filter: the list is what orbit saw on #"}
	}
	start := time.Now()
	for time.Since(start) < scanMax {
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		quiet := time.Since(last)
		mu.Unlock()
		if quiet > scanQuiet {
			break
		}
	}
	mu.Lock()
	defer mu.Unlock()
	done := scanDone{at: time.Now(), n: len(got)}
	if len(got) >= ScanLimit {
		done.note = "the broker sent " + itoa(len(got)) + " stored messages, at or over its queue limit: there may be more, narrow the filter"
	}
	h.applyScan(filter, got, len(got) < ScanLimit)
	h.mu.Lock()
	if h.scans == nil {
		h.scans = map[string]scanDone{}
	}
	if len(h.scans) > 200 {
		h.scans = map[string]scanDone{}
	}
	h.scans[filter] = done
	h.mu.Unlock()
	return done
}

// applyScan writes a scan into the topic list. complete: the scan held every stored message under
// the filter, so a topic it did not hold has none.
func (h *Hub) applyScan(filter string, got map[string]mqtt.Message, complete bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for topic, m := range got {
		t := h.topics[topic]
		if t == nil {
			if len(h.topics) >= maxTopics {
				continue
			}
			t = &Topic{Topic: topic, Last: now}
			h.topics[topic] = t
			h.markSeen(topic, now, false)
		}
		p := m.Payload()
		if !t.Stored || t.Live == 0 { // a topic with live messages keeps its newest payload
			text := string(p)
			if len(p) > 256 {
				text = string(p[:256]) + "…"
			}
			t.Payload, t.Bytes, t.QoS, t.Retained = text, len(p), m.Qos(), true
		}
		t.Stored = len(p) > 0
	}
	if !complete {
		return
	}
	for topic, t := range h.topics {
		if t.Stored && got[topic] == nil && match(filter, topic) {
			t.Stored = false
		}
	}
}

// forgetScan makes the next question about filter ask the broker again (after a clear).
func (h *Hub) forgetScans() {
	h.mu.Lock()
	h.scans = map[string]scanDone{}
	h.mu.Unlock()
}
