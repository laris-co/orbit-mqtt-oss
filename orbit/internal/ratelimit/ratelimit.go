// Package ratelimit guards the MQTT login check.
//
// Two guards, both in memory (they reset on restart, which is fine for abuse control):
//   - Failures: after Max wrong passwords for one username inside Window, that username is refused
//     without checking the password until the window passes. Stops guessing, and stops a flood of
//     wrong logins from costing one bcrypt (about 50 ms of CPU) each.
//   - Gate: at most N password checks run at once, so a login storm cannot take every CPU.
package ratelimit

import (
	"sort"
	"sync"
	"time"
)

// Failures counts wrong logins per key (a username) in a fixed window.
type Failures struct {
	Max    int
	Window time.Duration
	Now    func() time.Time

	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	n     int
	start time.Time
}

// NewFailures allows max failures per window per key.
func NewFailures(max int, window time.Duration) *Failures {
	return &Failures{Max: max, Window: window, Now: time.Now, m: map[string]*bucket{}}
}

// Blocked reports whether key has used up its failures in the current window.
func (f *Failures) Blocked(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.m[key]
	if b == nil {
		return false
	}
	if f.Now().Sub(b.start) >= f.Window {
		delete(f.m, key)
		return false
	}
	return b.n >= f.Max
}

// Fail records one wrong login for key.
func (f *Failures) Fail(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.Now()
	if len(f.m) > 100000 { // bound memory under a flood of random usernames
		for k, b := range f.m {
			if now.Sub(b.start) >= f.Window {
				delete(f.m, k)
			}
		}
	}
	b := f.m[key]
	if b == nil || now.Sub(b.start) >= f.Window {
		b = &bucket{start: now}
		f.m[key] = b
	}
	b.n++
}

// Locked lists the keys refused right now.
func (f *Failures) Locked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.Now()
	out := []string{}
	for k, b := range f.m {
		if b.n >= f.Max && now.Sub(b.start) < f.Window {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Reset forgets key, after a good login.
func (f *Failures) Reset(key string) {
	f.mu.Lock()
	delete(f.m, key)
	f.mu.Unlock()
}

// Gate lets at most n callers in at once.
type Gate chan struct{}

// NewGate returns a gate of size n.
func NewGate(n int) Gate { return make(Gate, n) }

// Do runs fn inside the gate.
func (g Gate) Do(fn func() bool) bool {
	g <- struct{}{}
	defer func() { <-g }()
	return fn()
}
