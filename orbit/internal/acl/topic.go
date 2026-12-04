// Package acl holds Orbit's MQTT topic rules.
//
// A rule pattern is an MQTT filter (+ and #) that may use %u (username) and %c (client id).
// Covers(pattern, topic) answers: does this rule allow topic? For publish and read, topic is a plain
// topic. For subscribe it is itself a filter, and the rule must cover everything that filter could
// match: a rule `Acme/+/cmd` allows subscribing to `Acme/led1/cmd` and `Acme/+/cmd`, but not
// `Acme/#`.
//
// Ported from the first Orbit auth service (auth/src/topic.ts), same behaviour, same tests.
package acl

import "strings"

// Mosquitto access bits, as mosquitto-go-auth sends them in `acc`.
const (
	AccRead      = 1
	AccWrite     = 2
	AccReadWrite = 3
	AccSubscribe = 4
)

// Access is what a rule grants.
type Access string

const (
	Read      Access = "read"
	Write     Access = "write"
	ReadWrite Access = "readwrite"
	Deny      Access = "deny"
)

// Valid reports whether a is one of the four access values.
func (a Access) Valid() bool {
	return a == Read || a == Write || a == ReadWrite || a == Deny
}

// Expand fills %u and %c in a pattern.
func Expand(pattern, user, client string) string {
	return strings.NewReplacer("%u", user, "%c", client).Replace(pattern)
}

// ValidPattern reports whether a rule pattern is a well-formed MQTT filter: + and # fill a whole
// level, # only at the end, %u and %c fill a whole level, no empty pattern.
func ValidPattern(pattern string) bool {
	if pattern == "" {
		return false
	}
	levels := strings.Split(pattern, "/")
	for i, l := range levels {
		switch {
		case l == "#":
			if i != len(levels)-1 {
				return false
			}
		case l == "+", l == "%u", l == "%c":
		case strings.ContainsAny(l, "+#"), strings.Contains(l, "%u"), strings.Contains(l, "%c"):
			return false
		}
	}
	return true
}

// Covers reports whether a rule pattern allows topic (a topic, or a subscribe filter).
// A pattern that starts with + or # never covers a $ topic ($SYS, $CONTROL), as MQTT says
// [MQTT-4.7.2-1]; a rule must name $SYS explicitly to grant it.
func Covers(pattern, topic string) bool {
	p := strings.Split(pattern, "/")
	t := strings.Split(topic, "/")
	if strings.HasPrefix(topic, "$") && (p[0] == "+" || p[0] == "#") {
		return false
	}
	for i := range p {
		if p[i] == "#" {
			return true // the rest, at any depth (also the parent level itself)
		}
		if i >= len(t) {
			return false
		}
		if t[i] == "#" {
			return false // asking for more than this rule gives
		}
		if p[i] == "+" {
			continue // one level, a literal or a + in the request
		}
		if t[i] == "+" || p[i] != t[i] {
			return false
		}
	}
	return len(p) == len(t)
}

// Grants reports whether a rule's access allows this request. Subscribe needs read.
func Grants(a Access, acc int) bool {
	switch a {
	case ReadWrite:
		return acc >= AccRead && acc <= AccSubscribe
	case Read:
		return acc == AccRead || acc == AccSubscribe
	case Write:
		return acc == AccWrite
	}
	return false
}

// Rule is one row of the rules table, already filtered to the user (or `*`).
type Rule struct {
	Pattern string
	Access  Access
}

// Check decides a request against a user's rules: any matching deny wins, otherwise some
// matching rule must grant the access.
//
// Shared subscriptions: a subscribe to $share/<group>/<filter> is checked as <filter>.
// A client id holding / + or # could widen a %c rule, so such a client gets nothing from %c rules
// and is refused outright if a %c rule would decide.
func Check(rules []Rule, user, client, topic string, acc int) bool {
	if acc == AccSubscribe && strings.HasPrefix(topic, "$share/") {
		parts := strings.SplitN(topic, "/", 3)
		if len(parts) < 3 || parts[1] == "" || parts[2] == "" {
			return false
		}
		topic = parts[2]
	}
	badClient := strings.ContainsAny(client, "/+#")
	allowed := false
	for _, r := range rules {
		if badClient && strings.Contains(r.Pattern, "%c") {
			if r.Access == Deny {
				return false // cannot tell whether this deny applies: refuse
			}
			continue
		}
		if !Covers(Expand(r.Pattern, user, client), topic) {
			continue
		}
		if r.Access == Deny {
			return false
		}
		if Grants(r.Access, acc) {
			allowed = true
		}
	}
	return allowed
}
