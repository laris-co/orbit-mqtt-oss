// Package mosqimport reads a Mosquitto password file and ACL file, so a broker's users and rules
// can move to Orbit with the passwords they already have.
//
// Password file: one "username:hash" per line, hashes $7$ (mosquitto 2) or $6$ (mosquitto 1).
// ACL file, as Mosquitto reads it:
//
//	user <name>                      the lines below are for <name>
//	topic [read|write|readwrite|deny] <topic>   literal topic for the current user (no access = readwrite)
//	pattern [access] <topic>         for every user, %u and %c filled in, wherever it appears
//
// topic lines before the first user line are for anonymous clients; Orbit refuses anonymous
// logins, so they are reported and skipped. A topic line holding %u or %c is literal in Mosquitto
// but would be filled in by Orbit, so it is skipped too, with the line number.
package mosqimport

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

type User struct{ Name, Hash string }

type Rule struct {
	Who, Pattern string
	Access       acl.Access
	Line         int
}

type Skip struct {
	File string
	Line int
	Why  string
}

type Plan struct {
	Users   []User
	Rules   []Rule
	Skipped []Skip
}

// Passwords reads a Mosquitto password file. Hash text is never put in a Skip.
func Passwords(r io.Reader, valid func(string) bool, p *Plan) error {
	sc := bufio.NewScanner(r)
	seen := map[string]bool{}
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":") // mosquitto splits at the first ':'
		if i <= 0 {
			p.Skipped = append(p.Skipped, Skip{"passwd", n, "no username:hash"})
			continue
		}
		name, hash := line[:i], line[i+1:]
		switch {
		case !valid(hash):
			p.Skipped = append(p.Skipped, Skip{"passwd", n, "user " + name + ": hash is not a mosquitto PBKDF2 or SHA-512 hash"})
		case strings.ContainsAny(name, "/+#") || name == "*":
			p.Skipped = append(p.Skipped, Skip{"passwd", n, "user " + name + ": name has / + # or is *"})
		case seen[name]:
			p.Skipped = append(p.Skipped, Skip{"passwd", n, "user " + name + ": listed twice, first one kept"})
		default:
			seen[name] = true
			p.Users = append(p.Users, User{name, hash})
		}
	}
	return sc.Err()
}

// ACL reads a Mosquitto ACL file.
func ACL(r io.Reader, p *Plan) error {
	sc := bufio.NewScanner(r)
	user, inUser := "", false
	seen := map[string]bool{}
	add := func(who, pattern string, a acl.Access, n int) {
		k := who + "\x00" + pattern + "\x00" + string(a)
		if seen[k] {
			p.Skipped = append(p.Skipped, Skip{"acl", n, "same rule as an earlier line"})
			return
		}
		seen[k] = true
		p.Rules = append(p.Rules, Rule{who, pattern, a, n})
	}
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kw, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		switch kw {
		case "user":
			if rest == "" {
				p.Skipped = append(p.Skipped, Skip{"acl", n, "user line without a name"})
				continue
			}
			user, inUser = rest, true
		case "topic", "pattern":
			a, topic := acl.ReadWrite, rest
			if first, after, ok := strings.Cut(rest, " "); ok {
				if x := acl.Access(first); x.Valid() {
					a, topic = x, strings.TrimSpace(after)
				}
			} else if x := acl.Access(rest); x.Valid() {
				p.Skipped = append(p.Skipped, Skip{"acl", n, kw + " line without a topic"})
				continue
			}
			if topic == "" {
				p.Skipped = append(p.Skipped, Skip{"acl", n, kw + " line without a topic"})
				continue
			}
			if !acl.ValidPattern(topic) {
				p.Skipped = append(p.Skipped, Skip{"acl", n, fmt.Sprintf("%s %q: Orbit needs + # %%u %%c to fill a whole level", kw, topic)})
				continue
			}
			if kw == "pattern" {
				add("*", topic, a, n)
				continue
			}
			if !inUser {
				p.Skipped = append(p.Skipped, Skip{"acl", n, fmt.Sprintf("topic %q is for anonymous clients (before any user line); Orbit has no anonymous logins", topic)})
				continue
			}
			if strings.Contains(topic, "%u") || strings.Contains(topic, "%c") {
				p.Skipped = append(p.Skipped, Skip{"acl", n, fmt.Sprintf("topic %q: %%u/%%c are literal on a topic line in Mosquitto but filled in by Orbit", topic)})
				continue
			}
			add(user, topic, a, n)
		default:
			p.Skipped = append(p.Skipped, Skip{"acl", n, "unknown keyword " + kw})
		}
	}
	return sc.Err()
}
