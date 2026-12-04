// Package aclfile writes Orbit's rules as a Mosquitto-style ACL file for go-auth's "files"
// backend, so the broker answers most ACL questions in its own process.
//
// Why: Mosquitto runs one thread, and go-auth's HTTP backend blocks it for every question its
// cache cannot answer (publish: once a message; delivery: once a message and subscriber). A
// broker with hundreds of messages a second and thousands of topics then spends all its time
// asking, stops reading sockets, and its clients time out.
//
// go-auth asks the files backend first. For a login the file names, on an ordinary topic, the
// file's answer to a publish or a delivery is the whole answer, yes or no (go-auth-orbit.patch,
// FinalNo): a refused message must not cost an HTTP call either, or devices that keep publishing
// on a denied topic stall the broker just the same. Everything else goes on to Orbit over HTTP:
// a login not in the file, a $ topic, a subscribe request. So for the logins it names the file
// must say exactly what Orbit says (aclfile_test.go checks both directions):
//
//   - one section per login that is switched on (device or wallet); rules for `*` are copied
//     into every section, with %u filled in. No `pattern` lines: those would also apply to
//     logins Orbit does not know or has switched off.
//   - a login with any %c rule is left out (the file has no per-user %c), as is a name or
//     pattern the file format cannot carry.
//   - a superuser gets `readwrite #`: Orbit lets it pass every rule, deny included.
//   - every section starts with deny lines for $SYS, $share and $CONTROL: go-auth's matcher
//     lets # and + match a $ topic, Orbit and MQTT do not, and a shared subscription is
//     checked by its inner filter. A deny sends those questions to Orbit.
//
// Known difference: with a rule a/+ go-auth grants SUBSCRIBE a/# (its + matches a # level),
// where Orbit's strict mode answers 0x87. What is delivered is still decided message by
// message, so nothing more is received. A $ root other than the three above is matched by a
// rule that starts with # or +.
package aclfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

// Login is one MQTT login that may be written to the file.
type Login struct {
	Name      string
	Superuser bool
}

// Rule is one row of the rules table.
type Rule struct {
	Who, Pattern string
	Access       acl.Access
}

// dollar topics are sent to Orbit: see the package comment.
var dollar = []string{"$SYS/#", "$share/#", "$CONTROL/#"}

// Render builds the file. Logins and rules may come in any order; the output is sorted, so the
// same data always gives the same bytes. It returns the text and the logins left out.
func Render(logins []Login, rules []Rule) (string, []string) {
	by := map[string][]Rule{}
	for _, r := range rules {
		by[r.Who] = append(by[r.Who], r)
	}
	sort.Slice(logins, func(i, j int) bool { return logins[i].Name < logins[j].Name })
	var b strings.Builder
	b.WriteString("# Written by Orbit: do not edit. A fast path for the broker; Orbit still decides what is not here.\n")
	var skipped []string
	seen := map[string]bool{}
	for _, l := range logins {
		if seen[l.Name] {
			continue
		}
		seen[l.Name] = true
		lines, ok := section(l, append(append([]Rule{}, by[l.Name]...), by["*"]...))
		if !ok {
			skipped = append(skipped, l.Name)
			continue
		}
		fmt.Fprintf(&b, "\nuser %s\n", l.Name)
		for _, d := range dollar {
			fmt.Fprintf(&b, "topic deny %s\n", d)
		}
		for _, line := range lines {
			b.WriteString(line + "\n")
		}
	}
	return b.String(), skipped
}

// section returns a login's topic lines, or false when the file cannot say what Orbit says.
func section(l Login, rules []Rule) ([]string, bool) {
	if !plain(l.Name) || l.Name == "*" || strings.HasPrefix(l.Name, "#") {
		return nil, false
	}
	if l.Superuser {
		return []string{"topic readwrite #"}, true
	}
	set := map[string]bool{}
	for _, r := range rules {
		if strings.Contains(r.Pattern, "%c") || !acl.ValidPattern(r.Pattern) || !r.Access.Valid() {
			return nil, false
		}
		p := strings.ReplaceAll(r.Pattern, "%u", l.Name)
		if !plain(p) {
			return nil, false
		}
		set[fmt.Sprintf("topic %s %s", r.Access, p)] = true
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, true
}

// plain: a name or topic the line format carries unchanged (it trims spaces and splits on them).
func plain(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n")
}

// FromApp reads the logins and rules from the database. extra are logins Orbit itself answers
// for without a row (its own topic watcher), written as superusers.
func FromApp(app core.App, extra ...string) (string, []string, error) {
	var logins []Login
	devs, err := app.FindAllRecords(store.Devices)
	if err != nil {
		return "", nil, err
	}
	for _, d := range devs {
		if !d.GetBool("disabled") {
			logins = append(logins, Login{Name: d.GetString("username"), Superuser: d.GetBool("superuser")})
		}
	}
	wals, err := app.FindAllRecords(store.Wallets)
	if err != nil {
		return "", nil, err
	}
	for _, w := range wals {
		if !w.GetBool("disabled") {
			logins = append(logins, Login{Name: strings.ToLower(w.GetString("address"))})
		}
	}
	for _, e := range extra {
		if e != "" {
			logins = append(logins, Login{Name: e, Superuser: true})
		}
	}
	recs, err := app.FindAllRecords(store.Rules)
	if err != nil {
		return "", nil, err
	}
	rules := make([]Rule, 0, len(recs))
	for _, r := range recs {
		rules = append(rules, Rule{Who: r.GetString("who"), Pattern: r.GetString("pattern"), Access: acl.Access(r.GetString("access"))})
	}
	text, skipped := Render(logins, rules)
	return text, skipped, nil
}

// Write puts text at path if it differs from what is there: a new file beside it, then a
// rename, so the broker never reads half a file. It reports whether the file changed.
func Write(path, text string) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && string(old) == text {
		return false, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".acl-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}
