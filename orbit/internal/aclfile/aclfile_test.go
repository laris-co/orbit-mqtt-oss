package aclfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

// goAuthMatch is mosquitto-go-auth 3.0.0 backends/topics.Match, copied: the file is read by it.
func goAuthMatch(saved, given string) bool {
	var match func(route, topic []string) bool
	match = func(route, topic []string) bool {
		switch {
		case len(route) == 0:
			return len(topic) == 0
		case len(topic) == 0:
			return route[0] == "#"
		case route[0] == "#":
			return true
		case route[0] == "+", route[0] == topic[0]:
			return match(route[1:], topic[1:])
		}
		return false
	}
	return given == saved || match(strings.Split(saved, "/"), strings.Split(given, "/"))
}

// goAuthFiles is the files backend's CheckAcl for per-user lines (the only kind Render writes):
// a matching deny refuses, otherwise a matching line with the access allows.
func goAuthFiles(t *testing.T, file, user, topic string, acc int) bool {
	t.Helper()
	type line struct{ access, topic string }
	var mine []line
	cur := ""
	for _, l := range strings.Split(file, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.SplitN(l, " ", 3)
		switch f[0] {
		case "user":
			cur = strings.TrimSpace(strings.TrimPrefix(l, "user"))
		case "topic":
			if len(f) != 3 {
				t.Fatalf("line without an access word: %q", l)
			}
			if cur == user {
				mine = append(mine, line{f[1], f[2]})
			}
		default:
			t.Fatalf("unexpected line %q", l)
		}
	}
	for _, r := range mine {
		if r.access == "deny" && goAuthMatch(r.topic, topic) {
			return false
		}
	}
	for _, r := range mine {
		if !goAuthMatch(r.topic, topic) {
			continue
		}
		switch r.access {
		case "readwrite":
			return true
		case "read":
			if acc == acl.AccRead || (acc == acl.AccSubscribe && topic != "#") {
				return true
			}
		case "write":
			if acc == acl.AccWrite {
				return true
			}
		}
	}
	return false
}

func orbitSays(logins []Login, rules []Rule, user, client, topic string, acc int) bool {
	for _, l := range logins {
		if l.Name == user && l.Superuser {
			return true
		}
	}
	var rs []acl.Rule
	for _, r := range rules {
		if r.Who == user || r.Who == "*" {
			rs = append(rs, acl.Rule{Pattern: r.Pattern, Access: r.Access})
		}
	}
	return acl.Check(rs, user, client, topic, acc)
}

var (
	logins = []Login{{Name: "shared"}, {Name: "sensor"}, {Name: "root", Superuser: true}, {Name: "perclient"},
		{Name: "0xabcdef0123456789abcdef0123456789abcdef01"}, {Name: "bad name"}, {Name: "norules"}}
	rules = []Rule{
		{"shared", "#", acl.ReadWrite}, {"shared", "homeassistant/#", acl.Deny}, {"shared", "esphome/ping/#", acl.Deny},
		{"sensor", "SENSORS/#", acl.Write}, {"sensor", "SENSORS/+/status", acl.Read}, {"sensor", "cmd/%u/#", acl.Read},
		{"perclient", "dev/%c/#", acl.ReadWrite}, {"perclient", "open/#", acl.Read},
		{"0xabcdef0123456789abcdef0123456789abcdef01", "wallet/%u/#", acl.ReadWrite},
		{"*", "public/#", acl.Read}, {"*", "inbox/%u", acl.Write},
		{"ghost", "ghost/#", acl.ReadWrite}, // a rule owner with no login
	}
	topics = []string{"a", "a/b", "SENSORS/x/status", "SENSORS/x/y/z", "SENSORS", "homeassistant/x", "homeassistant",
		"esphome/ping/1", "esphome/pong", "cmd/sensor/go", "cmd/shared/go", "dev/c1/x", "open/x", "public/x", "public",
		"inbox/shared", "inbox/sensor", "inbox/norules", "wallet/0xabcdef0123456789abcdef0123456789abcdef01/x",
		"ghost/x", "$SYS/broker/uptime", "$SYS", "$share/g/a/b", "$share/g/homeassistant/x", "$CONTROL/x",
		"#", "+", "+/+", "a/#", "SENSORS/#", "SENSORS/+/status", "homeassistant/#", "public/#", "public/+", "+/x"}
)

// The file may be asked anything the broker asks. Wherever it says yes, Orbit must say yes too:
// a no only sends the question on to Orbit.
func TestFileNeverAllowsMoreThanOrbit(t *testing.T) {
	file, _ := Render(append([]Login{}, logins...), rules)
	yes := 0
	for _, l := range append(append([]Login{}, logins...), Login{Name: "ghost"}, Login{Name: "stranger"}) {
		for _, topic := range topics {
			for _, acc := range []int{acl.AccRead, acl.AccWrite, acl.AccSubscribe} {
				if acc != acl.AccSubscribe && strings.ContainsAny(topic, "+#") {
					continue // a filter is only ever subscribed to
				}
				if !goAuthFiles(t, file, l.Name, topic, acc) {
					continue
				}
				yes++
				if !orbitSays(logins, rules, l.Name, "c1", topic, acc) {
					t.Errorf("file allows, Orbit denies: user %q topic %q acc %d", l.Name, topic, acc)
				}
			}
		}
	}
	if yes < 40 {
		t.Fatalf("the file answered yes only %d times: the fast path is not doing its job", yes)
	}
}

// The broker stops at the file's no (go-auth-orbit.patch, FinalNo) for a login the file names, on
// an ordinary topic, for a publish or a delivery. So there the file's no must be Orbit's no:
// otherwise the login loses messages. Refused messages used to cost one HTTP call each.
func TestFileNoIsOrbitNoWhereItIsFinal(t *testing.T) {
	file, _ := Render(append([]Login{}, logins...), rules)
	final := 0
	for _, l := range logins {
		if !strings.Contains(file, "\nuser "+l.Name+"\n") {
			continue // not in the file: the broker asks Orbit
		}
		for _, topic := range topics {
			if strings.HasPrefix(topic, "$") || strings.ContainsAny(topic, "+#") {
				continue
			}
			for _, acc := range []int{acl.AccRead, acl.AccWrite} {
				if goAuthFiles(t, file, l.Name, topic, acc) {
					continue
				}
				final++
				if orbitSays(logins, rules, l.Name, "c1", topic, acc) {
					t.Errorf("file refuses for good, Orbit allows: user %q topic %q acc %d", l.Name, topic, acc)
				}
			}
		}
	}
	if final < 40 {
		t.Fatalf("only %d final refusals checked", final)
	}
}

// The traffic that matters: a login with `readwrite #` and some denies is answered by the file.
func TestFileAnswersTheBusyLogin(t *testing.T) {
	file, _ := Render(append([]Login{}, logins...), rules)
	for _, c := range []struct {
		topic string
		acc   int
		want  bool
	}{
		{"sensors/n-474/status", acl.AccWrite, true}, {"sink/model/x/status", acl.AccRead, true},
		{"#", acl.AccSubscribe, true}, {"sensors/+/status", acl.AccSubscribe, true},
		{"homeassistant/x", acl.AccWrite, false}, {"esphome/ping/1", acl.AccRead, false}, {"$SYS/broker/uptime", acl.AccRead, false},
	} {
		if got := goAuthFiles(t, file, "shared", c.topic, c.acc); got != c.want {
			t.Errorf("shared %s acc %d: file says %v, want %v", c.topic, c.acc, got, c.want)
		}
	}
}

func TestRenderLeavesOutWhatTheFileCannotSay(t *testing.T) {
	file, skipped := Render(append([]Login{}, logins...), rules)
	if got := strings.Join(skipped, ","); got != "bad name,perclient" {
		t.Errorf("skipped %q, want the %%c login and the name with a space", got)
	}
	for _, bad := range []string{"pattern ", "%c", "%u", "user ghost", "user *", "user perclient"} {
		if strings.Contains(file, bad) {
			t.Errorf("file contains %q:\n%s", bad, file)
		}
	}
	if !strings.Contains(file, "user root\ntopic deny $SYS/#\ntopic deny $share/#\ntopic deny $CONTROL/#\ntopic readwrite #\n") {
		t.Errorf("superuser section wrong:\n%s", file)
	}
	again, _ := Render([]Login{logins[3], logins[1], logins[0], logins[2], logins[4], logins[5], logins[6]}, rules)
	if again != file {
		t.Error("the same data in another order gave another file")
	}
}

func TestWriteOnlyWhenChanged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "acl")
	if ch, err := Write(p, "a\n"); err != nil || !ch {
		t.Fatalf("first write: changed %v, err %v", ch, err)
	}
	if ch, err := Write(p, "a\n"); err != nil || ch {
		t.Fatalf("same text: changed %v, err %v", ch, err)
	}
	if ch, err := Write(p, "b\n"); err != nil || !ch {
		t.Fatalf("new text: changed %v, err %v", ch, err)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "b\n" || st.Mode().Perm() != 0o644 {
		t.Fatalf("file %q mode %v", b, st.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".acl-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
