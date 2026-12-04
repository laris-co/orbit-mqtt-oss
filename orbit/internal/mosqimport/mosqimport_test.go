package mosqimport

import (
	"strings"
	"testing"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

func TestACL(t *testing.T) {
	src := `# comment
topic read anon/only
pattern read devices/%u/cmd
user alice
topic sensors/#
topic read  status/+
topic deny sensors/secret
topic write a/%u/x
user bob smith
topic readwrite bob/#
pattern write out/%c
topic bob/#
topic read
`
	var p Plan
	if err := ACL(strings.NewReader(src), &p); err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{"*", "devices/%u/cmd", acl.Read, 3},
		{"alice", "sensors/#", acl.ReadWrite, 5},
		{"alice", "status/+", acl.Read, 6},
		{"alice", "sensors/secret", acl.Deny, 7},
		{"bob smith", "bob/#", acl.ReadWrite, 10},
		{"*", "out/%c", acl.Write, 11},
	}
	if len(p.Rules) != len(want) {
		t.Fatalf("rules %+v", p.Rules)
	}
	for i := range want {
		if p.Rules[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, p.Rules[i], want[i])
		}
	}
	if got := len(p.Skipped); got != 4 { // anon (2), %u on topic (8), duplicate (12), no topic (13)
		t.Fatalf("skipped %+v", p.Skipped)
	}
}

func TestPasswords(t *testing.T) {
	ok := func(h string) bool { return strings.HasPrefix(h, "$7$") }
	src := "alice:$7$101$a$b\nbad line\nbob:$2a$10$x\nalice:$7$101$c$d\n\n# c\ncar/1:$7$1$a$b\n"
	var p Plan
	if err := Passwords(strings.NewReader(src), ok, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Users) != 1 || p.Users[0].Name != "alice" || p.Users[0].Hash != "$7$101$a$b" {
		t.Fatalf("users %+v", p.Users)
	}
	if len(p.Skipped) != 4 {
		t.Fatalf("skipped %+v", p.Skipped)
	}
	for _, s := range p.Skipped {
		if strings.Contains(s.Why, "$") {
			t.Fatalf("hash text leaked into a skip reason: %q", s.Why)
		}
	}
}
