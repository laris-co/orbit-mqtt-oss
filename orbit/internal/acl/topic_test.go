package acl

import "testing"

func TestCoversLiteralAndWildcard(t *testing.T) {
	cases := []struct {
		pattern, topic string
		want           bool
	}{
		{"Acme/#", "Acme/led0001/cmd", true},
		{"Acme/#", "Acme", true},
		{"Acme/+/cmd", "Acme/led0001/cmd", true},
		{"Acme/+/cmd", "Acme/led0001/status", false},
		{"Acme/+/cmd", "Acme/a/b/cmd", false},
		{"Acme/led1", "Acme/led1/x", false},
		{"#", "anything/at/all", true},
	}
	for _, c := range cases {
		if got := Covers(c.pattern, c.topic); got != c.want {
			t.Errorf("Covers(%q, %q) = %v, want %v", c.pattern, c.topic, got, c.want)
		}
	}
}

func TestSubscribeNoWiderThanRule(t *testing.T) {
	cases := []struct {
		pattern, filter string
		want            bool
	}{
		{"Acme/+/cmd", "Acme/+/cmd", true},
		{"Acme/+/cmd", "Acme/#", false},
		{"Acme/led1/+", "Acme/+/status", false},
		{"Acme/#", "Acme/+/status", true},
	}
	for _, c := range cases {
		if got := Covers(c.pattern, c.filter); got != c.want {
			t.Errorf("Covers(%q, %q) = %v, want %v", c.pattern, c.filter, got, c.want)
		}
	}
}

func TestExpand(t *testing.T) {
	if got := Expand("dev/%u/%c/#", "acme", "led1"); got != "dev/acme/led1/#" {
		t.Fatal(got)
	}
}

func TestGrants(t *testing.T) {
	if !Grants(Read, AccSubscribe) || Grants(Read, AccWrite) {
		t.Fatal("read")
	}
	if !Grants(Write, AccWrite) || Grants(Write, AccSubscribe) {
		t.Fatal("write")
	}
	if !Grants(ReadWrite, AccReadWrite) || Grants(Deny, AccRead) {
		t.Fatal("readwrite / deny")
	}
}

func TestCheckDenyWins(t *testing.T) {
	rules := []Rule{
		{"Acme/#", ReadWrite},
		{"Acme/+/secret", Deny},
	}
	if !Check(rules, "acme", "c1", "Acme/led1/cmd", AccWrite) {
		t.Fatal("cmd should be allowed")
	}
	if Check(rules, "acme", "c1", "Acme/led1/secret", AccRead) {
		t.Fatal("deny must win")
	}
	if Check(rules, "acme", "c1", "Other/led1", AccRead) {
		t.Fatal("no rule, no access")
	}
	if !Check([]Rule{{"dev/%u/#", Read}}, "0xabc", "c1", "dev/0xabc/x", AccSubscribe) {
		t.Fatal("%u")
	}
}

func TestDollarTopicsNeedExplicitRule(t *testing.T) {
	if Covers("#", "$SYS/broker/uptime") || Covers("+/broker/uptime", "$SYS/broker/uptime") {
		t.Fatal("a wildcard-first rule covered a $ topic")
	}
	if !Covers("$SYS/#", "$SYS/broker/uptime") {
		t.Fatal("an explicit $SYS rule should cover $SYS")
	}
}

func TestSharedSubscription(t *testing.T) {
	rules := []Rule{{"acme/%u/#", Read}}
	if !Check(rules, "u1", "c1", "$share/workers/acme/u1/jobs", AccSubscribe) {
		t.Fatal("shared subscribe to an allowed filter refused")
	}
	if Check(rules, "u1", "c1", "$share/workers/acme/u2/jobs", AccSubscribe) {
		t.Fatal("shared subscribe outside the rule allowed")
	}
	if Check(rules, "u1", "c1", "$share//acme/u1/jobs", AccSubscribe) {
		t.Fatal("empty share group allowed")
	}
}

func TestClientIDCannotWidenPercentC(t *testing.T) {
	rules := []Rule{{"dev/%c/#", ReadWrite}}
	if !Check(rules, "u", "led1", "dev/led1/x", AccWrite) {
		t.Fatal("normal client id refused")
	}
	if Check(rules, "u", "a/b", "dev/a/b/x", AccWrite) {
		t.Fatal("client id with / used a percent-c rule")
	}
	deny := []Rule{{"#", ReadWrite}, {"dev/%c/#", Deny}}
	if Check(deny, "u", "x/y", "anything", AccWrite) {
		t.Fatal("a percent-c deny was skipped for a client id with /")
	}
}

func TestValidPattern(t *testing.T) {
	for _, ok := range []string{"a/#", "#", "a/+/b", "dev/%u/#", "dev/%c", "$SYS/#"} {
		if !ValidPattern(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "a/#/b", "a/b#", "a+/b", "dev-%u/#", "x%c"} {
		if ValidPattern(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
