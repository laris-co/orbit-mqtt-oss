package store

import (
	"crypto/sha512"
	"encoding/base64"
	"testing"
)

// made by mosquitto_passwd from eclipse-mosquitto:2.0.21 (test passwords, not real ones)
const (
	alice7 = "$7$101$ZtdxYvrjQqkOBLQ2$LsXZAxsxCtyuATe3rLAHi6svz/KBVdSjTPRokeDwjo3iCwK0CZbnyKXQ1AaX4xaa5CYdF7ZLItY2JOD0V5yqVQ=="
	bob7   = "$7$101$UwyHoxfHK8DWdWl+$RAa5nH0aHHKAyHWCMGrXU4CekpAJMKXGh0YBfhc1Xa78ENj7kGjr4c+V2GhEcFlZscse7q3HfBPLevQkqTuOYg=="
)

func TestMosquitto7(t *testing.T) {
	if !checkMosquittoHash(alice7, "s3cret-Alice") || !checkMosquittoHash(bob7, "pa:ss$word") {
		t.Fatal("right password refused")
	}
	if checkMosquittoHash(alice7, "s3cret-alice") || checkMosquittoHash(bob7, "") || checkMosquittoHash(alice7, "pa:ss$word") {
		t.Fatal("wrong password accepted")
	}
}

func TestMosquitto6(t *testing.T) {
	salt := []byte("0123456789ab")
	s := sha512.Sum512(append([]byte("pw-6"), salt...))
	h := "$6$" + base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(s[:])
	if !checkMosquittoHash(h, "pw-6") || checkMosquittoHash(h, "pw-7") {
		t.Fatal("$6$ check wrong")
	}
}

func TestParseMosqRejects(t *testing.T) {
	for _, h := range []string{"", "$2a$10$abc", "$7$x$a$b", "$7$101$$abc", "$7$101$!!$abc", "$6$abc$short", "plain"} {
		if IsMosquittoHash(h) {
			t.Errorf("accepted %q", h)
		}
	}
}
