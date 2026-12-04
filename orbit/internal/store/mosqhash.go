package store

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
)

// Mosquitto password-file hashes, so a broker's users can move to Orbit without new passwords:
//
//	$7$<iterations>$<salt>$<hash>   PBKDF2-SHA512 (mosquitto 2.x, mosquitto_passwd default)
//	$6$<salt>$<hash>                SHA-512 of password+salt (mosquitto 1.x)
//
// salt and hash are standard base64. A good login with one of these is saved again as bcrypt
// (see CheckPassword), so the old hash lives only until each device's first login.

// IsMosquittoHash reports whether h is a mosquitto hash this package can check.
func IsMosquittoHash(h string) bool {
	_, ok := parseMosq(h)
	return ok
}

type mosqHash struct {
	iter       int // 0 = $6$
	salt, hash []byte
}

func parseMosq(h string) (mosqHash, bool) {
	p := strings.Split(h, "$")
	dec := func(s string) ([]byte, bool) {
		b, err := base64.StdEncoding.DecodeString(s)
		return b, err == nil && len(b) > 0
	}
	switch {
	case len(p) == 5 && p[0] == "" && p[1] == "7":
		it, err := strconv.Atoi(p[2])
		salt, ok1 := dec(p[3])
		sum, ok2 := dec(p[4])
		if err != nil || it < 1 || it > 10_000_000 || !ok1 || !ok2 {
			return mosqHash{}, false
		}
		return mosqHash{iter: it, salt: salt, hash: sum}, true
	case len(p) == 4 && p[0] == "" && p[1] == "6":
		salt, ok1 := dec(p[2])
		sum, ok2 := dec(p[3])
		if !ok1 || !ok2 || len(sum) != sha512.Size {
			return mosqHash{}, false
		}
		return mosqHash{salt: salt, hash: sum}, true
	}
	return mosqHash{}, false
}

// checkMosquittoHash reports whether password matches a mosquitto hash.
func checkMosquittoHash(h, password string) bool {
	m, ok := parseMosq(h)
	if !ok {
		return false
	}
	var got []byte
	if m.iter == 0 {
		s := sha512.New()
		s.Write([]byte(password))
		s.Write(m.salt)
		got = s.Sum(nil)
	} else {
		k, err := pbkdf2.Key(sha512.New, password, m.salt, m.iter, len(m.hash))
		if err != nil {
			return false
		}
		got = k
	}
	return subtle.ConstantTimeCompare(got, m.hash) == 1
}
