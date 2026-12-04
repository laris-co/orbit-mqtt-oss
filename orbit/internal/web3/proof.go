// Package web3 checks Orbit's wallet proof: the MQTT password is a fresh EIP-191 signature.
//
// Lesson from earlier wallet-login brokers, which accepted the same signature forever:
// the signed text carries a time and a nonce, Orbit refuses an old time or a nonce it has seen,
// and nothing here logs the password or the signature.
//
// MQTT username:  the wallet address, 0x + 40 hex (any case)
// MQTT password:  <unix seconds>.<nonce>.<0x signature, 65 bytes>
// Signed text:    Message(address, clientID, time, nonce), with the EIP-191 personal_sign prefix.
package web3

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Domain is the first line of every signed login, e.g. "mqtt.example.com login".
var Domain = "orbit login" // set from ORBIT_LOGIN_DOMAIN in main; devices must sign the same text

var (
	addrRe  = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	nonceRe = regexp.MustCompile(`^[0-9a-zA-Z]{8,64}$`)
)

// IsAddress reports whether s looks like a wallet address (so the login is a web3 proof).
func IsAddress(s string) bool { return addrRe.MatchString(s) }

// Message is the exact text a device signs.
func Message(address, clientID string, unix int64, nonce string) string {
	return fmt.Sprintf("%s\naddress: %s\nclient: %s\ntime: %d\nnonce: %s",
		Domain, strings.ToLower(address), clientID, unix, nonce)
}

// Keccak256 hashes its inputs as one byte string.
func Keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// hashPersonal is EIP-191 version 0x45: keccak("\x19Ethereum Signed Message:\n" + len + msg).
func hashPersonal(msg string) []byte {
	return Keccak256([]byte(fmt.Sprintf("\x19Ethereum Signed Message:\n%d%s", len(msg), msg)))
}

// AddressOf returns the lowercase 0x address of a public key.
func AddressOf(pub *secp256k1.PublicKey) string {
	raw := pub.SerializeUncompressed()[1:] // drop the 0x04 prefix
	return "0x" + hex.EncodeToString(Keccak256(raw)[12:])
}

// Recover returns the lowercase address that signed msg (EIP-191), from a 65-byte r||s||v signature.
func Recover(msg string, sig []byte) (string, error) {
	if len(sig) != 65 {
		return "", errors.New("signature must be 65 bytes")
	}
	v := sig[64]
	if v >= 27 {
		v -= 27
	}
	if v > 1 {
		return "", errors.New("bad recovery id")
	}
	// decred wants [27+v] || r || s
	compact := make([]byte, 65)
	compact[0] = 27 + v
	copy(compact[1:], sig[:64])
	pub, _, err := ecdsa.RecoverCompact(compact, hashPersonal(msg))
	if err != nil {
		return "", err
	}
	return AddressOf(pub), nil
}

// Sign makes an EIP-191 signature (r||s||v, v = 27/28). Devices and tests use it; the server never does.
func Sign(key *secp256k1.PrivateKey, msg string) []byte {
	c := ecdsa.SignCompact(key, hashPersonal(msg), false) // [27+v] || r || s
	sig := make([]byte, 65)
	copy(sig, c[1:])
	sig[64] = c[0]
	return sig
}

// Password builds the MQTT password a device sends.
func Password(key *secp256k1.PrivateKey, clientID string, unix int64, nonce string) string {
	addr := AddressOf(key.PubKey())
	sig := Sign(key, Message(addr, clientID, unix, nonce))
	return fmt.Sprintf("%d.%s.0x%s", unix, nonce, hex.EncodeToString(sig))
}

// Verifier checks proofs and remembers nonces long enough to refuse a replay.
type Verifier struct {
	MaxSkew time.Duration // how far the signed time may be from now (default 5 min)
	Now     func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // address|nonce -> when it may be forgotten
}

// NewVerifier returns a Verifier with a 5 minute window.
func NewVerifier() *Verifier {
	return &Verifier{MaxSkew: 5 * time.Minute, Now: time.Now, seen: map[string]time.Time{}}
}

// Errors a login can fail with. They go to the log as the reason; never the password itself.
var (
	ErrFormat = errors.New("password is not time.nonce.signature")
	ErrStale  = errors.New("signed time is outside the window")
	ErrReplay = errors.New("nonce already used")
	ErrSigner = errors.New("signature is not from this address")
)

// Verify checks one login: username is the address, password is time.nonce.signature.
// A nonce is spent only when everything else is right, so a bad try cannot burn a good one.
func (v *Verifier) Verify(username, clientID, password string) error {
	if !IsAddress(username) {
		return ErrFormat
	}
	parts := strings.SplitN(password, ".", 3)
	if len(parts) != 3 || !nonceRe.MatchString(parts[1]) {
		return ErrFormat
	}
	unix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return ErrFormat
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(parts[2], "0x"))
	if err != nil {
		return ErrFormat
	}
	now := v.Now()
	if d := now.Sub(time.Unix(unix, 0)); d > v.MaxSkew || d < -v.MaxSkew {
		return ErrStale
	}
	addr := strings.ToLower(username)
	signer, err := Recover(Message(addr, clientID, unix, parts[1]), sig)
	if err != nil || signer != addr {
		return ErrSigner
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	for k, until := range v.seen {
		if now.After(until) {
			delete(v.seen, k)
		}
	}
	key := addr + "|" + parts[1]
	if _, used := v.seen[key]; used {
		return ErrReplay
	}
	v.seen[key] = now.Add(2 * v.MaxSkew) // outlives the window, so the time check covers the rest
	return nil
}
