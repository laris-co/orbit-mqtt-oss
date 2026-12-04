// Package bench measures what one login costs the auth service: a bcrypt check (password login)
// against an EIP-191 signature recovery (web3 login). go test -bench . ./internal/bench
package bench

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/bcrypt"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/web3"
)

func BenchmarkPasswordBcrypt(b *testing.B) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("a-24-character-password!"), bcrypt.DefaultCost)
	for b.Loop() {
		_ = bcrypt.CompareHashAndPassword(hash, []byte("a-24-character-password!"))
	}
}

func BenchmarkWeb3Recover(b *testing.B) {
	raw, _ := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	key := secp256k1.PrivKeyFromBytes(raw)
	msg := web3.Message(web3.AddressOf(key.PubKey()), "led1", time.Now().Unix(), "abcdef12")
	sig := web3.Sign(key, msg)
	for b.Loop() {
		_, _ = web3.Recover(msg, sig)
	}
}
