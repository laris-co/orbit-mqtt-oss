package web3

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// A fixed, well-known test key (Hardhat / Anvil account #0). Never holds funds on any real chain.
const testKey = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
const testAddr = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"

func key(t *testing.T) *secp256k1.PrivateKey {
	b, err := hex.DecodeString(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return secp256k1.PrivKeyFromBytes(b)
}

func TestAddressOfKnownKey(t *testing.T) {
	if got := AddressOf(key(t).PubKey()); got != testAddr {
		t.Fatalf("address %s, want %s", got, testAddr)
	}
}

// Known vector: personal_sign("hello") with Anvil account #0, as produced by viem / cast.
func TestRecoverMatchesViem(t *testing.T) {
	sig, _ := hex.DecodeString("f16ea9a3478698f695fd1401bfe27e9e4a7e8e3da94aa72b021125e31fa899cc573c48ea3fe1d4ab61a9db10c19032026e3ed2dbccba5a178235ac27f94504311c")
	got, err := Recover("hello", sig)
	if err != nil {
		t.Fatal(err)
	}
	if got != testAddr {
		t.Fatalf("recovered %s, want %s", got, testAddr)
	}
}

func fixed(now time.Time) *Verifier {
	v := NewVerifier()
	v.Now = func() time.Time { return now }
	return v
}

func TestVerify(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	k := key(t)
	pw := Password(k, "led1", now.Unix(), "abc12345")

	v := fixed(now)
	if err := v.Verify(testAddr, "led1", pw); err != nil {
		t.Fatalf("good proof refused: %v", err)
	}
	if err := v.Verify(testAddr, "led1", pw); err != ErrReplay {
		t.Fatalf("replay: got %v", err)
	}
	if err := fixed(now).Verify(testAddr, "led2", pw); err != ErrSigner {
		t.Fatalf("other client id: got %v", err)
	}
	if err := fixed(now).Verify("0x0000000000000000000000000000000000000001", "led1", pw); err != ErrSigner {
		t.Fatalf("other address: got %v", err)
	}
	if err := fixed(now.Add(6*time.Minute)).Verify(testAddr, "led1", pw); err != ErrStale {
		t.Fatalf("old proof: got %v", err)
	}
	if err := fixed(now).Verify(testAddr, "led1", "not-a-proof"); err != ErrFormat {
		t.Fatalf("garbage: got %v", err)
	}
}

func TestBadTryDoesNotBurnNonce(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	k := key(t)
	v := fixed(now)
	good := Password(k, "led1", now.Unix(), "nonce0001")
	bad := Password(k, "led9", now.Unix(), "nonce0001") // signed for another client id
	if err := v.Verify(testAddr, "led1", bad); err != ErrSigner {
		t.Fatalf("bad: %v", err)
	}
	if err := v.Verify(testAddr, "led1", good); err != nil {
		t.Fatalf("good after bad: %v", err)
	}
}
