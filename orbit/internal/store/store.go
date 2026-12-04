// Package store keeps Orbit's devices, wallets and topic rules as PocketBase collections.
//
// All three collections have no API rules, so only a PocketBase superuser (the /_/ admin, or a
// superuser token) can read or change them over REST. Password hashes are hidden fields.
package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"golang.org/x/crypto/bcrypt"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
)

const (
	Devices = "devices"
	Wallets = "wallets"
	Rules   = "rules"
)

// Ensure creates the three collections if they are missing. Safe to run on every start.
func Ensure(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(Devices); err != nil {
		c := core.NewBaseCollection(Devices)
		c.Fields.Add(
			&core.TextField{Name: "username", Required: true, Max: 128},
			&core.TextField{Name: "hash", Hidden: true},
			&core.TextField{Name: "note", Max: 500},
			&core.BoolField{Name: "superuser"},
			&core.BoolField{Name: "disabled"},
			&core.AutodateField{Name: "created", OnCreate: true},
			&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
		)
		c.AddIndex("idx_devices_username", true, "username", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("devices: %w", err)
		}
	}
	if _, err := app.FindCollectionByNameOrId(Wallets); err != nil {
		c := core.NewBaseCollection(Wallets)
		c.Fields.Add(
			&core.TextField{Name: "address", Required: true, Pattern: `^0x[0-9a-f]{40}$`},
			&core.TextField{Name: "note", Max: 500},
			&core.BoolField{Name: "disabled"},
			&core.AutodateField{Name: "created", OnCreate: true},
			&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
		)
		c.AddIndex("idx_wallets_address", true, "address", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("wallets: %w", err)
		}
	}
	if _, err := app.FindCollectionByNameOrId(Rules); err != nil {
		c := core.NewBaseCollection(Rules)
		c.Fields.Add(
			// who: a device username, a wallet address, or * for everyone
			&core.TextField{Name: "who", Required: true, Max: 128},
			&core.TextField{Name: "pattern", Required: true, Max: 512},
			&core.SelectField{Name: "access", Required: true, MaxSelect: 1,
				Values: []string{"read", "write", "readwrite", "deny"}},
			&core.AutodateField{Name: "created", OnCreate: true},
		)
		c.AddIndex("idx_rules_unique", true, "who, pattern, access", "")
		if err := app.Save(c); err != nil {
			return fmt.Errorf("rules: %w", err)
		}
	}
	return nil
}

// dummyHash makes an unknown user cost the same bcrypt work as a known one: no timing hint.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("orbit-no-such-user"), bcrypt.DefaultCost)

// CheckPassword reports whether username/password is an enabled password device.
func CheckPassword(app core.App, username, password string) bool {
	rec, err := app.FindFirstRecordByData(Devices, "username", username)
	if err != nil || rec.GetBool("disabled") {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return false
	}
	h := rec.GetString("hash")
	if strings.HasPrefix(h, "$7$") || strings.HasPrefix(h, "$6$") {
		// imported from a mosquitto password file: check it the mosquitto way once, then keep bcrypt
		if !checkMosquittoHash(h, password) {
			return false
		}
		if b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost); err == nil {
			rec.Set("hash", string(b))
			if err := app.Save(rec); err != nil {
				app.Logger().Warn("orbit: could not save the bcrypt hash after a mosquitto-hash login", "user", username, "err", err)
			}
		}
		return true
	}
	return bcrypt.CompareHashAndPassword([]byte(h), []byte(password)) == nil
}

// SetDeviceHash creates a device with a hash made elsewhere (a mosquitto password file). An
// existing device is left as it is unless replace is true. Returns whether it wrote.
func SetDeviceHash(app core.App, username, hash, note string, replace bool) (bool, error) {
	if strings.ContainsAny(username, "/+#") || username == "*" || username == "" {
		return false, errors.New("username may not be empty, contain / + # or be *")
	}
	if !IsMosquittoHash(hash) {
		return false, errors.New("not a mosquitto $7$ or $6$ hash")
	}
	col, err := app.FindCollectionByNameOrId(Devices)
	if err != nil {
		return false, err
	}
	rec, err := app.FindFirstRecordByData(Devices, "username", username)
	if err == nil && !replace {
		return false, nil
	}
	if err != nil {
		rec = core.NewRecord(col)
		rec.Set("username", username)
	}
	rec.Set("hash", hash)
	if note != "" {
		rec.Set("note", note)
	}
	rec.Set("disabled", false)
	return true, app.Save(rec)
}

// WalletAllowed reports whether a wallet address is on Orbit's own whitelist.
func WalletAllowed(app core.App, address string) bool {
	rec, err := app.FindFirstRecordByData(Wallets, "address", strings.ToLower(address))
	return err == nil && !rec.GetBool("disabled")
}

// IsDisabled reports whether a password device exists and is turned off.
func IsDisabled(app core.App, username string) bool {
	rec, err := app.FindFirstRecordByData(Devices, "username", username)
	return err == nil && rec.GetBool("disabled")
}

// IsSuperuser reports whether a password device is marked superuser. Wallets never are.
func IsSuperuser(app core.App, username string) bool {
	rec, err := app.FindFirstRecordByData(Devices, "username", username)
	return err == nil && !rec.GetBool("disabled") && rec.GetBool("superuser")
}

// RulesFor returns the rules for a user and for *.
func RulesFor(app core.App, username string) ([]acl.Rule, error) {
	recs, err := app.FindAllRecords(Rules, dbx.In("who", username, "*"))
	if err != nil {
		return nil, err
	}
	out := make([]acl.Rule, 0, len(recs))
	for _, r := range recs {
		out = append(out, acl.Rule{Pattern: r.GetString("pattern"), Access: acl.Access(r.GetString("access"))})
	}
	return out, nil
}

// NewPassword returns a random 24-character password.
func NewPassword() string {
	const abc = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 24)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(abc))))
		b[i] = abc[n.Int64()]
	}
	return string(b)
}

// SetDevice creates a device or gives an existing one a new password.
func SetDevice(app core.App, username, password, note string, superuser bool) error {
	if strings.ContainsAny(username, "/+#") || username == "*" {
		return errors.New("username may not contain / + # or be *")
	}
	col, err := app.FindCollectionByNameOrId(Devices)
	if err != nil {
		return err
	}
	rec, err := app.FindFirstRecordByData(Devices, "username", username)
	if err != nil {
		rec = core.NewRecord(col)
		rec.Set("username", username)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	rec.Set("hash", string(hash))
	if note != "" {
		rec.Set("note", note)
	}
	rec.Set("superuser", superuser)
	rec.Set("disabled", false)
	return app.Save(rec)
}

// SetWallet adds a wallet to the whitelist (or enables it again).
func SetWallet(app core.App, address, note string) error {
	address = strings.ToLower(address)
	col, err := app.FindCollectionByNameOrId(Wallets)
	if err != nil {
		return err
	}
	rec, err := app.FindFirstRecordByData(Wallets, "address", address)
	if err != nil {
		rec = core.NewRecord(col)
		rec.Set("address", address)
	}
	if note != "" {
		rec.Set("note", note)
	}
	rec.Set("disabled", false)
	return app.Save(rec)
}

// AddRule adds one rule.
func AddRule(app core.App, who, pattern string, access acl.Access) error {
	if !access.Valid() {
		return fmt.Errorf("access must be read, write, readwrite or deny")
	}
	if !acl.ValidPattern(pattern) {
		return fmt.Errorf("pattern %q: + and # must fill a whole level, # only last, %%u and %%c a whole level", pattern)
	}
	col, err := app.FindCollectionByNameOrId(Rules)
	if err != nil {
		return err
	}
	if web3Like(who) {
		who = strings.ToLower(who)
	}
	rec := core.NewRecord(col)
	rec.Set("who", who)
	rec.Set("pattern", pattern)
	rec.Set("access", string(access))
	return app.Save(rec)
}

func web3Like(s string) bool { return len(s) == 42 && strings.HasPrefix(strings.ToLower(s), "0x") }

// Remove deletes a device (and its rules), a wallet (and its rules), or a rule by id.
func Remove(app core.App, collection, key string) error {
	var rec *core.Record
	var err error
	switch collection {
	case Devices:
		rec, err = app.FindFirstRecordByData(Devices, "username", key)
	case Wallets:
		key = strings.ToLower(key)
		rec, err = app.FindFirstRecordByData(Wallets, "address", key)
	case Rules:
		rec, err = app.FindRecordById(Rules, key)
	}
	if err != nil {
		return fmt.Errorf("%s %s: not found", collection, key)
	}
	if collection != Rules {
		rules, _ := app.FindAllRecords(Rules, dbx.HashExp{"who": key})
		for _, r := range rules {
			if err := app.Delete(r); err != nil {
				return err
			}
		}
	}
	return app.Delete(rec)
}

// Entry is one device or wallet with its rules, for list views (CLI, MCP).
type Entry struct {
	Kind      string     `json:"kind"` // device | wallet | everyone
	Name      string     `json:"name"` // username, address, or *
	Note      string     `json:"note,omitempty"`
	Superuser bool       `json:"superuser,omitempty"`
	Disabled  bool       `json:"disabled,omitempty"`
	Rules     []RuleView `json:"rules"`
}

// RuleView is a rule as shown to people and agents.
type RuleView struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Access  string `json:"access"`
}

// List returns every device and wallet with its rules, then the rules for everyone (*).
func List(app core.App) ([]Entry, error) {
	rules, err := app.FindAllRecords(Rules)
	if err != nil {
		return nil, err
	}
	byWho := map[string][]RuleView{}
	for _, r := range rules {
		w := r.GetString("who")
		byWho[w] = append(byWho[w], RuleView{ID: r.Id, Pattern: r.GetString("pattern"), Access: r.GetString("access")})
	}
	rulesOf := func(who string) []RuleView {
		if rs := byWho[who]; rs != nil {
			return rs
		}
		return []RuleView{}
	}
	out := []Entry{}
	seen := map[string]bool{"*": true}
	devices, _ := app.FindAllRecords(Devices)
	for _, d := range devices {
		u := d.GetString("username")
		seen[u] = true
		out = append(out, Entry{Kind: "device", Name: u, Note: d.GetString("note"),
			Superuser: d.GetBool("superuser"), Disabled: d.GetBool("disabled"), Rules: rulesOf(u)})
	}
	wallets, _ := app.FindAllRecords(Wallets)
	for _, w := range wallets {
		a := w.GetString("address")
		seen[a] = true
		out = append(out, Entry{Kind: "wallet", Name: a, Note: w.GetString("note"),
			Disabled: w.GetBool("disabled"), Rules: rulesOf(a)})
	}
	if len(byWho["*"]) > 0 {
		out = append(out, Entry{Kind: "everyone", Name: "*", Rules: byWho["*"]})
	}
	// rules naming no device or wallet (made before the login, or left by an old one): they match
	// nobody today, but they would the moment someone adds that name, so they must show
	var orphans []string
	for w := range byWho {
		if !seen[w] {
			orphans = append(orphans, w)
		}
	}
	sort.Strings(orphans)
	for _, w := range orphans {
		out = append(out, Entry{Kind: "no login", Name: w, Rules: byWho[w]})
	}
	return out, nil
}

// SetDisabled turns a device or wallet off (true) or on (false) without removing it or its rules.
// A disabled login is refused at the next check; the broker cache makes that up to 60 s.
func SetDisabled(app core.App, collection, key string, disabled bool) error {
	var rec *core.Record
	var err error
	switch collection {
	case Devices:
		rec, err = app.FindFirstRecordByData(Devices, "username", key)
	case Wallets:
		rec, err = app.FindFirstRecordByData(Wallets, "address", strings.ToLower(key))
	default:
		return fmt.Errorf("only devices and wallets can be disabled")
	}
	if err != nil {
		return fmt.Errorf("%s %s: not found", collection, key)
	}
	rec.Set("disabled", disabled)
	return app.Save(rec)
}
