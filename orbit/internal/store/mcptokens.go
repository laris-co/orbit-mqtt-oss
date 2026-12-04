package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

// MCP tokens made by an admin in the web UI, and the log of every MCP call. Plain tables in
// data.db (not collections): only orbit's own superuser API touches them. A token is stored as
// its SHA-256; the token itself is shown once, at creation.
//
// Scopes: every token may read (orbit_list, orbit_stats, orbit_clients, orbit_topics,
// orbit_rates, orbit_config, acl_check without a password). On top of that:
//   users  add, remove, enable and disable devices and wallets; new device passwords; acl_check
//          with a password
//   acl    add and remove topic rules

const (
	ScopeUsers = "users"
	ScopeACL   = "acl"
)

// MCPToken is one token, without its secret.
type MCPToken struct {
	Name           string   `db:"name" json:"name"`
	Scopes         []string `db:"-" json:"scopes"`
	RawScope       string   `db:"scopes" json:"-"`
	Disabled       bool     `db:"disabled" json:"disabled"`
	Created        int64    `db:"created" json:"created"`
	LastUsed       int64    `db:"last_used" json:"last_used"`
	Calls          int64    `db:"calls" json:"calls"`
	Kind           string   `db:"kind" json:"kind"`
	Client         string   `db:"client" json:"client,omitempty"`
	Expires        int64    `db:"expires" json:"expires,omitempty"`
	RefreshExpires int64    `db:"refresh_expires" json:"refresh_expires,omitempty"`
}

const tokenCols = `name, scopes, disabled, created, last_used, calls, kind, client, expires, refresh_expires`

// MCPCall is one logged call.
type MCPCall struct {
	T         int64  `db:"t" json:"t"` // unix milliseconds
	Token     string `db:"token" json:"token"`
	IP        string `db:"ip" json:"ip"`
	Method    string `db:"method" json:"method"`
	Tool      string `db:"tool" json:"tool"`
	Args      string `db:"args" json:"args"`
	Status    int    `db:"status" json:"status"`
	ToolError bool   `db:"tool_error" json:"tool_error"`
	MS        int64  `db:"ms" json:"ms"`
}

var tokenName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$`)

// EnsureMCP creates the two tables.
func EnsureMCP(app core.App) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS orbit_mcp_tokens (
			name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL DEFAULT '[]',
			disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0,
			calls INTEGER NOT NULL DEFAULT 0,
			kind TEXT NOT NULL DEFAULT 'token',      -- token (made in the UI) or oauth (a client's grant)
			client TEXT NOT NULL DEFAULT '',         -- oauth: client_id
			expires INTEGER NOT NULL DEFAULT 0,      -- oauth: access token end, unix seconds; 0 = never
			refresh_hash TEXT NOT NULL DEFAULT '',   -- oauth: SHA-256 of the refresh token
			refresh_expires INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS orbit_oauth_clients (
			client_id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS orbit_mcp_calls (
			t INTEGER NOT NULL, token TEXT NOT NULL, ip TEXT NOT NULL, method TEXT NOT NULL, tool TEXT NOT NULL,
			args TEXT NOT NULL, status INTEGER NOT NULL, tool_error INTEGER NOT NULL, ms INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS orbit_mcp_calls_t ON orbit_mcp_calls (t)`,
	} {
		if _, err := app.NonconcurrentDB().NewQuery(q).Execute(); err != nil {
			return err
		}
	}
	return nil
}

// HashToken is how a token is kept and looked up.
func HashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// CleanScopes keeps the known scopes, once each, in a fixed order.
func CleanScopes(in []string) []string {
	out := []string{}
	for _, s := range []string{ScopeUsers, ScopeACL} {
		for _, x := range in {
			if strings.EqualFold(strings.TrimSpace(x), s) {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

// CreateMCPToken makes a token and returns it; it is not stored and cannot be shown again.
func CreateMCPToken(app core.App, name string, scopes []string) (string, error) {
	name = strings.TrimSpace(name)
	if !tokenName.MatchString(name) || strings.HasPrefix(name, "env") {
		return "", fmt.Errorf("name: 1-48 letters, digits, space . _ -, not starting with env")
	}
	tok := "orb_" + randomAlnum(40)
	sc, _ := json.Marshal(CleanScopes(scopes))
	_, err := app.NonconcurrentDB().NewQuery(`INSERT INTO orbit_mcp_tokens (name, hash, scopes, created)
		VALUES ({:n}, {:h}, {:s}, {:c})`).Bind(dbx.Params{"n": name, "h": HashToken(tok), "s": string(sc), "c": time.Now().Unix()}).Execute()
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", fmt.Errorf("a token named %q exists", name)
		}
		return "", err
	}
	return tok, nil
}

// MCPTokens lists every token, newest first.
func MCPTokens(app core.App) ([]MCPToken, error) {
	var out []MCPToken
	if err := app.DB().NewQuery(`SELECT ` + tokenCols + ` FROM orbit_mcp_tokens ORDER BY created DESC`).All(&out); err != nil {
		return nil, err
	}
	for i := range out {
		_ = json.Unmarshal([]byte(out[i].RawScope), &out[i].Scopes)
		if out[i].Scopes == nil {
			out[i].Scopes = []string{}
		}
	}
	return out, nil
}

// FindMCPToken returns the enabled token with this secret.
func FindMCPToken(app core.App, tok string) (MCPToken, bool) {
	var t MCPToken
	err := app.DB().NewQuery(`SELECT ` + tokenCols + ` FROM orbit_mcp_tokens
		WHERE hash = {:h} AND disabled = 0 AND (expires = 0 OR expires > {:now})`).
		Bind(dbx.Params{"h": HashToken(tok), "now": time.Now().Unix()}).One(&t)
	if err != nil {
		return MCPToken{}, false
	}
	_ = json.Unmarshal([]byte(t.RawScope), &t.Scopes)
	return t, true
}

// SetMCPTokenDisabled turns a token off or on.
func SetMCPTokenDisabled(app core.App, name string, disabled bool) error {
	return oneRow(app.NonconcurrentDB().NewQuery(`UPDATE orbit_mcp_tokens SET disabled = {:d} WHERE name = {:n}`).
		Bind(dbx.Params{"d": disabled, "n": name}).Execute())
}

// RemoveMCPToken deletes a token; its calls stay in the log.
func RemoveMCPToken(app core.App, name string) error {
	return oneRow(app.NonconcurrentDB().NewQuery(`DELETE FROM orbit_mcp_tokens WHERE name = {:n}`).
		Bind(dbx.Params{"n": name}).Execute())
}

// LogMCPCall stores one call and counts it on its token.
func LogMCPCall(app core.App, c MCPCall) error {
	_, err := app.NonconcurrentDB().NewQuery(`INSERT INTO orbit_mcp_calls (t, token, ip, method, tool, args, status, tool_error, ms)
		VALUES ({:t}, {:k}, {:ip}, {:m}, {:tool}, {:a}, {:s}, {:e}, {:ms})`).Bind(dbx.Params{
		"t": c.T, "k": c.Token, "ip": c.IP, "m": c.Method, "tool": c.Tool, "a": c.Args, "s": c.Status, "e": c.ToolError, "ms": c.MS,
	}).Execute()
	if err != nil {
		return err
	}
	_, err = app.NonconcurrentDB().NewQuery(`UPDATE orbit_mcp_tokens SET last_used = {:t}, calls = calls + 1 WHERE name = {:k}`).
		Bind(dbx.Params{"t": c.T / 1000, "k": c.Token}).Execute()
	return err
}

// MCPCalls returns the newest calls, optionally of one token.
func MCPCalls(app core.App, token string, limit int) ([]MCPCall, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT t, token, ip, method, tool, args, status, tool_error, ms FROM orbit_mcp_calls`
	p := dbx.Params{"l": limit}
	if token != "" {
		q += ` WHERE token = {:k}`
		p["k"] = token
	}
	var out []MCPCall
	err := app.DB().NewQuery(q + ` ORDER BY t DESC LIMIT {:l}`).Bind(p).All(&out)
	return out, err
}

// PruneMCPCalls keeps the last keep of calls, and at most 50,000 rows.
func PruneMCPCalls(app core.App, keep time.Duration) error {
	db := app.NonconcurrentDB()
	if _, err := db.NewQuery(`DELETE FROM orbit_mcp_calls WHERE t < {:t}`).
		Bind(dbx.Params{"t": time.Now().Add(-keep).UnixMilli()}).Execute(); err != nil {
		return err
	}
	_, err := db.NewQuery(`DELETE FROM orbit_mcp_calls WHERE t < (SELECT t FROM orbit_mcp_calls ORDER BY t DESC LIMIT 1 OFFSET 50000)`).Execute()
	return err
}

func oneRow(res interface{ RowsAffected() (int64, error) }, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no such token")
	}
	return nil
}

func randomAlnum(n int) string {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(abc))))
		if err != nil {
			panic(err)
		}
		b[i] = abc[k.Int64()]
	}
	return string(b)
}

// ── OAuth (for clients that cannot take a pasted token, like claude.ai connectors) ─────────────

// OAuthClient is a client registered through dynamic client registration (RFC 7591).
type OAuthClient struct {
	ClientID     string   `db:"client_id" json:"client_id"`
	Name         string   `db:"name" json:"client_name"`
	RawRedirects string   `db:"redirect_uris" json:"-"`
	Redirects    []string `db:"-" json:"redirect_uris"`
	Created      int64    `db:"created" json:"client_id_issued_at"`
}

// RegisterOAuthClient stores a client; redirect URIs are checked by the caller.
func RegisterOAuthClient(app core.App, name string, redirects []string) (OAuthClient, error) {
	c := OAuthClient{ClientID: "orbc_" + randomAlnum(24), Name: name, Redirects: redirects, Created: time.Now().Unix()}
	r, _ := json.Marshal(redirects)
	_, err := app.NonconcurrentDB().NewQuery(`INSERT INTO orbit_oauth_clients (client_id, name, redirect_uris, created)
		VALUES ({:id}, {:n}, {:r}, {:c})`).Bind(dbx.Params{"id": c.ClientID, "n": name, "r": string(r), "c": c.Created}).Execute()
	return c, err
}

// FindOAuthClient looks a client up.
func FindOAuthClient(app core.App, id string) (OAuthClient, bool) {
	var c OAuthClient
	if err := app.DB().NewQuery(`SELECT client_id, name, redirect_uris, created FROM orbit_oauth_clients WHERE client_id = {:id}`).
		Bind(dbx.Params{"id": id}).One(&c); err != nil {
		return c, false
	}
	_ = json.Unmarshal([]byte(c.RawRedirects), &c.Redirects)
	return c, true
}

// OAuth lifetimes: an access token lives an hour, a refresh token 30 days (each refresh renews it).
const (
	OAuthAccessTTL  = time.Hour
	OAuthRefreshTTL = 30 * 24 * time.Hour
)

// CreateOAuthGrant stores a new grant (one row in the token list) and returns its tokens.
func CreateOAuthGrant(app core.App, client OAuthClient, scopes []string) (access, refresh string, err error) {
	now := time.Now()
	name := fmt.Sprintf("%s · %s", client.Name, now.UTC().Format("2006-01-02 15:04:05"))
	access, refresh = "orb_"+randomAlnum(40), "orbr_"+randomAlnum(40)
	sc, _ := json.Marshal(CleanScopes(scopes))
	_, err = app.NonconcurrentDB().NewQuery(`INSERT INTO orbit_mcp_tokens
		(name, hash, scopes, created, kind, client, expires, refresh_hash, refresh_expires)
		VALUES ({:n}, {:h}, {:s}, {:c}, 'oauth', {:cl}, {:e}, {:rh}, {:re})`).Bind(dbx.Params{
		"n": name, "h": HashToken(access), "s": string(sc), "c": now.Unix(), "cl": client.ClientID,
		"e": now.Add(OAuthAccessTTL).Unix(), "rh": HashToken(refresh), "re": now.Add(OAuthRefreshTTL).Unix(),
	}).Execute()
	return access, refresh, err
}

// RefreshOAuthGrant swaps a refresh token for a new pair (the old refresh token stops working).
func RefreshOAuthGrant(app core.App, clientID, refresh string) (access, newRefresh string, scopes []string, err error) {
	var t MCPToken
	now := time.Now()
	if err = app.DB().NewQuery(`SELECT ` + tokenCols + ` FROM orbit_mcp_tokens WHERE refresh_hash = {:h} AND kind = 'oauth'
		AND client = {:c} AND disabled = 0 AND refresh_expires > {:now}`).
		Bind(dbx.Params{"h": HashToken(refresh), "c": clientID, "now": now.Unix()}).One(&t); err != nil {
		return "", "", nil, fmt.Errorf("refresh token unknown, expired or revoked")
	}
	_ = json.Unmarshal([]byte(t.RawScope), &scopes)
	access, newRefresh = "orb_"+randomAlnum(40), "orbr_"+randomAlnum(40)
	_, err = app.NonconcurrentDB().NewQuery(`UPDATE orbit_mcp_tokens SET hash = {:h}, expires = {:e},
		refresh_hash = {:rh}, refresh_expires = {:re} WHERE name = {:n}`).Bind(dbx.Params{
		"h": HashToken(access), "e": now.Add(OAuthAccessTTL).Unix(), "rh": HashToken(newRefresh),
		"re": now.Add(OAuthRefreshTTL).Unix(), "n": t.Name,
	}).Execute()
	return access, newRefresh, scopes, err
}
