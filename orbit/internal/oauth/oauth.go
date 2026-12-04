// Package oauth lets MCP clients that cannot take a pasted token (claude.ai connectors) get one by
// OAuth 2.1, as the MCP authorization spec asks:
//
//	/mcp 401 ─► WWW-Authenticate: resource_metadata ─► /.well-known/oauth-protected-resource
//	          ─► /.well-known/oauth-authorization-server ─► POST /oauth/register (RFC 7591)
//	          ─► /oauth/authorize (consent page: an Orbit admin signed in at /_/, passkey or password,
//	             picks the scopes and allows) ─► code ─► POST /oauth/token (PKCE S256) ─► tokens
//
// A grant is a row in the same token list as tokens made in the web UI: same scopes, same call log,
// revoked by turning it off or removing it. Access tokens live an hour, refresh tokens 30 days and
// rotate on every use. Codes live 10 minutes, once. Public clients only (no client secret); PKCE
// with S256 is required. Redirect URIs must be https, or http on localhost.
//
// On only when ORBIT_PUBLIC_URL is set (the https address people and claude.ai use).
package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

//go:embed consent.html
var consentPage []byte

const (
	codeTTL    = 10 * time.Minute
	maxClients = 500
)

type pending struct {
	client, redirect, challenge string
	scopes                      []string
	expires                     time.Time
}

// Server holds the issued, not yet used codes.
type Server struct {
	base  string // https://host, no trailing slash
	mu    sync.Mutex
	codes map[string]pending
}

// New returns the OAuth server for a public base URL.
func New(base string) *Server {
	return &Server{base: strings.TrimRight(base, "/"), codes: map[string]pending{}}
}

// ResourceMetadataURL is what /mcp names in its 401 answer.
func (s *Server) ResourceMetadataURL() string {
	return s.base + "/.well-known/oauth-protected-resource"
}

// Routes registers the OAuth endpoints.
func (s *Server) Routes(se *core.ServeEvent) {
	app := se.App
	r := se.Router
	prm := func(e *core.RequestEvent) error {
		cors(e)
		return e.JSON(200, map[string]any{
			"resource":                 s.base + "/mcp",
			"authorization_servers":    []string{s.base},
			"scopes_supported":         []string{store.ScopeUsers, store.ScopeACL},
			"bearer_methods_supported": []string{"header"},
			"resource_name":            "Orbit MQTT",
		})
	}
	r.GET("/.well-known/oauth-protected-resource", prm)
	r.GET("/.well-known/oauth-protected-resource/mcp", prm)
	asm := func(e *core.RequestEvent) error {
		cors(e)
		return e.JSON(200, map[string]any{
			"issuer":                                s.base,
			"authorization_endpoint":                s.base + "/oauth/authorize",
			"token_endpoint":                        s.base + "/oauth/token",
			"registration_endpoint":                 s.base + "/oauth/register",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
			"scopes_supported":                      []string{store.ScopeUsers, store.ScopeACL},
		})
	}
	r.GET("/.well-known/oauth-authorization-server", asm)
	r.GET("/.well-known/oauth-authorization-server/mcp", asm)
	for _, p := range []string{"/oauth/register", "/oauth/token", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"} {
		r.OPTIONS(p, func(e *core.RequestEvent) error { cors(e); return e.NoContent(204) })
	}

	r.POST("/oauth/register", func(e *core.RequestEvent) error {
		cors(e)
		var b struct {
			Name      string   `json:"client_name"`
			Redirects []string `json:"redirect_uris"`
			Auth      string   `json:"token_endpoint_auth_method"`
		}
		if err := e.BindBody(&b); err != nil || len(b.Redirects) == 0 || len(b.Redirects) > 5 {
			return oerr(e, 400, "invalid_client_metadata", "redirect_uris: 1 to 5 URIs")
		}
		if b.Auth != "" && b.Auth != "none" {
			return oerr(e, 400, "invalid_client_metadata", "only public clients (token_endpoint_auth_method none)")
		}
		for _, u := range b.Redirects {
			if !goodRedirect(u) {
				return oerr(e, 400, "invalid_redirect_uri", "redirect URIs must be https, or http on localhost: "+u)
			}
		}
		var n int
		_ = app.DB().NewQuery(`SELECT COUNT(*) FROM orbit_oauth_clients`).Row(&n)
		if n >= maxClients {
			return oerr(e, 400, "invalid_client_metadata", "too many registered clients")
		}
		name := strings.TrimSpace(b.Name)
		if name == "" {
			name = "MCP client"
		}
		if len(name) > 60 {
			name = name[:60]
		}
		c, err := store.RegisterOAuthClient(app, name, b.Redirects)
		if err != nil {
			return oerr(e, 500, "server_error", "could not register")
		}
		return e.JSON(201, map[string]any{
			"client_id": c.ClientID, "client_name": c.Name, "redirect_uris": c.Redirects,
			"client_id_issued_at": c.Created, "token_endpoint_auth_method": "none",
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		})
	})

	// The consent page. It checks nothing itself: the approve call below does, with the admin's token.
	r.GET("/oauth/authorize", func(e *core.RequestEvent) error {
		q := e.Request.URL.Query()
		c, ok := store.FindOAuthClient(app, q.Get("client_id"))
		if !ok || !contains(c.Redirects, q.Get("redirect_uri")) {
			// never redirect to an address we cannot vouch for
			return e.String(400, "Unknown client or redirect address. Start again from the app that sent you here.")
		}
		h := e.Response.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'none'")
		return e.Blob(200, "text/html; charset=utf-8", consentPage)
	})

	g := r.Group("/api/orbit/oauth")
	g.Bind(apis.RequireSuperuserAuth())
	g.GET("/client", func(e *core.RequestEvent) error {
		c, ok := store.FindOAuthClient(app, e.Request.URL.Query().Get("client_id"))
		if !ok {
			return e.NotFoundError("unknown client", nil)
		}
		return e.JSON(200, c)
	})
	g.POST("/approve", func(e *core.RequestEvent) error {
		var b struct {
			ClientID  string   `json:"client_id"`
			Redirect  string   `json:"redirect_uri"`
			Challenge string   `json:"code_challenge"`
			Method    string   `json:"code_challenge_method"`
			State     string   `json:"state"`
			Scopes    []string `json:"scopes"`
			Allow     bool     `json:"allow"`
		}
		if err := e.BindBody(&b); err != nil {
			return e.BadRequestError("bad body", nil)
		}
		c, ok := store.FindOAuthClient(app, b.ClientID)
		if !ok || !contains(c.Redirects, b.Redirect) {
			return e.BadRequestError("unknown client or redirect address", nil)
		}
		u, _ := url.Parse(b.Redirect)
		v := u.Query()
		if b.State != "" {
			v.Set("state", b.State)
		}
		if !b.Allow {
			v.Set("error", "access_denied")
			u.RawQuery = v.Encode()
			return e.JSON(200, map[string]string{"redirect": u.String()})
		}
		if b.Method != "S256" || len(b.Challenge) < 43 {
			v.Set("error", "invalid_request")
			v.Set("error_description", "PKCE with S256 is required")
			u.RawQuery = v.Encode()
			return e.JSON(200, map[string]string{"redirect": u.String()})
		}
		code := randomToken(32)
		s.mu.Lock()
		now := time.Now()
		for k, p := range s.codes {
			if now.After(p.expires) {
				delete(s.codes, k)
			}
		}
		s.codes[code] = pending{client: c.ClientID, redirect: b.Redirect, challenge: b.Challenge,
			scopes: store.CleanScopes(b.Scopes), expires: now.Add(codeTTL)}
		s.mu.Unlock()
		v.Set("code", code)
		u.RawQuery = v.Encode()
		return e.JSON(200, map[string]string{"redirect": u.String()})
	})

	r.POST("/oauth/token", func(e *core.RequestEvent) error {
		cors(e)
		e.Response.Header().Set("Cache-Control", "no-store")
		if err := e.Request.ParseForm(); err != nil {
			return oerr(e, 400, "invalid_request", "form body expected")
		}
		f := e.Request.PostForm
		switch f.Get("grant_type") {
		case "authorization_code":
			s.mu.Lock()
			p, ok := s.codes[f.Get("code")]
			delete(s.codes, f.Get("code")) // once, right or wrong
			s.mu.Unlock()
			if !ok || time.Now().After(p.expires) || p.client != f.Get("client_id") || p.redirect != f.Get("redirect_uri") {
				return oerr(e, 400, "invalid_grant", "code unknown, used, expired, or for another client")
			}
			sum := sha256.Sum256([]byte(f.Get("code_verifier")))
			if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(p.challenge)) != 1 {
				return oerr(e, 400, "invalid_grant", "code_verifier does not match")
			}
			c, ok := store.FindOAuthClient(app, p.client)
			if !ok {
				return oerr(e, 400, "invalid_client", "client gone")
			}
			access, refresh, err := store.CreateOAuthGrant(app, c, p.scopes)
			if err != nil {
				return oerr(e, 500, "server_error", "could not store the grant")
			}
			return tokenOut(e, access, refresh, p.scopes)
		case "refresh_token":
			access, refresh, scopes, err := store.RefreshOAuthGrant(app, f.Get("client_id"), f.Get("refresh_token"))
			if err != nil {
				return oerr(e, 400, "invalid_grant", err.Error())
			}
			return tokenOut(e, access, refresh, scopes)
		}
		return oerr(e, 400, "unsupported_grant_type", "authorization_code or refresh_token")
	})
}

func tokenOut(e *core.RequestEvent, access, refresh string, scopes []string) error {
	return e.JSON(200, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(store.OAuthAccessTTL.Seconds()),
		"refresh_token": refresh, "scope": strings.Join(scopes, " "),
	})
}

func oerr(e *core.RequestEvent, status int, code, desc string) error {
	return e.JSON(status, map[string]string{"error": code, "error_description": desc})
}

// cors: these endpoints carry no cookies, so any origin may call them (browser-based MCP clients).
func cors(e *core.RequestEvent) {
	h := e.Response.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
}

func goodRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.Host == "" || len(raw) > 512 {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
