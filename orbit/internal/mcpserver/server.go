// Package mcpserver exposes Orbit's admin as MCP tools, for agents.
//
// Two transports, same tools:
//   - HTTP  POST /mcp  (streamable HTTP, stateless: no session, every POST stands alone, plain JSON
//     answers), only when ORBIT_MCP_TOKEN is set; every request must carry "Authorization: Bearer <token>".
//     ORBIT_MCP_TOKEN_READONLY (optional) is a second token that sees only the read tools: orbit_list,
//     orbit_stats, orbit_clients, orbit_topics, orbit_rates and acl_check without a password.
//     Every HTTP call is logged (tool, token kind, client IP, answer; never a password): PocketBase
//     admin, Logs, filter "mcp".
//   - stdio  `orbit mcp`, for an agent on the same machine as pb_data.
//
// Every tool goes through the same store functions as the CLI. No tool ever returns a password hash;
// device_add returns the new password once, as the CLI does.
package mcpserver

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/admin"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/stats"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/telemetry"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/version"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/web3"
)

type empty struct{}

type seenIn struct {
	Filter string `json:"filter,omitempty" jsonschema:"substring to match; empty = all"`
	Limit  int    `json:"limit,omitempty" jsonschema:"at most this many, newest first (default 100)"`
}

// knownTool keeps telemetry names to the tools that exist: a caller cannot invent names.
var knownTool = map[string]bool{"orbit_telemetry": true, "orbit_list": true, "orbit_version": true, "orbit_config": true,
	"orbit_stats": true, "acl_check": true, "orbit_clients": true, "orbit_rates": true, "orbit_topics": true,
	"device_add": true, "device_remove": true, "user_enable": true, "wallet_add": true, "wallet_remove": true,
	"rule_add": true, "rule_remove": true}

type clientsIn struct {
	Filter string `json:"filter,omitempty" jsonschema:"substring of the client id or username; empty = all"`
	State  string `json:"state,omitempty" jsonschema:"online, offline or unknown; empty = all"`
	Limit  int    `json:"limit,omitempty" jsonschema:"at most this many, newest first (default 100)"`
}

type clientsOut struct {
	Clients []stats.Client `json:"clients"`
	Total   int            `json:"total"`
	Online  int            `json:"online"` // connected now, as far as orbit has seen
}

type topicsOut struct {
	Watching bool          `json:"watching"`
	Topics   []stats.Topic `json:"topics"`
	Total    int           `json:"total"`
	Messages int64         `json:"messages_seen"`
}

func limitOf(n int) int {
	if n <= 0 || n > 1000 {
		return 100
	}
	return n
}

type listOut struct {
	Entries []store.Entry `json:"entries"`
}

type deviceAddIn struct {
	Username  string `json:"username" jsonschema:"device login name; no / + # and not *"`
	Note      string `json:"note,omitempty" jsonschema:"who owns it, what it is"`
	Superuser bool   `json:"superuser,omitempty" jsonschema:"may use every topic; rarely needed"`
}

type deviceAddOut struct {
	Username string `json:"username"`
	Password string `json:"password" jsonschema:"shown once; Orbit keeps only a hash"`
}

type nameIn struct {
	Name string `json:"name" jsonschema:"device username or wallet address"`
}

type walletAddIn struct {
	Address string `json:"address" jsonschema:"0x + 40 hex"`
	Note    string `json:"note,omitempty"`
}

type ruleAddIn struct {
	Who     string `json:"who" jsonschema:"device username, wallet address, or * for everyone"`
	Pattern string `json:"pattern" jsonschema:"MQTT filter with + and #; %u = username, %c = client id"`
	Access  string `json:"access" jsonschema:"read, write, readwrite or deny (deny wins)"`
}

type idIn struct {
	ID string `json:"id" jsonschema:"rule id, from orbit_list"`
}

type checkIn = admin.CheckIn
type checkOut = admin.CheckOut

type enableIn struct {
	Name    string `json:"name" jsonschema:"device username or wallet address"`
	Enabled bool   `json:"enabled" jsonschema:"false = refuse its logins (rules are kept), true = allow again"`
}

type okOut struct {
	OK bool `json:"ok"`
}

// New builds the MCP server over an Orbit app. hub is nil when there is no running server to ask
// (stdio `orbit mcp` is its own process), and then orbit_stats says so.
// Scopes is what a token may change on top of reading. The full env token and stdio have both.
type Scopes struct {
	Users bool // devices, wallets, passwords, enable/disable; acl_check with a password
	ACL   bool // topic rules
}

// Full is every scope.
var Full = Scopes{Users: true, ACL: true}

// ScopesOf maps stored scope names.
func ScopesOf(names []string) Scopes {
	var sc Scopes
	for _, n := range names {
		switch n {
		case store.ScopeUsers:
			sc.Users = true
		case store.ScopeACL:
			sc.ACL = true
		}
	}
	return sc
}

// Settings is what orbit_config answers (set once at start by main); nil = not available.
var Settings any

// New builds the server for one set of scopes. Every server has the read tools; acl_check takes a
// password only with the users scope (otherwise a read token could test passwords).
func New(app core.App, hub *stats.Hub, sc Scopes) *mcp.Server {
	msgLimit, _ := strconv.ParseInt(os.Getenv("ORBIT_MSG_LIMIT"), 10, 64)
	s := mcp.NewServer(&mcp.Implementation{Name: "orbit", Version: version.String()}, nil)
	// time every MCP call: "mcp tools/call orbit_stats", "mcp tools/list"
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			t0 := time.Now()
			res, err := next(ctx, method, req)
			name := "mcp " + method
			if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && p != nil && knownTool[p.Name] {
				name += " " + p.Name
			}
			failed := err != nil
			if r, ok := res.(*mcp.CallToolResult); ok && r != nil && r.IsError {
				failed = true
			}
			telemetry.Record(name, time.Since(t0), failed)
			return res, err
		}
	})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_telemetry",
		Description: "What orbit spends its time on since it started: per HTTP route (\"http POST /goauth/acl\" is the broker asking about a topic), slow function (login.password, acl.rules, aclfile.write) and MCP call: count, errors, calls in the last minute, avg / p50 / p95 / p99 / max milliseconds. Most total time first."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, telemetry.Report, error) {
			return nil, telemetry.Snapshot(), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_list", Description: "List devices, wallets and their topic rules."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, listOut, error) {
			e, err := store.List(app)
			return nil, listOut{Entries: e}, err
		})

	if sc.Users {
		addUserTools(s, app)
	}
	if sc.ACL {
		addRuleTools(s, app)
	}

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_version",
		Description: "Which Orbit is running: CalVer version, git commit, build time, Go and PocketBase versions, start time and uptime."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, version.Info, error) {
			return nil, version.Get(), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_config",
		Description: "Orbit's settings as read from the environment at start (secrets only as on/off). Read-only: settings change by editing .env and restarting."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			if Settings == nil {
				return nil, nil, fmt.Errorf("settings live in the running server: use MCP over HTTP (/mcp)")
			}
			return nil, Settings, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_stats",
		Description: "Broker traffic (clients, messages, bytes, load from Mosquitto $SYS), login and ACL counts, and usernames locked by the rate limit right now."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, stats.Snapshot, error) {
			if hub == nil {
				return nil, stats.Snapshot{}, fmt.Errorf("stats live in the running server: use MCP over HTTP (/mcp)")
			}
			return nil, hub.Snapshot(), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "acl_check",
		Description: "Dry run of what the broker decides: with a password, is the login good; and may this username + client id use this topic. Changes nothing, counts no failure."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in checkIn) (*mcp.CallToolResult, checkOut, error) {
			if !sc.Users && in.Password != "" {
				return nil, checkOut{}, fmt.Errorf("this token has no users scope, so it cannot test passwords: leave password empty")
			}
			out, err := admin.Check(app, hub, in)
			return nil, out, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_clients",
		Description: "MQTT client ids seen since orbit started, newest first: state (online/offline, from the broker's connect and disconnect log lines; empty = connected before orbit watched), since when, address, how the last connection ended, username, last login answer, login and denied counts, last topic checked. Filter by state to list who is connected now."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in clientsIn) (*mcp.CallToolResult, clientsOut, error) {
			if hub == nil {
				return nil, clientsOut{}, fmt.Errorf("clients live in the running server: use MCP over HTTP (/mcp)")
			}
			c, total := hub.Clients(in.Filter, in.State, limitOf(in.Limit))
			if c == nil {
				c = []stats.Client{}
			}
			return nil, clientsOut{c, total, hub.Online()}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_rates",
		Description: "Messages per minute (last full minute): the busiest topics, and per login summed over the topics its write rules cover. over_limit flags logins above ORBIT_MSG_LIMIT; Mosquitto does not enforce it."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, admin.RatesOut, error) {
			if hub == nil {
				return nil, admin.RatesOut{}, fmt.Errorf("rates live in the running server: use MCP over HTTP (/mcp)")
			}
			r, err := admin.Rates(app, hub, msgLimit)
			return nil, r, err
		})

	mcp.AddTool(s, &mcp.Tool{Name: "orbit_topics",
		Description: "Topics seen on the broker since orbit started, newest first, with the last payload (cut at 256 bytes), size, QoS, retained and message count."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in seenIn) (*mcp.CallToolResult, topicsOut, error) {
			if hub == nil {
				return nil, topicsOut{}, fmt.Errorf("topics live in the running server: use MCP over HTTP (/mcp)")
			}
			t, total, seen := hub.Topics(in.Filter, limitOf(in.Limit))
			if t == nil {
				t = []stats.Topic{}
			}
			return nil, topicsOut{hub.WatchTopics, t, total, seen}, nil
		})

	return s
}

// addUserTools adds the tools that change devices and wallets (scope users).
func addUserTools(s *mcp.Server, app core.App) {
	mcp.AddTool(s, &mcp.Tool{Name: "device_add",
		Description: "Create a password device, or give an existing one a new password. Returns the password once."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in deviceAddIn) (*mcp.CallToolResult, deviceAddOut, error) {
			pw := store.NewPassword()
			if err := store.SetDevice(app, in.Username, pw, in.Note, in.Superuser); err != nil {
				return nil, deviceAddOut{}, err
			}
			return nil, deviceAddOut{Username: in.Username, Password: pw}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "device_remove", Description: "Remove a password device and its rules."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in nameIn) (*mcp.CallToolResult, okOut, error) {
			return nil, okOut{true}, store.Remove(app, store.Devices, in.Name)
		})

	mcp.AddTool(s, &mcp.Tool{Name: "user_enable",
		Description: "Turn a device or wallet on or off. Off = its logins are refused within 60 s; its rules stay."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in enableIn) (*mcp.CallToolResult, okOut, error) {
			col := store.Devices
			if web3.IsAddress(in.Name) {
				col = store.Wallets
			}
			return nil, okOut{true}, store.SetDisabled(app, col, in.Name, !in.Enabled)
		})

	mcp.AddTool(s, &mcp.Tool{Name: "wallet_add", Description: "Whitelist a wallet for web3 login."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in walletAddIn) (*mcp.CallToolResult, okOut, error) {
			if !web3.IsAddress(in.Address) {
				return nil, okOut{}, fmt.Errorf("not a wallet address: %s", in.Address)
			}
			return nil, okOut{true}, store.SetWallet(app, in.Address, in.Note)
		})

	mcp.AddTool(s, &mcp.Tool{Name: "wallet_remove", Description: "Remove a wallet from the whitelist, with its rules."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in nameIn) (*mcp.CallToolResult, okOut, error) {
			return nil, okOut{true}, store.Remove(app, store.Wallets, in.Name)
		})

}

// addRuleTools adds the tools that change topic rules (scope acl).
func addRuleTools(s *mcp.Server, app core.App) {
	mcp.AddTool(s, &mcp.Tool{Name: "rule_add", Description: "Add a topic rule. deny wins over every allow."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ruleAddIn) (*mcp.CallToolResult, okOut, error) {
			return nil, okOut{true}, store.AddRule(app, in.Who, in.Pattern, acl.Access(in.Access))
		})

	mcp.AddTool(s, &mcp.Tool{Name: "rule_remove", Description: "Remove a topic rule by id."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, okOut, error) {
			return nil, okOut{true}, store.Remove(app, store.Rules, in.ID)
		})
}

// Auth is how /mcp decides who is calling.
type Auth struct {
	EnvToken   string // ORBIT_MCP_TOKEN: every scope ("" = none)
	EnvRead    string // ORBIT_MCP_TOKEN_READONLY: read only ("" = none)
	ResourceMD string // OAuth protected-resource metadata URL for the 401 answer ("" = OAuth off)
}

// HTTPHandler serves the tools over streamable HTTP. A caller is the env full token, the env read
// token, or a token from the UI / an OAuth grant (by its SHA-256 in data.db), each with its scopes.
// Every call and every refusal goes to the MCP call log.
func HTTPHandler(app core.App, hub *stats.Hub, auth Auth) http.Handler {
	opts := &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}
	var mu sync.Mutex
	handlers := map[Scopes]http.Handler{}
	handlerFor := func(sc Scopes) http.Handler {
		mu.Lock()
		defer mu.Unlock()
		if h, ok := handlers[sc]; ok {
			return h
		}
		srv := New(app, hub, sc)
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, opts)
		handlers[sc] = h
		return h
	}
	wantFull := []byte("Bearer " + auth.EnvToken)
	wantRead := []byte("Bearer " + auth.EnvRead)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		isFull := auth.EnvToken != "" && subtle.ConstantTimeCompare([]byte(got), wantFull) == 1
		isRead := auth.EnvRead != "" && subtle.ConstantTimeCompare([]byte(got), wantRead) == 1
		switch {
		case isFull:
			serveLogged(app, handlerFor(Full), "env:full", w, r)
			return
		case isRead:
			serveLogged(app, handlerFor(Scopes{}), "env:read", w, r)
			return
		}
		if tok, ok := strings.CutPrefix(got, "Bearer "); ok && tok != "" {
			if t, found := store.FindMCPToken(app, tok); found {
				serveLogged(app, handlerFor(ScopesOf(t.Scopes)), t.Name, w, r)
				return
			}
		}
		logRefused(app, r)
		if auth.ResourceMD != "" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+auth.ResourceMD+`"`)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// RunStdio serves the tools on stdin/stdout until the client goes away.
func RunStdio(ctx context.Context, app core.App) error {
	return New(app, nil, Full).Run(ctx, &mcp.StdioTransport{})
}
