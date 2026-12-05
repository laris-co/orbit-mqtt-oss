// Package admin is the web UI's API, under /api/orbit/, for PocketBase superusers only.
//
//	GET    /api/orbit/stats                 broker traffic, logins, ACL answers, locked usernames
//	GET    /api/orbit/list                  devices, wallets and their rules
//	POST   /api/orbit/devices               {username, note, superuser} -> {username, password} (once)
//	POST   /api/orbit/enable                {name, enabled}
//	DELETE /api/orbit/devices/{name}        device (or 0x wallet) and its rules
//	POST   /api/orbit/rules                 {who, pattern, access}
//	DELETE /api/orbit/rules/{id}
//	POST   /api/orbit/check                 {username, password?, clientid?, topic, access} -> login + topic
//	GET    /api/orbit/topics?q=&limit=      last message per topic (when topic watching is on)
//	GET    /api/orbit/users                 every login with its stored behaviour and who is online now
//	GET    /api/orbit/users/clients?user=   the client ids one login used
//	GET    /api/orbit/client-events?user=&clientid=&kind=   login, connect and disconnect events
//	GET    /api/orbit/retained?q=&state=    stored retained messages: stale (no live message since orbit watched) or active
//	POST   /api/orbit/retained/clear       {filter, state, dry_run, max}: empty retained message on each
//	GET    /api/orbit/telemetry             calls, errors and times per HTTP route and slow function
//	GET    /api/orbit/clients?q=&state=&limit=   client ids seen: online or offline, user, last login, last topic
//	GET    /api/orbit/broker-history?range=  the broker's numbers per minute, 1h 24h 7d 30d (data.db)
//	POST   /api/orbit/clients/kick          {clientid}: end that client's connection
//	GET    /api/orbit/resources?range=      CPU and memory per container and host; history 1h (memory), 24h, 7d, 30d (data.db)
//	GET    /api/orbit/rates                 messages per minute per topic and per login (ORBIT_MSG_LIMIT flags)
//	GET    /api/orbit/config                orbit settings and the broker's config files
package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/stats"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/telemetry"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/web3"
)

// CheckIn is a dry-run question: may this login use this topic.
type CheckIn struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty" jsonschema:"optional: also check this login, as the broker would"`
	ClientID string `json:"clientid,omitempty" jsonschema:"fills %c in rules"`
	Topic    string `json:"topic" jsonschema:"a topic, or for subscribe a filter"`
	Access   string `json:"access" jsonschema:"read, write or subscribe"`
}

// CheckOut is the answer.
type CheckOut struct {
	Login   string `json:"login" jsonschema:"ok, wrong, locked, disabled or not checked (no password given)"`
	Allowed bool   `json:"allowed" jsonschema:"the topic answer"`
	Why     string `json:"why"`
}

// Check answers as the broker would. It changes nothing and counts no failure.
func Check(app core.App, hub *stats.Hub, in CheckIn) (CheckOut, error) {
	acc := map[string]int{"read": acl.AccRead, "write": acl.AccWrite, "subscribe": acl.AccSubscribe}[in.Access]
	if acc == 0 {
		return CheckOut{}, fmt.Errorf("access must be read, write or subscribe")
	}
	user := in.Username
	if web3.IsAddress(user) {
		user = strings.ToLower(user)
	}
	out := CheckOut{Login: "not checked"}
	switch {
	case in.Password == "":
	case web3.IsAddress(user):
		out.Login = "not checked (a wallet login is a fresh signature)"
	case hub != nil && hub.Fails.Blocked(strings.ToLower(user)):
		out.Login = "locked"
	case store.IsDisabled(app, user):
		out.Login = "disabled"
	case store.CheckPassword(app, user, in.Password):
		out.Login = "ok"
	default:
		out.Login = "wrong"
	}
	if store.IsSuperuser(app, user) {
		out.Allowed, out.Why = true, "superuser"
		return out, nil
	}
	rules, err := store.RulesFor(app, user)
	if err != nil {
		return CheckOut{}, err
	}
	out.Allowed = acl.Check(rules, user, in.ClientID, in.Topic, acc)
	if out.Allowed {
		out.Why = "a rule allows it and no deny matches"
	} else {
		out.Why = "no rule allows it, or a deny matches"
	}
	return out, nil
}

// Settings is what the config view shows about orbit itself. No secrets: only whether they are set.
type Settings struct {
	Web3            bool   `json:"web3"`
	LoginDomain     string `json:"login_domain"`
	WrongLoginsMin  int    `json:"wrong_logins_per_minute"`
	MCPEnvToken     bool   `json:"mcp_env_token"` // ORBIT_MCP_TOKEN set (every scope)
	MCPEnvRead      bool   `json:"mcp_env_read"`  // ORBIT_MCP_TOKEN_READONLY set
	PublicURL       string `json:"public_url"`    // ORBIT_PUBLIC_URL; set = OAuth for MCP on
	Broker          string `json:"broker"`
	WatchTopics     bool   `json:"watch_topics"`
	PasskeyRPID     string `json:"passkey_rp_id"`
	AuthLog         bool   `json:"auth_log"`
	BrokerConfigDir string `json:"broker_config_dir"`
	MsgLimit        int64  `json:"msg_limit_per_min"`
	SubscribeAll    bool   `json:"subscribe_mosquitto"` // ORBIT_SUBSCRIBE=mosquitto
}

// Routes registers the API on r. settings is fixed at start.
func Routes(se *core.ServeEvent, hub *stats.Hub, settings Settings) {
	app := se.App
	g := se.Router.Group("/api/orbit")
	g.Bind(apis.RequireSuperuserAuth())

	g.GET("/stats", func(e *core.RequestEvent) error { return e.JSON(200, hub.Snapshot()) })
	mcpRoutes(g, app)

	g.GET("/list", func(e *core.RequestEvent) error {
		l, err := store.List(app)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		if l == nil {
			l = []store.Entry{}
		}
		return e.JSON(200, l)
	})

	g.POST("/devices", func(e *core.RequestEvent) error {
		var b struct {
			Username  string `json:"username"`
			Note      string `json:"note"`
			Superuser bool   `json:"superuser"`
		}
		if err := e.BindBody(&b); err != nil || b.Username == "" {
			return e.BadRequestError("username is required", nil)
		}
		pw := store.NewPassword()
		if err := store.SetDevice(app, b.Username, pw, b.Note, b.Superuser); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]string{"username": b.Username, "password": pw})
	})

	g.POST("/enable", func(e *core.RequestEvent) error {
		var b struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		}
		if err := e.BindBody(&b); err != nil || b.Name == "" {
			return e.BadRequestError("name is required", nil)
		}
		if err := store.SetDisabled(app, collectionOf(b.Name), b.Name, !b.Enabled); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})

	g.DELETE("/devices/{name}", func(e *core.RequestEvent) error {
		name := e.Request.PathValue("name")
		if err := store.Remove(app, collectionOf(name), name); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})

	g.POST("/rules", func(e *core.RequestEvent) error {
		var b struct{ Who, Pattern, Access string }
		if err := e.BindBody(&b); err != nil || b.Who == "" {
			return e.BadRequestError("who, pattern and access are required", nil)
		}
		if err := store.AddRule(app, b.Who, b.Pattern, acl.Access(b.Access)); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})

	g.DELETE("/rules/{id}", func(e *core.RequestEvent) error {
		if err := store.Remove(app, store.Rules, e.Request.PathValue("id")); err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]bool{"ok": true})
	})

	g.POST("/check", func(e *core.RequestEvent) error {
		var in CheckIn
		if err := e.BindBody(&in); err != nil {
			return e.BadRequestError("bad body", nil)
		}
		out, err := Check(app, hub, in)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, out)
	})

	g.GET("/topics", func(e *core.RequestEvent) error {
		limit, _ := strconv.Atoi(e.Request.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		t, total, seen := hub.Topics(e.Request.URL.Query().Get("q"), limit)
		if t == nil {
			t = []stats.Topic{}
		}
		return e.JSON(200, map[string]any{"watching": settings.WatchTopics && settings.Broker != "",
			"topics": t, "total": total, "messages_seen": seen})
	})

	g.GET("/clients", func(e *core.RequestEvent) error {
		limit, _ := strconv.Atoi(e.Request.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		c, total := hub.Clients(e.Request.URL.Query().Get("q"), e.Request.URL.Query().Get("state"), limit)
		if c == nil {
			c = []stats.Client{}
		}
		return e.JSON(200, map[string]any{"clients": c, "total": total, "online": hub.Online(),
			"broker_connected": hub.Snapshot().Broker.Traffic["clients/connected"]})
	})

	// broker numbers per minute from data.db: ?range=1h (1 min), 24h (5 min), 7d (30 min), 30d (2 h averages)
	g.GET("/broker-history", func(e *core.RequestEvent) error {
		span := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}
		step := map[string]int64{"1h": 60, "24h": 300, "7d": 1800, "30d": 7200}
		r := e.Request.URL.Query().Get("range")
		if _, ok := span[r]; !ok {
			r = "1h"
		}
		rows, err := store.BrokerSince(app, time.Now().Add(-span[r]), step[r])
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]any{"range": r, "step": step[r], "points": rows})
	})

	// end one client's connection (orbit connects once with its client id); a device that
	// reconnects by itself comes back
	g.POST("/clients/kick", func(e *core.RequestEvent) error {
		var b struct {
			ClientID string `json:"clientid"`
		}
		if err := e.BindBody(&b); err != nil {
			return e.BadRequestError("clientid is required", nil)
		}
		online, err := hub.Kick(b.ClientID)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, map[string]any{"ok": true, "was_online": online})
	})

	// ?range=1h (default: 10 s readings, from memory), 24h (5 min averages) or 7d (30 min), from data.db
	g.GET("/resources", func(e *core.RequestEvent) error {
		out := map[string]any{"now": hub.Resources()}
		span, step := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour},
			map[string]int64{"24h": 300, "7d": 1800, "30d": 7200}
		r := e.Request.URL.Query().Get("range")
		if d, ok := span[r]; ok {
			rows, err := store.MetricsSince(app, time.Now().Add(-d), step[r])
			if err != nil {
				return e.BadRequestError(err.Error(), nil)
			}
			hist := map[string][]stats.Point{}
			for _, row := range rows {
				hist[row.Name] = append(hist[row.Name], stats.Point{T: row.T, CPU: row.CPU, Mem: row.Mem})
			}
			out["history"] = hist
		} else {
			out["history"] = hub.History()
		}
		return e.JSON(200, out)
	})

	// users with what they did: the stored history (data.db) plus who is connected now
	g.GET("/users", func(e *core.RequestEvent) error {
		out, err := Users(app, hub)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, out)
	})
	g.GET("/users/clients", func(e *core.RequestEvent) error {
		q := e.Request.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		out, err := UserClients(app, hub, q.Get("user"), limit)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, out)
	})
	g.GET("/client-events", func(e *core.RequestEvent) error {
		q := e.Request.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		ev, err := store.ClientEvents(app, q.Get("user"), q.Get("clientid"), q.Get("kind"), limit)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		if ev == nil {
			ev = []store.ClientEvent{}
		}
		return e.JSON(200, map[string]any{"events": ev})
	})

	g.GET("/blocked", func(e *core.RequestEvent) error {
		q := e.Request.URL.Query()
		days, _ := strconv.Atoi(q.Get("days"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 5000 {
			limit = 200
		}
		r, err := Blocked(e.App, hub, q.Get("user"), days, limit)
		if err != nil {
			return e.InternalServerError("blocked counts", err)
		}
		return e.JSON(200, r)
	})
	g.GET("/retained", func(e *core.RequestEvent) error {
		limit, _ := strconv.Atoi(e.Request.URL.Query().Get("limit"))
		if limit <= 0 || limit > 5000 {
			limit = 300
		}
		idle, err := stats.ParseIdle(e.Request.URL.Query().Get("idle"))
		if err != nil {
			return e.BadRequestError("idle is a duration like 12h or 2d", nil)
		}
		return e.JSON(200, hub.Retained(e.Request.URL.Query().Get("q"), e.Request.URL.Query().Get("state"), idle, limit))
	})
	g.POST("/retained/clear", func(e *core.RequestEvent) error {
		var in struct {
			Filter string `json:"filter"`
			State  string `json:"state"`
			Idle   string `json:"idle"`
			DryRun bool   `json:"dry_run"`
			Max    int    `json:"max"`
		}
		if err := e.BindBody(&in); err != nil {
			return e.BadRequestError("body", err)
		}
		idle, err := stats.ParseIdle(in.Idle)
		if err != nil {
			return e.BadRequestError("idle is a duration like 12h or 2d", nil)
		}
		t, err := hub.ClearRetained(in.Filter, in.State, idle, in.Max, in.DryRun)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		if t == nil {
			t = []string{}
		}
		if !in.DryRun {
			e.App.Logger().Info("retained cleared", "filter", in.Filter, "state", in.State, "idle", in.Idle, "count", len(t))
		}
		return e.JSON(200, map[string]any{"topics": t, "dry_run": in.DryRun})
	})

	// what orbit spends its time on: every HTTP route and the slow functions, since it started
	g.GET("/telemetry", func(e *core.RequestEvent) error { return e.JSON(200, telemetry.Snapshot()) })

	g.GET("/rates", func(e *core.RequestEvent) error {
		r, err := Rates(app, hub, settings.MsgLimit)
		if err != nil {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.JSON(200, r)
	})

	g.GET("/config", func(e *core.RequestEvent) error {
		return e.JSON(200, map[string]any{"orbit": settings, "broker_files": brokerFiles(settings.BrokerConfigDir)})
	})
}

func collectionOf(name string) string {
	if web3.IsAddress(name) {
		return store.Wallets
	}
	return store.Devices
}

// brokerFiles reads *.conf in dir and dir/conf.d, the broker's config as baked into the image
// (plus any per-deploy listeners mounted in conf.d). Read-only: change config in the repo.
func brokerFiles(dir string) []map[string]string {
	out := []map[string]string{}
	if dir == "" {
		return out
	}
	var paths []string
	for _, pat := range []string{"*.conf", "conf.d/*.conf"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat)) // sorted; main file first, then conf.d
		paths = append(paths, m...)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 64<<10 {
			continue
		}
		rel, _ := filepath.Rel(dir, p)
		out = append(out, map[string]string{"name": rel, "text": string(b)})
	}
	return out
}
