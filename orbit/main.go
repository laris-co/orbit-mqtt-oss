// orbit: the Orbit MQTT auth service, admin and CLI in one binary.
//
//	orbit serve --http 0.0.0.0:8090     # PocketBase + /goauth/* for go-auth + /mcp for agents
//	orbit mcp                           # the same MCP tools on stdio
//	orbit device add acme "Acme LED displays"
//	orbit rule add acme 'Acme/#' readwrite
//	orbit wallet add 0xabc... "LED 1"
//	orbit list
//
// A device proves itself one of two ways:
//
//	password:  username + password, a bcrypt hash in the devices collection
//	web3:      username = wallet address, password = time.nonce.signature (EIP-191), wallet whitelisted
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/nat-build-with-oracle/pocketbase/plugins/passkey"
	"github.com/pocketbase/pocketbase"
	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/spf13/cobra"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/aclfile"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/admin"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/blocked"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/disk"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/mcpserver"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/mosqimport"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/oauth"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/ratelimit"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/stats"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/telemetry"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/version"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/web3"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/webui"
)

func main() {
	// Dev mode off unless --dev: PocketBase guesses dev from a temp-dir binary and then prints
	// every SQL statement, bcrypt hashes included.
	// ORBIT_DATA sets the default --dir, so `orbit device add ...` inside the container needs no flag.
	app := pocketbase.NewWithConfig(pocketbase.Config{DefaultDev: false, DefaultDataDir: os.Getenv("ORBIT_DATA")})
	verifier := web3.NewVerifier()
	if d := os.Getenv("ORBIT_LOGIN_DOMAIN"); d != "" {
		web3.Domain = d + " login" // devices sign "<host> login" as the first line
	}

	// Fingerprint / Face ID sign-in for the /_/ admin: our own plugin on upstream PocketBase
	// (github.com/nat-build-with-oracle/pocketbase, plugins/passkey). WebAuthn needs HTTPS and an
	// RP ID equal to the host name people open, e.g. ORBIT_PASSKEY_RP_ID=mqtt.example.com
	// ORBIT_PASSKEY_ORIGINS=https://mqtt.example.com. Empty + a loopback bind = localhost.
	var origins []string
	for _, o := range strings.Split(os.Getenv("ORBIT_PASSKEY_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}
	passkey.MustRegister(app, passkey.Config{
		RPID:          os.Getenv("ORBIT_PASSKEY_RP_ID"),
		Origins:       origins,
		RPDisplayName: "Orbit MQTT",
		AdminButton:   true,
	})
	logAuth := os.Getenv("ORBIT_AUTH_LOG") == "1"
	// Phase 1 is password + ACL only. Wallet logins are built and tested but off until ORBIT_WEB3=1.
	web3On := os.Getenv("ORBIT_WEB3") == "1"
	// Login guard: ORBIT_LOGIN_FAILS wrong logins per username per minute (default 10), then that
	// username is refused for the rest of the minute without a bcrypt. At most one password check per
	// CPU runs at once.
	maxFails := 10
	if n, err := strconv.Atoi(os.Getenv("ORBIT_LOGIN_FAILS")); err == nil && n > 0 {
		maxFails = n
	}
	fails := ratelimit.NewFailures(maxFails, time.Minute)
	gate := ratelimit.NewGate(runtime.NumCPU())
	hub := stats.NewHub(fails, maxFails)
	// Orbit's own MQTT login, for reading the broker's $SYS numbers. Made up now, never stored.
	sys := stats.NewIdentity()

	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		if err := store.Ensure(e.App); err != nil {
			return err
		}
		if err := store.EnsureBrokerHistory(e.App); err != nil {
			return err
		}
		if err := store.EnsureMetrics(e.App); err != nil {
			return err
		}
		if err := store.EnsureClients(e.App); err != nil {
			return err
		}
		if err := store.EnsureTopicSeen(e.App); err != nil {
			return err
		}
		if err := store.EnsureBlocked(e.App); err != nil {
			return err
		}
		if err := store.EnsureMCP(e.App); err != nil {
			return err
		}
		// PocketBase's own per-IP limits for /api (admin login, records). Kong limits /, too.
		// Its request log (auxiliary.db) is kept ORBIT_LOG_DAYS (default 3, 0 = no request log).
		logDays := 3
		if v, err := strconv.Atoi(os.Getenv("ORBIT_LOG_DAYS")); err == nil && v >= 0 {
			logDays = v
		}
		if st := e.App.Settings(); !st.RateLimits.Enabled || st.Logs.MaxDays != logDays {
			st.RateLimits.Enabled = true
			st.Logs.MaxDays = logDays
			return e.App.Save(st)
		}
		return nil
	})

	app.OnServe().BindFunc(func(se *core.ServeEvent) error {
		metrics := stats.Identity{}
		if pw := os.Getenv("ORBIT_METRICS_PASSWORD"); len(pw) >= 16 {
			metrics = stats.Identity{User: metricsUser, Pass: pw}
		}
		subMode := os.Getenv("ORBIT_SUBSCRIBE")
		if subMode != "" && subMode != "mosquitto" && subMode != "strict" {
			se.App.Logger().Warn("ORBIT_SUBSCRIBE must be strict or mosquitto: using strict", "got", subMode)
		}
		// Successful requests are not written to PocketBase's request log: the broker's login and
		// topic questions alone made 65 MB of it in an hour. Failed ones still are; the counts and
		// times of every route are in orbit_telemetry.
		se.Router.Bind(apis.SkipSuccessActivityLog())
		// Time every HTTP route by its pattern ("POST /goauth/acl"); a request no route matches
		// is "http (no route)", so a scanner cannot make new names.
		se.Router.BindFunc(func(e *core.RequestEvent) error {
			t0 := time.Now()
			err := e.Next()
			name := e.Request.Pattern
			if name == "" {
				name = "(no route)"
			}
			telemetry.Record("http "+name, time.Since(t0), err != nil)
			return err
		})
		mqtt := mqttRoutes{app: se.App, verifier: verifier, log: logAuth, web3: web3On, fails: fails, gate: gate, hub: hub, sys: sys, metrics: metrics, subAll: subMode == "mosquitto"}
		se.Router.POST("/goauth/user", mqtt.user)
		se.Router.POST("/goauth/superuser", mqtt.superuser)
		se.Router.POST("/goauth/acl", mqtt.acl)
		// What the broker refused, in totals every 10 s (the plugin's auth_opt_orbit_denied_url).
		hub.Blocked = blocked.New()
		se.Router.POST("/goauth/denied", mqtt.denied)
		keepBlocked(se.App, hub.Blocked)
		// ORBIT_ACL_FILE: the rules as a file the broker checks in its own process (internal/aclfile).
		if path := os.Getenv("ORBIT_ACL_FILE"); path != "" {
			keepACLFile(se.App, path, sys.User)
		}
		// MCP for agents. /mcp answers only to a token: ORBIT_MCP_TOKEN (every scope),
		// ORBIT_MCP_TOKEN_READONLY (read only), a token made in the web UI, or an OAuth grant
		// (ORBIT_PUBLIC_URL set). With none of them every call gets 401.
		envTok, envRead := os.Getenv("ORBIT_MCP_TOKEN"), os.Getenv("ORBIT_MCP_TOKEN_READONLY")
		if envTok != "" && len(envTok) < 32 {
			se.App.Logger().Warn("ORBIT_MCP_TOKEN shorter than 32 characters: ignored")
			envTok = ""
		}
		if envRead != "" && (len(envRead) < 32 || envRead == envTok) {
			se.App.Logger().Warn("ORBIT_MCP_TOKEN_READONLY must be 32+ characters and differ from ORBIT_MCP_TOKEN: ignored")
			envRead = ""
		}
		mcpAuth := mcpserver.Auth{EnvToken: envTok, EnvRead: envRead}
		publicURL := strings.TrimRight(os.Getenv("ORBIT_PUBLIC_URL"), "/")
		if publicURL != "" {
			o := oauth.New(publicURL)
			o.Routes(se)
			mcpAuth.ResourceMD = o.ResourceMetadataURL()
		}
		se.Router.Any("/mcp", apis.WrapStdHandler(mcpserver.HTTPHandler(se.App, hub, mcpAuth)))
		// The web UI (/orbit) and its API (/api/orbit/*, superusers only).
		brokerURL := os.Getenv("ORBIT_BROKER")
		msgLimit, _ := strconv.ParseInt(os.Getenv("ORBIT_MSG_LIMIT"), 10, 64)
		hub.WatchTopics = brokerURL != "" && os.Getenv("ORBIT_WATCH_TOPICS") != "0"
		confDir := os.Getenv("ORBIT_BROKER_CONF")
		if confDir == "" {
			confDir = "/etc/orbit/broker"
		}
		settings := admin.Settings{
			Web3: web3On, LoginDomain: web3.Domain, WrongLoginsMin: maxFails,
			MCPEnvToken: envTok != "", MCPEnvRead: envRead != "", PublicURL: publicURL, Broker: brokerURL, WatchTopics: hub.WatchTopics,
			PasskeyRPID: os.Getenv("ORBIT_PASSKEY_RP_ID"), AuthLog: logAuth, BrokerConfigDir: confDir,
			MsgLimit: msgLimit, SubscribeAll: mqtt.subAll,
		}
		admin.Routes(se, hub, settings)
		mcpserver.Settings = settings
		webui.Routes(se)
		// /version is public (name and version only, for monitors and the installer); the full build
		// details are for admins (/api/orbit/about) and MCP tokens (orbit_version).
		se.Router.GET("/version", func(e *core.RequestEvent) error {
			return e.JSON(200, map[string]string{"name": "orbit", "version": version.String()})
		})
		se.Router.GET("/api/orbit/about", func(e *core.RequestEvent) error {
			return e.JSON(200, version.Get())
		}).Bind(apis.RequireSuperuserAuth())
		// ORBIT_BROKER=tcp://broker:1883 turns on traffic numbers; empty = off.
		if url := brokerURL; url != "" {
			hub.WatchBroker(url, sys, func(f string, a ...any) { se.App.Logger().Warn(fmt.Sprintf(f, a...)) })
			hub.LogResources(5*time.Minute, func(f string, a ...any) { se.App.Logger().Info(fmt.Sprintf(f, a...)) })
			keepMetrics(se.App, hub)
		}
		// The size of orbit's data and the room left on its disk, every 30 s.
		minFreeMB, _ := strconv.ParseInt(os.Getenv("ORBIT_DISK_MIN_FREE_MB"), 10, 64)
		if minFreeMB <= 0 {
			minFreeMB = 1024
		}
		space := disk.Watch(se.App.DataDir(), minFreeMB<<20, 30*time.Second)
		hub.Storage = func() any { return space.Report() }
		keepClients(se.App, hub, space)
		keepTopicSeen(se.App, hub)
		pruneMCPCalls(se.App)
		return se.Next()
	})

	app.RootCmd.AddCommand(deviceCmd(app), walletCmd(app), ruleCmd(app), listCmd(app), proofCmd(), mcpCmd(app), versionCmd(), importMosqCmd(app))

	if err := app.Start(); err != nil {
		log.Fatal(err)
	}
}

// ── the HTTP backend mosquitto-go-auth calls ────────────────────────────────────────────────
// JSON in (auth_opt_http_params_mode json), status out (auth_opt_http_response_mode status):
// 200 = allow, 403 = deny. Kong refuses /goauth/*: only the broker, on the compose network,
// reaches these.

// metricsUser is the MQTT login of the optional telegraf service (ORBIT_METRICS_PASSWORD).
const metricsUser = "orbit-metrics"

type mqttRoutes struct {
	app      core.App
	verifier *web3.Verifier
	log      bool
	web3     bool
	fails    *ratelimit.Failures
	gate     ratelimit.Gate
	hub      *stats.Hub
	sys      stats.Identity
	metrics  stats.Identity // telegraf: may only write orbit/metrics/#; empty = no such login
	// subAll: ORBIT_SUBSCRIBE=mosquitto. Grant every subscribe, as Mosquitto's acl_file does, and
	// decide per delivered message (read). Clients that subscribe wider than their rules then get
	// SUBACK 0 instead of 0x87, and still receive only what they may read.
	subAll bool
}

type goAuthBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
	ClientID string `json:"clientid"`
	Topic    string `json:"topic"`
	Acc      int    `json:"acc"`
}

func (m mqttRoutes) logf(format string, args ...any) {
	if m.log {
		m.app.Logger().Info(fmt.Sprintf(format, args...))
	}
}

func allow(e *core.RequestEvent) error { return e.NoContent(200) }
func deny(e *core.RequestEvent) error  { return e.NoContent(403) }

func (m mqttRoutes) user(e *core.RequestEvent) error {
	var b goAuthBody
	if err := e.BindBody(&b); err != nil || b.Username == "" {
		return deny(e)
	}
	if m.sys.Is(b.Username, b.Password) {
		return allow(e)
	}
	if b.Username == metricsUser { // never a stored device, whatever the password
		if m.metrics.Is(b.Username, b.Password) {
			return allow(e)
		}
		m.logf("mqtt user %s %s DENY: metrics login", b.Username, b.ClientID)
		return deny(e)
	}
	key := strings.ToLower(b.Username)
	if m.fails.Blocked(key) {
		m.hub.LoginLocked.Add(1)
		m.hub.SeeLogin(b.ClientID, b.Username, "locked")
		m.logf("mqtt user %s %s DENY: too many wrong logins, wait a minute", b.Username, b.ClientID)
		return deny(e)
	}
	if m.web3 && web3.IsAddress(b.Username) {
		done := telemetry.Time("login.wallet")
		err := m.verifier.Verify(b.Username, b.ClientID, b.Password)
		done()
		if err != nil {
			if err != web3.ErrReplay {
				m.fails.Fail(key)
			}
			m.hub.LoginDenied.Add(1)
			m.hub.SeeLogin(b.ClientID, b.Username, "wrong")
			m.logf("mqtt user %s %s web3 DENY: %v", b.Username, b.ClientID, err)
			return deny(e)
		}
		if !store.WalletAllowed(m.app, b.Username) {
			m.hub.LoginDenied.Add(1)
			m.hub.SeeLogin(b.ClientID, b.Username, "not allowed")
			m.logf("mqtt user %s %s web3 DENY: not whitelisted", b.Username, b.ClientID)
			return deny(e)
		}
		m.hub.LoginOK.Add(1)
		m.hub.SeeLogin(b.ClientID, b.Username, "ok")
		m.logf("mqtt user %s %s web3 ok", b.Username, b.ClientID)
		return allow(e)
	}
	if !m.gate.Do(func() bool {
		defer telemetry.Time("login.password")() // the hash check: the slow part of a login
		return store.CheckPassword(m.app, b.Username, b.Password)
	}) {
		m.fails.Fail(key)
		m.hub.LoginDenied.Add(1)
		m.hub.SeeLogin(b.ClientID, b.Username, "wrong")
		m.logf("mqtt user %s %s password DENY", b.Username, b.ClientID)
		return deny(e)
	}
	m.fails.Reset(key)
	m.hub.LoginOK.Add(1)
	m.hub.SeeLogin(b.ClientID, b.Username, "ok")
	m.logf("mqtt user %s %s password ok", b.Username, b.ClientID)
	return allow(e)
}

func (m mqttRoutes) superuser(e *core.RequestEvent) error {
	var b goAuthBody
	if err := e.BindBody(&b); err != nil {
		return deny(e)
	}
	if b.Username == metricsUser {
		return deny(e)
	}
	if b.Username == m.sys.User || store.IsSuperuser(m.app, b.Username) {
		return allow(e)
	}
	return deny(e)
}

func (m mqttRoutes) acl(e *core.RequestEvent) error {
	var b goAuthBody
	if err := e.BindBody(&b); err != nil || b.Username == "" || b.Topic == "" {
		return deny(e)
	}
	user := b.Username
	if web3.IsAddress(user) {
		user = strings.ToLower(user)
	}
	if user == m.sys.User {
		return allow(e)
	}
	if user == metricsUser { // telegraf publishes CPU and memory here, and nothing else
		if m.metrics.User != "" && b.Acc == acl.AccWrite && strings.HasPrefix(b.Topic, "orbit/metrics/") {
			return allow(e)
		}
		return deny(e)
	}
	if store.IsSuperuser(m.app, user) {
		m.hub.SeeACL(b.ClientID, user, b.Topic, b.Acc, true)
		return allow(e)
	}
	if m.subAll && b.Acc == acl.AccSubscribe {
		return allow(e) // delivery is still checked message by message (acc 1)
	}
	done := telemetry.Time("acl.rules")
	rules, err := store.RulesFor(m.app, user)
	done()
	if err != nil {
		return deny(e)
	}
	// Counts are of questions go-auth asks; its 60 s cache answers the repeats.
	done = telemetry.Time("acl.check")
	ok := acl.Check(rules, user, b.ClientID, b.Topic, b.Acc)
	done()
	m.logf("mqtt acl %s %s %d %s %v", user, b.ClientID, b.Acc, b.Topic, ok)
	m.hub.SeeACL(b.ClientID, user, b.Topic, b.Acc, ok)
	if !ok {
		m.hub.ACLDeny.Add(1)
		return deny(e)
	}
	m.hub.ACLAllow.Add(1)
	return allow(e)
}

// ── CLI ─────────────────────────────────────────────────────────────────────────────────────

func deviceCmd(app *pocketbase.PocketBase) *cobra.Command {
	cmd := &cobra.Command{Use: "device", Short: "password devices"}
	var superuser bool
	add := &cobra.Command{
		Use:   "add <username> [note]",
		Short: "new device, or a new password for an existing one (printed once)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(c *cobra.Command, args []string) error {
			note := ""
			if len(args) > 1 {
				note = args[1]
			}
			pw := os.Getenv("ORBIT_PASSWORD")
			if pw == "" {
				pw = store.NewPassword()
			}
			if err := store.SetDevice(app, args[0], pw, note, superuser); err != nil {
				return err
			}
			fmt.Printf("user %s\npassword %s\n(shown once: give it to the owner, it is not stored)\n", args[0], pw)
			return nil
		},
	}
	add.Flags().BoolVar(&superuser, "superuser", false, "may use every topic")
	rm := &cobra.Command{
		Use: "remove <username>", Short: "remove a device and its rules", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error { return store.Remove(app, store.Devices, args[0]) },
	}
	cmd.AddCommand(add, rm)
	cmd.AddCommand(onOffCmds(app, store.Devices, "<username>")...)
	return cmd
}

// onOffCmds are `enable` and `disable` for devices or wallets: off keeps the login and its rules.
func onOffCmds(app *pocketbase.PocketBase, collection, arg string) []*cobra.Command {
	mk := func(use, short string, disabled bool) *cobra.Command {
		return &cobra.Command{
			Use: use + " " + arg, Short: short, Args: cobra.ExactArgs(1),
			RunE: func(c *cobra.Command, args []string) error {
				return store.SetDisabled(app, collection, args[0], disabled)
			},
		}
	}
	return []*cobra.Command{
		mk("enable", "allow its logins again", false),
		mk("disable", "refuse its logins (within 60 s); its rules stay", true),
	}
}

func walletCmd(app *pocketbase.PocketBase) *cobra.Command {
	cmd := &cobra.Command{Use: "wallet", Short: "web3 whitelist"}
	add := &cobra.Command{
		Use: "add <0xaddress> [note]", Short: "whitelist a wallet", Args: cobra.RangeArgs(1, 2),
		RunE: func(c *cobra.Command, args []string) error {
			if !web3.IsAddress(args[0]) {
				return fmt.Errorf("not a wallet address: %s", args[0])
			}
			note := ""
			if len(args) > 1 {
				note = args[1]
			}
			return store.SetWallet(app, args[0], note)
		},
	}
	rm := &cobra.Command{
		Use: "remove <0xaddress>", Short: "remove a wallet and its rules", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error { return store.Remove(app, store.Wallets, args[0]) },
	}
	cmd.AddCommand(add, rm)
	cmd.AddCommand(onOffCmds(app, store.Wallets, "<0xaddress>")...)
	return cmd
}

func ruleCmd(app *pocketbase.PocketBase) *cobra.Command {
	cmd := &cobra.Command{Use: "rule", Short: "topic rules"}
	add := &cobra.Command{
		Use:   "add <who|*> <pattern> <read|write|readwrite|deny>",
		Short: "who = a device, a wallet address, or * for everyone; deny wins",
		Args:  cobra.ExactArgs(3),
		RunE: func(c *cobra.Command, args []string) error {
			return store.AddRule(app, args[0], args[1], acl.Access(args[2]))
		},
	}
	rm := &cobra.Command{
		Use: "remove <id>", Short: "remove a rule (ids from list)", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error { return store.Remove(app, store.Rules, args[0]) },
	}
	cmd.AddCommand(add, rm)
	return cmd
}

// mcpCmd serves the MCP tools on stdio, for an agent on the same machine.
func mcpCmd(app *pocketbase.PocketBase) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "serve the admin as MCP tools on stdin/stdout",
		RunE: func(c *cobra.Command, args []string) error {
			return mcpserver.RunStdio(c.Context(), app)
		},
	}
}

// importMosqCmd moves a Mosquitto broker's users and ACL into Orbit, keeping every password: the
// mosquitto hashes are stored as they are and turn into bcrypt at each device's first good login.
func importMosqCmd(app *pocketbase.PocketBase) *cobra.Command {
	var passwd, aclFile, note string
	var dry, replace bool
	cmd := &cobra.Command{
		Use:   "import-mosquitto --passwd FILE --acl FILE",
		Short: "import users (keeping their passwords) and topic rules from Mosquitto files",
		RunE: func(c *cobra.Command, args []string) error {
			if passwd == "" && aclFile == "" {
				return fmt.Errorf("give --passwd, --acl, or both")
			}
			var p mosqimport.Plan
			if passwd != "" {
				f, err := os.Open(passwd)
				if err != nil {
					return err
				}
				err = mosqimport.Passwords(f, store.IsMosquittoHash, &p)
				f.Close()
				if err != nil {
					return err
				}
			}
			if aclFile != "" {
				f, err := os.Open(aclFile)
				if err != nil {
					return err
				}
				err = mosqimport.ACL(f, &p)
				f.Close()
				if err != nil {
					return err
				}
			}
			mode := "import"
			if dry {
				mode = "dry run (nothing written)"
			}
			fmt.Printf("%s: %d users, %d rules, %d lines skipped\n", mode, len(p.Users), len(p.Rules), len(p.Skipped))
			var added, kept, rules, dup int
			for _, u := range p.Users {
				if dry {
					fmt.Printf("  user   %s\n", u.Name)
					continue
				}
				wrote, err := store.SetDeviceHash(app, u.Name, u.Hash, note, replace)
				if err != nil {
					return fmt.Errorf("user %s: %w", u.Name, err)
				}
				if wrote {
					added++
				} else {
					kept++
				}
			}
			for _, r := range p.Rules {
				if dry {
					fmt.Printf("  rule   %-24s %-9s %s\n", r.Who, r.Access, r.Pattern)
					continue
				}
				if err := store.AddRule(app, r.Who, r.Pattern, r.Access); err != nil {
					if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "validation_not_unique") {
						dup++
						continue
					}
					return fmt.Errorf("acl line %d: %w", r.Line, err)
				}
				rules++
			}
			for _, s := range p.Skipped {
				fmt.Printf("  skip   %s:%d  %s\n", s.File, s.Line, s.Why)
			}
			if !dry {
				fmt.Printf("users: %d written, %d already in Orbit left as they are (--replace to overwrite)\nrules: %d added, %d already there\n", added, kept, rules, dup)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&passwd, "passwd", "", "Mosquitto password file (username:$7$... per line)")
	cmd.Flags().StringVar(&aclFile, "acl", "", "Mosquitto ACL file (user / topic / pattern lines)")
	cmd.Flags().StringVar(&note, "note", "imported from mosquitto", "note on each imported device")
	cmd.Flags().BoolVar(&dry, "dry-run", false, "print what would be imported, write nothing")
	cmd.Flags().BoolVar(&replace, "replace", false, "overwrite devices that already exist in Orbit")
	return cmd
}

// versionCmd prints the build, same as orbit_version.
func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use: "version", Short: "print the Orbit version, commit and build",
		Run: func(c *cobra.Command, args []string) {
			i := version.Get()
			fmt.Printf("orbit %s\ncommit %s\nbuilt %s\n%s · pocketbase %s\n", i.Version, i.Commit, i.Built, i.Go, i.PocketBase)
		},
	}
}

// proofCmd prints a web3 login for a device, the same way device firmware should build one.
// The key comes from ORBIT_DEVICE_KEY (hex), never from an argument, so it stays out of shell history.
func proofCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "proof <client-id>",
		Short: "print username + password for a web3 login (key in ORBIT_DEVICE_KEY)",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			raw, err := hex.DecodeString(strings.TrimPrefix(os.Getenv("ORBIT_DEVICE_KEY"), "0x"))
			if err != nil || len(raw) != 32 {
				return fmt.Errorf("ORBIT_DEVICE_KEY must be a 32-byte hex private key")
			}
			key := secp256k1.PrivKeyFromBytes(raw)
			nonce := hex.EncodeToString(randomBytes(8))
			fmt.Printf("username %s\npassword %s\n", web3.AddressOf(key.PubKey()),
				web3.Password(key, args[0], time.Now().Unix(), nonce))
			return nil
		},
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func listCmd(app *pocketbase.PocketBase) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "devices, wallets and their rules",
		RunE: func(c *cobra.Command, args []string) error {
			entries, err := store.List(app)
			if err != nil {
				return err
			}
			for _, e := range entries {
				flags := ""
				if e.Superuser {
					flags += " [superuser]"
				}
				if e.Disabled {
					flags += " [disabled]"
				}
				fmt.Printf("%s %s%s  %s\n", e.Kind, e.Name, flags, e.Note)
				for _, r := range e.Rules {
					fmt.Printf("    %s  %-9s %s\n", r.ID, r.Access, r.Pattern)
				}
			}
			return nil
		},
	}
}

// pruneMCPCalls drops MCP call log rows older than ORBIT_MCP_LOG_DAYS (default 30), hourly.
func pruneMCPCalls(app core.App) {
	days, _ := strconv.Atoi(os.Getenv("ORBIT_MCP_LOG_DAYS"))
	if days <= 0 {
		days = 30
	}
	go func() {
		for {
			if err := store.PruneMCPCalls(app, time.Duration(days)*24*time.Hour); err != nil {
				app.Logger().Warn("mcp: call log prune failed", "err", err)
			}
			time.Sleep(time.Hour)
		}
	}()
}

// keepClients saves what clients did (logins, connects, disconnects) every 10 s, in one
// transaction, and drops events older than ORBIT_CLIENT_EVENTS_DAYS (default 14).
func keepClients(app core.App, hub *stats.Hub, space *disk.Watcher) {
	days, _ := strconv.Atoi(os.Getenv("ORBIT_CLIENT_EVENTS_DAYS"))
	if days <= 0 {
		days = 14
	}
	// row caps: about 100 bytes an event, so 200,000 events is about 30 MB with its indexes
	maxEvents, _ := strconv.Atoi(os.Getenv("ORBIT_CLIENT_EVENTS_MAX"))
	if maxEvents <= 0 {
		maxEvents = 200000
	}
	const maxClientRows = 100000
	wasLow := false
	go func() {
		tick := time.NewTicker(10 * time.Second)
		for n := 0; ; n++ {
			<-tick.C
			hist := hub.TakeHistory()
			rows := make([]store.ClientRow, 0, len(hist.Rows))
			for _, r := range hist.Rows {
				rows = append(rows, store.ClientRow{ClientID: r.ClientID, Username: r.Username, First: r.First.Unix(), Last: r.Last.Unix(),
					LoginsOK: r.LoginsOK, LoginsBad: r.LoginsBad, Connects: r.Connects, Drops: r.Drops, Addr: r.Addr, Ended: r.Ended})
			}
			events := make([]store.ClientEvent, 0, len(hist.Events))
			for _, e := range hist.Events {
				events = append(events, store.ClientEvent{T: e.T.UnixMilli(), ClientID: e.ClientID, Username: e.Username, Kind: e.Kind, Detail: e.Detail})
			}
			// Disk under the floor: keep the counters (a fixed row per client id), store no events.
			if low := space.Low(); low {
				events = nil
				if !wasLow {
					app.Logger().Warn("disk space low: client events are not stored until there is room", "free_bytes", space.Report().FreeBytes)
				}
				wasLow = true
			} else {
				wasLow = false
			}
			done := telemetry.Time("clients.save")
			err := store.SaveClients(app, rows, events)
			done()
			if err != nil {
				app.Logger().Warn("client history: save failed", "err", err, "rows", len(rows), "events", len(events))
			}
			if n%360 == 0 {
				if err := store.PruneClientEvents(app, time.Duration(days)*24*time.Hour, maxEvents, maxClientRows); err != nil {
					app.Logger().Warn("client history: prune failed", "err", err)
				}
			}
		}
	}()
}

// denied takes the broker's refusal totals: each (login, topic, access) with its count. Orbit
// names the deny rule behind it; the rules of a login are read once per call.
func (m mqttRoutes) denied(e *core.RequestEvent) error {
	var b struct {
		Denied []struct {
			U string `json:"u"`
			T string `json:"t"`
			A int    `json:"a"`
			N int64  `json:"n"`
		} `json:"denied"`
		Other int64 `json:"other"`
	}
	if err := e.BindBody(&b); err != nil {
		return e.NoContent(400)
	}
	now := time.Now()
	rules := map[string][]acl.Rule{}
	for _, d := range b.Denied {
		if d.N <= 0 || d.U == m.sys.User {
			continue
		}
		user := d.U
		if web3.IsAddress(user) {
			user = strings.ToLower(user)
		}
		rs, ok := rules[user]
		if !ok {
			rs, _ = store.RulesFor(m.app, user)
			rules[user] = rs
		}
		m.hub.Blocked.Add(now, user, d.T, d.A, blocked.Rule(rs, user, d.T), d.N)
	}
	m.hub.Blocked.AddOther(now, b.Other)
	return e.NoContent(204)
}

// keepBlocked adds the refusal counts to data.db every 30 s and drops days older than
// ORBIT_BLOCKED_DAYS (default 30).
func keepBlocked(app core.App, c *blocked.Counter) {
	days, _ := strconv.Atoi(os.Getenv("ORBIT_BLOCKED_DAYS"))
	if days <= 0 {
		days = 30
	}
	save := func() {
		if err := store.AddBlocked(app, c.Take()); err != nil {
			app.Logger().Warn("blocked counts: save failed", "err", err)
		}
	}
	app.OnTerminate().BindFunc(func(e *core.TerminateEvent) error {
		save()
		return e.Next()
	})
	go func() {
		tick := time.NewTicker(30 * time.Second)
		for n := 0; ; n++ {
			<-tick.C
			save()
			if n%120 == 0 {
				if err := store.PruneBlocked(app, time.Duration(days)*24*time.Hour); err != nil {
					app.Logger().Warn("blocked counts: prune failed", "err", err)
				}
			}
		}
	}()
}

// keepTopicSeen keeps topic -> last live message in data.db (a row is rewritten at most every
// 10 min), so "silent for 12 h" can be answered after a restart. Rows older than
// ORBIT_TOPIC_SEEN_DAYS (default 90) and beyond 50,000 are dropped.
func keepTopicSeen(app core.App, hub *stats.Hub) {
	days, _ := strconv.Atoi(os.Getenv("ORBIT_TOPIC_SEEN_DAYS"))
	if days <= 0 {
		days = 90
	}
	if rows, err := store.LoadTopicSeen(app); err != nil {
		app.Logger().Warn("topic last-seen: load failed", "err", err)
	} else {
		in := make([]stats.SeenRow, 0, len(rows))
		for _, r := range rows {
			in = append(in, stats.SeenRow{Topic: r.Topic, Known: r.Known, Last: r.Last})
		}
		hub.LoadSeen(in)
	}
	save := func(all bool) {
		taken := hub.TakeSeen(all)
		rows := make([]store.TopicSeen, 0, len(taken))
		for _, r := range taken {
			rows = append(rows, store.TopicSeen{Topic: r.Topic, Known: r.Known, Last: r.Last})
		}
		done := telemetry.Time("topicseen.save")
		err := store.SaveTopicSeen(app, rows)
		done()
		if err != nil {
			app.Logger().Warn("topic last-seen: save failed", "err", err, "rows", len(rows))
		}
	}
	app.OnTerminate().BindFunc(func(e *core.TerminateEvent) error {
		save(true)
		return e.Next()
	})
	go func() {
		tick := time.NewTicker(time.Minute)
		for n := 1; ; n++ {
			<-tick.C
			save(false)
			if n%1440 == 0 {
				keep := time.Duration(days) * 24 * time.Hour
				if err := store.PruneTopicSeen(app, keep, 50000); err != nil {
					app.Logger().Warn("topic last-seen: prune failed", "err", err)
				}
				hub.ForgetSeen(time.Now().Add(-keep))
			}
		}
	}()
}

// keepMetrics stores each finished minute of CPU and memory, and of the broker's own numbers, in
// data.db and drops minutes older than ORBIT_METRICS_DAYS (default 7).
func keepMetrics(app core.App, hub *stats.Hub) {
	days, _ := strconv.Atoi(os.Getenv("ORBIT_METRICS_DAYS"))
	if days <= 0 {
		days = 7
	}
	go func() {
		tick := time.NewTicker(time.Minute)
		for n := 0; ; n++ {
			<-tick.C
			mins := hub.TakeMinutes()
			rows := make([]store.MetricRow, 0, len(mins))
			for _, m := range mins {
				rows = append(rows, store.MetricRow{Name: m.Name, T: m.T, CPU: m.CPU, Mem: m.Mem})
			}
			if err := store.SaveMetrics(app, rows); err != nil {
				app.Logger().Warn("metrics: save failed", "err", err)
			}
			if b, ok := hub.TakeBrokerMinute(time.Now()); ok {
				r := store.BrokerRow{T: b.T, Conn: b.Conn, Subs: b.Subs, Ret: b.Ret, Topics: b.Topics, Active: b.Active,
					In: b.In, Out: b.Out, BytesIn: b.BytesIn, Dropped: b.Dropped}
				if err := store.SaveBrokerMinute(app, r); err != nil {
					app.Logger().Warn("broker history: save failed", "err", err)
				}
			}
			if n%60 == 0 {
				if err := store.PruneMetrics(app, time.Duration(days)*24*time.Hour); err != nil {
					app.Logger().Warn("metrics: prune failed", "err", err)
				}
				if err := store.PruneBrokerHistory(app, time.Duration(days)*24*time.Hour); err != nil {
					app.Logger().Warn("broker history: prune failed", "err", err)
				}
			}
		}
	}()
}

// keepACLFile writes the ACL file now, after every change made in this process, and every two
// seconds (a change made by `orbit device add` in another process has no hook here).
func keepACLFile(app core.App, path, sysUser string) {
	var mu sync.Mutex
	write := func() {
		mu.Lock()
		defer mu.Unlock()
		defer telemetry.Time("aclfile.write")() // read every rule, render, compare with the file
		text, skipped, err := aclfile.FromApp(app, sysUser)
		if err != nil {
			app.Logger().Warn("acl file: reading the rules", "error", err)
			return
		}
		changed, err := aclfile.Write(path, text)
		if err != nil {
			app.Logger().Warn("acl file: writing", "path", path, "error", err)
			return
		}
		if changed {
			app.Logger().Info("acl file written", "path", path, "bytes", len(text), "answered_by_orbit_only", strings.Join(skipped, ","))
		}
	}
	write()
	after := func(e *core.RecordEvent) error {
		write()
		return e.Next()
	}
	for _, c := range []string{store.Devices, store.Wallets, store.Rules} {
		app.OnRecordAfterCreateSuccess(c).BindFunc(after)
		app.OnRecordAfterUpdateSuccess(c).BindFunc(after)
		app.OnRecordAfterDeleteSuccess(c).BindFunc(after)
	}
	go func() {
		for range time.Tick(2 * time.Second) {
			write()
		}
	}()
}
