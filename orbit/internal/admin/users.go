package admin

import (
	"sort"

	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/blocked"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/stats"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

// UserView is one login for the Users page and user_activity: what it is, and what it did.
type UserView struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // device, wallet, or "unknown" (it tried to log in; no such device or wallet)
	Note      string `json:"note,omitempty"`
	Superuser bool   `json:"superuser,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
	Rules     int    `json:"rules"`
	Online    int    `json:"online"` // client ids connected now, as far as orbit has seen
	// from data.db, since orbit first saw the login
	ClientIDs int64 `json:"clientids"`
	LoginsOK  int64 `json:"logins_ok"`
	LoginsBad int64 `json:"logins_bad"`
	Connects  int64 `json:"connects"`
	Drops     int64 `json:"drops"`
	First     int64 `json:"first,omitempty"` // unix seconds
	Last      int64 `json:"last,omitempty"`
}

// Users lists every device and wallet, then every other username that tried to log in.
func Users(app core.App, hub *stats.Hub) ([]UserView, error) {
	list, err := store.List(app)
	if err != nil {
		return nil, err
	}
	act, err := store.Activity(app)
	if err != nil {
		return nil, err
	}
	byName := map[string]store.UserActivity{}
	for _, a := range act {
		byName[a.Username] = a
	}
	online := map[string]int{}
	if hub != nil {
		online = hub.OnlineByUser()
	}
	var everyone int
	for _, e := range list {
		if e.Kind == "everyone" {
			everyone = len(e.Rules)
		}
	}
	out := []UserView{}
	known := map[string]bool{}
	fill := func(v *UserView) {
		a := byName[v.Name]
		v.ClientIDs, v.LoginsOK, v.LoginsBad, v.Connects, v.Drops, v.First, v.Last = a.ClientIDs, a.LoginsOK, a.LoginsBad, a.Connects, a.Drops, a.First, a.Last
		v.Online = online[v.Name]
	}
	for _, e := range list {
		if e.Kind != "device" && e.Kind != "wallet" {
			continue
		}
		v := UserView{Name: e.Name, Kind: e.Kind, Note: e.Note, Superuser: e.Superuser, Disabled: e.Disabled, Rules: len(e.Rules) + everyone}
		fill(&v)
		known[e.Name] = true
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	for _, a := range act { // tried to log in, but orbit has no such login
		if known[a.Username] || len(a.Username) > 128 {
			continue
		}
		v := UserView{Name: a.Username, Kind: "unknown"}
		fill(&v)
		out = append(out, v)
	}
	return out, nil
}

// UserClient is one client id of a login: the stored history plus its state now.
type UserClient struct {
	store.ClientRow
	State string `json:"state"` // online, offline, or "" (orbit has not seen it since it started)
	MQTT  string `json:"mqtt,omitempty"`
}

// UserClients returns the client ids a login used, newest first.
func UserClients(app core.App, hub *stats.Hub, user string, limit int) ([]UserClient, error) {
	rows, err := store.ClientsOf(app, user, limit)
	if err != nil {
		return nil, err
	}
	live := map[string]stats.Client{}
	if hub != nil {
		all, _ := hub.Clients("", "", 0)
		for _, c := range all {
			live[c.ClientID+"\x00"+c.Username] = c
		}
	}
	out := make([]UserClient, 0, len(rows))
	for _, r := range rows {
		c := live[r.ClientID+"\x00"+r.Username]
		out = append(out, UserClient{ClientRow: r, State: c.State, MQTT: c.MQTT})
	}
	return out, nil
}

// BlockedReport is what blocked_list and GET /api/orbit/blocked return.
type BlockedReport struct {
	Counting bool `json:"counting"` // false until the broker has sent a count (older broker image: never)
	Days     int  `json:"days"`
	// Rows: per day (UTC), login, rule and kind (publish, deliver, subscribe), from the database.
	Rows []blocked.Row `json:"rows"`
	// By rule over those days, biggest first.
	Rules []BlockedRule `json:"rules"`
	blocked.Live
}

// BlockedRule sums Rows over the days.
type BlockedRule struct {
	Username string `json:"username"`
	Rule     string `json:"rule"`
	Publish  int64  `json:"publish"`
	Deliver  int64  `json:"deliver"`
	Other    int64  `json:"other"`
}

// Blocked builds the report: stored rows of the last days, plus the topics refused most since start.
func Blocked(app core.App, hub *stats.Hub, username string, days, limit int) (BlockedReport, error) {
	if days <= 0 {
		days = 1
	}
	out := BlockedReport{Days: days, Rows: []blocked.Row{}, Rules: []BlockedRule{}}
	if hub == nil || hub.Blocked == nil {
		return out, nil
	}
	// what the broker sent in the last seconds is not in the database yet
	if err := store.AddBlocked(app, hub.Blocked.Take()); err != nil {
		return out, err
	}
	rows, err := store.Blocked(app, username, days)
	if err != nil {
		return out, err
	}
	out.Rows = rows
	by := map[[2]string]*BlockedRule{}
	for _, r := range rows {
		k := [2]string{r.Username, r.Rule}
		if by[k] == nil {
			by[k] = &BlockedRule{Username: r.Username, Rule: r.Rule}
		}
		switch r.Kind {
		case "publish":
			by[k].Publish += r.N
		case "deliver":
			by[k].Deliver += r.N
		default:
			by[k].Other += r.N
		}
	}
	for _, v := range by {
		out.Rules = append(out.Rules, *v)
	}
	sort.Slice(out.Rules, func(i, j int) bool {
		a, b := out.Rules[i], out.Rules[j]
		if a.Publish+a.Deliver+a.Other != b.Publish+b.Deliver+b.Other {
			return a.Publish+a.Deliver+a.Other > b.Publish+b.Deliver+b.Other
		}
		return a.Username+a.Rule < b.Username+b.Rule
	})
	out.Live = hub.Blocked.Snapshot(username, limit)
	out.Counting = len(out.Live.Total) > 0 || len(rows) > 0
	return out, nil
}
