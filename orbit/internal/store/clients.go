package store

import (
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

// Client history: what each client id did under each username, kept in data.db so it survives a
// restart. Two plain tables, written in batches by the stats hub (never once per message):
//
//   - orbit_clients: one row per (client id, username): first and last seen, counts, the last
//     address, how the last connection ended.
//   - orbit_client_events: login ok / wrong / locked, connect, disconnect, with a time; pruned
//     after ORBIT_CLIENT_EVENTS_DAYS (default 14).

// ClientRow is one client id under one username.
type ClientRow struct {
	ClientID  string `db:"clientid" json:"clientid"`
	Username  string `db:"username" json:"username"`
	First     int64  `db:"first" json:"first"` // unix seconds
	Last      int64  `db:"last" json:"last"`
	LoginsOK  int64  `db:"logins_ok" json:"logins_ok"`
	LoginsBad int64  `db:"logins_bad" json:"logins_bad"` // wrong password or locked
	Connects  int64  `db:"connects" json:"connects"`
	Drops     int64  `db:"drops" json:"drops"` // ended by timeout or a socket error, not a clean disconnect
	Addr      string `db:"addr" json:"addr"`
	Ended     string `db:"ended" json:"ended"`
}

// ClientEvent is one thing a client did.
type ClientEvent struct {
	T        int64  `db:"t" json:"t"` // unix milliseconds
	ClientID string `db:"clientid" json:"clientid"`
	Username string `db:"username" json:"username"`
	Kind     string `db:"kind" json:"kind"` // login_ok, login_wrong, login_locked, connect, disconnect
	Detail   string `db:"detail" json:"detail"`
}

// EnsureClients creates the tables.
func EnsureClients(app core.App) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS orbit_clients (
			clientid TEXT NOT NULL, username TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
			logins_ok INTEGER NOT NULL DEFAULT 0, logins_bad INTEGER NOT NULL DEFAULT 0,
			connects INTEGER NOT NULL DEFAULT 0, drops INTEGER NOT NULL DEFAULT 0,
			addr TEXT NOT NULL DEFAULT '', ended TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (clientid, username)) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_orbit_clients_user ON orbit_clients (username, last)`,
		`CREATE TABLE IF NOT EXISTS orbit_client_events (
			t INTEGER NOT NULL, clientid TEXT NOT NULL, username TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')`,
		`CREATE INDEX IF NOT EXISTS idx_orbit_client_events_user ON orbit_client_events (username, t)`,
		`CREATE INDEX IF NOT EXISTS idx_orbit_client_events_client ON orbit_client_events (clientid, t)`,
		`CREATE INDEX IF NOT EXISTS idx_orbit_client_events_t ON orbit_client_events (t)`,
	} {
		if _, err := app.NonconcurrentDB().NewQuery(q).Execute(); err != nil {
			return err
		}
	}
	return nil
}

// SaveClients adds the changes since the last save: counts are added, the rest replaced.
func SaveClients(app core.App, rows []ClientRow, events []ClientEvent) error {
	if len(rows) == 0 && len(events) == 0 {
		return nil
	}
	return app.RunInTransaction(func(tx core.App) error {
		db := tx.NonconcurrentDB()
		for _, r := range rows {
			if _, err := db.NewQuery(`INSERT INTO orbit_clients
				(clientid, username, first, last, logins_ok, logins_bad, connects, drops, addr, ended)
				VALUES ({:c}, {:u}, {:f}, {:l}, {:ok}, {:bad}, {:con}, {:drop}, {:addr}, {:ended})
				ON CONFLICT (clientid, username) DO UPDATE SET
				  last = MAX(last, excluded.last), logins_ok = logins_ok + excluded.logins_ok,
				  logins_bad = logins_bad + excluded.logins_bad, connects = connects + excluded.connects,
				  drops = drops + excluded.drops,
				  addr = CASE WHEN excluded.addr != '' THEN excluded.addr ELSE addr END,
				  ended = CASE WHEN excluded.ended != '' THEN excluded.ended ELSE ended END`).
				Bind(dbx.Params{"c": r.ClientID, "u": r.Username, "f": r.First, "l": r.Last, "ok": r.LoginsOK,
					"bad": r.LoginsBad, "con": r.Connects, "drop": r.Drops, "addr": r.Addr, "ended": r.Ended}).Execute(); err != nil {
				return err
			}
		}
		for _, e := range events {
			if _, err := db.NewQuery(`INSERT INTO orbit_client_events (t, clientid, username, kind, detail)
				VALUES ({:t}, {:c}, {:u}, {:k}, {:d})`).
				Bind(dbx.Params{"t": e.T, "c": e.ClientID, "u": e.Username, "k": e.Kind, "d": e.Detail}).Execute(); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneClientEvents drops events older than keep, and client ids that never logged in or
// connected (wrong passwords only) and were last seen before that. Then the row caps, so a storm
// of logins or of made-up client ids cannot grow the database without end: only the newest
// maxEvents events and the maxClients client ids seen last are kept (0 = no cap).
func PruneClientEvents(app core.App, keep time.Duration, maxEvents, maxClients int) error {
	cut := time.Now().Add(-keep)
	db := app.NonconcurrentDB()
	if _, err := db.NewQuery(`DELETE FROM orbit_client_events WHERE t < {:t}`).
		Bind(dbx.Params{"t": cut.UnixMilli()}).Execute(); err != nil {
		return err
	}
	if _, err := db.NewQuery(`DELETE FROM orbit_clients WHERE logins_ok = 0 AND connects = 0 AND last < {:t}`).
		Bind(dbx.Params{"t": cut.Unix()}).Execute(); err != nil {
		return err
	}
	if maxEvents > 0 {
		if _, err := db.NewQuery(`DELETE FROM orbit_client_events WHERE t < (SELECT t FROM orbit_client_events ORDER BY t DESC LIMIT 1 OFFSET {:n})`).
			Bind(dbx.Params{"n": maxEvents - 1}).Execute(); err != nil {
			return err
		}
	}
	if maxClients > 0 {
		if _, err := db.NewQuery(`DELETE FROM orbit_clients WHERE last < (SELECT last FROM orbit_clients ORDER BY last DESC LIMIT 1 OFFSET {:n})`).
			Bind(dbx.Params{"n": maxClients - 1}).Execute(); err != nil {
			return err
		}
	}
	return nil
}

// ClientsOf returns the client ids seen under username ("" = every username), newest first.
func ClientsOf(app core.App, username string, limit int) ([]ClientRow, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	var rows []ClientRow
	q := app.DB().Select("*").From("orbit_clients").OrderBy("last DESC").Limit(int64(limit))
	if username != "" {
		q = q.Where(dbx.HashExp{"username": username})
	}
	return rows, q.All(&rows)
}

// UserActivity is one username's behaviour, summed over its client ids.
type UserActivity struct {
	Username  string `db:"username" json:"username"`
	ClientIDs int64  `db:"clientids" json:"clientids"`
	LoginsOK  int64  `db:"logins_ok" json:"logins_ok"`
	LoginsBad int64  `db:"logins_bad" json:"logins_bad"`
	Connects  int64  `db:"connects" json:"connects"`
	Drops     int64  `db:"drops" json:"drops"`
	First     int64  `db:"first" json:"first"`
	Last      int64  `db:"last" json:"last"`
}

// Activity sums orbit_clients per username.
func Activity(app core.App) ([]UserActivity, error) {
	var rows []UserActivity
	err := app.DB().NewQuery(`SELECT username, COUNT(*) AS clientids, SUM(logins_ok) AS logins_ok,
		SUM(logins_bad) AS logins_bad, SUM(connects) AS connects, SUM(drops) AS drops,
		MIN(first) AS first, MAX(last) AS last FROM orbit_clients GROUP BY username ORDER BY last DESC`).All(&rows)
	return rows, err
}

// ClientEvents returns events, newest first, for a username and/or client id ("" = any).
func ClientEvents(app core.App, username, clientid, kind string, limit int) ([]ClientEvent, error) {
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	var rows []ClientEvent
	q := app.DB().Select("*").From("orbit_client_events").OrderBy("t DESC").Limit(int64(limit))
	where := dbx.HashExp{}
	if username != "" {
		where["username"] = username
	}
	if clientid != "" {
		where["clientid"] = clientid
	}
	if kind != "" {
		where["kind"] = kind
	}
	if len(where) > 0 {
		q = q.Where(where)
	}
	return rows, q.All(&rows)
}
