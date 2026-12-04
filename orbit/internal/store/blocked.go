package store

import (
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/blocked"
)

// orbit_blocked: what the broker refused, one row per day, login, rule and kind (internal/blocked).

// EnsureBlocked creates the table.
func EnsureBlocked(app core.App) error {
	_, err := app.NonconcurrentDB().NewQuery(`CREATE TABLE IF NOT EXISTS orbit_blocked (
		day TEXT NOT NULL, username TEXT NOT NULL, rule TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (day, username, rule, kind)) WITHOUT ROWID`).Execute()
	return err
}

// AddBlocked adds counts to their rows, in one transaction.
func AddBlocked(app core.App, rows []blocked.Row) error {
	if len(rows) == 0 {
		return nil
	}
	return app.RunInTransaction(func(tx core.App) error {
		q := tx.NonconcurrentDB().NewQuery(`INSERT INTO orbit_blocked (day, username, rule, kind, n) VALUES ({:d}, {:u}, {:r}, {:k}, {:n})
			ON CONFLICT(day, username, rule, kind) DO UPDATE SET n = n + excluded.n`)
		for _, r := range rows {
			if _, err := q.Bind(dbx.Params{"d": r.Day, "u": r.Username, "r": r.Rule, "k": r.Kind, "n": r.N}).Execute(); err != nil {
				return err
			}
		}
		return nil
	})
}

// Blocked returns the rows of the last days days (1 = today, UTC), under an optional username,
// the newest day and the biggest count first.
func Blocked(app core.App, username string, days int) ([]blocked.Row, error) {
	if days <= 0 {
		days = 1
	}
	from := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	q := app.ConcurrentDB().Select("day", "username", "rule", "kind", "n").From("orbit_blocked").Where(dbx.NewExp("day >= {:d}", dbx.Params{"d": from}))
	if username != "" {
		q = q.AndWhere(dbx.HashExp{"username": username})
	}
	rows := []blocked.Row{}
	err := q.OrderBy("day DESC", "n DESC").Limit(5000).All(&rows)
	return rows, err
}

// PruneBlocked drops days older than keep, then all but the 20,000 newest rows: a login that
// makes up usernames cannot grow the table without end.
func PruneBlocked(app core.App, keep time.Duration) error {
	db := app.NonconcurrentDB()
	if _, err := db.NewQuery(`DELETE FROM orbit_blocked WHERE day < {:d}`).
		Bind(dbx.Params{"d": time.Now().UTC().Add(-keep).Format("2006-01-02")}).Execute(); err != nil {
		return err
	}
	_, err := db.NewQuery(`DELETE FROM orbit_blocked WHERE day < (SELECT day FROM orbit_blocked ORDER BY day DESC LIMIT 1 OFFSET 20000)`).Execute()
	return err
}
