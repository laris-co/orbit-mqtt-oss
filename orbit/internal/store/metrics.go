package store

import (
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

// Resource history: one row per name (host or container) per minute, the minute's average CPU
// percent and memory MB. A plain table in orbit's data.db, not a PocketBase collection: nobody
// edits it, and a minute's write is one INSERT per name.

// MetricRow is one minute of one name.
type MetricRow struct {
	Name string  `db:"name" json:"name"`
	T    int64   `db:"t" json:"t"` // unix seconds, start of the minute (or of the bucket in a query)
	CPU  float64 `db:"cpu" json:"cpu"`
	Mem  float64 `db:"mem" json:"mem"`
}

// EnsureMetrics creates the table.
func EnsureMetrics(app core.App) error {
	_, err := app.NonconcurrentDB().NewQuery(`CREATE TABLE IF NOT EXISTS orbit_metrics (
		name TEXT NOT NULL, t INTEGER NOT NULL, cpu REAL NOT NULL, mem REAL NOT NULL,
		PRIMARY KEY (name, t)) WITHOUT ROWID`).Execute()
	return err
}

// SaveMetrics writes minutes; a minute already written is replaced.
func SaveMetrics(app core.App, rows []MetricRow) error {
	if len(rows) == 0 {
		return nil
	}
	return app.RunInTransaction(func(tx core.App) error {
		for _, r := range rows {
			if _, err := tx.NonconcurrentDB().NewQuery(`INSERT OR REPLACE INTO orbit_metrics (name, t, cpu, mem)
				VALUES ({:n}, {:t}, {:c}, {:m})`).Bind(dbx.Params{"n": r.Name, "t": r.T, "c": r.CPU, "m": r.Mem}).Execute(); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneMetrics drops minutes older than keep.
func PruneMetrics(app core.App, keep time.Duration) error {
	_, err := app.NonconcurrentDB().NewQuery(`DELETE FROM orbit_metrics WHERE t < {:t}`).
		Bind(dbx.Params{"t": time.Now().Add(-keep).Unix()}).Execute()
	return err
}

// MetricsSince returns every name's averages since a time, in buckets of step seconds.
func MetricsSince(app core.App, since time.Time, step int64) ([]MetricRow, error) {
	if step < 60 {
		step = 60
	}
	var rows []MetricRow
	err := app.DB().NewQuery(`SELECT name, (t / {:s}) * {:s} AS t, ROUND(AVG(cpu), 1) AS cpu, ROUND(AVG(mem), 1) AS mem
		FROM orbit_metrics WHERE t >= {:since} GROUP BY name, t / {:s} ORDER BY name, t`).
		Bind(dbx.Params{"s": step, "since": since.Unix()}).All(&rows)
	return rows, err
}
