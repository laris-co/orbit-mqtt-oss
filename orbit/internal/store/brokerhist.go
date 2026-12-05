package store

import (
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

// Broker history: one row per minute of the broker's own numbers (connections, subscriptions,
// retained, topics, message and byte rates, drops), for the Overview's charts over 1 h to 30 d.
// A plain table in data.db like orbit_metrics, kept for ORBIT_METRICS_DAYS.

// BrokerRow is one minute, or the average of a bucket of minutes in a query.
type BrokerRow struct {
	T       int64   `db:"t" json:"t"`
	Conn    float64 `db:"conn" json:"conn"`
	Subs    float64 `db:"subs" json:"subs"`
	Ret     float64 `db:"ret" json:"ret"`
	Topics  float64 `db:"topics" json:"topics"`
	Active  float64 `db:"active" json:"active"`
	In      float64 `db:"msg_in" json:"in"`
	Out     float64 `db:"msg_out" json:"out"`
	BytesIn float64 `db:"bytes_in" json:"bytes_in"`
	Dropped float64 `db:"dropped" json:"dropped"`
}

// EnsureBrokerHistory creates the table.
func EnsureBrokerHistory(app core.App) error {
	_, err := app.NonconcurrentDB().NewQuery(`CREATE TABLE IF NOT EXISTS orbit_broker_minutes (
		t INTEGER PRIMARY KEY, conn REAL NOT NULL, subs REAL NOT NULL, ret REAL NOT NULL,
		topics REAL NOT NULL, active REAL NOT NULL, msg_in REAL NOT NULL, msg_out REAL NOT NULL,
		bytes_in REAL NOT NULL, dropped REAL NOT NULL)`).Execute()
	return err
}

// SaveBrokerMinute writes one minute; a minute already written is replaced.
func SaveBrokerMinute(app core.App, r BrokerRow) error {
	_, err := app.NonconcurrentDB().NewQuery(`INSERT OR REPLACE INTO orbit_broker_minutes
		(t, conn, subs, ret, topics, active, msg_in, msg_out, bytes_in, dropped)
		VALUES ({:t}, {:conn}, {:subs}, {:ret}, {:topics}, {:active}, {:in}, {:out}, {:bin}, {:drop})`).
		Bind(dbx.Params{"t": r.T, "conn": r.Conn, "subs": r.Subs, "ret": r.Ret, "topics": r.Topics, "active": r.Active,
			"in": r.In, "out": r.Out, "bin": r.BytesIn, "drop": r.Dropped}).Execute()
	return err
}

// PruneBrokerHistory drops minutes older than keep.
func PruneBrokerHistory(app core.App, keep time.Duration) error {
	_, err := app.NonconcurrentDB().NewQuery(`DELETE FROM orbit_broker_minutes WHERE t < {:t}`).
		Bind(dbx.Params{"t": time.Now().Add(-keep).Unix()}).Execute()
	return err
}

// BrokerSince returns the averages since a time, in buckets of step seconds (at least 60).
func BrokerSince(app core.App, since time.Time, step int64) ([]BrokerRow, error) {
	if step < 60 {
		step = 60
	}
	rows := []BrokerRow{}
	err := app.DB().NewQuery(`SELECT (t / {:s}) * {:s} AS t,
		ROUND(AVG(conn), 1) AS conn, ROUND(AVG(subs), 1) AS subs, ROUND(AVG(ret), 1) AS ret,
		ROUND(AVG(topics), 1) AS topics, ROUND(AVG(active), 1) AS active,
		ROUND(AVG(msg_in), 2) AS msg_in, ROUND(AVG(msg_out), 2) AS msg_out,
		ROUND(AVG(bytes_in), 1) AS bytes_in, ROUND(AVG(dropped), 2) AS dropped
		FROM orbit_broker_minutes WHERE t >= {:since} GROUP BY t / {:s} ORDER BY t`).
		Bind(dbx.Params{"s": step, "since": since.Unix()}).All(&rows)
	return rows, err
}
