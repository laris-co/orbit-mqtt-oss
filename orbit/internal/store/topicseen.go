package store

import (
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
)

// orbit_topic_seen is a small key/value list: topic -> when orbit first knew it and when the last
// live message came. It outlives a restart, so "no message for 12 hours" can be answered for a
// retained topic. Bounded by PruneTopicSeen (days and rows).

// TopicSeen is one row. Known and Last are unix seconds; Last 0 = no live message seen yet.
type TopicSeen struct {
	Topic string `db:"topic"`
	Known int64  `db:"known"`
	Last  int64  `db:"last"`
}

// EnsureTopicSeen creates the table.
func EnsureTopicSeen(app core.App) error {
	_, err := app.NonconcurrentDB().NewQuery(`CREATE TABLE IF NOT EXISTS orbit_topic_seen (
		topic TEXT PRIMARY KEY, known INTEGER NOT NULL DEFAULT 0, last INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID`).Execute()
	return err
}

// LoadTopicSeen returns every row.
func LoadTopicSeen(app core.App) ([]TopicSeen, error) {
	var rows []TopicSeen
	err := app.ConcurrentDB().NewQuery(`SELECT topic, known, last FROM orbit_topic_seen`).All(&rows)
	return rows, err
}

// SaveTopicSeen writes rows in one transaction. Known keeps its first value; Last only moves forward.
func SaveTopicSeen(app core.App, rows []TopicSeen) error {
	if len(rows) == 0 {
		return nil
	}
	return app.RunInTransaction(func(tx core.App) error {
		q := tx.NonconcurrentDB().NewQuery(`INSERT INTO orbit_topic_seen (topic, known, last) VALUES ({:t}, {:k}, {:l})
			ON CONFLICT(topic) DO UPDATE SET last = MAX(last, excluded.last)`)
		for _, r := range rows {
			if _, err := q.Bind(dbx.Params{"t": r.Topic, "k": r.Known, "l": r.Last}).Execute(); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneTopicSeen drops topics neither known nor seen since keep ago, then all but the maxRows
// touched last (0 = no cap).
func PruneTopicSeen(app core.App, keep time.Duration, maxRows int) error {
	db := app.NonconcurrentDB()
	if _, err := db.NewQuery(`DELETE FROM orbit_topic_seen WHERE MAX(known, last) < {:t}`).
		Bind(dbx.Params{"t": time.Now().Add(-keep).Unix()}).Execute(); err != nil {
		return err
	}
	if maxRows > 0 {
		_, err := db.NewQuery(`DELETE FROM orbit_topic_seen WHERE MAX(known, last) < (SELECT MAX(known, last) FROM orbit_topic_seen ORDER BY MAX(known, last) DESC LIMIT 1 OFFSET {:n})`).
			Bind(dbx.Params{"n": maxRows - 1}).Execute()
		return err
	}
	return nil
}
