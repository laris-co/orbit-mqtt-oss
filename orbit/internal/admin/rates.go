package admin

import (
	"sort"

	"github.com/pocketbase/pocketbase/core"

	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/acl"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/stats"
	"github.com/laris-co/orbit-mqtt-oss/orbit/internal/store"
)

// DeviceRate is one login's publish rate, summed over the topics its write rules cover.
type DeviceRate struct {
	Name   string `json:"name"`
	PerMin int64  `json:"per_min"`
	Topics int    `json:"topics"`
	Over   bool   `json:"over_limit"`
}

// RatesOut is what GET /api/orbit/rates and MCP orbit_rates return.
type RatesOut struct {
	Limit   int64         `json:"limit_per_min"` // ORBIT_MSG_LIMIT; 0 = no limit set
	Devices []DeviceRate  `json:"devices"`
	Topics  []stats.Topic `json:"topics"`
	Note    string        `json:"note"`
}

// Rates measures messages per minute, from the topic watch: per topic, and per login by the
// topics its write rules cover (a topic two logins may write counts for both; %c rules are
// skipped, there is no client id here). Mosquitto 2.0 has no per-client publish limit: over
// the limit is reported, not enforced.
func Rates(app core.App, hub *stats.Hub, limit int64) (RatesOut, error) {
	out := RatesOut{Limit: limit, Devices: []DeviceRate{}, Topics: hub.Busiest(1000),
		Note: "measured from the broker, last full minute; over_limit is a flag, Mosquitto does not enforce it"}
	if len(out.Topics) == 0 {
		return out, nil
	}
	entries, err := store.List(app)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		if e.Kind == "everyone" || e.Superuser {
			continue
		}
		rules, err := store.RulesFor(app, e.Name)
		if err != nil {
			return out, err
		}
		d := DeviceRate{Name: e.Name}
		for _, t := range out.Topics {
			if acl.Check(rules, e.Name, "", t.Topic, acl.AccWrite) {
				d.PerMin += t.PerMin
				d.Topics++
			}
		}
		if d.Topics > 0 {
			d.Over = limit > 0 && d.PerMin > limit
			out.Devices = append(out.Devices, d)
		}
	}
	sort.Slice(out.Devices, func(i, j int) bool { return out.Devices[i].PerMin > out.Devices[j].PerMin })
	if len(out.Topics) > 50 {
		out.Topics = out.Topics[:50]
	}
	return out, nil
}
