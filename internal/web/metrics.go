package web

// GET /api/v1/metrics: the basic numbers in the Prometheus text format 0.0.4,
// with the same tokens as the rest of the API. No domains, no IPs, no names of
// devices: only totals, the ID of each health check and the version.

import (
	"net/http"
	"strconv"
	"strings"

	"nodusdns/internal/edition"
)

const metricsType = "text/plain; version=0.0.4; charset=utf-8"

// metric: a family with its samples; label is empty when there is only one value.
type metric struct {
	name, kind, help, label string
	samples                 []sample
}

type sample struct {
	label string // value of the label
	value uint64
}

func bit(on bool) uint64 {
	if on {
		return 1
	}
	return 0
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func metricsText(ms []metric) string {
	var b strings.Builder
	for _, m := range ms {
		b.WriteString("# HELP " + m.name + " " + m.help + "\n# TYPE " + m.name + " " + m.kind + "\n")
		for _, s := range m.samples {
			b.WriteString(m.name)
			if m.label != "" {
				b.WriteString("{" + m.label + `="` + labelEscaper.Replace(s.label) + `"}`)
			}
			b.WriteString(" " + strconv.FormatUint(s.value, 10) + "\n")
		}
	}
	return b.String()
}

func (a *App) apiMetrics(w http.ResponseWriter, r *http.Request) {
	// all and blocked never go down while nodusDNS runs, not even when a query
	// is reclassified; the counts by type can, so they are not here
	all, blocked := a.Stats.Totals()
	one := func(v uint64) []sample { return []sample{{value: v}} }
	ms := []metric{
		{"nodusdns_queries_total", "counter", "DNS queries since nodusDNS started, blocked ones included.", "", one(all)},
		{"nodusdns_blocked_queries_total", "counter", "Blocked DNS queries since nodusDNS started.", "", one(blocked)},
		{"nodusdns_blocklist_domains", "gauge", "Domains in the active blocklist.", "", one(uint64(a.Filter.Status().BlockKeys))},
		{"nodusdns_pause_active", "gauge", "1 while the blocking is paused, otherwise 0.", "", one(bit(a.pauseState().Paused))},
		{"nodusdns_build_info", "gauge", "Always 1; the version is in the label.", "version", []sample{{edition.Version, 1}}},
	}
	if a.Health != nil {
		// only the ID: the detail can contain addresses and names
		h := metric{name: "nodusdns_health_check_ok", kind: "gauge", help: "1 if the health check passes, 0 if it reports a problem or a warning.", label: "check"}
		cs, _ := a.Health.Checks()
		for _, c := range cs {
			h.samples = append(h.samples, sample{c.ID, bit(c.OK)})
		}
		ms = append(ms, h)
	}
	w.Header().Set("Content-Type", metricsType)
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(metricsText(ms)))
}
