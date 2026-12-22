// Package christmas: official «Christmas greetings» module, built into
// nodusDNS. On the days between "from" and "to" (month-day) it shows a message
// on the login page and on the dashboard (banner permission); outside those
// days it shows nothing. Same behaviour and same options as the old
// christmas WASM plugin:
//
//	{"message": "Merry Christmas from nodusDNS! 🎄", "from": "12-01", "to": "12-31"}
//
// "from" > "to" means the period goes past New Year
// (e.g. "12-20" … "01-06"); without "from" or "to" the message is always there.
package christmas

import (
	"context"
	"encoding/json"

	"nodusdns/internal/plugins"
)

// Module ID (the same as the old plugin: state and configuration of whoever
// had installed it stay valid).
const ID = "christmas"

func init() { plugins.Register(Module{}) }

// Module: the christmas module.
type Module struct{}

// Config: the module configuration.
type Config struct {
	Message string `json:"message"`
	From    string `json:"from"` // MM-DD
	To      string `json:"to"`
}

// Manifest: like plugin.json.
func (Module) Manifest() plugins.Manifest {
	return plugins.Manifest{
		ID:          ID,
		Name:        "Christmas greetings",
		Version:     "2.0",
		Description: "On the chosen days, shows a greeting message on the sign-in page and on the dashboard.",
		Author:      "nodusDNS",
		Permissions: []string{plugins.PermBanner},
		Config:      json.RawMessage(`{"message": "Merry Christmas from nodusDNS! 🎄", "from": "12-01", "to": "12-31"}`),
	}
}

// Tick: the banner if today is in the period.
func (Module) Tick(_ context.Context, in plugins.Input) (plugins.Output, error) {
	var c Config
	if err := json.Unmarshal(in.Config, &c); err != nil {
		return plugins.Output{Log: "invalid configuration: " + err.Error()}, nil
	}
	if c.Message == "" || len(in.Date) != 10 || !inPeriod(in.Date[5:], c.From, c.To) {
		return plugins.Output{}, nil
	}
	return plugins.Output{Banner: c.Message}, nil
}

// inPeriod: md (MM-DD) is between from and to inclusive; from > to goes past New Year.
func inPeriod(md, from, to string) bool {
	if from == "" || to == "" {
		return true
	}
	if from <= to {
		return md >= from && md <= to
	}
	return md >= from || md <= to
}
