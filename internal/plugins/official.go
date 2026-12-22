package plugins

// Official modules: Go code built into nodusdns, shipped with the
// releases (no WASM, no sandbox, no installation). In the Plugins
// panel they show with the «Official» mark and are turned on and off like
// the others; when off they cost nothing: no goroutine or timer, only the
// manager round calls them.
//
// A module registers with Register (usually in init) and the program
// includes it with an import (main.go). State and configuration live, as for
// plugins, in Dir/<id>/state.json and config.json.
//
// If Dir/<id> still holds a plugin.wasm with the same id (for example an
// old community plugin), the official module wins: the WASM is not
// compiled or called and the page offers to remove it.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Module: an official module.
type Module interface {
	// Manifest: id, name, description, permissions and default
	// configuration (the same fields as plugin.json).
	Manifest() Manifest
	// Tick: one round, with the same input and the same output as the WASM
	// plugins (the output goes through the same permission filters).
	Tick(ctx context.Context, in Input) (Output, error)
}

var (
	regMu    sync.RWMutex
	official = map[string]Module{}
)

// Register adds an official module. It panics if the manifest is not
// valid or the id is already used (it is a programming error).
func Register(mod Module) {
	mf := mod.Manifest()
	b := mustJSON(mf)
	if _, err := ParseManifest(b); err != nil {
		panic(fmt.Sprintf("official module %q: %v", mf.ID, err))
	}
	regMu.Lock()
	defer regMu.Unlock()
	if official[mf.ID] != nil {
		panic("official module registered twice: " + mf.ID)
	}
	official[mf.ID] = mod
}

// officialModule: the official module with this id, if any.
func officialModule(id string) Module {
	regMu.RLock()
	defer regMu.RUnlock()
	return official[id]
}

func officialIDs() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	ids := make([]string, 0, len(official))
	for id := range official {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// oldWasm: Dir/id holds a plugin.wasm (of a plugin with the same id as
// an official module).
func (m *Manager) oldWasm(id string) bool {
	_, err := os.Stat(filepath.Join(m.pdir(id), "plugin.wasm"))
	return err == nil
}

// callOfficial: one round of an official module, with the same maximum time
// as the plugins. A panic of the module becomes an error of the round.
func (m *Manager) callOfficial(parent context.Context, mod Module, in Input) (out Output, err error) {
	ctx, cancel := context.WithTimeout(parent, m.callTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return mod.Tick(ctx, in)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Dashboard tiles: only official modules can have one (WASM
// plugins cannot: the panel does not show HTML or data coming from outside).
// The texts (Title, Label, Detail, Tip) are translation keys: the panel
// passes them to i18n with the arguments in Args.

// Tile: the dashboard tile of a module.
type Tile struct {
	Title  string
	Note   string
	Items  []TileItem
	Charts []TileChart
}

// TileItem: a value (like the boxes at the top of the dashboard).
type TileItem struct {
	Label  string
	Value  string
	Detail string // text under the value, with %s for Arg
	Arg    string
	Tip    string
	Warn   bool // value to watch (in red)
}

// TileChart: a line chart of the last hours.
type TileChart struct {
	Label string
	Max   string // label of the value at the top of the chart
	Lines []TileLine
}

// TileLine: a line; X and Y between 0 and 1 (X: time, Y: value/maximum).
// A gap (service stopped) is marked with X < 0.
type TileLine struct {
	Name  string
	Class string // colour: "blue", "red", "green"...
	X, Y  []float64
}

// TileModule: official module with a dashboard tile.
type TileModule interface {
	Module
	// Tile: the tile now, nil if it has nothing to show.
	Tile(config json.RawMessage) *Tile
}

// Stopper: module that keeps data in memory and frees it when turned off.
type Stopper interface {
	Stop()
}

// Tiles: the tiles of the enabled official modules, in id order.
func (m *Manager) Tiles() []Tile {
	if m == nil {
		return nil
	}
	var out []Tile
	for _, id := range officialIDs() {
		tm, ok := officialModule(id).(TileModule)
		if !ok {
			continue
		}
		p, err := m.Get(id)
		if err != nil || !p.Enabled {
			continue
		}
		if t := safeTile(tm, json.RawMessage(p.Config)); t != nil {
			out = append(out, *t)
		}
	}
	return out
}

// safeTile: a panic of the module does not break the dashboard.
func safeTile(tm TileModule, conf json.RawMessage) (t *Tile) {
	defer func() {
		if r := recover(); r != nil {
			t = nil
		}
	}()
	return tm.Tile(conf)
}

// stopOfficial: the module was turned off, it frees its memory.
func stopOfficial(id string) {
	if s, ok := officialModule(id).(Stopper); ok {
		s.Stop()
	}
}
