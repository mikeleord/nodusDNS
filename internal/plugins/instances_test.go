package plugins

import "time"

// instances: live instances (read while holding tickMu, like Tick).
func instances(m *Manager) int {
	m.tickMu.Lock()
	defer m.tickMu.Unlock()
	return len(m.insts)
}

func setCallTimeout(m *Manager, d time.Duration) { m.callTimeout = d }
