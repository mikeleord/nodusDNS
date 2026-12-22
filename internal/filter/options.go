package filter

// Blocking pause, update interval, block page address.

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// PauseChoices: pause durations, in minutes.
var PauseChoices = []int{5, 30, 60}

// PausedUntil: end of the pause, zero if blocking is active. During the pause
// lists, services, personal blocks and plugins do not apply; the
// profile rules and the anti-bypass canary domains stay.
func (m *Manager) PausedUntil() time.Time { return PauseEnd(m.st.Setting("pause_until", "")) }

// PauseEnd reads a saved pause end; zero if it has passed.
func PauseEnd(v string) time.Time {
	n, _ := strconv.ParseInt(v, 10, 64)
	if t := time.Unix(n, 0); n > 0 && time.Now().Before(t) {
		return t
	}
	return time.Time{}
}

// Pause suspends blocking for min minutes (0 = resume at once). The end is
// checked by dnsdist with its own clock, even if the app is stopped.
func (m *Manager) Pause(min int) error {
	v, err := PauseValue(min)
	if err != nil {
		return err
	}
	if err := m.st.SetSetting("pause_until", v); err != nil {
		return err
	}
	return m.writeMode()
}

// PauseValue: the value to save for a pause of min minutes.
func PauseValue(min int) (string, error) {
	if min == 0 {
		return "", nil
	}
	if !slices.Contains(PauseChoices, min) {
		return "", errors.New("invalid pause duration")
	}
	return strconv.FormatInt(time.Now().Add(time.Duration(min)*time.Minute).Unix(), 10), nil
}

// ---- list updates ----

// IntervalChoices: every how many hours the lists are downloaded again (0 = never).
var IntervalChoices = []int{6, 12, 24, 72, 168, 0}

// IntervalHours: the choice of the panel, or update_hours of config.yaml.
func (m *Manager) IntervalHours() int {
	if n, err := strconv.Atoi(m.st.Setting("update_hours", "")); err == nil && n >= 0 {
		return n
	}
	return int(m.interval / time.Hour)
}

func (m *Manager) Interval() time.Duration { return time.Duration(m.IntervalHours()) * time.Hour }

func (m *Manager) SetInterval(hours int) error {
	if !slices.Contains(IntervalChoices, hours) {
		return errors.New("invalid interval")
	}
	return m.st.SetSetting("update_hours", strconv.Itoa(hours))
}

// ---- block page ----

// PageIPs: the addresses used to answer for blocked domains when the
// block page is on. The ones written in the panel, or dns_addr.
func (m *Manager) PageIPs() (v4, v6 string) {
	for _, f := range strings.Fields(nonEmpty(m.st.Setting("page_ips", ""), m.PageAddr)) {
		a, err := netip.ParseAddr(f)
		if err != nil || a.IsUnspecified() || a.Zone() != "" {
			continue
		}
		if a = a.Unmap(); a.Is4() {
			v4 = nonEmpty(v4, a.String())
		} else {
			v6 = nonEmpty(v6, a.String())
		}
	}
	return v4, v6
}

// SetPageIPs: at most one IPv4 and one IPv6 address; empty = automatic.
func (m *Manager) SetPageIPs(text string) error {
	var out []string
	n4, n6 := 0, 0
	for _, f := range strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t' }) {
		a, err := netip.ParseAddr(f)
		if err != nil || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
			return errors.New("invalid address: " + f)
		}
		if a = a.Unmap(); a.Is4() {
			n4++
		} else {
			n6++
		}
		out = append(out, a.String())
	}
	if n4 > 1 || n6 > 1 {
		return errors.New("at most one IPv4 and one IPv6 address")
	}
	if err := m.st.SetSetting("page_ips", strings.Join(out, " ")); err != nil {
		return err
	}
	return m.writeMode()
}
