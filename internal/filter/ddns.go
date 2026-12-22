package filter

// DDNS names in the allowed networks: every few minutes nodusDNS asks the
// Recursor for the current address and puts it among the networks of the label.

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/store"
)

const (
	ddnsMax      = 20             // names
	ddnsMaxAddrs = 4              // addresses per name: more means a website, not a home
	ddnsKeep     = 24 * time.Hour // if the name no longer answers, the last address still applies for a day
)

// DDNSEvery: every how many minutes the recheck can be chosen.
var DDNSEvery = []int{1, 2, 5, 15, 30}

const ddnsDefault = 2

func (m *Manager) DDNSMinutes() int {
	if n, err := strconv.Atoi(m.st.Setting("ddns_minutes", "")); err == nil && slices.Contains(DDNSEvery, n) {
		return n
	}
	return ddnsDefault
}

func (m *Manager) SetDDNSMinutes(n int) error {
	if !slices.Contains(DDNSEvery, n) {
		return errors.New("invalid choice")
	}
	return m.st.SetSetting("ddns_minutes", strconv.Itoa(n))
}

// Errors of the DDNS names, shown in the panel.
var (
	ErrDDNSName  = errors.New("invalid name: type it in full, e.g. home.dyndns.org")
	ErrDDNSMany  = errors.New("too many DDNS names (20 at most)")
	ErrDDNSAddrs = errors.New("it has too many addresses: it does not look like dynamic DNS")
	ErrDDNSNone  = errors.New("it has no address")
)

// AddDDNS adds a name and checks it at once. failed: why it does not
// have an address yet (the name stays in the list and is retried).
func (m *Manager) AddDDNS(ctx context.Context, name string, label int64) (d store.DDNS, failed string, err error) {
	name, ok := NormDomain(name)
	if !ok || strings.HasPrefix(name, "*") {
		return d, "", ErrDDNSName
	}
	// "1.2.3.4" is an address, not a name: it goes among the networks
	if _, err := netip.ParseAddr(name); err == nil {
		return d, "", ErrDDNSName
	}
	labels, err := m.st.Labels()
	if err != nil {
		return d, "", err
	}
	if !slices.ContainsFunc(labels, func(l store.Label) bool { return l.ID == label }) {
		return d, "", errors.New("unknown label")
	}
	list, err := m.st.DDNS()
	if err != nil {
		return d, "", err
	}
	if i := slices.IndexFunc(list, func(x store.DDNS) bool { return x.Name == name }); i >= 0 {
		d = list[i]
	} else if len(list) >= ddnsMax {
		return d, "", ErrDDNSMany
	}
	if err := m.st.SaveDDNS(name, label); err != nil {
		return d, "", err
	}
	d.Name, d.Label = name, label
	d = m.checkDDNS(ctx, d)
	if err := m.st.SetDDNSResult(d); err != nil {
		return d, "", err
	}
	return d, d.Error, m.ddnsChanged()
}

func (m *Manager) DeleteDDNS(name string) error {
	if err := m.st.DeleteDDNS(name); err != nil {
		return err
	}
	return m.ddnsChanged()
}

// ddnsChanged rewrites the files that list the networks.
func (m *Manager) ddnsChanged() error {
	if err := m.writeACL(); err != nil {
		return err
	}
	if m.NetsChanged != nil {
		return m.NetsChanged()
	}
	return nil
}

// ddnsNets: the networks to allow for the addresses of a name. In IPv6 every
// home device has its own address: the whole /64 network applies.
func ddnsNets(ips []string) ([]string, error) {
	var out []string
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			continue // 0.0.0.0 and the like: many services use it for "off"
		}
		bits := 32
		if a.Is6() {
			bits = 64
		}
		p, _ := a.Prefix(bits)
		out = append(out, p.String())
	}
	slices.Sort(out)
	out = slices.Compact(out)
	switch {
	case len(out) == 0:
		return nil, ErrDDNSNone
	case len(out) > ddnsMaxAddrs:
		return nil, ErrDDNSAddrs
	}
	return out, nil
}

// checkDDNS asks for the current address; it saves nothing.
func (m *Manager) checkDDNS(ctx context.Context, d store.DDNS) store.DDNS {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d.Checked = time.Now()
	var nets []string
	err := errors.New("the Recursor is not ready")
	if m.Resolve != nil {
		var ips []string
		if ips, err = m.Resolve(ctx, d.Name+"."); err == nil {
			nets, err = ddnsNets(ips)
		} else {
			err = ErrDDNSNone
		}
	}
	if err == nil {
		d.Nets, d.Seen, d.Error = strings.Join(nets, " "), d.Checked, ""
		return d
	}
	d.Error = err.Error()
	if d.Checked.Sub(d.Seen) > ddnsKeep || err == ErrDDNSAddrs {
		d.Nets = "" // in the meantime the address may have moved to someone else
	}
	return d
}

// RefreshDDNS rechecks all names.
func (m *Manager) RefreshDDNS(ctx context.Context) error {
	list, err := m.st.DDNS()
	if err != nil {
		return err
	}
	changed := false
	for _, d := range list {
		n := m.checkDDNS(ctx, d)
		if ctx.Err() != nil {
			return nil
		}
		if n.Nets != d.Nets {
			changed = true
			log.Printf("DDNS: %s changed address", n.Name)
		}
		if err := m.st.SetDDNSResult(n); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	return m.ddnsChanged()
}

func (m *Manager) RunDDNS(ctx context.Context) {
	t := time.NewTimer(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		wait := time.Duration(m.DDNSMinutes()) * time.Minute
		if err := m.RefreshDDNS(ctx); err != nil {
			log.Printf("DDNS: %v", err)
		}
		// at start the Recursor may not be ready: retry soon
		if l, _ := m.st.DDNS(); slices.ContainsFunc(l, func(d store.DDNS) bool { return d.Error != "" }) {
			wait = min(wait, 30*time.Second)
		}
		t.Reset(wait)
	}
}

// DDNSBad: the names that give no address now, for the health check.
func (m *Manager) DDNSBad() (bad []string, total int) {
	l, _ := m.st.DDNS()
	for _, d := range l {
		if d.Error != "" {
			bad = append(bad, d.Name)
		}
	}
	return bad, len(l)
}
