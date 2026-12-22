package devices

// MAC addresses of the neighbours: the kernel table (ip neigh) knows them only
// for whoever is on the same local network as the server. Behind a router, a VPN
// or on a rented server the MAC does not arrive.

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

type neighbor struct {
	mac  string
	seen time.Time
}

const (
	ndaDst       = 1
	ndaLladdr    = 2
	nudUnusable  = 0x01 | 0x20 | 0x40 // incomplete, failed, without ARP
	ndMsgLen     = 12
	neighborKeep = 24 * time.Hour // the kernel soon forgets whoever is silent
)

// readNeighbors reads the IPv4 and IPv6 neighbour table.
var readNeighbors = func() (map[netip.Addr]string, error) {
	b, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]string{}
	for _, m := range msgs {
		if m.Header.Type == syscall.RTM_NEWNEIGH {
			if a, mac, ok := parseNeighbor(m.Data); ok {
				out[a] = mac
			}
		}
	}
	return out, nil
}

func parseNeighbor(d []byte) (a netip.Addr, mac string, ok bool) {
	if len(d) < ndMsgLen || binary.NativeEndian.Uint16(d[8:])&nudUnusable != 0 {
		return a, "", false
	}
	for d = d[ndMsgLen:]; len(d) >= 4; {
		n, t := int(binary.NativeEndian.Uint16(d)), binary.NativeEndian.Uint16(d[2:])
		if n < 4 || n > len(d) {
			break
		}
		switch t {
		case ndaDst:
			a, _ = netip.AddrFromSlice(d[4:n])
		case ndaLladdr:
			if hw := net.HardwareAddr(d[4:n]); len(hw) == 6 && hw[0]&1 == 0 && hw.String() != "00:00:00:00:00:00" {
				mac = hw.String()
			}
		}
		d = d[min((n+3)&^3, len(d)):]
	}
	a = a.Unmap()
	return a, mac, a.IsValid() && !a.IsMulticast() && mac != ""
}

// ParseMACs checks one or more MACs (Wi-Fi and cable have their own).
func ParseMACs(text string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == ',' || c == ';' || c == '\n' || c == '\r' || c == '\t' }) {
		hw, err := net.ParseMAC(f)
		if err != nil || len(hw) != 6 || hw[0]&1 == 1 || hw.String() == "00:00:00:00:00:00" {
			return nil, fmt.Errorf("invalid MAC: %s (e.g. a4:83:e7:12:34:56)", f)
		}
		out = append(out, hw.String())
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// PrivateMAC: address made up by the phone ("private Wi-Fi address").
func PrivateMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && hw[0]&2 != 0
}

// refreshNeighbors updates the known MACs; whoever is silent stays for a day.
func (c *Clients) refreshNeighbors(now time.Time) error {
	cur, err := readNeighbors()
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for a, mac := range cur {
		c.neigh[a] = neighbor{mac, now}
	}
	for a, n := range c.neigh {
		if now.Sub(n.seen) > neighborKeep {
			delete(c.neigh, a)
		}
	}
	// whoever was counted by address and now has a MAC: a single entry
	for k, x := range c.seen {
		if k.dev != 0 || x.mac != "" || !x.ip.IsValid() {
			continue
		}
		n, ok := c.neigh[x.ip]
		if !ok {
			continue
		}
		delete(c.seen, k)
		x.mac = n.mac
		nk := clientKey{fp: fingerprint(n.mac)}
		if y := c.seen[nk]; y != nil {
			y.n += x.n
			y.ok = y.ok || x.ok
			if x.last.After(y.last) {
				y.last = x.last
			}
			continue
		}
		c.seen[nk] = x
	}
	return nil
}

// addrsOf: current addresses of a MAC, in order (IPv4 first). If an
// address has moved to another device the last one seen applies.
func (c *Clients) addrsOf(mac string) []netip.Addr {
	var out []netip.Addr
	for a, n := range c.neigh {
		if n.mac == mac && !a.IsLinkLocalUnicast() {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// AddrsOf: like addrsOf, for whoever does not hold the lock.
func (c *Clients) AddrsOf(mac string) []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addrsOf(mac)
}

// Detected: a client that is not in Devices.
type Detected struct {
	IP      string // the last one it asked from
	Others  []string
	MAC     string // "" = not on the same local network
	Private bool   // MAC made up by the phone
	Name    string // reverse name (PTR), if any
	Last    time.Time
}

// Detected: the clients of the last 24 hours to add, most recent first.
func (c *Clients) Detected(now time.Time, max int) []Detected {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Detected
	if !c.list {
		return nil
	}
	for k, x := range c.seen {
		if k.dev != 0 || !x.ip.IsValid() || now.Sub(x.last) > clientWindow {
			continue
		}
		d := Detected{IP: x.ip.String(), MAC: x.mac, Last: x.last}
		if x.mac != "" {
			d.Private = PrivateMAC(x.mac)
			for _, a := range c.addrsOf(x.mac) {
				if a != x.ip {
					d.Others = append(d.Others, a.String())
				}
			}
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Detected) int {
		if n := b.Last.Compare(a.Last); n != 0 {
			return n
		}
		return strings.Compare(a.IP, b.IP)
	})
	return out[:min(max, len(out))]
}
