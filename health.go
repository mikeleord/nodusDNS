package main

// Health checks: what to look at and when it is a problem.

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/backup"
	"nodusdns/internal/certs"
	"nodusdns/internal/config"
	"nodusdns/internal/crowdsec"
	"nodusdns/internal/dohproxy"
	"nodusdns/internal/filter"
	"nodusdns/internal/health"
	"nodusdns/internal/listen"
	"nodusdns/internal/modules/queryhistory"
	"nodusdns/internal/pblog"
	"nodusdns/internal/resolver"
)

func dnsProbe(server, name string, needAnswer bool) func(context.Context) (bool, bool, string) {
	return func(ctx context.Context) (bool, bool, string) {
		r, err := resolver.Query(server, name, "A")
		if err != nil {
			return false, false, "no answer (" + err.Error() + ")"
		}
		if r.RCode != "NOERROR" {
			d := "answers " + r.RCode + " for " + name
			if r.EDE != "" {
				d += " (" + r.EDE + ")"
			}
			return false, false, d
		}
		if needAnswer && len(r.Answers) == 0 {
			return false, false, "no address for " + name
		}
		return true, false, fmt.Sprintf("answers in %d ms", r.Duration.Milliseconds())
	}
}

// Recursor self-repair: if it does not resolve Internet names for
// healAfter checks in a row (one per minute), it asks root to restart it
// by writing recursor/restart and then recursor/reload, the only file watched
// by systemd (nodusdns-recursor.path → recursor-reload.sh), at most once every healEvery. It happens if it starts before the network
// is ready: the first contact with the forwarders fails and it stays stuck.
const (
	healAfter = 3
	healEvery = 10 * time.Minute
)

func healRecursor(probe func(context.Context) (bool, bool, string), flag string, now func() time.Time) func(context.Context) (bool, bool, string) {
	var fails int
	var last time.Time
	return func(ctx context.Context) (bool, bool, string) {
		ok, warn, detail := probe(ctx)
		if ok {
			fails = 0
			return ok, warn, detail
		}
		fails++
		if fails >= healAfter && now().Sub(last) >= healEvery {
			err := os.WriteFile(flag, []byte(now().Format(time.RFC3339)+"\n"), 0o644)
			if err == nil {
				err = os.WriteFile(filepath.Join(filepath.Dir(flag), "reload"), []byte("\n"), 0o644)
			}
			if err != nil {
				log.Printf("health: Recursor restart not requested: %v", err)
			} else {
				last, fails = now(), 0
				log.Printf("health: the Recursor has not resolved for %d minutes, asking to restart it", healAfter)
				detail += " · Recursor restart requested"
			}
		}
		return ok, warn, detail
	}
}

func setupHealth(hm *health.Manager, cfg config.Config, ln listen.Conf, fm *filter.Manager, cm *certs.Manager, bm *backup.Manager) {
	started := time.Now()
	hm.Add("dnsdist", "DNS for the devices (dnsdist)", dnsProbe(cfg.FilterAddr, "localhost", true))
	hm.Add("recursor", "Recursor", dnsProbe(cfg.RecursorAddr, "localhost", true))
	hm.Add("internet", "Name resolution on the Internet",
		healRecursor(dnsProbe(cfg.RecursorAddr, "example.com", true), filepath.Join(cfg.DataDir, "recursor", "restart"), time.Now))
	hm.Add("forwarder", "DoH and DoQ forwarders", func(ctx context.Context) (bool, bool, string) {
		list := resolver.LocalForwarders(cfg.DataDir)
		doh := resolver.DoHForwarders(cfg.DataDir) > 0
		if len(list) == 0 && !doh {
			return true, false, "none enabled"
		}
		var bad []string
		n := len(list)
		if doh { // all behind the same dnsdist port
			n++
			if ok, _, _ := dnsProbe(cfg.DoHOut, "example.com", true)(ctx); !ok {
				bad = append(bad, "DoH")
			}
		}
		for _, s := range list {
			if ok, _, _ := dnsProbe(s.Listen, "example.com", true)(ctx); !ok {
				bad = append(bad, s.Name)
			}
		}
		if len(bad) > 0 {
			// the Recursor uses the other forwarders; if there are none, the failure
			// is reported by the name resolution above
			return false, true, "no answer: " + strings.Join(bad, ", ")
		}
		return true, false, fmt.Sprintf("all answer (%d)", n)
	})
	hm.Add("ddns", "DDNS names", func(ctx context.Context) (bool, bool, string) {
		bad, n := fm.DDNSBad()
		switch {
		case n == 0:
			return true, false, "none"
		case len(bad) > 0:
			return false, true, "no address: " + strings.Join(bad, ", ")
		}
		return true, false, fmt.Sprintf("all answer (%d)", n)
	})
	dnsdistUp := dnsProbe(cfg.FilterAddr, "localhost", true)
	hm.Add("stats", "Statistics from dnsdist", func(ctx context.Context) (bool, bool, string) {
		if ok, _, _ := dnsdistUp(ctx); !ok {
			return true, false, "waiting for dnsdist" // the failure is already reported by the dnsdist check
		}
		// the test on dnsdist above produces a message: give it time to arrive
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
		if pblog.Connections() > 0 || time.Since(pblog.LastMessage()) < 5*time.Minute {
			return true, false, "arriving"
		}
		return false, true, "dnsdist is not sending statistics to the app (check the logger in dnsdist.conf)"
	})
	hm.Add("lists", "Blocklist", func(ctx context.Context) (bool, bool, string) {
		st := fm.Status()
		if st.Running {
			return true, false, "update in progress"
		}
		if st.LastError != "" {
			return false, true, st.LastError
		}
		if interval := fm.Interval(); interval > 0 && !st.LastUpdate.IsZero() && time.Since(st.LastUpdate) > 3*interval {
			return false, true, "last updated " + health.Ago(time.Since(st.LastUpdate))
		}
		return true, false, fmt.Sprintf("%d domains, updated %s", st.BlockKeys, health.Ago(time.Since(st.LastUpdate)))
	})
	hm.Add("cert", "DoT/DoH certificate", func(ctx context.Context) (bool, bool, string) {
		c := cm.Current()
		s := cm.Status()
		if !c.OK {
			return true, false, "none (encrypted DNS off)"
		}
		left := c.DaysLeft()
		switch {
		case left < 0:
			return false, false, "expired on " + c.NotAfter.Format("02/01/2006")
		case s.Err != "" && !s.Running:
			return false, true, fmt.Sprintf("expires in %d days, last request failed: %s", left, s.Err)
		case cm.Store.Setting("cert_source", "") == "acme" && !cm.Conf().AutoRenew() && certs.NeedsRenew(c, time.Now()):
			return false, true, fmt.Sprintf("expires in %d days and must be renewed by hand: Settings › Certificates › Renew now", left)
		case left < 14:
			return false, true, fmt.Sprintf("expires in %d days", left)
		case c.Pending:
			return false, true, "new certificate not yet installed in dnsdist (nodusdns-tls.path missing)"
		}
		return true, false, fmt.Sprintf("valid for %d more days", left)
	})
	if cfg.DoHBackend != "" && ln.On(listen.DoH) {
		probe := dohproxy.New(cfg.DoHBackend)
		hm.Add("doh-panel", "DoH from the page (/dns-query)", func(ctx context.Context) (bool, bool, string) {
			start := time.Now()
			if err := probe.Probe(ctx, "localhost"); err != nil {
				return false, false, "dnsdist does not answer on " + cfg.DoHBackend + " (" + err.Error() + ")"
			}
			return true, false, fmt.Sprintf("answers in %d ms", time.Since(start).Milliseconds())
		})
	}
	hm.Add("quic", "DoQ, DoH3 and DNSCrypt", func(ctx context.Context) (bool, bool, string) {
		var up, miss []string
		noCert := false
		for _, p := range []struct{ id, name string }{{listen.DoQ, "DoQ"}, {listen.DoH3, "DoH3"}, {listen.DNSCrypt, "DNSCrypt"}} {
			d := fmt.Sprintf("%s (%d/udp)", p.name, ln.Port(p.id))
			switch {
			case !ln.On(p.id):
			case p.id != listen.DNSCrypt && !cm.Current().OK:
				noCert = true
			case udpListening(ln.Port(p.id)):
				up = append(up, d)
			default:
				miss = append(miss, d)
			}
		}
		switch {
		case len(miss) > 0:
			return false, true, strings.Join(miss, ", ") + " not listening: dnsdist without QUIC or needs a restart"
		case len(up) > 0:
			return true, false, "listening: " + strings.Join(up, ", ")
		case noCert:
			return true, false, "off (certificate missing)"
		}
		return true, false, "off"
	})
	hm.Add("disk", "Disk space", func(ctx context.Context) (bool, bool, string) {
		free, total, err := health.DiskFree(cfg.DataDir)
		if err != nil {
			return false, true, err.Error()
		}
		d := health.HumanBytes(free) + " free"
		switch {
		case free < 100<<20:
			return false, false, d
		case free < 500<<20 || free*20 < total:
			return false, true, d
		}
		return true, false, d
	})
	hm.Add("backup", "Backups", func(ctx context.Context) (bool, bool, string) {
		fs := bm.List()
		if len(fs) == 0 {
			if time.Since(started) < time.Hour {
				return true, false, "the first one arrives shortly"
			}
			return false, true, "no backup on the server"
		}
		age := time.Since(fs[0].ModTime)
		if age > 48*time.Hour && time.Since(started) > time.Hour {
			return false, true, "the last one is from " + health.Ago(age)
		}
		return true, false, "the last one " + health.Ago(age)
	})
}

func crowdsecHealth(hm *health.Manager, cs *crowdsec.Manager) {
	hm.Add("crowdsec", "CrowdSec", func(ctx context.Context) (bool, bool, string) {
		s := cs.Status()
		switch {
		case !s.On || !s.Key:
			return true, false, "off"
		case s.Err != "":
			return false, true, s.Err
		}
		return true, false, fmt.Sprintf("%d addresses in the list", s.Count)
	})
}

// queryLogHealth: only when the query log is on and has stopped recording;
// otherwise there is nothing to show.
func queryLogHealth(hm *health.Manager, status func() queryhistory.Status) {
	hm.Add("query-log", "Query log", func(context.Context) (bool, bool, string) {
		switch s := status(); {
		case s.On && s.LowDisk:
			return false, true, fmt.Sprintf("not recording: only %s free on the disk, it starts again above 700 MB", health.HumanBytes(s.Free))
		case s.On && s.Full:
			return false, true, fmt.Sprintf("not recording: the log has reached its maximum space (%d MB)", s.Config.MaxMB)
		}
		return true, false, ""
	})
}

// updatesHealth: on openSUSE dnsdist and Recursor are compiled by install.sh and no
// package manager updates them. A daily timer (deploy/opensuse.sh) writes in
// this file the newer versions, one "program installed newest" per line.
func updatesHealth(hm *health.Manager, file string) {
	hm.Add("updates", "Updates", func(context.Context) (bool, bool, string) {
		b, err := os.ReadFile(file)
		if err != nil {
			return true, false, "" // not openSUSE, or not checked yet
		}
		var list []string
		for line := range strings.Lines(string(b)) {
			if f := strings.Fields(line); len(f) == 3 {
				list = append(list, fmt.Sprintf("%s %s (installed: %s)", f[0], f[2], f[1]))
			}
		}
		if len(list) == 0 {
			return true, false, "dnsdist and Recursor are the newest"
		}
		return false, true, "new version of " + strings.Join(list, ", ") + ": run install.sh again on the server"
	})
}

// udpListening: is someone listening on this UDP port (IPv4 or IPv6)?
func udpListening(port int) bool {
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(line)
			if len(fs) < 2 {
				continue
			}
			if i := strings.LastIndexByte(fs[1], ':'); i > 0 {
				if p, err := strconv.ParseUint(fs[1][i+1:], 16, 16); err == nil && int(p) == port {
					return true
				}
			}
		}
	}
	return false
}
