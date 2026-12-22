package config

import (
	"fmt"
	"net"
	"os"

	"gopkg.in/yaml.v3"

	"nodusdns/internal/forwarder"
)

type Config struct {
	// Where to receive the protobuf messages from dnsdist (local only).
	ProtobufListen string `yaml:"protobuf_listen"`
	// Where to serve the web page.
	WebListen string `yaml:"web_listen"`
	// Web page over HTTPS; empty = same address as web_listen on port 8453, "off" = off.
	WebTLSListen string `yaml:"web_tls_listen"`
	// With the HTTPS page on, the HTTP port only redirects to HTTPS.
	WebHTTPRedirect bool `yaml:"web_http_redirect"`
	// Tag (serverID) that dnsdist puts on blocked queries.
	BlockedTag string `yaml:"blocked_tag"`
	// Maximum number of distinct domains kept in memory.
	MaxDomains int `yaml:"max_domains"`
	// How many domains to show in the rankings.
	TopN int `yaml:"top_n"`
	// Data folder: database, cached lists, CDB files for dnsdist.
	// It must be readable by the dnsdist user.
	DataDir string `yaml:"data_dir"`
	// Every how many hours the lists are downloaded again.
	UpdateHours int `yaml:"update_hours"`
	// Recursor configuration file (read only to show its state).
	RecursorConf string `yaml:"recursor_conf"`
	// Certificate for DoT/DoH (if it exists, dnsdist turns them on).
	TLSCert string `yaml:"tls_cert"`
	// Local Recursor (to resolve the aliases of local names).
	RecursorAddr string `yaml:"recursor_addr"`
	// First local port for the DoQ forwarders (one per forwarder, up to 20).
	ForwarderPort int `yaml:"forwarder_port"`
	// Local address where dnsdist takes the queries of the Recursor for the DoH
	// forwarders (ndDoHOut in dnsdist.conf).
	DoHOut string `yaml:"doh_out"`
	// Address on which dnsdist answers the devices.
	DNSAddr string `yaml:"dns_addr"`
	// Where to query dnsdist (with the filters) from the "Query" tool;
	// empty = dns_addr port 53.
	FilterAddr string `yaml:"filter_addr"`
	// DoH through the HTTPS page: /dns-query goes to dnsdist on this
	// local address (ndDoHBackend in dnsdist.conf). Empty = off.
	DoHBackend string `yaml:"doh_backend"`
	// UDP ports of DoQ and DoH3 in dnsdist (only for the health check).
	DoQPort  int `yaml:"doq_port"`
	DoH3Port int `yaml:"doh3_port"`
	// In-memory folder where dnsdist writes who it blocked (created by systemd).
	DnsdistRun string `yaml:"dnsdist_run"`
	// Test instance: «TEST INSTANCE» stripe at the top of every page,
	// so it is not mistaken for the real one.
	TestInstance bool `yaml:"test_instance"`
}

func Default() Config {
	return Config{
		ProtobufListen:  "127.0.0.1:6000",
		WebListen:       ":80",
		WebTLSListen:    ":443",
		WebHTTPRedirect: true,
		DoQPort:         853,
		DoH3Port:        443,
		BlockedTag:      "blocked",
		MaxDomains:      20000,
		TopN:            25,
		DataDir:         "/var/lib/nodusdns",
		UpdateHours:     24,
		RecursorConf:    "/etc/powerdns/recursor.yml",
		TLSCert:         "/etc/nodusdns/tls/fullchain.pem",
		RecursorAddr:    "127.0.0.1:5300",
		ForwarderPort:   forwarder.BasePort,
		DoHOut:          "127.0.0.1:5309",
		DnsdistRun:      "/run/nodusdns-dnsdist",
	}
}

func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if c.WebTLSListen == "" {
		if h, _, err := net.SplitHostPort(c.WebListen); err == nil {
			c.WebTLSListen = net.JoinHostPort(h, "8453")
		}
	}
	if c.DNSAddr == "" {
		c.DNSAddr = firstIP()
	}
	if c.FilterAddr == "" {
		c.FilterAddr = net.JoinHostPort(c.DNSAddr, "53")
	}
	if c.MaxDomains <= 0 || c.TopN <= 0 || c.UpdateHours <= 0 || c.DataDir == "" {
		return c, fmt.Errorf("%s: max_domains, top_n, update_hours and data_dir are required", path)
	}
	return c, nil
}

// firstIP: the first non-local IPv4 address of the machine (if dns_addr is missing).
func firstIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return ipn.IP.String()
			}
		}
	}
	return "127.0.0.1"
}
