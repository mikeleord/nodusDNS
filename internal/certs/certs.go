// Package certs obtains and renews the TLS certificate for DoT/DoH/DoQ with ACME
// (Let's Encrypt) through lego, or accepts a certificate uploaded by hand.
//
// The app writes certificate and key in <data_dir>/tls and touches the file
// <data_dir>/tls/reload: a systemd .path unit (nodusdns-tls.path) copies them
// to /etc/nodusdns/tls with the right permissions and makes dnsdist reload.
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/hetzner"
	"github.com/go-acme/lego/v5/providers/dns/ovh"
	"github.com/go-acme/lego/v5/registration"

	"nodusdns/internal/secret"
	"nodusdns/internal/store"
)

// Field is a piece of data required by a provider (token, API keys).
type Field struct {
	Key, Label, Help string
	Secret           bool
}

// Provider describes a way to prove to Let's Encrypt that the domain is ours.
type Provider struct {
	ID, Name, Help string
	Fields         []Field
	Wait           int  // seconds to wait after creating the record
	Auto           bool // renewal without intervention
	Wildcard       bool // can obtain *.domain
}

var Providers = []Provider{
	{ID: "cloudflare", Name: "Cloudflare", Wait: 30, Auto: true, Wildcard: true,
		Help:   "Create a token in Cloudflare › Profile › API Tokens with the «Edit zone DNS» template, limited to your zone.",
		Fields: []Field{{Key: "token", Label: "API token", Secret: true}}},
	{ID: "ovh", Name: "OVH", Wait: 90, Auto: true, Wildcard: true,
		Help: "Create the keys at https://eu.api.ovh.com/createToken/ with GET/POST/DELETE rights on /domain/zone/* (and POST on /domain/zone/*/refresh).",
		Fields: []Field{
			{Key: "endpoint", Label: "Endpoint", Help: "ovh-eu (Europe) or ovh-ca"},
			{Key: "app_key", Label: "Application key"},
			{Key: "app_secret", Label: "Application secret", Secret: true},
			{Key: "consumer_key", Label: "Consumer key", Secret: true}}},
	{ID: "hetzner", Name: "Hetzner", Wait: 30, Auto: true, Wildcard: true,
		Help:   "Create an API token (read and write) in the Hetzner Cloud project that contains the DNS zone.",
		Fields: []Field{{Key: "token", Label: "API token", Secret: true}}},
	{ID: "manual", Name: "Manual (TXT record)", Wait: 30, Wildcard: true,
		Help: "We show you a TXT record to create yourself in your provider's panel. At renewal (about every 2 months) it must be done again by hand."},
	{ID: "http", Name: "HTTP (port 80)", Auto: true,
		Help:   "Let's Encrypt connects to this server on port 80: the name must point to your public IP and the router must forward port 80 to this server. No wildcard.",
		Fields: []Field{{Key: "port", Label: "Local port", Help: "80, or another one if the router forwards 80 → this port"}}},
}

func ProviderByID(id string) (Provider, bool) {
	for _, p := range Providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// Conf is the saved configuration (without secrets).
type Conf struct {
	Domain   string `json:"domain"`   // e.g. dns.example.com
	Wildcard bool   `json:"wildcard"` // adds *.dns.example.com
	Email    string `json:"email"`
	Provider string `json:"provider"`
	Staging  bool   `json:"staging"`
	NoAuto   bool   `json:"no_auto,omitempty"` // renewal by hand only
}

// AutoRenew: the certificate renews by itself.
func (c Conf) AutoRenew() bool {
	p, _ := ProviderByID(c.Provider)
	return p.Auto && !c.NoAuto
}

func (c Conf) Domains() []string {
	d := []string{c.Domain}
	if c.Wildcard {
		d = append(d, "*."+c.Domain)
	}
	return d
}

// Manual is a TXT record to create by hand.
type Manual struct{ Name, Value string }

// Status is the state visible in the page.
type Status struct {
	Running  bool
	Step     string
	Log      []string
	Err      string
	LastOK   time.Time
	LastTry  time.Time
	Manual   []Manual
	WaitUser bool // waiting for the user to confirm the TXT records
}

type Manager struct {
	Store    *store.Store
	Dir      string       // <data_dir>/acme (account and secrets, app only)
	Out      string       // <data_dir>/tls (issued certificate; copied by the systemd script)
	Live     string       // certificate in use by dnsdist (/etc/nodusdns/tls/fullchain.pem)
	HTTPPort string       // HTTP port of the panel: the challenges on it go through ServeChallenge
	HTTP     *http.Client // to talk to Let's Encrypt and the DNS provider; nil = default
	Recursor string       // to find the zone of the domain (outgoing port 53 may be blocked)

	// Box encrypts the secret fields of secrets.json; nil = plain text (tests)
	Box *secret.Box

	http    httpChallenges
	mu      sync.Mutex
	secMu   sync.Mutex      // reading and writing of secrets.json
	warned  map[string]bool // one warning in the log per unreadable field
	st      Status
	confirm chan struct{}
	cancel  context.CancelFunc
}

func New(db *store.Store, dataDir, live, recursor string) (*Manager, error) {
	m := &Manager{Store: db, Dir: filepath.Join(dataDir, "acme"), Out: filepath.Join(dataDir, "tls"),
		Live: live, Recursor: recursor}
	for _, d := range []string{m.Dir, m.Out} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return nil, err
		}
	}
	if t, err := time.Parse(time.RFC3339, db.Setting("cert_last_ok", "")); err == nil {
		m.st.LastOK = t
	}
	m.st.Err = db.Setting("cert_last_err", "")
	return m, nil
}

func (m *Manager) Conf() Conf {
	var c Conf
	json.Unmarshal([]byte(m.Store.Setting("cert_conf", "{}")), &c)
	if c.Provider == "" {
		c.Provider = "cloudflare"
		c.Wildcard = true
	}
	return c
}

func (m *Manager) SaveConf(c Conf) error {
	b, _ := json.Marshal(c)
	return m.Store.SetSetting("cert_conf", string(b))
}

// Secrets reads the provider data (0600 file readable only by the app). The
// secret fields are encrypted with Box; one that does not open comes back empty and must be
// entered again in the panel.
func (m *Manager) Secrets(provider string) map[string]string {
	all := m.readSecrets()
	out := map[string]string{}
	for k, v := range all[provider] {
		if secret.Sealed(v) {
			plain, err := "", secret.ErrOpen
			if m.Box != nil {
				plain, err = m.Box.Open(secretField(provider, k), v)
			}
			if err != nil {
				m.warnOnce(provider+"."+k, err)
				plain = ""
			}
			v = plain
		}
		out[k] = v
	}
	return out
}

// secretField: the field name, additional data of the encryption.
func secretField(provider, key string) string { return "acme." + provider + "." + key }

func (m *Manager) readSecrets() map[string]map[string]string {
	all := map[string]map[string]string{}
	if b, err := os.ReadFile(filepath.Join(m.Dir, "secrets.json")); err == nil {
		json.Unmarshal(b, &all)
	}
	return all
}

func (m *Manager) warnOnce(field string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.warned == nil {
		m.warned = map[string]bool{}
	}
	if !m.warned[field] {
		m.warned[field] = true
		log.Printf("certificates: %s: %v; enter it again in Settings › Certificates", field, err)
	}
}

// seal encrypts v if the provider field key is secret and there is Box.
func (m *Manager) seal(provider, key, v string) (string, error) {
	if m.Box == nil || !secretKey(provider, key) {
		return v, nil
	}
	return m.Box.Seal(secretField(provider, key), v)
}

func secretKey(provider, key string) bool {
	p, ok := ProviderByID(provider)
	if !ok {
		return false
	}
	for _, f := range p.Fields {
		if f.Key == key {
			return f.Secret
		}
	}
	return false
}

// SaveSecrets updates the provider fields; an empty secret field keeps the saved one.
func (m *Manager) SaveSecrets(provider string, vals map[string]string) error {
	p, ok := ProviderByID(provider)
	if !ok {
		return errors.New("unknown provider")
	}
	m.secMu.Lock()
	defer m.secMu.Unlock()
	all := m.readSecrets()
	cur := all[provider]
	if cur == nil {
		cur = map[string]string{}
	}
	for _, f := range p.Fields {
		v := strings.TrimSpace(vals[f.Key])
		if v == "" && f.Secret {
			continue
		}
		enc, err := m.seal(provider, f.Key, v)
		if err != nil {
			return err
		}
		cur[f.Key] = enc
	}
	all[provider] = cur
	return m.writeSecrets(all)
}

func (m *Manager) writeSecrets(all map[string]map[string]string) error {
	b, _ := json.MarshalIndent(all, "", " ")
	return writeFile(filepath.Join(m.Dir, "secrets.json"), b, 0o600)
}

func plainSecret(provider, key, v string) bool {
	return v != "" && !secret.Sealed(v) && secretKey(provider, key)
}

// PlainSecrets: how many secret fields are still in plain text in secrets.json.
func (m *Manager) PlainSecrets() int {
	m.secMu.Lock()
	defer m.secMu.Unlock()
	n := 0
	for provider, vals := range m.readSecrets() {
		for k, v := range vals {
			if plainSecret(provider, k, v) {
				n++
			}
		}
	}
	return n
}

// SealSecrets encrypts the secret fields left in plain text by an earlier
// version. Returns how many it encrypted; 0 if there was nothing to do.
func (m *Manager) SealSecrets() (int, error) {
	if m.Box == nil {
		return 0, errors.New("the credentials key is missing")
	}
	m.secMu.Lock()
	defer m.secMu.Unlock()
	all := m.readSecrets()
	n := 0
	for provider, vals := range all {
		for k, v := range vals {
			if !plainSecret(provider, k, v) {
				continue
			}
			enc, err := m.seal(provider, k, v)
			if err != nil {
				return 0, err
			}
			vals[k] = enc
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, m.writeSecrets(all)
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.st
	s.Log = append([]string(nil), m.st.Log...)
	s.Manual = append([]Manual(nil), m.st.Manual...)
	return s
}

func (m *Manager) logf(format string, a ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, a...)
	m.st.Step = fmt.Sprintf(format, a...)
	m.st.Log = append(m.st.Log, line)
	if len(m.st.Log) > 40 {
		m.st.Log = m.st.Log[len(m.st.Log)-40:]
	}
	log.Printf("certificates: %s", fmt.Sprintf(format, a...))
}

// Confirm releases the manual request after the user has created the TXT records.
func (m *Manager) Confirm() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.confirm != nil && m.st.WaitUser {
		close(m.confirm)
		m.confirm = nil
		m.st.WaitUser = false
	}
}

// Cancel stops the request in progress.
func (m *Manager) Cancel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
}

// CheckConf checks the configuration before starting.
func CheckConf(c Conf, sec map[string]string) error {
	if !validName(c.Domain) {
		return errors.New("invalid server name (e.g. dns.example.com)")
	}
	if c.Email != "" && !strings.Contains(c.Email, "@") {
		return errors.New("invalid email")
	}
	p, ok := ProviderByID(c.Provider)
	if !ok {
		return errors.New("choose how to verify the domain")
	}
	if c.Wildcard && !p.Wildcard {
		return fmt.Errorf("with %s the *.%s certificate cannot be obtained: remove the wildcard or use DNS verification", p.Name, c.Domain)
	}
	for _, f := range p.Fields {
		if sec[f.Key] == "" && f.Key != "endpoint" && f.Key != "port" {
			return fmt.Errorf("%s is missing", f.Label)
		}
	}
	return nil
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// Start starts the request in the background.
func (m *Manager) Start() error {
	c := m.Conf()
	sec := m.Secrets(c.Provider)
	if err := CheckConf(c, sec); err != nil {
		return err
	}
	m.mu.Lock()
	if m.st.Running {
		m.mu.Unlock()
		return errors.New("a request is already in progress")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	m.cancel = cancel
	m.st = Status{Running: true, LastOK: m.st.LastOK, LastTry: time.Now()}
	m.mu.Unlock()
	go func() {
		defer cancel()
		err := m.obtain(ctx, c, sec)
		m.mu.Lock()
		m.st.Running, m.st.WaitUser, m.st.Manual, m.cancel = false, false, nil, nil
		if m.confirm != nil {
			m.confirm = nil
		}
		m.mu.Unlock()
		if err != nil {
			switch {
			case errors.Is(ctx.Err(), context.Canceled):
				err = errors.New("request cancelled")
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				err = errors.New("timed out: make the request again")
			default:
				err = explain(err)
			}
			m.logf("error: %v", err)
			m.setErr(err.Error())
			return
		}
		m.setErr("")
	}()
	return nil
}

// explain makes the most common Let's Encrypt errors clear.
func explain(err error) error {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "urn:ietf:params:acme:error:caa") || strings.Contains(s, "caa record"):
		return fmt.Errorf("a CAA record of the domain does not allow this request: check that it allows letsencrypt.org and this verification method (validationmethods). %w", err)
	case strings.Contains(s, "ratelimited"):
		return fmt.Errorf("too many requests to Let's Encrypt: wait before trying again. %w", err)
	}
	return err
}

func (m *Manager) setErr(e string) {
	m.mu.Lock()
	m.st.Err = e
	m.mu.Unlock()
	m.Store.SetSetting("cert_last_err", e)
}

// user is the ACME account (one key per CA: production and staging).
type user struct {
	email string
	reg   *acme.ExtendedAccount
	key   crypto.Signer
}

func (u *user) GetEmail() string                       { return u.email }
func (u *user) GetRegistration() *acme.ExtendedAccount { return u.reg }
func (u *user) GetPrivateKey() crypto.Signer           { return u.key }

func (m *Manager) account(staging bool, email string) (*user, string, error) {
	name := "prod"
	if staging {
		name = "staging"
	}
	keyPath := filepath.Join(m.Dir, "account-"+name+".key")
	u := &user{email: email}
	if b, err := os.ReadFile(keyPath); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, "", errors.New("unreadable account key")
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return nil, "", err
		}
		u.key = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		der, _ := x509.MarshalECPrivateKey(k)
		if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, "", err
		}
		u.key = k
	}
	regPath := filepath.Join(m.Dir, "account-"+name+".json")
	if b, err := os.ReadFile(regPath); err == nil {
		var reg acme.ExtendedAccount
		if json.Unmarshal(b, &reg) == nil && reg.Location != "" {
			u.reg = &reg
		}
	}
	return u, regPath, nil
}

func (m *Manager) obtain(ctx context.Context, c Conf, sec map[string]string) error {
	p, _ := ProviderByID(c.Provider)
	ca := lego.DirectoryURLLetsEncrypt
	where := "Let's Encrypt"
	if c.Staging {
		ca = lego.DirectoryURLLetsEncryptStaging
		where = "Let's Encrypt (staging)"
	}
	if u := os.Getenv("NODUSDNS_ACME_URL"); u != "" { // only for tests (Pebble)
		ca, where = u, "test ACME server "+u
	}
	m.logf("request to %s for %s", where, strings.Join(c.Domains(), ", "))
	u, regPath, err := m.account(c.Staging, c.Email)
	if err != nil {
		return fmt.Errorf("account: %w", err)
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = ca
	cfg.UserAgent = "nodusDNS"
	if m.HTTP != nil {
		cfg.HTTPClient = m.HTTP
	}
	cli, err := lego.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("connection to %s: %w", where, err)
	}
	if u.reg == nil {
		m.logf("registering the account")
		reg, err := cli.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return fmt.Errorf("account registration: %w", err)
		}
		u.reg = reg
		b, _ := json.MarshalIndent(reg, "", " ")
		if err := writeFile(regPath, b, 0o600); err != nil {
			return err
		}
	}

	// The local Recursor finds the zone of the domain: port 53 towards the
	// Internet may be hijacked by the home provider.
	if m.Recursor != "" {
		dns01.SetDefaultClient(dns01.NewClient(&dns01.Options{RecursiveNameservers: []string{m.Recursor}, Timeout: 10 * time.Second}))
	}
	wait := time.Duration(p.Wait) * time.Second
	switch c.Provider {
	case "http":
		port := sec["port"]
		if port == "" {
			port = "80"
		}
		m.logf("HTTP verification on port %s", port)
		var prov challenge.Provider = http01.NewProviderServer("", port)
		if port == m.HTTPPort {
			prov = &m.http // the port already belongs to the panel: it answers
		}
		if err := cli.Challenge.SetHTTP01Provider(prov); err != nil {
			return err
		}
	case "manual":
		mp := &manualProvider{m: m}
		err = cli.Challenge.SetDNS01Provider(mp, dns01.WrapPreCheck(func(ctx context.Context, domain, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
			return mp.ready(ctx, wait)
		}))
		if err != nil {
			return err
		}
	default:
		prov, err := dnsProvider(c.Provider, sec, m.HTTP)
		if err != nil {
			return err
		}
		err = cli.Challenge.SetDNS01Provider(&logProvider{prov, m}, dns01.WrapPreCheck(func(ctx context.Context, domain, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
			m.logf("TXT record created for %s, waiting %ds for it to propagate", domain, p.Wait)
			return true, sleep(ctx, wait)
		}))
		if err != nil {
			return err
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	res, err := cli.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Domains: c.Domains(), Bundle: true, PrivateKey: key, KeyType: certcrypto.EC256,
	})
	if err != nil {
		return err
	}
	m.logf("certificate issued, installing it")
	if err := m.Install(res.Certificate, res.PrivateKey); err != nil {
		return err
	}
	now := time.Now()
	m.mu.Lock()
	m.st.LastOK = now
	m.mu.Unlock()
	m.Store.SetSetting("cert_last_ok", now.Format(time.RFC3339))
	m.Store.SetSetting("cert_source", "acme")
	m.logf("done: dnsdist reloads the certificate within a few seconds")
	return nil
}

func dnsProvider(id string, sec map[string]string, cl *http.Client) (challenge.Provider, error) {
	switch id {
	case "cloudflare":
		cfg := cloudflare.NewDefaultConfig()
		cfg.AuthToken = sec["token"]
		if cl != nil {
			cfg.HTTPClient = cl
		}
		return cloudflare.NewDNSProviderConfig(cfg)
	case "hetzner":
		cfg := hetzner.NewDefaultConfig()
		cfg.APIToken = sec["token"]
		if cl != nil {
			cfg.HTTPClient = cl
		}
		return hetzner.NewDNSProviderConfig(cfg)
	case "ovh":
		cfg := ovh.NewDefaultConfig()
		cfg.APIEndpoint = sec["endpoint"]
		if cfg.APIEndpoint == "" {
			cfg.APIEndpoint = "ovh-eu"
		}
		cfg.ApplicationKey = sec["app_key"]
		cfg.ApplicationSecret = sec["app_secret"]
		cfg.ConsumerKey = sec["consumer_key"]
		if cl != nil {
			cfg.HTTPClient = cl
		}
		return ovh.NewDNSProviderConfig(cfg)
	}
	return nil, fmt.Errorf("unknown provider %q", id)
}

// httpChallenges: the HTTP-01 challenges in progress, served by the panel port.
type httpChallenges struct {
	mu   sync.Mutex
	keys map[string]string // token -> answer
}

func (h *httpChallenges) Present(_ context.Context, _, token, keyAuth string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.keys == nil {
		h.keys = map[string]string{}
	}
	h.keys[token] = keyAuth
	return nil
}

func (h *httpChallenges) CleanUp(_ context.Context, _, token, _ string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.keys, token)
	return nil
}

// ServeChallenge answers the Let's Encrypt verification requests;
// false if the request is not of this kind.
func (m *Manager) ServeChallenge(w http.ResponseWriter, r *http.Request) bool {
	token, ok := strings.CutPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if !ok {
		return false
	}
	m.http.mu.Lock()
	key, ok := m.http.keys[token]
	m.http.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, key)
	return true
}

// logProvider tells in the page what the provider does.
type logProvider struct {
	challenge.Provider
	m *Manager
}

func (l *logProvider) Present(ctx context.Context, domain, token, keyAuth string) error {
	l.m.logf("creating the TXT record for %s", domain)
	return l.Provider.Present(ctx, domain, token, keyAuth)
}

func (l *logProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	l.m.logf("removing the TXT record for %s", domain)
	// even after a cancel the record must be removed
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return l.Provider.CleanUp(ctx, domain, token, keyAuth)
}

// manualProvider shows the TXT records in the page and waits for confirmation.
type manualProvider struct {
	m       *Manager
	settled bool // the records are confirmed all together: wait once
}

// ready waits for the confirmation and then for the records to propagate. With an error
// it answers true anyway (that is enough): with false lego would repeat the
// call every 2 seconds for an hour, and the request would stay "in progress".
func (p *manualProvider) ready(ctx context.Context, wait time.Duration) (bool, error) {
	if err := p.m.waitUser(ctx); err != nil {
		return true, err
	}
	if p.settled {
		return true, ctx.Err()
	}
	p.m.logf("records confirmed, waiting %ds for them to propagate", int(wait.Seconds()))
	if err := sleep(ctx, wait); err != nil {
		return true, err
	}
	p.settled = true
	return true, nil
}

func (p *manualProvider) Present(ctx context.Context, domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	m := p.m
	m.mu.Lock()
	m.st.Manual = append(m.st.Manual, Manual{Name: strings.TrimSuffix(info.EffectiveFQDN, "."), Value: info.Value})
	if m.confirm == nil {
		m.confirm = make(chan struct{})
	}
	m.st.WaitUser = true
	m.mu.Unlock()
	m.logf("create the TXT record %s in your provider panel", strings.TrimSuffix(info.EffectiveFQDN, "."))
	return nil
}

func (p *manualProvider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	return nil
}

// Timeout: the user has up to an hour to create the records.
func (p *manualProvider) Timeout() (time.Duration, time.Duration) { return time.Hour, 2 * time.Second }

func (m *Manager) waitUser(ctx context.Context) error {
	m.mu.Lock()
	ch := m.confirm
	m.mu.Unlock()
	if ch == nil {
		return nil // already confirmed
	}
	m.logf("waiting: create the TXT records and press «I created the records»")
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Upload installs a certificate obtained elsewhere (PEM chain + key).
func (m *Manager) Upload(chain, key []byte) error {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return fmt.Errorf("certificate and key are invalid or do not match: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if time.Now().After(leaf.NotAfter) {
		return fmt.Errorf("the certificate expired on %s", leaf.NotAfter.Format("02/01/2006"))
	}
	if err := m.Install(chain, key); err != nil {
		return err
	}
	m.Store.SetSetting("cert_source", "upload")
	return nil
}

// Install writes certificate and key and asks systemd to install them.
func (m *Manager) Install(chain, key []byte) error {
	if err := writeFile(filepath.Join(m.Out, "privkey.pem"), key, 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(m.Out, "fullchain.pem"), chain, 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(m.Out, "reload"), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
}

// Cert reads the certificate in use (the one of dnsdist), or the one just issued.
type Cert struct {
	OK        bool
	Names     []string
	Issuer    string
	NotAfter  time.Time
	NotBefore time.Time
	Staging   bool
	Pending   bool // issued but not yet installed in dnsdist
}

func (c Cert) DaysLeft() int { return int(time.Until(c.NotAfter).Hours() / 24) }

func readCert(path string) Cert {
	b, err := os.ReadFile(path)
	if err != nil {
		return Cert{}
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return Cert{}
	}
	x, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return Cert{}
	}
	names := x.DNSNames
	if len(names) == 0 && x.Subject.CommonName != "" {
		names = []string{x.Subject.CommonName}
	}
	iss := x.Issuer.CommonName
	if len(x.Issuer.Organization) > 0 {
		iss = x.Issuer.Organization[0] + " " + iss
	}
	return Cert{OK: true, Names: names, Issuer: strings.TrimSpace(iss), NotAfter: x.NotAfter, NotBefore: x.NotBefore,
		Staging: strings.Contains(strings.ToLower(iss), "staging") || strings.Contains(iss, "(STAGING)")}
}

// Current is the certificate in use; Pending tells that the issued one has not been copied yet.
func (m *Manager) Current() Cert {
	live := readCert(m.Live)
	out := readCert(filepath.Join(m.Out, "fullchain.pem"))
	if out.OK && (!live.OK || !out.NotAfter.Equal(live.NotAfter)) {
		if st, err := os.Stat(filepath.Join(m.Out, "reload")); err == nil && time.Since(st.ModTime()) > 2*time.Minute {
			out.Pending = true
			return out
		}
	}
	return live
}

// NeedsRenew: less than 30 days or less than a third of the lifetime left.
func NeedsRenew(c Cert, now time.Time) bool {
	if !c.OK {
		return false
	}
	return now.After(c.RenewFrom())
}

// RenewFrom: from when it must be renewed.
func (c Cert) RenewFrom() time.Time {
	margin := min(30*24*time.Hour, c.NotAfter.Sub(c.NotBefore)/3)
	return c.NotAfter.Add(-margin)
}

// Run checks twice a day whether it must be renewed.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	if err := sleep(ctx, 2*time.Minute); err != nil {
		return
	}
	for {
		m.renewIfNeeded()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) renewIfNeeded() {
	if m.Store.Setting("cert_source", "") != "acme" {
		return
	}
	cur := m.Current()
	if !NeedsRenew(cur, time.Now()) {
		return
	}
	c := m.Conf()
	if !c.AutoRenew() {
		return // the page and the alerts remind it
	}
	m.logf("automatic renewal: the certificate expires in %d days", cur.DaysLeft())
	if err := m.Start(); err != nil {
		m.setErr("renewal: " + err.Error())
	}
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
