// Package notify sends alerts on ntfy, Telegram, a webhook or by email (SMTP).
// The configuration is in a 0600 file readable only by the app; with Box the
// tokens, the SMTP password and the ntfy and webhook addresses are encrypted.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/secret"
)

// Channel is an alert channel.
type Channel struct {
	On bool `json:"on"`
	// ntfy: topic URL (https://ntfy.sh/secret-name or own server), optional token
	// telegram: bot token and chat id
	// webhook: URL that receives {"title","text","time"} via POST
	URL   string `json:"url,omitempty"`
	Token string `json:"token,omitempty"`
	Chat  string `json:"chat,omitempty"`
}

type Conf struct {
	Ntfy     Channel `json:"ntfy"`
	Telegram Channel `json:"telegram"`
	Webhook  Channel `json:"webhook"`
	Email    Email   `json:"email"`
	// choices of Settings › Alerts; empty = defaults
	Routes map[string]Route `json:"alerts,omitempty"`
	Report *ReportConf      `json:"report,omitempty"`
	// language of the alerts; empty = English
	Lang string `json:"lang,omitempty"`
}

func (c Conf) Any() bool { return c.Ntfy.On || c.Telegram.On || c.Webhook.On || c.Email.On }

type Notifier struct {
	Path   string
	Client *http.Client
	// Box encrypts the secret fields of the file; nil = plain text (tests)
	Box    *secret.Box
	mu     sync.Mutex
	queue  []late          // alerts to retry, in memory only
	warned map[string]bool // one warning in the log per unreadable field
}

func New(path string) *Notifier {
	return &Notifier{Path: path, Client: &http.Client{Timeout: 15 * time.Second}}
}

// secretFields: the encrypted fields, with the name acting as additional data. The
// ntfy topic name and the webhook address are already a secret.
func (c *Conf) secretFields() map[string]*string {
	return map[string]*string{
		"notify.ntfy.url":       &c.Ntfy.URL,
		"notify.ntfy.token":     &c.Ntfy.Token,
		"notify.telegram.token": &c.Telegram.Token,
		"notify.webhook.url":    &c.Webhook.URL,
		"notify.webhook.token":  &c.Webhook.Token,
		"notify.email.password": &c.Email.Password,
	}
}

// Lang: the language the alerts are written in.
func (n *Notifier) Lang() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.read().lang()
}

func (c Conf) lang() string {
	if c.Lang == "" || !i18n.Has(c.Lang) { // for example a language pack removed
		return i18n.Base
	}
	return c.Lang
}

func (n *Notifier) read() Conf {
	var c Conf
	if b, err := os.ReadFile(n.Path); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

// Conf: the configuration in plain text. An encrypted field that does not open (for
// example a backup without secrets restored on another server) comes back
// empty, and must be entered again in the panel.
func (n *Notifier) Conf() Conf {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.read()
	for field, v := range c.secretFields() {
		if !secret.Sealed(*v) {
			continue
		}
		var plain string
		var err error = secret.ErrOpen
		if n.Box != nil {
			plain, err = n.Box.Open(field, *v)
		}
		if err != nil {
			if n.warned == nil {
				n.warned = map[string]bool{}
			}
			if !n.warned[field] {
				n.warned[field] = true
				log.Printf("alerts: %s: %v; enter it again in Settings › Alerts", field, err)
			}
			plain = ""
		}
		*v = plain
	}
	return c
}

// writeLocked encrypts the secret fields (if there is Box) and writes the file.
func (n *Notifier) writeLocked(c Conf) error {
	if n.Box != nil {
		for field, v := range c.secretFields() {
			enc, err := n.Box.Seal(field, *v)
			if err != nil {
				return err
			}
			*v = enc
		}
	}
	b, _ := json.MarshalIndent(c, "", " ")
	tmp := n.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, n.Path)
}

func (c *Conf) plainFields() int {
	n := 0
	for _, v := range c.secretFields() {
		if *v != "" && !secret.Sealed(*v) {
			n++
		}
	}
	return n
}

// PlainFields: how many secret fields are still in plain text in the file.
func (n *Notifier) PlainFields() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.read()
	return c.plainFields()
}

// SealFile encrypts the secret fields left in plain text by an earlier version.
// Returns how many it encrypted; 0 if the file is missing or already all encrypted.
func (n *Notifier) SealFile() (int, error) {
	if n.Box == nil {
		return 0, errors.New("the credentials key is missing")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, err := os.Stat(n.Path); err != nil {
		return 0, nil
	}
	c := n.read()
	plain := c.plainFields()
	if plain == 0 {
		return 0, nil
	}
	// Seal leaves an already encrypted value as it is
	return plain, n.writeLocked(c)
}

// Save saves; a token left empty keeps the saved one.
func (n *Notifier) Save(c Conf) error {
	old := n.Conf()
	keep := func(nw *Channel, o Channel) {
		if nw.Token == "" {
			nw.Token = o.Token
		}
	}
	keep(&c.Ntfy, old.Ntfy)
	keep(&c.Telegram, old.Telegram)
	keep(&c.Webhook, old.Webhook)
	if c.Email.Password == "" && c.Email.User != "" && c.Email.User == old.Email.User && c.Email.Host == old.Email.Host {
		c.Email.Password = old.Email.Password
	}
	if err := c.check(); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.writeLocked(c)
}

func (c Conf) check() error {
	if c.Lang != "" && !i18n.Has(c.Lang) {
		return errors.New("unknown language")
	}
	if c.Ntfy.On {
		if err := httpURL(c.Ntfy.URL); err != nil {
			return fmt.Errorf("ntfy: %w", err)
		}
		if u, _ := url.Parse(c.Ntfy.URL); strings.Trim(u.Path, "/") == "" {
			return errors.New("ntfy: the topic name is missing from the address (e.g. https://ntfy.sh/nodusdns-home-x7k2)")
		}
	}
	if c.Telegram.On && (c.Telegram.Token == "" || c.Telegram.Chat == "") {
		return errors.New("Telegram: the bot token and chat id are needed")
	}
	if c.Webhook.On {
		if err := httpURL(c.Webhook.URL); err != nil {
			return fmt.Errorf("webhook: %w", err)
		}
	}
	if r := c.Report; r != nil {
		if r.Hour < 0 || r.Hour > 23 {
			return errors.New("report: the hour goes from 0 to 23")
		}
		if r.Every != Never && r.Every != Daily && r.Every != Weekly && r.Every != Monthly {
			return errors.New("report: invalid frequency")
		}
	}
	return c.Email.check()
}

func httpURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("invalid address (must start with https://)")
	}
	return nil
}

// Send sends the message to all active channels; error if nobody receives it.
func (n *Notifier) Send(ctx context.Context, title, text string) error {
	c := n.Conf()
	if !c.Any() {
		return nil
	}
	_, err := n.deliver(ctx, c, title, text)
	return err
}

// deliver sends on the channels turned on in c and tells which did not answer.
func (n *Notifier) deliver(ctx context.Context, c Conf, title, text string) (failed []string, err error) {
	var errs []string
	sent := 0
	try := func(name string, f func() error) {
		if err := f(); err != nil {
			errs = append(errs, name+": "+err.Error())
			failed = append(failed, name)
		} else {
			sent++
		}
	}
	if c.Ntfy.On {
		try("ntfy", func() error {
			h := map[string]string{"Title": title, "Tags": "nodusdns"}
			if c.Ntfy.Token != "" {
				h["Authorization"] = "Bearer " + c.Ntfy.Token
			}
			if strings.Contains(text, "🔴") {
				h["Priority"] = "high"
			}
			return n.post(ctx, c.Ntfy.URL, "text/plain; charset=utf-8", []byte(text), h)
		})
	}
	if c.Telegram.On {
		try("Telegram", func() error {
			b, _ := json.Marshal(map[string]any{"chat_id": c.Telegram.Chat, "text": title + "\n" + text, "disable_web_page_preview": true})
			return n.post(ctx, "https://api.telegram.org/bot"+c.Telegram.Token+"/sendMessage", "application/json", b, nil)
		})
	}
	if c.Webhook.On {
		try("webhook", func() error {
			b, _ := json.Marshal(map[string]any{"title": title, "text": text, "time": time.Now().Format(time.RFC3339)})
			h := map[string]string{}
			if c.Webhook.Token != "" {
				h["Authorization"] = "Bearer " + c.Webhook.Token
			}
			return n.post(ctx, c.Webhook.URL, "application/json", b, h)
		})
	}
	if c.Email.On {
		try("email", func() error { return sendEmail(ctx, c.Email, title, text) })
	}
	if len(errs) > 0 {
		err := errors.New(strings.Join(errs, "; "))
		if sent == 0 {
			return failed, err
		}
		return failed, fmt.Errorf("sent only in part: %w", err)
	}
	return nil, nil
}

func (n *Notifier) post(ctx context.Context, u, ctype string, body []byte, h map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := n.Client.Do(req)
	if err != nil {
		// do not show the Telegram bot token in errors
		return errors.New(redact(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("answer %d %s", resp.StatusCode, redact(strings.TrimSpace(string(b))))
	}
	return nil
}

func redact(s string) string {
	if i := strings.Index(s, "/bot"); i >= 0 {
		end := strings.Index(s[i:], "/sendMessage")
		if end > 0 {
			return s[:i] + "/bot…" + s[i+end:]
		}
	}
	return s
}
