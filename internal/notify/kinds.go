package notify

// Alert types: for each one you choose whether to send it by email and whether to send it
// on the other channels (ntfy, Telegram, webhook). What does not go out, for
// example because the Internet is down, is retried for 24 hours.

import (
	"context"
	"errors"
	"log"
	"time"

	"nodusdns/internal/i18n"
)

const (
	Down    = "down"
	Warn    = "warn"
	Fixed   = "fixed"
	Silent  = "silent"
	Back    = "back"
	Clients = "client"
	Anomaly = "anomaly"
	// the same device comes from too many different addresses
	SharedID = "shared-id"
	Report   = "report"
)

// Route: where an alert type goes.
type Route struct {
	Email bool `json:"email"`
	Other bool `json:"other"`
}

// Kind: an alert type, with the default channels and the message title.
type Kind struct {
	ID, Title string
	Default   Route
}

var Kinds = []Kind{
	{Down, i18n.N("nodusDNS: failure"), Route{true, true}},
	{Warn, i18n.N("nodusDNS: to check"), Route{true, true}},
	{Fixed, i18n.N("nodusDNS: resolved"), Route{false, true}},
	{Silent, i18n.N("nodusDNS: device silent"), Route{true, true}},
	{Back, i18n.N("nodusDNS: device back"), Route{false, true}},
	{Clients, i18n.N("nodusDNS: unknown clients"), Route{true, true}},
	{Anomaly, i18n.N("nodusDNS: anomaly"), Route{true, true}},
	{SharedID, i18n.N("nodusDNS: ID used by many addresses"), Route{true, true}},
	{Report, i18n.N("nodusDNS: report"), Route{true, false}},
}

// Report frequencies.
const (
	Never   = "never"
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"
)

// ReportConf: how often and at what time (of the server) the report goes out.
type ReportConf struct {
	Every string `json:"every"`
	Hour  int    `json:"hour"`
}

// ReportConf: the saved one, otherwise every Monday at 8.
func (c Conf) ReportConf() ReportConf {
	if c.Report == nil {
		return ReportConf{Weekly, 8}
	}
	return *c.Report
}

// Route: the channels chosen for a type, otherwise the default ones.
func (c Conf) Route(kind string) Route {
	if r, ok := c.Routes[kind]; ok {
		return r
	}
	for _, k := range Kinds {
		if k.ID == kind {
			return k.Default
		}
	}
	return Route{true, true}
}

// only: the configuration with only the channels of r turned on.
func (c Conf) only(r Route) Conf {
	c.Email.On = c.Email.On && r.Email
	c.Ntfy.On, c.Telegram.On, c.Webhook.On = c.Ntfy.On && r.Other, c.Telegram.On && r.Other, c.Webhook.On && r.Other
	return c
}

// late: an alert that did not go out on a channel.
type late struct {
	channel, title, text string
	at                   time.Time
}

const (
	lateMax   = 20
	lateFor   = 24 * time.Hour
	lateEvery = 10 * time.Minute
)

func kindTitle(lang, kind string) string {
	for _, k := range Kinds {
		if k.ID == kind {
			return i18n.T(lang, k.Title)
		}
	}
	return "nodusDNS"
}

// SendKind sends an alert on the channels chosen for its type. If a channel
// does not answer, the alert stays queued for that channel. The text is already in
// the language of the alerts (Lang).
func (n *Notifier) SendKind(ctx context.Context, kind, text string) error {
	c := n.Conf()
	title := kindTitle(c.lang(), kind)
	c = c.only(c.Route(kind))
	if !c.Any() {
		return nil
	}
	n.retry(ctx) // first the ones left behind, so they arrive in order
	failed, err := n.deliver(ctx, c, title, text)
	n.mu.Lock()
	for _, ch := range failed {
		n.queue = append(n.queue, late{ch, title, text, time.Now()})
	}
	if x := len(n.queue) - lateMax; x > 0 {
		n.queue = n.queue[x:]
	}
	n.mu.Unlock()
	return err
}

// Try sends at once, without queue: for the tests from the page. Error also if
// no channel is on for that type.
func (n *Notifier) Try(ctx context.Context, kind, text string) error {
	c := n.Conf()
	c = c.only(c.Route(kind))
	if !c.Any() {
		return errors.New("no enabled channel receives this alert: check the What to send table")
	}
	_, err := n.deliver(ctx, c, kindTitle(c.lang(), kind), text)
	return err
}

// retry retries the queued alerts; a channel that does not work is skipped until the
// next time.
func (n *Notifier) retry(ctx context.Context) {
	n.mu.Lock()
	q := n.queue
	n.queue = nil
	n.mu.Unlock()
	if len(q) == 0 {
		return
	}
	conf := n.Conf()
	bad := map[string]bool{}
	var keep []late
	for _, l := range q {
		if time.Since(l.at) > lateFor {
			continue
		}
		if !bad[l.channel] {
			c := conf
			c.Email.On = c.Email.On && l.channel == "email"
			c.Ntfy.On, c.Telegram.On, c.Webhook.On = c.Ntfy.On && l.channel == "ntfy", c.Telegram.On && l.channel == "Telegram", c.Webhook.On && l.channel == "webhook"
			if !c.Any() {
				continue // channel turned off in the meantime
			}
			failed, _ := n.deliver(ctx, c, l.title, l.text+"\n"+i18n.M("(alert from %s on %s, arrived late)", l.at.Format("15:04"), l.at.Format("02/01")).In(conf.lang()))
			if len(failed) == 0 {
				continue
			}
			bad[l.channel] = true
		}
		keep = append(keep, l)
	}
	n.mu.Lock()
	n.queue = append(keep, n.queue...)
	n.mu.Unlock()
}

// Run retries now and then the alerts left in the queue.
func (n *Notifier) Run(ctx context.Context) {
	t := time.NewTicker(lateEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.retry(ctx)
		}
	}
}

// Log: SendKind for whoever has nothing else to do with the error.
func (n *Notifier) Log(ctx context.Context, kind, text string) {
	if err := n.SendKind(ctx, kind, text); err != nil {
		log.Printf("alert (%s) not sent, retrying later: %v", kind, err)
	}
}
