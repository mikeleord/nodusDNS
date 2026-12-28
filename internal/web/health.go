package web

// Service state (dashboard) and Settings › Alerts.

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/notify"
)

const alertsPath = "/settings/alerts"

type alertsData struct {
	Conf     notify.Conf
	HasToken map[string]bool
	EmailTo  string
	Kinds    []alertRow
	Report   notify.ReportConf
	Hours    []int
	Lang     string // of the alerts
}

type alertRow struct {
	ID, Name, When string
	notify.Route
}

// alertRows: what can be received, in the order of the page.
var alertRows = []alertRow{
	{ID: notify.Down, Name: i18n.N("Failures"), When: i18n.N("DNS, Recursor, Internet, expired certificate: right away, then every 24 hours while they last")},
	{ID: notify.Warn, Name: i18n.N("To check"), When: i18n.N("stale lists, disk, backups, certificate about to expire: right away, then every 7 days")},
	{ID: notify.Fixed, Name: i18n.N("Problem solved"), When: i18n.N("as soon as it is fixed")},
	{ID: notify.Silent, Name: i18n.N("Watched device silent"), When: i18n.N("once, after the hours set in Watched devices")},
	{ID: notify.Back, Name: i18n.N("Watched device back"), When: i18n.N("as soon as it makes queries again")},
	{ID: notify.Clients, Name: i18n.N("Unknown clients"), When: i18n.N("above the threshold set in Security, one a day at most")},
	{ID: notify.SharedID, Name: i18n.N("ID used from many addresses"), When: i18n.N("a device comes from too many different addresses in 24 hours (threshold in Security), at most one a day per device")},
	{ID: notify.Anomaly, Name: i18n.N("Anomalies"), When: i18n.N("peak of queries or blocks compared with the last 7 days, one a day at most; network silent for 3 hours")},
	{ID: notify.Report, Name: i18n.N("Report"), When: i18n.N("totals, blocked, comparison with the previous period, watched devices and service status")},
}

func (a *App) alertsPage(w http.ResponseWriter, r *http.Request) {
	c := a.Notify.Conf()
	d := alertsData{Conf: c, HasToken: map[string]bool{
		"ntfy": c.Ntfy.Token != "", "telegram": c.Telegram.Token != "", "webhook": c.Webhook.Token != "", "email": c.Email.Password != ""}}
	// tokens and passwords never come back to the page
	d.Conf.Ntfy.Token, d.Conf.Telegram.Token, d.Conf.Webhook.Token = "", "", ""
	d.Conf.Email.Password = ""
	d.EmailTo = strings.Join(c.Email.To, ", ")
	if d.Conf.Email.Security == "" {
		d.Conf.Email.Security = notify.SecStartTLS
	}
	for _, k := range alertRows {
		k.Route = c.Route(k.ID)
		d.Kinds = append(d.Kinds, k)
	}
	d.Report, d.Lang = c.ReportConf(), a.Notify.Lang()
	for h := range 24 {
		d.Hours = append(d.Hours, h)
	}
	a.renderTpl(w, r, "settings", "alerts", "Alerts", d)
}

func (a *App) alertsSave(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }
	c := notify.Conf{
		Ntfy:     notify.Channel{On: f("ntfy_on") == "1", URL: f("ntfy_url"), Token: f("ntfy_token")},
		Telegram: notify.Channel{On: f("telegram_on") == "1", Token: f("telegram_token"), Chat: f("telegram_chat")},
		Webhook:  notify.Channel{On: f("webhook_on") == "1", URL: f("webhook_url"), Token: f("webhook_token")},
		Email: notify.Email{On: f("email_on") == "1", Host: f("email_host"), Security: f("email_security"),
			User: f("email_user"), Password: r.FormValue("email_password"), From: f("email_from"),
			To: notify.ParseRecipients(f("email_to")), Insecure: f("email_insecure") == "1"},
	}
	c.Routes = map[string]notify.Route{}
	for _, k := range alertRows {
		c.Routes[k.ID] = notify.Route{Email: f("k_"+k.ID+"_email") == "1", Other: f("k_"+k.ID+"_other") == "1"}
	}
	rc := a.Notify.Conf().ReportConf()
	if f("report_every") != "" {
		rc.Every = f("report_every")
		rc.Hour, _ = strconv.Atoi(f("report_hour"))
	}
	c.Report = &rc
	if c.Lang = f("lang"); c.Lang == "" { // a page opened before the update
		c.Lang = a.Notify.Conf().Lang
	}
	if p := f("email_port"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			back(w, r, alertsPath, "Error: email: invalid port")
			return
		}
		c.Email.Port = n
	} else if c.Email.On {
		c.Email.Port = map[string]int{notify.SecTLS: 465, notify.SecNone: 25}[c.Email.Security]
		if c.Email.Port == 0 {
			c.Email.Port = 587
		}
	}
	if err := a.Notify.Save(c); err != nil {
		back(w, r, alertsPath, "Error: "+err.Error())
		return
	}
	send := r.FormValue("test")
	if send == "" {
		back(w, r, alertsPath, "Saved.")
		return
	}
	if !a.Notify.Conf().Any() {
		back(w, r, alertsPath, "Error: turn on at least one channel")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if send == "report" {
		every := c.Report.Every
		if every == notify.Never {
			every = notify.Weekly
		}
		// test: a single attempt, the error shows here at once
		if err := a.Notify.Try(ctx, notify.Report, a.Report.Text(every)); err != nil {
			back(w, r, alertsPath, "Error: "+err.Error())
			return
		}
		back(w, r, alertsPath, "Saved and report sent.")
		return
	}
	if err := a.Notify.Send(ctx, "nodusDNS", i18n.T(a.Notify.Lang(), i18n.N("🔔 Test alert: if you can read this, alerts work."))); err != nil {
		back(w, r, alertsPath, "Error: "+err.Error())
		return
	}
	back(w, r, alertsPath, "Saved and test alert sent.")
}
