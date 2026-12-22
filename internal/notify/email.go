package notify

// Email channel: alerts via SMTP (STARTTLS, implicit TLS or plain text).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Security of the SMTP connection.
const (
	SecStartTLS = "starttls" // usually port 587
	SecTLS      = "tls"      // implicit TLS, port 465
	SecNone     = "none"     // plain text (only servers on the local network)
)

// Email: SMTP server and recipients. The password stays only in the 0600 file.
type Email struct {
	On       bool     `json:"on"`
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Security string   `json:"security,omitempty"`
	User     string   `json:"user,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	// do not verify the server certificate (home server with its own certificate)
	Insecure bool `json:"insecure,omitempty"`
}

// ParseRecipients: addresses separated by commas, spaces or new lines.
func ParseRecipients(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		out = append(out, f)
	}
	return out
}

func (e Email) check() error {
	if !e.On {
		return nil
	}
	if e.Host == "" || strings.ContainsAny(e.Host, " /:") {
		return errors.New("email: invalid SMTP server (name only, e.g. smtp.example.com)")
	}
	if e.Port < 1 || e.Port > 65535 {
		return errors.New("email: invalid port")
	}
	switch e.Security {
	case SecStartTLS, SecTLS, SecNone:
	default:
		return errors.New("email: invalid security")
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		return errors.New("email: invalid sender")
	}
	if len(e.To) == 0 {
		return errors.New("email: at least one recipient is missing")
	}
	for _, t := range e.To {
		if _, err := mail.ParseAddress(t); err != nil {
			return fmt.Errorf("email: invalid recipient: %s", t)
		}
	}
	if e.User != "" && e.Password == "" {
		return errors.New("email: with the user the password is needed too")
	}
	return nil
}

// message: the text message (UTF-8, quoted-printable).
func (e Email) message(title, text string, now time.Time) []byte {
	from, _ := mail.ParseAddress(e.From)
	id := make([]byte, 12)
	rand.Read(id)
	domain := "nodusdns"
	if i := strings.LastIndexByte(from.Address, '@'); i >= 0 {
		domain = from.Address[i+1:]
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(e.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", title))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	w.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n") + "\r\n\r\n-- \r\nnodusDNS\r\n"))
	w.Close()
	return b.Bytes()
}

// sendEmail sends the message with the configured server.
func sendEmail(ctx context.Context, e Email, title, text string) error {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	tcfg := &tls.Config{ServerName: e.Host, InsecureSkipVerify: e.Insecure, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if e.Security == SecTLS {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tcfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if err := c.Hello("nodusdns"); err != nil {
		return err
	}
	if e.Security == SecStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS")
		}
		if err := c.StartTLS(tcfg); err != nil {
			return err
		}
	}
	if e.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("the server does not accept the login (AUTH)")
		}
		if err := c.Auth(smtp.PlainAuth("", e.User, e.Password, e.Host)); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	from, _ := mail.ParseAddress(e.From)
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	for _, t := range e.To {
		a, _ := mail.ParseAddress(t)
		if err := c.Rcpt(a.Address); err != nil {
			return fmt.Errorf("%s: %w", a.Address, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(e.message(title, text, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
