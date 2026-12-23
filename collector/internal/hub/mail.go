// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig is read from ITOPSY_SMTP_* on the hub.
type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	// TLS: "starttls" (default; required when the server offers it),
	// "tls" (implicit TLS, usually port 465) or "none" (trusted relays only).
	TLS string
}

func (c SMTPConfig) configured() bool { return c.Host != "" && c.From != "" }

// message renders a multipart/alternative mail with a text and an HTML part.
func message(from string, to []string, subject, text, html string, now time.Time) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, part := range []struct{ typ, content string }{{"text/plain", text}, {"text/html", html}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.typ + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write([]byte(part.content)); err != nil {
			return nil, err
		}
		qp.Close()
	}
	mw.Close()

	host := "itopsy"
	if at := strings.LastIndex(from, "@"); at >= 0 {
		host = strings.Trim(from[at+1:], "> ")
	}
	var h bytes.Buffer
	fmt.Fprintf(&h, "From: %s\r\n", from)
	fmt.Fprintf(&h, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&h, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&h, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&h, "Message-ID: <%s.%s@%s>\r\n", now.UTC().Format("20060102150405"), randHex(6), host)
	h.WriteString("MIME-Version: 1.0\r\n")
	h.WriteString("Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&h, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", mw.Boundary())
	return append(h.Bytes(), body.Bytes()...), nil
}

// validRecipients parses addresses; the bare address is kept.
func validRecipients(in []string) ([]string, error) {
	out := []string{}
	for _, r := range in {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		a, err := mail.ParseAddress(r)
		if err != nil {
			return nil, fmt.Errorf("invalid recipient %q", r)
		}
		out = append(out, a.Address)
	}
	return out, nil
}

// sendMail delivers msg to the recipients through the configured server.
func sendMail(ctx context.Context, c SMTPConfig, to []string, msg []byte) error {
	if !c.configured() {
		return errors.New("SMTP is not configured on the hub (ITOPSY_SMTP_HOST, ITOPSY_SMTP_FROM)")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return fmt.Errorf("invalid ITOPSY_SMTP_FROM: %w", err)
	}
	port := c.Port
	if port == 0 {
		port = map[string]int{"tls": 465}[c.TLS]
		if port == 0 {
			port = 587
		}
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(port))
	tlsCfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}

	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if c.TLS == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("cannot reach the SMTP server: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.TLS != "tls" && c.TLS != "none" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("the SMTP server does not offer STARTTLS; set ITOPSY_SMTP_TLS=tls or, for a trusted relay, none")
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if c.Username != "" {
		// PlainAuth refuses to send the password over an unencrypted connection
		// unless the server is localhost.
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return err
	}
	for _, r := range to {
		if err := cl.Rcpt(r); err != nil {
			return fmt.Errorf("recipient %s refused: %w", r, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
