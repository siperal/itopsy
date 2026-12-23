// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"
)

// webhookEvent is posted to the configured webhook. Generic receivers get it
// as JSON, signed in X-Itopsy-Signature (sha256=HMAC of the body with the
// webhook secret); "slack" receivers get {"text": Message}.
type webhookEvent struct {
	Event    string    `json:"event"` // new | resolved | verified | regressed | test
	Message  string    `json:"message"`
	Finding  *Finding  `json:"finding,omitempty"`
	Ticket   *Ticket   `json:"ticket,omitempty"`
	Snapshot string    `json:"snapshot,omitempty"`
	Time     time.Time `json:"time"`
}

var webhookClient = &http.Client{Timeout: 10 * time.Second}

// sendWebhook delivers one event now. Test events go out even while the
// webhook is disabled, so it can be checked before it is turned on.
func (s *Server) sendWebhook(ctx context.Context, ev webhookEvent) error {
	c, ok := s.integrations.get("webhook")
	if !ok {
		return errors.New("webhook is not configured")
	}
	target := s.secret("webhook", "url")
	if target == "" {
		return errors.New("webhook URL is not set")
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	var body []byte
	var err error
	if c.Format == "slack" {
		body, err = json.Marshal(map[string]string{"text": ev.Message})
	} else {
		body, err = json.Marshal(ev)
	}
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "itopsy-hub/"+s.cfg.Version)
	req.Header.Set("X-Itopsy-Event", ev.Event)
	if key := s.secret("webhook", "secret"); key != "" {
		m := hmac.New(sha256.New, []byte(key))
		m.Write(body)
		req.Header.Set("X-Itopsy-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	res, err := webhookClient.Do(req)
	if err != nil {
		// The URL can carry a token (Slack): never echo it.
		return errors.New("webhook unreachable")
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("webhook answered %d", res.StatusCode)
	}
	return nil
}

// notify sends an event in the background if the webhook wants it, with
// three attempts. Webhooks never hold up ingestion or ticketing.
func (s *Server) notify(ev webhookEvent) {
	c, ok := s.integrations.get("webhook")
	if !ok || !c.Enabled || !slices.Contains(c.Events, ev.Event) {
		return
	}
	if ev.Finding != nil && !atLeast(ev.Finding.Severity, c.MinSeverity) {
		return
	}
	go func() {
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt*attempt) * 5 * time.Second)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = s.sendWebhook(ctx, ev)
			cancel()
			if err == nil {
				return
			}
		}
		slog.Warn("webhook delivery failed", "event", ev.Event, "error", err)
	}()
}

var logged sync.Map

// logOnce logs a warning the first time key is seen.
func logOnce(key, msg string, args ...any) {
	if _, seen := logged.LoadOrStore(key, true); !seen {
		slog.Warn(msg, args...)
	}
}
