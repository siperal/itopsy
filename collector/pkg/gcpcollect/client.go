// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package gcpcollect reads Google Cloud projects through the plain REST
// APIs (no Google SDK) into an Itopsy GCP snapshot (package internal/gcp).
// It runs on an agent (collect: gcp) or in the hub (the "gcp" connector).
// Only read calls are made.
package gcpcollect

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Scope is the OAuth scope requested: read-only access to every API.
const Scope = "https://www.googleapis.com/auth/cloud-platform.read-only"

// Endpoints of the APIs; tests point them at a fake.
type Endpoints struct {
	ResourceManager, Compute, Storage, IAM, Token, Metadata string
}

func (e *Endpoints) defaults() {
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
		*p = strings.TrimRight(*p, "/")
	}
	set(&e.ResourceManager, "https://cloudresourcemanager.googleapis.com")
	set(&e.Compute, "https://compute.googleapis.com")
	set(&e.Storage, "https://storage.googleapis.com")
	set(&e.IAM, "https://iam.googleapis.com")
	set(&e.Token, "https://oauth2.googleapis.com/token")
	set(&e.Metadata, "http://169.254.169.254")
}

type Options struct {
	// ServiceAccountKey is a service account's JSON key file.
	ServiceAccountKey []byte
	// UseMetadata signs in as the service account of the GCE VM (or GKE,
	// Cloud Run…) the collector runs on, through the metadata server.
	UseMetadata bool
	// Projects limits collection to these project ids; empty: every project
	// the identity can see.
	Projects   []string
	Endpoints  Endpoints
	HTTPClient *http.Client
}

type serviceAccountKey struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
}

// ParseKey checks a service account JSON key and returns its email.
func ParseKey(raw []byte) (email string, key *rsa.PrivateKey, kid string, err error) {
	var k serviceAccountKey
	if err := json.Unmarshal(raw, &k); err != nil {
		return "", nil, "", errors.New("gcp: the service account key is not JSON")
	}
	if k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		return "", nil, "", errors.New(`gcp: not a service account key (want "type": "service_account" with client_email and private_key)`)
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return "", nil, "", errors.New("gcp: the key's private_key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if rk, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
			parsed = rk
		} else {
			return "", nil, "", fmt.Errorf("gcp: private_key: %w", err)
		}
	}
	rk, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", nil, "", errors.New("gcp: private_key is not an RSA key")
	}
	return k.ClientEmail, rk, k.PrivateKeyID, nil
}

// ParseProjects splits a comma-separated list of project ids.
func ParseProjects(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if !projectRe(p) {
			return nil, fmt.Errorf("gcp: %q is not a project id", p)
		}
		out = append(out, p)
	}
	return out, nil
}

func projectRe(p string) bool {
	if len(p) < 6 || len(p) > 30 || p[0] < 'a' || p[0] > 'z' || p[len(p)-1] == '-' {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// Client calls the Google Cloud APIs with one identity.
type Client struct {
	o     Options
	hc    *http.Client
	email string
	key   *rsa.PrivateKey
	kid   string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func NewClient(o Options) (*Client, error) {
	o.Endpoints.defaults()
	c := &Client{o: o, hc: o.HTTPClient}
	if c.hc == nil {
		c.hc = &http.Client{Timeout: 60 * time.Second}
	}
	for _, p := range o.Projects {
		if !projectRe(p) {
			return nil, fmt.Errorf("gcp: %q is not a project id", p)
		}
	}
	if !o.UseMetadata {
		if len(o.ServiceAccountKey) == 0 {
			return nil, errors.New("gcp: give a service account key, or use the metadata server")
		}
		var err error
		if c.email, c.key, c.kid, err = ParseKey(o.ServiceAccountKey); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// APIError is an error answer of a Google API.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

// ServiceDisabled reports an API not enabled in the project: nothing of
// that kind exists there.
func ServiceDisabled(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	m := ae.Message
	return strings.Contains(m, "SERVICE_DISABLED") || strings.Contains(m, "accessNotConfigured") ||
		strings.Contains(m, "has not been used in project") || strings.Contains(m, "is disabled")
}

func readError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var g struct {
		Error json.RawMessage `json:"error"`
		Desc  string          `json:"error_description"`
	}
	_ = json.Unmarshal(body, &g)
	e := &APIError{Status: resp.StatusCode}
	var api struct {
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Details []struct {
			Reason string `json:"reason"`
		} `json:"details"`
	}
	var oauth string
	switch {
	case json.Unmarshal(g.Error, &api) == nil && api.Message != "":
		e.Code, e.Message = api.Status, api.Message
		for _, d := range api.Details {
			if d.Reason != "" && !strings.Contains(e.Message, d.Reason) {
				e.Message += " (" + d.Reason + ")"
			}
		}
		for _, d := range api.Errors {
			if d.Reason == "accessNotConfigured" && !strings.Contains(e.Message, d.Reason) {
				e.Message += " (" + d.Reason + ")"
			}
		}
	case json.Unmarshal(g.Error, &oauth) == nil && oauth != "":
		e.Code, e.Message = oauth, g.Desc
	default:
		e.Message = strings.TrimSpace(string(body))
		if len(e.Message) > 300 {
			e.Message = e.Message[:300]
		}
	}
	if i := strings.IndexAny(e.Message, "\r\n"); i > 0 {
		e.Message = e.Message[:i]
	}
	return e
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// accessToken signs in: a JWT signed with the key, exchanged at the token
// endpoint (RFC 7523), or the metadata server's token. Cached until five
// minutes before it expires.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expires) {
		return c.token, nil
	}
	var req *http.Request
	var err error
	if c.o.UseMetadata {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, c.o.Endpoints.Metadata+"/computeMetadata/v1/instance/service-accounts/default/token?scopes="+url.QueryEscape(Scope), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata-Flavor", "Google")
	} else {
		now := time.Now()
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": c.kid})
		claims, _ := json.Marshal(map[string]any{
			"iss": c.email, "scope": Scope, "aud": c.o.Endpoints.Token,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		unsigned := b64(hdr) + "." + b64(claims)
		sum := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
		if err != nil {
			return "", fmt.Errorf("gcp: sign: %w", err)
		}
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {unsigned + "." + b64(sig)}}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, c.o.Endpoints.Token, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("gcp: sign-in: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gcp: sign-in: %w", readError(resp))
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil || t.AccessToken == "" {
		return "", errors.New("gcp: sign-in: no access token in the answer")
	}
	if t.ExpiresIn <= 0 {
		t.ExpiresIn = 3600
	}
	c.token, c.expires = t.AccessToken, time.Now().Add(time.Duration(t.ExpiresIn)*time.Second-5*time.Minute)
	return c.token, nil
}

// Identity is the service account the client acts as.
func (c *Client) Identity(ctx context.Context) string {
	if !c.o.UseMetadata {
		return c.email
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.o.Endpoints.Metadata+"/computeMetadata/v1/instance/service-accounts/default/email", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := c.hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// call does one request, retrying throttling and server errors, and
// decodes the JSON answer into out.
func (c *Client) call(ctx context.Context, method, u string, body any, out any) error {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < 3 {
			wait := time.Duration(1<<attempt) * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
			resp.Body.Close()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return readError(resp)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(out)
	}
}

// pages calls u page by page (pageToken / nextPageToken) and hands each
// page's raw JSON to fn.
func (c *Client) pages(ctx context.Context, u string, fn func(json.RawMessage) error) error {
	token := ""
	for i := 0; i < 10000; i++ {
		pu := u
		if token != "" {
			sep := "?"
			if strings.Contains(u, "?") {
				sep = "&"
			}
			pu += sep + "pageToken=" + url.QueryEscape(token)
		}
		var page json.RawMessage
		if err := c.call(ctx, http.MethodGet, pu, nil, &page); err != nil {
			return err
		}
		if err := fn(page); err != nil {
			return err
		}
		var next struct {
			NextPageToken string `json:"nextPageToken"`
		}
		_ = json.Unmarshal(page, &next)
		if next.NextPageToken == "" {
			return nil
		}
		token = next.NextPageToken
	}
	return errors.New("gcp: too many pages")
}

// list collects the array field of every page.
func list[T any](ctx context.Context, c *Client, u, field string) ([]T, error) {
	var out []T
	err := c.pages(ctx, u, func(raw json.RawMessage) error {
		var page map[string]json.RawMessage
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		var items []T
		if v, ok := page[field]; ok {
			if err := json.Unmarshal(v, &items); err != nil {
				return err
			}
		}
		out = append(out, items...)
		return nil
	})
	return out, err
}
