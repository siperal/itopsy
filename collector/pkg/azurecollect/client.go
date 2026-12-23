// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package azurecollect reads Azure subscriptions through the Azure Resource
// Manager REST API, read-only, into an Itopsy Azure snapshot (package
// internal/azurerm). It runs on an agent (collect: azure) or in the hub
// (the "azure" connector). It talks plain HTTPS: no Azure SDK.
//
// The identity needs the built-in Reader role on the subscriptions (or a
// management group above them). Reading role assignments and definitions
// is part of Reader.
package azurecollect

import (
	"context"
	"encoding/json"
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

// Options say how to reach a tenant.
type Options struct {
	TenantID string
	// Client credentials of an app registration…
	ClientID, ClientSecret string
	// …or the managed identity of the machine (Azure VM, container), with
	// an optional client id for a user-assigned identity.
	ManagedIdentity bool
	// Subscriptions to read; empty reads every subscription the identity sees.
	Subscriptions []string
	// Endpoints, for sovereign clouds and tests.
	ARMEndpoint, LoginEndpoint, IMDSEndpoint string
	HTTPClient                               *http.Client
}

// Client calls ARM with a cached token.
type Client struct {
	o     Options
	http  *http.Client
	mu    sync.Mutex
	token string
	exp   time.Time
}

// NewClient checks the options and builds a client. It does not sign in yet.
func NewClient(o Options) (*Client, error) {
	if !ValidGUID(o.TenantID) && !o.ManagedIdentity {
		return nil, errors.New("azure: the tenant id must be a GUID")
	}
	if !o.ManagedIdentity && (o.ClientID == "" || o.ClientSecret == "") {
		return nil, errors.New("azure: set the application (client) id and secret, or use a managed identity")
	}
	for _, s := range o.Subscriptions {
		if !ValidGUID(s) {
			return nil, fmt.Errorf("azure: subscription %q is not a GUID", s)
		}
	}
	if o.ARMEndpoint == "" {
		o.ARMEndpoint = "https://management.azure.com"
	}
	if o.LoginEndpoint == "" {
		o.LoginEndpoint = "https://login.microsoftonline.com"
	}
	if o.IMDSEndpoint == "" {
		o.IMDSEndpoint = "http://169.254.169.254"
	}
	o.ARMEndpoint = strings.TrimRight(o.ARMEndpoint, "/")
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{o: o, http: hc}, nil
}

// ValidGUID reports a GUID such as a tenant or subscription id.
func ValidGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

// ParseSubscriptions splits a comma-separated list of subscription ids.
func ParseSubscriptions(s string) ([]string, error) {
	var out []string
	for _, v := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' }) {
		if !ValidGUID(v) {
			return nil, fmt.Errorf("azure: subscription %q is not a GUID", v)
		}
		out = append(out, v)
	}
	return out, nil
}

// APIError is an error answer from Azure.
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

func readError(res *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		// The token endpoint answers OAuth errors.
		OAuth string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &e)
	ae := &APIError{Status: res.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	if ae.Message == "" && e.OAuth != "" {
		ae.Message = strings.SplitN(e.OAuth, "\r\n", 2)[0]
	}
	if ae.Message == "" {
		ae.Message = strings.TrimSpace(string(body))
		if len(ae.Message) > 300 {
			ae.Message = ae.Message[:300]
		}
	}
	return ae
}

// accessToken returns a token for ARM, refreshed five minutes before expiry.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.exp.Add(-5*time.Minute)) {
		return c.token, nil
	}
	var req *http.Request
	var err error
	resource := c.o.ARMEndpoint + "/"
	if c.o.ManagedIdentity {
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {resource}}
		if c.o.ClientID != "" {
			q.Set("client_id", c.o.ClientID)
		}
		req, err = http.NewRequestWithContext(ctx, "GET", c.o.IMDSEndpoint+"/metadata/identity/oauth2/token?"+q.Encode(), nil)
		if err == nil {
			req.Header.Set("Metadata", "true")
		}
	} else {
		form := url.Values{
			"grant_type": {"client_credentials"}, "client_id": {c.o.ClientID}, "client_secret": {c.o.ClientSecret},
			"scope": {c.o.ARMEndpoint + "/.default"},
		}
		req, err = http.NewRequestWithContext(ctx, "POST", c.o.LoginEndpoint+"/"+url.PathEscape(c.o.TenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return "", err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("azure sign-in: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("azure sign-in: %w", readError(res))
	}
	var t struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"` // a number, or a string from IMDS
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t); err != nil || t.AccessToken == "" {
		return "", errors.New("azure sign-in: no access token in the answer")
	}
	secs, _ := strconv.Atoi(strings.Trim(string(t.ExpiresIn), `"`))
	if secs <= 0 {
		secs = 3600
	}
	c.token, c.exp = t.AccessToken, time.Now().Add(time.Duration(secs)*time.Second)
	return c.token, nil
}

// get fetches one ARM URL (path or absolute nextLink), retrying throttling.
func (c *Client) get(ctx context.Context, u string) ([]byte, error) {
	if strings.HasPrefix(u, "/") {
		u = c.o.ARMEndpoint + u
	} else if !strings.HasPrefix(u, c.o.ARMEndpoint+"/") {
		// A nextLink must stay on the ARM endpoint: the token goes with it.
		return nil, fmt.Errorf("azure: unexpected link %q", u)
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		if (res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500) && attempt < 3 {
			wait := time.Duration(1<<attempt) * time.Second
			if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
			res.Body.Close()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, readError(res)
		}
		return io.ReadAll(io.LimitReader(res.Body, 256<<20))
	}
}

// list reads every page of an ARM list operation.
func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var out []T
	next := path
	for pages := 0; next != "" && pages < 1000; pages++ {
		body, err := c.get(ctx, next)
		if err != nil {
			return out, err
		}
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return out, fmt.Errorf("azure: %s: %w", path, err)
		}
		out = append(out, page.Value...)
		next = page.NextLink
	}
	return out, nil
}
