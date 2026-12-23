// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// API tokens let headless clients (MCP agents, scripts) call the UI's API
// without a browser session. An admin issues them; the hub keeps only a
// SHA-256 hash and shows the token once, at creation.

const apiTokenPrefix = "itp_"

type APIToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Role      string     `json:"role"` // viewer | admin
	Hint      string     `json:"hint"` // first characters, to recognise a token
	Hash      string     `json:"hash,omitempty"`
	CreatedBy string     `json:"createdBy,omitempty"`
	Created   time.Time  `json:"created"`
	Expires   *time.Time `json:"expires,omitempty"`
	LastUsed  *time.Time `json:"lastUsed,omitempty"`
}

func (t APIToken) public() APIToken {
	t.Hash = ""
	return t
}

func (t APIToken) expired(now time.Time) bool {
	return t.Expires != nil && !now.Before(*t.Expires)
}

type tokenStore struct {
	mu     sync.Mutex
	path   string
	tokens []*APIToken
	// lastSaved throttles saving LastUsed on every verify.
	lastSaved time.Time
}

const maxAPITokens = 200

func openTokenStore(dataDir string) (*tokenStore, error) {
	s := &tokenStore{path: filepath.Join(dataDir, "api-tokens.json")}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.tokens); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return s, nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func (s *tokenStore) saveLocked() error {
	raw, err := json.MarshalIndent(s.tokens, "", "  ")
	if err != nil {
		return err
	}
	return writeState(s.path, raw)
}

// Create issues a token and returns it with its plaintext value.
func (s *tokenStore) Create(name, role, by string, expires *time.Time, now time.Time) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "" || len(name) > 80:
		return APIToken{}, "", errors.New("name must be 1-80 characters")
	case role != "viewer" && role != "admin":
		return APIToken{}, "", errors.New(`role must be "viewer" or "admin"`)
	case expires != nil && !expires.After(now):
		return APIToken{}, "", errors.New("expiry must be in the future")
	}
	plain := apiTokenPrefix + randHex(24)
	t := &APIToken{
		ID: randHex(8), Name: name, Role: role, Hint: plain[:len(apiTokenPrefix)+4],
		Hash: hashToken(plain), CreatedBy: by, Created: now.UTC(), Expires: expires,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tokens) >= maxAPITokens {
		return APIToken{}, "", errors.New("too many API tokens; revoke unused ones")
	}
	s.tokens = append(s.tokens, t)
	if err := s.saveLocked(); err != nil {
		s.tokens = s.tokens[:len(s.tokens)-1]
		return APIToken{}, "", err
	}
	return t.public(), plain, nil
}

// List returns tokens without hashes, newest first.
func (s *tokenStore) List() []APIToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]APIToken, 0, len(s.tokens))
	for _, t := range s.tokens {
		out = append(out, t.public())
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Created.After(out[k].Created) })
	return out
}

func (s *tokenStore) Revoke(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.tokens {
		if t.ID == id {
			s.tokens = append(s.tokens[:i], s.tokens[i+1:]...)
			_ = s.saveLocked()
			return true
		}
	}
	return false
}

// Verify returns the token that matches plain, if it is valid now.
func (s *tokenStore) Verify(plain string, now time.Time) (APIToken, bool) {
	if !strings.HasPrefix(plain, apiTokenPrefix) || len(plain) > 128 {
		return APIToken{}, false
	}
	h := []byte(hashToken(plain))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if subtle.ConstantTimeCompare(h, []byte(t.Hash)) == 1 {
			if t.expired(now) {
				return APIToken{}, false
			}
			used := now.UTC()
			t.LastUsed = &used
			if now.Sub(s.lastSaved) > time.Minute {
				s.lastSaved = now
				_ = s.saveLocked()
			}
			return t.public(), true
		}
	}
	return APIToken{}, false
}

// ---------------------------------------------------------------------------
// HTTP (admin token only: the UI calls these on behalf of signed-in admins,
// and verifies bearer tokens of MCP clients).

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tokens": s.apiTokens.List()})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string     `json:"name"`
		Role      string     `json:"role"`
		Expires   *time.Time `json:"expires"`
		CreatedBy string     `json:"createdBy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if len(body.CreatedBy) > 128 {
		body.CreatedBy = body.CreatedBy[:128]
	}
	t, plain, err := s.apiTokens.Create(body.Name, body.Role, body.CreatedBy, body.Expires, time.Now())
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": t, "secret": plain})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	if !s.apiTokens.Revoke(r.PathValue("id")) {
		httpError(w, http.StatusNotFound, errors.New("no such token"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// verifyToken: body {"token": "itp_..."} → the token's id, name and role.
func (s *Server) verifyToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	t, ok := s.apiTokens.Verify(body.Token, time.Now())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": t.ID, "name": t.Name, "role": t.Role})
}
