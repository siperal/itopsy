// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// secretBox encrypts connector credentials (Jira, ServiceNow, cloud keys) at
// rest with AES-256-GCM. The key comes from ITOPSY_SECRETS_KEY; any string is
// accepted and stretched with SHA-256, so `openssl rand -hex 32` works.
//
// Secrets are write-only through the API: handlers report whether a field is
// set, never its value.
type secretBox struct {
	aead cipher.AEAD
	mu   sync.Mutex
	path string
	// values[integration][field] = base64(nonce || ciphertext)
	values map[string]map[string]string
}

var errNoSecret = errors.New("secret not set")

func newSecretBox(key, dataDir string) (*secretBox, error) {
	if key == "" {
		return nil, errors.New("empty secrets key")
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	b := &secretBox{aead: aead, path: filepath.Join(dataDir, "secrets.json"), values: map[string]map[string]string{}}
	raw, err := os.ReadFile(b.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &b.values); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return b, nil
}

// seal encrypts plain; the integration and field names are bound as
// additional data, so a ciphertext cannot be moved to another field.
func (b *secretBox) seal(integration, field, plain string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plain), []byte(integration+"\x00"+field))
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (b *secretBox) open(integration, field, sealed string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	n := b.aead.NonceSize()
	if len(raw) < n {
		return "", errors.New("secret too short")
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(integration+"\x00"+field))
	if err != nil {
		return "", errors.New("cannot decrypt secret: wrong ITOPSY_SECRETS_KEY?")
	}
	return string(plain), nil
}

// Set stores (or, with an empty value, deletes) one secret field.
func (b *secretBox) Set(integration, field, value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if value == "" {
		delete(b.values[integration], field)
		if len(b.values[integration]) == 0 {
			delete(b.values, integration)
		}
		return b.saveLocked()
	}
	sealed, err := b.seal(integration, field, value)
	if err != nil {
		return err
	}
	if b.values[integration] == nil {
		b.values[integration] = map[string]string{}
	}
	b.values[integration][field] = sealed
	return b.saveLocked()
}

// Get returns the decrypted value, or errNoSecret.
func (b *secretBox) Get(integration, field string) (string, error) {
	b.mu.Lock()
	sealed, ok := b.values[integration][field]
	b.mu.Unlock()
	if !ok {
		return "", errNoSecret
	}
	return b.open(integration, field, sealed)
}

// IsSet reports which fields of an integration hold a secret.
func (b *secretBox) IsSet(integration string) map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]bool{}
	for f := range b.values[integration] {
		out[f] = true
	}
	return out
}

// Delete removes every secret of an integration.
func (b *secretBox) Delete(integration string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.values, integration)
	return b.saveLocked()
}

func (b *secretBox) saveLocked() error {
	raw, err := json.MarshalIndent(b.values, "", "  ")
	if err != nil {
		return err
	}
	return writeState(b.path, raw)
}
