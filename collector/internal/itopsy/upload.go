// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Files shipped to the hub. Logs and CQL renderings stay local.
var uploadable = []string{"host.json", "nmap.json", "nmap.xml", "cyclonedx.json", "spdx.json", "grype.json", "peass.log"}

// Bundle packs the intel folder into a tar.gz the hub understands.
func Bundle(dir string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	add := func(path, name string) error {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = name
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	}

	for _, name := range uploadable {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			if err := add(p, name); err != nil {
				return nil, err
			}
		}
	}
	// Folders of JSON exports: AD (RustHound), Entra ID (AzureHound), AWS,
	// Azure resources, GCP, OpenGraph.
	for _, sub := range []string{"ad", "azure", "aws", "azurerm", "gcp", "opengraph"} {
		if err := filepath.WalkDir(filepath.Join(dir, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
				return nil
			}
			return add(p, sub+"/"+d.Name())
		}); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// hubClient returns an HTTP client for the hub, honouring server.insecure.
func hubClient(timeout time.Duration) *http.Client {
	client := &http.Client{Timeout: timeout}
	if cfg.Server.Insecure {
		client.Transport = &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- opt-in for self-signed lab setups
		}
	}
	return client
}

// Upload sends the intel bundle to the hub (server.url) with the agent token.
func Upload(ctx context.Context) error {
	if _, err := os.Stat(HOST_JSON_FILE); err != nil {
		return fmt.Errorf("upload: %s missing, run a collection first", HOST_JSON_FILE)
	}
	body, err := Bundle(INTEL_DIR)
	if err != nil {
		return fmt.Errorf("upload: bundle: %w", err)
	}

	url := strings.TrimRight(cfg.Server.Url, "/") + "/api/v1/ingest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	req.Header.Set("X-Itopsy-Agent-Version", Version)
	if h := toolsHeader(); h != "" {
		req.Header.Set("X-Itopsy-Tools", h)
	}

	client := hubClient(10 * time.Minute)
	slog.Info("uploading intel to hub", "url", url, "bytes", len(body))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("upload: hub answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	slog.Info("intel uploaded", "response", strings.TrimSpace(string(msg)))
	return nil
}
