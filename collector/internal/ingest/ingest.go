// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package ingest turns a directory of collected intel (one agent upload, or
// the local ./intel folder) into graph data. It is shared by the collector
// (local serialize mode) and the hub server (central ingestion).
//
// Expected layout of dir (every file optional except host.json):
//
//	host.json        device identity (pkg/host.Host)
//	nmap.json|.xml   network scan
//	cyclonedx.json   SBOM (syft)
//	spdx.json        SBOM (syft)
//	grype.json       vulnerability report for the SBOM
//	vex.json         OpenVEX or CycloneDX VEX statements
//	ad/*.json        BloodHound / RustHound export
//	azure/*.json     Entra ID export (AzureHound)
//	aws/*.json       AWS account snapshot (Itopsy collector)
//	azurerm/*.json   Azure resource snapshot (Itopsy collector)
//	gcp/*.json       GCP snapshot (Itopsy collector)
//	opengraph/*.json BloodHound OpenGraph payloads (generic nodes and edges)
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/ad"
	awsgraph "siperal.com/itopsy/collector/internal/aws"
	"siperal.com/itopsy/collector/internal/azure"
	"siperal.com/itopsy/collector/internal/azurerm"
	"siperal.com/itopsy/collector/internal/correlate"
	"siperal.com/itopsy/collector/internal/cyclonedx"
	gcpgraph "siperal.com/itopsy/collector/internal/gcp"
	"siperal.com/itopsy/collector/internal/grype"
	"siperal.com/itopsy/collector/internal/nmap"
	"siperal.com/itopsy/collector/internal/opengraph"
	"siperal.com/itopsy/collector/internal/spdx"
	"siperal.com/itopsy/collector/internal/vex"
	"siperal.com/itopsy/collector/pkg/host"
)

const HOST_JSON = "host.json"
const HOST_CQL = "host.cql"

// Sources in ingestion order. "correlate" links what the others wrote.
var Sources = []string{"nmap", "cyclonedx", "spdx", "grype", "vex", "ad", "azure", "azurerm", "aws", "gcp", "opengraph", "correlate"}

type Result struct {
	Source     string `json:"source"`
	Status     string `json:"status"` // ok | skipped | error
	Detail     string `json:"detail,omitempty"`
	DurationMs int64  `json:"durationMs"`
}

type Summary struct {
	Device   string    `json:"device"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Results  []Result  `json:"results"`
}

// Failed reports whether any source failed.
func (s Summary) Failed() bool {
	for _, r := range s.Results {
		if r.Status == "error" {
			return true
		}
	}
	return false
}

// LoadHost reads dir/host.json.
func LoadHost(dir string) (host.Host, error) {
	var h host.Host
	raw, err := os.ReadFile(filepath.Join(dir, HOST_JSON))
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return h, fmt.Errorf("host.json: %w", err)
	}
	if h.ID == "" {
		h.ID = h.Hostname
	}
	if h.ID == "" {
		return h, errors.New("host.json: missing id/hostname")
	}
	return h, nil
}

// Only non-empty values are written so a partial host.json (manual import)
// never blanks what an agent reported earlier.
const qDevice = `
MERGE (d:Device {id: $id})
SET d += $props
RETURN d.id`

func deviceParams(h host.Host) map[string]any {
	p := map[string]any{
		"id": h.ID, "os": h.Os, "platform": h.Platform, "kernel": h.Kernel, "ram": h.Ram,
		"hostname": h.Hostname, "interfaces": h.Interfaces,
		"username": "", "name": "", "home": "",
		"now": time.Now().UTC().Format(time.RFC3339),
	}
	if h.User != nil {
		p["username"], p["name"], p["home"] = h.User.Username, h.User.Name, h.User.HomeDir
	}
	return p
}

// UpsertDevice writes the device node (and its offline CQL twin).
func UpsertDevice(ctx context.Context, driver neo4j.DriverWithContext, dir string, h host.Host) error {
	params := deviceParams(h)

	// Offline CQL: string values quoted/escaped so the file is valid Cypher.
	var b strings.Builder
	b.WriteString("MERGE (d:Device {id: " + strconv.Quote(h.ID) + "})\nSET ")
	keys := []string{"os", "platform", "kernel", "hostname", "interfaces", "username", "name", "home", "now"}
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		col := k
		if k == "now" {
			col = "last_ingest"
		}
		b.WriteString("d." + col + " = " + strconv.Quote(fmt.Sprint(params[k])))
	}
	b.WriteString(", d.ram = " + strconv.FormatFloat(h.Ram, 'f', 2, 64))
	ips := correlate.InterfaceIPs(h.Interfaces)
	if len(ips) > 0 {
		quoted := make([]string, len(ips))
		for i, ip := range ips {
			quoted[i] = strconv.Quote(ip)
		}
		b.WriteString(", d.ips = [" + strings.Join(quoted, ", ") + "]")
	}
	b.WriteString(";\n")
	_ = os.WriteFile(filepath.Join(dir, HOST_CQL), []byte(b.String()), 0o644)

	if driver == nil {
		return nil
	}
	props := map[string]any{"last_ingest": params["now"]}
	if len(ips) > 0 {
		props["ips"] = ips
	}
	for k, v := range params {
		if k == "id" || k == "now" {
			continue
		}
		switch t := v.(type) {
		case string:
			if t != "" {
				props[k] = t
			}
		case float64:
			if t > 0 {
				props[k] = t
			}
		}
	}
	session := driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)
	_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		res, err := tx.Run(ctx, qDevice, map[string]any{"id": h.ID, "props": props})
		if err != nil {
			return nil, err
		}
		return res.Consume(ctx)
	})
	return err
}

// Dir ingests everything found in dir. allow filters sources (nil = all).
// Each source gets its own session: neo4j sessions are not goroutine-safe.
func Dir(ctx context.Context, driver neo4j.DriverWithContext, dir string, allow func(string) bool) (Summary, error) {
	sum := Summary{Started: time.Now().UTC()}
	h, err := LoadHost(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// device-less import (e.g. a BloodHound export or a network scan)
	case err != nil:
		return sum, err
	default:
		sum.Device = h.ID
		if err := UpsertDevice(ctx, driver, dir, h); err != nil {
			return sum, fmt.Errorf("device upsert: %w", err)
		}
	}

	add := func(r Result) { sum.Results = append(sum.Results, r) }

	runSource := func(name string, needsDB bool, fn func(neo4j.SessionWithContext) (string, error)) {
		if allow != nil && !allow(name) {
			return
		}
		start := time.Now()
		var session neo4j.SessionWithContext
		if driver != nil {
			session = driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
			defer session.Close(ctx)
		} else if needsDB {
			add(Result{Source: name, Status: "skipped", Detail: "graph db inactive"})
			return
		}
		detail, err := fn(session)
		r := Result{Source: name, Status: "ok", Detail: detail, DurationMs: time.Since(start).Milliseconds()}
		switch {
		case errors.Is(err, os.ErrNotExist):
			r.Status, r.Detail = "skipped", "no input"
		case err != nil:
			r.Status, r.Detail = "error", err.Error()
			slog.Error("ingest failed", "source", name, "device", h.ID, "error", err)
		}
		add(r)
	}

	// Sources run one after another: they share nodes (Device, Component)
	// and Memgraph aborts concurrent writers that touch the same node.
	runSource("nmap", false, func(s neo4j.SessionWithContext) (string, error) {
		res, err := nmap.IngestNmap(ctx, dir, s, h)
		return fmt.Sprintf("hosts=%d services=%d skipped=%d", res.HostsWritten, res.ServicesUpserted, res.HostsSkipped), err
	})
	runSource("cyclonedx", false, func(s neo4j.SessionWithContext) (string, error) {
		if h.ID == "" {
			if _, err := os.Stat(filepath.Join(dir, cyclonedx.CYCLONEDX_INPUT)); err != nil {
				return "", err
			}
			return "", errors.New("an SBOM must belong to a device (host.json missing)")
		}
		return "", cyclonedx.Ingest(ctx, dir, s, h)
	})
	// grype links to the components written by cyclonedx, so it runs after it.
	runSource("grype", true, func(s neo4j.SessionWithContext) (string, error) {
		n, err := grype.Ingest(ctx, dir, s, h)
		return fmt.Sprintf("matches=%d", n), err
	})
	// VEX statements apply to every vulnerability match, so this runs on
	// every ingestion (also without vex.json) to cover new matches.
	runSource("vex", true, func(s neo4j.SessionWithContext) (string, error) {
		stored, applied, err := vex.Ingest(ctx, dir, s)
		return fmt.Sprintf("statements=%d matches=%d", stored, applied), err
	})
	runSource("spdx", true, func(s neo4j.SessionWithContext) (string, error) {
		return "", spdx.Ingest(ctx, dir, s, h)
	})
	runSource("ad", true, func(s neo4j.SessionWithContext) (string, error) {
		return "", ad.IngestAd(ctx, dir, s)
	})
	runSource("azure", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := azure.Ingest(ctx, dir, s)
		return st.String(), err
	})
	// After azure: role assignments point to Entra ID principals.
	runSource("azurerm", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := azurerm.Ingest(ctx, dir, s)
		return st.String(), err
	})
	runSource("aws", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := awsgraph.Ingest(ctx, dir, s)
		return st.String(), err
	})
	runSource("gcp", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := gcpgraph.Ingest(ctx, dir, s)
		return st.String(), err
	})
	// After ad: OpenGraph edges may point to AD objects.
	runSource("opengraph", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := opengraph.Ingest(ctx, dir, s)
		return st.String(), err
	})
	// Correlation runs last and over the whole graph: whichever source
	// arrives second (AD export, scan or SBOM) completes the link.
	runSource("correlate", true, func(s neo4j.SessionWithContext) (string, error) {
		st, err := correlate.Run(ctx, s)
		return st.String(), err
	})

	sum.Finished = time.Now().UTC()
	return sum, nil
}
