// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

// Prints the tool catalog as the hub's /api/v1/tools shows it (listTools in
// collector/internal/hub/tools.go), for the Tools page of the demo.
// Run from collector/: go run ../demo/catalog/main.go
package main

import (
	"encoding/json"
	"log"
	"os"

	"siperal.com/itopsy/collector/pkg/tools"
)

type entry struct {
	tools.Tool
	Platforms []string          `json:"platforms"`
	Files     map[string]string `json:"files,omitempty"`
	Releases  string            `json:"releases,omitempty"`
}

func main() {
	out := []entry{}
	for _, t := range tools.Catalog {
		e := entry{Tool: t, Platforms: t.PlatformList(), Files: map[string]string{}}
		for _, p := range e.Platforms {
			if a, ok := t.AssetFor(p); ok && a.Name != "" {
				e.Files[p] = a.Name
			}
		}
		switch {
		case t.Repo != "":
			e.Releases = "https://github.com/" + t.Repo + "/releases"
		case t.Name == tools.GrypeDB:
			e.Releases = "https://grype.anchore.io/databases/v6/latest.json"
			e.Files[tools.AnyPlatform] = "vulnerability-db_v6.*.tar.zst (the file named in latest.json)"
		}
		out = append(out, e)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		log.Fatal(err)
	}
}
