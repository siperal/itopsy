// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package cyclonedx

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Minimal CycloneDX model. Only the fields the graph needs are decoded, and
// unknown fields are ignored on purpose so newer spec versions (1.7+) parse.
// metadata.tools is not modelled: it is an array in <=1.4 and an object in >=1.5.

type BOM struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int64  `json:"version"`
	Metadata     struct {
		Timestamp string     `json:"timestamp"`
		Component *Component `json:"component"`
	} `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

type Component struct {
	BOMRef      string      `json:"bom-ref"`
	Type        string      `json:"type"`
	Group       string      `json:"group"`
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Description string      `json:"description"`
	Scope       string      `json:"scope"`
	Publisher   string      `json:"publisher"`
	CPE         string      `json:"cpe"`
	PURL        string      `json:"purl"`
	Hashes      []Hash      `json:"hashes"`
	Licenses    []License   `json:"licenses"`
	Properties  []Property  `json:"properties"`
	Components  []Component `json:"components"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type License struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func LoadBOM(path string) (*BOM, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var b BOM
	if err := json.NewDecoder(r).Decode(&b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if b.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%s: not a CycloneDX JSON document (bomFormat=%q)", path, b.BOMFormat)
	}
	return &b, nil
}
