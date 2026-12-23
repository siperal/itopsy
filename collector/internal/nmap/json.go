// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_nmap "github.com/Ullaakut/nmap/v4"
)

// LoadRuns reads every nmap run found in dir: nmap.json (agent format) and/or
// nmap.xml (raw `nmap -oX` output, e.g. uploaded manually).
func LoadRuns(dir string) ([]NmapRun, error) {
	var runs []NmapRun
	found := false

	if raw, err := os.ReadFile(filepath.Join(dir, NMAP_JSON)); err == nil {
		found = true
		var b []NmapRun
		if err := json.Unmarshal(raw, &b); err != nil {
			// a single run object is accepted too
			var one NmapRun
			if err2 := json.Unmarshal(raw, &one); err2 != nil {
				return nil, fmt.Errorf("nmap.json: %w", err)
			}
			b = []NmapRun{one}
		}
		runs = append(runs, b...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if raw, err := os.ReadFile(filepath.Join(dir, NMAP_XML)); err == nil {
		found = true
		run, err := ParseXML(raw)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if !found {
		return nil, os.ErrNotExist
	}
	return runs, nil
}

// ParseXML converts `nmap -oX` output into the ingestion model by going
// through the Ullaakut types (XML tags) and their JSON encoding.
func ParseXML(raw []byte) (NmapRun, error) {
	var r _nmap.Run
	if err := xml.Unmarshal(raw, &r); err != nil {
		return NmapRun{}, fmt.Errorf("nmap xml: %w", err)
	}
	js, err := json.Marshal(&r)
	if err != nil {
		return NmapRun{}, err
	}
	var out NmapRun
	if err := json.Unmarshal(js, &out); err != nil {
		return NmapRun{}, err
	}
	return out, nil
}
