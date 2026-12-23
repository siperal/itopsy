// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

const OUTPUT_FILE = "./intel/nmap.json"

// Target Queue helper struct
type ScanTarget struct {
	CIDR  string
	Depth int
}
