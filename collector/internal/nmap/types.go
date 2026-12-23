// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import "net/netip"

// ---------------------------------------------------------------------------
// Input types (mirror the JSON; only the fields the ingestion uses)
// ---------------------------------------------------------------------------

type NmapRun struct {
	Args     string `json:"args"`
	Start    int64  `json:"start"`
	RunStats struct {
		Finished struct {
			Time int64 `json:"time"`
		} `json:"finished"`
	} `json:"run_stats"`
	ScanInfo struct {
		Protocol string `json:"protocol"`
		Services string `json:"services"`
		Type     string `json:"type"`
	} `json:"scan_info"`
	Hosts []NmapHost `json:"hosts"`
}

type NmapHost struct {
	Distance struct {
		Value int `json:"value"`
	} `json:"distance"`
	EndTime int64  `json:"end_time"`
	OS      NmapOS `json:"os"`
	Status  struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
	} `json:"status"`
	Trace struct {
		Hops []NmapHop `json:"hops"`
	} `json:"trace"`
	Uptime struct {
		Seconds int64 `json:"seconds"`
	} `json:"uptime"`
	Addresses []NmapAddress  `json:"addresses"`
	Hostnames []NmapHostname `json:"hostnames"`
	Ports     []NmapPort     `json:"ports"`
	// Host scripts (nmap -sC / -A), e.g. smb2-security-mode.
	HostScripts []NmapScript `json:"host_scripts"`
}

type NmapScript struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

// NmapHostname is a name nmap reports for a host: "user" (the target as
// given on the command line) or "PTR" (reverse DNS).
type NmapHostname struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type NmapAddress struct {
	Addr     string `json:"addr"`
	AddrType string `json:"addr_type"`
	Vendor   string `json:"vendor"`
}

type NmapHop struct {
	TTL    int    `json:"ttl"`
	RTT    string `json:"rtt"`
	IPAddr string `json:"ip_addr"`
}

type NmapOS struct {
	Matches []NmapOSMatch `json:"os_matches"`
}

type NmapOSMatch struct {
	Name     string        `json:"name"`
	Accuracy int           `json:"accuracy"`
	Classes  []NmapOSClass `json:"os_classes"`
}

type NmapOSClass struct {
	Vendor     string   `json:"vendor"`
	Generation string   `json:"os_generation"`
	Type       string   `json:"type"`
	Family     string   `json:"os_family"`
	CPEs       []string `json:"cpes"`
}

type NmapPort struct {
	ID       int         `json:"id"`
	Protocol string      `json:"protocol"`
	Service  NmapService `json:"service"`
	State    struct {
		State     string `json:"state"`
		Reason    string `json:"reason"`
		ReasonTTL int    `json:"reason_ttl"`
	} `json:"state"`
}

type NmapService struct {
	Name       string   `json:"name"`
	Product    string   `json:"product"`
	Version    string   `json:"version"`
	ExtraInfo  string   `json:"extra_info"`
	OSType     string   `json:"os_type"`
	DeviceType string   `json:"device_type"`
	Hostname   string   `json:"hostname"`
	Method     string   `json:"method"`
	Tunnel     string   `json:"tunnel"`
	Confidence int      `json:"confidence"` // nmap scale 1-10 (not a percentage)
	CPEs       []string `json:"cpes"`
}

// IngestOptions tunes an ingestion run. The zero value is valid.
type IngestOptions struct {
	// Subnets that were scanned. When empty, CIDR targets are parsed from run.Args.
	// nmap's structured output does not carry the target list, so this is the reliable path.
	Subnets []netip.Prefix
}

type IngestSummary struct {
	HostsWritten     int
	HostsSkipped     int
	ServicesUpserted int
	Warnings         []string
}

// ---------------------------------------------------------------------------
// Planning: pure Go, no I/O. Validation and normalisation live here.
// ---------------------------------------------------------------------------

type portRange struct{ Lo, Hi int }

type runPlan struct {
	Start    int64
	Finished int64
	Subnets  []netip.Prefix
	Protocol string      // protocol of scan_info (tcp/udp/...)
	Scanned  []portRange // ports covered by the scan; empty => never prune services
	Hosts    []*hostPlan
	Hops     []hopEdge
}

type hostPlan struct {
	IP         netip.Addr
	MAC        string
	MACLocal   bool
	Vendor     string
	LastSeen   int64
	Reason     string
	Distance   int
	Uptime     int64
	DeviceType string
	SMBSigning string   // required | enabled | disabled, from smb2-security-mode / smb-security-mode
	Hostnames  []string // lower-case DNS names (PTR / user), used to link AD computers
	OSName     string
	OSAccuracy int
	OS         []osRow
	Subnet     string // CIDR of the most specific scanned prefix containing IP
	Services   []servicePlan
	KeepPorts  []int // open or open|filtered ports of the scanned protocol (never pruned)

	// set during resolution
	id     string
	skip   bool
	hostId string
}

type servicePlan struct {
	Protocol  string
	Port      int
	Reason    string
	ReasonTTL int
	Svc       NmapService
	Probed    bool
}

type osRow struct {
	ID, CPE, Vendor, Family, Generation, Type, MatchName string
	Accuracy                                             int
}

type hopEdge struct {
	From, To netip.Addr
	TTL      int
	RTT      *float64
}

// ---------------------------------------------------------------------------
// Write path
// ---------------------------------------------------------------------------

type writeResult struct {
	hostsWritten, hostsSkipped, servicesUpserted int
	warnings                                     []string
}

type existingHost struct {
	ID          string
	LastSeen    int64
	HasLastSeen bool
	MACs        int
}

type hostAgg struct {
	ips  map[string]struct{}
	keep map[int]struct{}
}

// stmt is one write statement in the order it must be sent: either to Memgraph (IngestNmapRun) or
// rendered to literal Cypher text (RenderCQL). label identifies it for error messages / comments.
type stmt struct {
	query  string
	params map[string]any
	label  string
}
