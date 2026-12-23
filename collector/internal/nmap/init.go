// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

// Package nmap ingests a parsed nmap run into Memgraph (latest-state model).
//
// Graph model
//
//	(:Subnet {cidr, network, prefix_len, ip_version, last_scanned})
//	(:IPAddress {address, version, is_private})-[:IN_SUBNET]->(:Subnet)
//	(:MACAddress {address, vendor, locally_administered})
//	(:Host {id, last_seen, discovery_reason, distance, uptime_seconds, last_boot_est,
//	        os_name, os_accuracy, device_type, smb_signing})
//	(:Host)-[:HAS_IP {last_seen}]->(:IPAddress)
//	(:Host)-[:HAS_MAC {last_seen}]->(:MACAddress)
//	(:Host)-[:EXPOSES]->(:Service {id, protocol, port, reason, reason_ttl, name, product, version,
//	        extra_info, os_type, device_type, hostname, tunnel, detection_method, confidence, last_seen})
//	(:Service)-[:RUNS]->(:Software {cpe, vendor, product, version})
//	(:Host)-[:RUNS_OS {match_name, accuracy, last_seen}]->(:OperatingSystem {id, cpe, vendor, family, generation, kind})
//	(:IPAddress)-[:NEXT_HOP {ttl, rtt_ms, last_seen}]->(:IPAddress)
//
// All timestamps are unix seconds (UTC), taken from nmap's epoch fields, never from its
// local-time string fields.

const (
	NMAP_JSON   = "nmap.json" // agent output (Ullaakut/nmap Run list as JSON)
	NMAP_XML    = "nmap.xml"  // plain `nmap -oX` output (manual imports)
	NMAP_OUTPUT = "nmap.cql"
)

func init() {}
