// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

const (
	qUpsertSubnets = `
UNWIND $subnets AS s
MERGE (n:Subnet {cidr: s.cidr})
SET n.network = s.network, n.prefix_len = s.prefix_len, n.ip_version = s.ip_version,
    n.last_scanned = $finished`

	qFindByID = `
MATCH (h:Host {id: $id})
RETURN h.id AS id, h.last_seen AS last_seen
LIMIT 1`

	qFindByMAC = `
MATCH (h:Host)-[:HAS_MAC]->(:MACAddress {address: $mac})
RETURN h.id AS id, h.last_seen AS last_seen
LIMIT 1`

	qFindByIP = `
MATCH (h:Host)-[:HAS_IP]->(:IPAddress {address: $ip})
OPTIONAL MATCH (h)-[:HAS_MAC]->(m:MACAddress)
RETURN h.id AS id, h.last_seen AS last_seen, count(m) AS macs
LIMIT 1`

	// An IP has exactly one owner: hand it over when another host claims it.
	qReleaseIP = `
MATCH (o:Host)-[r:HAS_IP]->(:IPAddress {address: $ip})
WHERE o.id <> $host_id
DELETE r`

	qUpsertHost = `
MERGE (h:Host {id: $host_id})
SET h.last_seen = $last_seen,
    h.discovery_reason = coalesce($discovery_reason, h.discovery_reason),
    h.distance = coalesce($distance, h.distance),
    h.uptime_seconds = coalesce($uptime_seconds, h.uptime_seconds),
    h.last_boot_est = coalesce($last_boot_est, h.last_boot_est),
    h.os_name = coalesce($os_name, h.os_name),
    h.os_accuracy = coalesce($os_accuracy, h.os_accuracy),
    h.hostnames = coalesce($hostnames, h.hostnames),
    h.hostname = coalesce($hostname, h.hostname),
    h.device_type = coalesce($device_type, h.device_type),
    h.smb_signing = coalesce($smb_signing, h.smb_signing)
MERGE (ip:IPAddress {address: $ip})
SET ip.version = $ip_version, ip.is_private = $ip_is_private
MERGE (h)-[r:HAS_IP]->(ip)
SET r.last_seen = $last_seen
`

	qUpsertHostWithDevice = `
MATCH (d:Device {id: $device_id})
MERGE (h:Host {id: $host_id})
MERGE (h)-[:ASSIGNED_TO]->(d)
SET h.last_seen = $last_seen,
    h.discovery_reason = coalesce($discovery_reason, h.discovery_reason),
    h.distance = coalesce($distance, h.distance),
    h.uptime_seconds = coalesce($uptime_seconds, h.uptime_seconds),
    h.last_boot_est = coalesce($last_boot_est, h.last_boot_est),
    h.os_name = coalesce($os_name, h.os_name),
    h.os_accuracy = coalesce($os_accuracy, h.os_accuracy),
    h.hostnames = coalesce($hostnames, h.hostnames),
    h.hostname = coalesce($hostname, h.hostname),
    h.device_type = coalesce($device_type, h.device_type),
    h.smb_signing = coalesce($smb_signing, h.smb_signing),
    h.device_id = $device_id
MERGE (ip:IPAddress {address: $ip})
SET ip.version = $ip_version, ip.is_private = $ip_is_private
MERGE (h)-[r1:HAS_IP]->(ip)
SET r1.last_seen = $last_seen
`

	qReleaseMAC = `
MATCH (o:Host)-[r:HAS_MAC]->(:MACAddress {address: $mac})
WHERE o.id <> $host_id
DELETE r`

	qUpsertMAC = `
MATCH (h:Host {id: $host_id})
MERGE (m:MACAddress {address: $mac})
SET m.vendor = coalesce($vendor, m.vendor), m.locally_administered = $locally_administered
MERGE (h)-[r:HAS_MAC]->(m)
SET r.last_seen = $last_seen`

	qLinkSubnet = `
MATCH (ip:IPAddress {address: $ip}), (s:Subnet {cidr: $cidr})
MERGE (ip)-[:IN_SUBNET]->(s)`

	// Fingerprint fields (product, version, ...) are only overwritten by a probed observation
	// (-sV). A table-based guess from a plain SYN scan must not erase probed data.
	qUpsertServices = `
UNWIND $rows AS row
MERGE (s:Service {id: row.id})
SET s.protocol = row.protocol,
    s.port = row.port,
    s.reason = row.reason,
    s.reason_ttl = row.reason_ttl,
    s.last_seen = $last_seen,
    s.name = CASE WHEN row.probed OR s.name IS NULL THEN row.name ELSE s.name END,
    s.detection_method = CASE WHEN row.probed OR s.detection_method IS NULL THEN row.method ELSE s.detection_method END,
    s.confidence = CASE WHEN row.probed OR s.confidence IS NULL THEN row.confidence ELSE s.confidence END,
    s.product = CASE WHEN row.probed THEN row.product ELSE s.product END,
    s.version = CASE WHEN row.probed THEN row.version ELSE s.version END,
    s.extra_info = CASE WHEN row.probed THEN row.extra_info ELSE s.extra_info END,
    s.os_type = CASE WHEN row.probed THEN row.os_type ELSE s.os_type END,
    s.device_type = CASE WHEN row.probed THEN row.device_type ELSE s.device_type END,
    s.hostname = CASE WHEN row.probed THEN row.hostname ELSE s.hostname END,
    s.tunnel = CASE WHEN row.probed THEN row.tunnel ELSE s.tunnel END
WITH s
MATCH (h:Host {id: $host_id})
MERGE (h)-[:EXPOSES]->(s)`

	qClearSoftware = `
MATCH (s:Service)-[r:RUNS]->(:Software)
WHERE s.id IN $service_ids
DELETE r`

	qUpsertSoftware = `
UNWIND $rows AS row
MATCH (s:Service {id: row.service_id})
MERGE (c:Software {cpe: row.cpe})
SET c.vendor = row.vendor, c.product = row.product, c.version = row.version
MERGE (s)-[:RUNS]->(c)`

	qClearOS = `
MATCH (:Host {id: $host_id})-[r:RUNS_OS]->(:OperatingSystem)
DELETE r`

	qUpsertOS = `
UNWIND $rows AS row
MATCH (h:Host {id: $host_id})
MERGE (o:OperatingSystem {id: row.id})
SET o.cpe = row.cpe, o.vendor = row.vendor, o.family = row.family,
    o.generation = row.generation, o.kind = row.kind
MERGE (h)-[r:RUNS_OS]->(o)
SET r.match_name = row.match_name, r.accuracy = row.accuracy, r.last_seen = $last_seen`

	qPruneIPs = `
MATCH (h:Host {id: $host_id})-[r:HAS_IP]->(ip:IPAddress)-[:IN_SUBNET]->(s:Subnet)
WHERE s.cidr IN $scanned_cidrs AND NOT (ip.address IN $current_ips)
DELETE r`

	qPruneServices = `
MATCH (h:Host {id: $host_id})-[:EXPOSES]->(s:Service)
WHERE s.protocol = $protocol
  AND any(rg IN $ranges WHERE s.port >= rg.lo AND s.port <= rg.hi)
  AND NOT (s.port IN $keep_ports)
DETACH DELETE s`

	qUpsertHops = `
UNWIND $hops AS hop
MERGE (a:IPAddress {address: hop.src})
SET a.version = hop.src_version, a.is_private = hop.src_private
MERGE (b:IPAddress {address: hop.dst})
SET b.version = hop.dst_version, b.is_private = hop.dst_private
MERGE (a)-[r:NEXT_HOP]->(b)
SET r.ttl = hop.ttl, r.rtt_ms = hop.rtt_ms, r.last_seen = $last_seen`
)
