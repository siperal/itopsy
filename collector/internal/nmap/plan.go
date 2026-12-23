// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"fmt"
	"sort"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func writePlan(ctx context.Context, tx neo4j.ManagedTransaction, p *runPlan) (writeResult, error) {
	var res writeResult

	// Phase 1: resolve identities against the pre-run state. planStatements (below) emits the
	// subnet upsert and every per-host / pruning / topology statement from the resolved plan.
	for _, h := range p.Hosts {
		h.skip, h.id = false, ""
		var byID, byMAC, byIP *existingHost
		var err error
		if h.IP.IsLoopback() {
			// Every machine has this address: it says nothing about which one this is.
			if byID, err = findHost(ctx, tx, qFindByID, map[string]any{"id": newHostID(h.anchor())}); err != nil {
				return res, err
			}
		} else {
			if h.MAC != "" {
				if byMAC, err = findHost(ctx, tx, qFindByMAC, map[string]any{"mac": h.MAC}); err != nil {
					return res, err
				}
			}
			if byIP, err = findHost(ctx, tx, qFindByIP, map[string]any{"ip": h.IP.String()}); err != nil {
				return res, err
			}
		}

		var cur *existingHost
		switch {
		case byID != nil:
			cur = byID
		case byMAC != nil:
			cur = byMAC // MAC is the strongest identity
		case byIP != nil && (h.MAC == "" || byIP.MACs == 0):
			// Same IP and no conflicting MAC evidence: same host. This also promotes an IP-only
			// host once a MAC is finally observed. A different known MAC => IP was reassigned.
			cur = byIP
		}
		if cur != nil {
			h.id = cur.ID
			if cur.HasLastSeen && cur.LastSeen > h.LastSeen {
				h.skip = true
				res.warnings = append(res.warnings,
					fmt.Sprintf("host %s: observation (%d) older than stored state (%d), skipped", h.IP, h.LastSeen, cur.LastSeen))
			}
			continue
		}
		h.id = newHostID(h.anchor())
	}

	for _, s := range planStatements(p) {
		if err := exec(ctx, tx, s.query, s.params); err != nil {
			return res, fmt.Errorf("%s: %w", s.label, err)
		}
	}
	res.hostsWritten, res.hostsSkipped, res.servicesUpserted = planCounts(p)
	return res, nil

}

// planStatements is the single source of truth for what gets written for a run: both
// IngestNmapRun and RenderCQL call it on a plan whose host IDs are already resolved (the two
// differ only in how h.id got set — live lookup vs anchor hash — and in what happens to the
// resulting statements: executed, or rendered to text). Adding a field to the graph model means
// touching this function once, not once per consumer.
func planStatements(p *runPlan) []stmt {
	var out []stmt
	add := func(q string, params map[string]any, label string) {
		out = append(out, stmt{q, params, label})
	}

	var scannedCIDRs []any
	if len(p.Subnets) > 0 {
		rows := make([]any, 0, len(p.Subnets))
		for _, s := range p.Subnets {
			ver := int64(4)
			if s.Addr().Is6() {
				ver = 6
			}
			scannedCIDRs = append(scannedCIDRs, s.String())
			rows = append(rows, map[string]any{
				"cidr": s.String(), "network": s.Addr().String(),
				"prefix_len": int64(s.Bits()), "ip_version": ver,
			})
		}
		add(qUpsertSubnets, map[string]any{"subnets": rows, "finished": p.Finished}, "subnets")
	}

	agg := map[string]*hostAgg{}
	for _, h := range p.Hosts {
		if h.skip {
			continue
		}
		addHostStatements(add, h)
		a := agg[h.id]
		if a == nil {
			a = &hostAgg{ips: map[string]struct{}{}, keep: map[int]struct{}{}}
			agg[h.id] = a
		}
		a.ips[h.IP.String()] = struct{}{}
		for _, kp := range h.KeepPorts {
			a.keep[kp] = struct{}{}
		}
	}

	// Reconcile per host, after all of its entries are in (multi-IP hosts share one Host).
	// Host IDs are sorted so the statement order — and hence a rendered .cql file — is
	// reproducible across runs with the same input, not dependent on Go's map iteration order.
	ranges := make([]any, 0, len(p.Scanned))
	for _, r := range p.Scanned {
		ranges = append(ranges, map[string]any{"lo": int64(r.Lo), "hi": int64(r.Hi)})
	}
	ids := make([]string, 0, len(agg))
	for id := range agg {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := agg[id]
		if len(scannedCIDRs) > 0 {
			add(qPruneIPs, map[string]any{
				"host_id": id, "scanned_cidrs": scannedCIDRs, "current_ips": setToAny(a.ips),
			}, id+" (prune ips)")
		}
		if len(ranges) > 0 {
			keepInts := make([]int, 0, len(a.keep))
			for k := range a.keep {
				keepInts = append(keepInts, k)
			}
			sort.Ints(keepInts)
			keep := make([]any, len(keepInts))
			for i, k := range keepInts {
				keep[i] = int64(k)
			}
			add(qPruneServices, map[string]any{
				"host_id": id, "protocol": p.Protocol, "ranges": ranges, "keep_ports": keep,
			}, id+" (prune services)")
		}
	}

	if len(p.Hops) > 0 {
		rows := make([]any, 0, len(p.Hops))
		for _, e := range p.Hops {
			var rtt any
			if e.RTT != nil {
				rtt = *e.RTT
			}
			rows = append(rows, map[string]any{
				"src": e.From.String(), "src_version": ipVersion(e.From), "src_private": e.From.IsPrivate(),
				"dst": e.To.String(), "dst_version": ipVersion(e.To), "dst_private": e.To.IsPrivate(),
				"ttl": int64(e.TTL), "rtt_ms": rtt,
			})
		}
		add(qUpsertHops, map[string]any{"hops": rows, "last_seen": p.Finished}, "traceroute hops")
	}
	return out
}

// planCounts is derived straight from the resolved plan, independent of whether the statements it
// implies were actually executed or only rendered to text.
func planCounts(p *runPlan) (written, skipped, services int) {
	for _, h := range p.Hosts {
		if h.skip {
			skipped++
			continue
		}
		written++
		services += len(h.Services)
	}
	return
}

func addHostStatements(add func(q string, params map[string]any, label string), h *hostPlan) {
	ip := h.IP.String()

	if !h.IP.IsLoopback() { // loopback addresses are shared, all others have one owner
		add(qReleaseIP, map[string]any{"ip": ip, "host_id": h.id}, ip)
	}
	var lastBoot any
	if h.Uptime > 0 {
		lastBoot = h.LastSeen - h.Uptime // estimate, derived from epoch (nmap's string is local time)
	}

	var query string = qUpsertHost
	params := map[string]any{
		"host_id":          h.id,
		"last_seen":        h.LastSeen,
		"discovery_reason": nilIfEmpty(h.Reason),
		"distance":         nilIfZero(int64(h.Distance)),
		"uptime_seconds":   nilIfZero(h.Uptime),
		"last_boot_est":    lastBoot,
		"os_name":          nilIfEmpty(h.OSName),
		"os_accuracy":      nilIfZero(int64(h.OSAccuracy)),
		"device_type":      nilIfEmpty(h.DeviceType),
		"smb_signing":      nilIfEmpty(h.SMBSigning),
		"hostnames":        nil,
		"hostname":         nil,
		"ip":               ip,
		"ip_version":       ipVersion(h.IP),
		"ip_is_private":    h.IP.IsPrivate(),
	}
	// Only a scan that resolved names overwrites them (-n scans keep the old ones).
	if len(h.Hostnames) > 0 {
		names := make([]any, len(h.Hostnames))
		for i, n := range h.Hostnames {
			names[i] = n
		}
		params["hostnames"], params["hostname"] = names, h.Hostnames[0]
	}
	if len(h.hostId) > 0 {
		query = qUpsertHostWithDevice
		params["device_id"] = h.hostId
	}

	add(query, params, ip)

	if h.MAC != "" {
		add(qReleaseMAC, map[string]any{"mac": h.MAC, "host_id": h.id}, ip)
		add(qUpsertMAC, map[string]any{
			"host_id": h.id, "mac": h.MAC, "vendor": nilIfEmpty(h.Vendor),
			"locally_administered": h.MACLocal, "last_seen": h.LastSeen,
		}, ip)
	}
	if h.Subnet != "" {
		add(qLinkSubnet, map[string]any{"ip": ip, "cidr": h.Subnet}, ip)
	}

	if len(h.Services) > 0 {
		rows, probedIDs, swRows := buildServiceRows(h)
		add(qUpsertServices, map[string]any{"rows": rows, "host_id": h.id, "last_seen": h.LastSeen}, ip)
		if len(probedIDs) > 0 {
			add(qClearSoftware, map[string]any{"service_ids": probedIDs}, ip)
		}
		if len(swRows) > 0 {
			add(qUpsertSoftware, map[string]any{"rows": swRows}, ip)
		}
	}

	if len(h.OS) > 0 {
		add(qClearOS, map[string]any{"host_id": h.id}, ip)
		add(qUpsertOS, map[string]any{"rows": buildOSPlanRows(h), "host_id": h.id, "last_seen": h.LastSeen}, ip)
	}
}
