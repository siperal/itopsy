// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"fmt"
	"net/netip"
	"strings"

	"siperal.com/itopsy/collector/pkg/host"
)

func buildPlan(run *NmapRun, host host.Host, opts IngestOptions) (*runPlan, []string) {
	var warns []string
	p := &runPlan{Start: run.Start, Finished: run.RunStats.Finished.Time}
	if p.Finished == 0 {
		p.Finished = run.Start
	}

	prefixes := opts.Subnets
	if len(prefixes) == 0 {
		prefixes = parseTargetPrefixes(run.Args)
	}
	p.Subnets = uniqueMasked(prefixes)
	if len(p.Subnets) == 0 {
		warns = append(warns, "no target CIDR available (opts.Subnets empty, none in args): hosts are not linked to subnets")
	}

	p.Protocol = strings.ToLower(strings.TrimSpace(run.ScanInfo.Protocol))
	if p.Protocol != "" && strings.TrimSpace(run.ScanInfo.Services) != "" {
		r, err := parsePortRanges(run.ScanInfo.Services)
		if err != nil {
			warns = append(warns, "scan_info.services unparsable, stale services will not be pruned: "+err.Error())
		} else {
			p.Scanned = r
		}
	}

	seen := map[netip.Addr]bool{}
	hopSeen := map[[2]netip.Addr]bool{}
	for i := range run.Hosts {
		h := &run.Hosts[i]
		if !strings.EqualFold(h.Status.State, "up") {
			continue
		}
		hp, w := buildHostPlan(h, p, host)
		warns = append(warns, w...)
		if hp == nil {
			continue
		}
		if seen[hp.IP] {
			warns = append(warns, fmt.Sprintf("duplicate host entry for %s in run, ignoring later one", hp.IP))
			continue
		}
		seen[hp.IP] = true
		p.Hosts = append(p.Hosts, hp)

		for _, e := range buildHopEdges(h.Trace.Hops) {
			k := [2]netip.Addr{e.From, e.To}
			if !hopSeen[k] {
				hopSeen[k] = true
				p.Hops = append(p.Hops, e)
			}
		}
	}
	return p, warns
}

func buildHostPlan(h *NmapHost, p *runPlan, host host.Host) (*hostPlan, []string) {
	var warns []string
	hp := &hostPlan{LastSeen: h.EndTime, Reason: h.Status.Reason}
	if hp.LastSeen == 0 {
		hp.LastSeen = p.Finished
	}

	for _, a := range h.Addresses {
		switch strings.ToLower(a.AddrType) {
		case "ipv4", "ipv6":
			ip, err := netip.ParseAddr(strings.TrimSpace(a.Addr))
			if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
				warns = append(warns, fmt.Sprintf("invalid IP %q, address ignored", a.Addr))
				continue
			}
			ip = ip.WithZone("").Unmap()
			if !hp.IP.IsValid() {
				hp.IP = ip
			} else if hp.IP != ip {
				warns = append(warns, fmt.Sprintf("host %s reports extra address %s, ignored", hp.IP, ip))
			}
		case "mac":
			if mac, local, ok := normalizeMAC(a.Addr); ok {
				hp.MAC, hp.MACLocal, hp.Vendor = mac, local, strings.TrimSpace(a.Vendor)
			} else {
				warns = append(warns, fmt.Sprintf("invalid MAC %q, ignored", a.Addr))
			}
		}
	}
	if !hp.IP.IsValid() {
		return nil, append(warns, "host without usable IP address skipped")
	}
	if hp.IP.IsLoopback() {
		hp.hostId = host.ID // the agent scanned itself
	}

	hp.Hostnames = hostnames(h.Hostnames)
	hp.Subnet = mostSpecific(hp.IP, p.Subnets)
	if h.Distance.Value > 0 {
		hp.Distance = h.Distance.Value
	}
	if h.Uptime.Seconds > 0 {
		hp.Uptime = h.Uptime.Seconds
	}
	hp.OS, hp.OSName, hp.OSAccuracy = buildOSRows(h.OS.Matches)
	hp.SMBSigning = smbSigning(h.HostScripts)

	for _, pt := range h.Ports {
		proto := strings.ToLower(pt.Protocol)
		state := strings.ToLower(pt.State.State)
		if pt.ID < 1 || pt.ID > 65535 {
			continue
		}
		// open|filtered says nothing definite: protect the stored edge from pruning.
		if proto == p.Protocol && strings.Contains(state, "open") {
			hp.KeepPorts = append(hp.KeepPorts, pt.ID)
		}
		if state != "open" || (proto != "tcp" && proto != "udp" && proto != "sctp") {
			continue
		}
		if hp.DeviceType == "" {
			hp.DeviceType = strings.TrimSpace(pt.Service.DeviceType)
		}
		hp.Services = append(hp.Services, servicePlan{
			Protocol:  proto,
			Port:      pt.ID,
			Reason:    pt.State.Reason,
			ReasonTTL: pt.State.ReasonTTL,
			Svc:       pt.Service,
			Probed:    strings.EqualFold(pt.Service.Method, "probed"),
		})
	}
	return hp, warns
}

func buildServiceRows(h *hostPlan) (rows, probedIDs, swRows []any) {
	for _, s := range h.Services {
		sid := serviceID(h.id, s.Protocol, s.Port)
		sv := s.Svc
		rows = append(rows, map[string]any{
			"id": sid, "protocol": s.Protocol, "port": int64(s.Port),
			"reason": nilIfEmpty(s.Reason), "reason_ttl": int64(s.ReasonTTL), "probed": s.Probed,
			"name": nilIfEmpty(sv.Name), "product": nilIfEmpty(sv.Product), "version": nilIfEmpty(sv.Version),
			"extra_info": nilIfEmpty(sv.ExtraInfo), "os_type": nilIfEmpty(sv.OSType),
			"device_type": nilIfEmpty(sv.DeviceType), "hostname": nilIfEmpty(sv.Hostname),
			"tunnel": nilIfEmpty(sv.Tunnel), "method": nilIfEmpty(sv.Method),
			"confidence": nilIfZero(int64(sv.Confidence)),
		})
		if !s.Probed {
			continue
		}
		probedIDs = append(probedIDs, sid)
		for _, c := range sv.CPEs {
			if ci, ok := parseCPE(c); ok && ci.Part == "a" {
				swRows = append(swRows, map[string]any{
					"service_id": sid, "cpe": c, "vendor": ci.Vendor,
					"product": ci.Product, "version": nilIfEmpty(ci.Version),
				})
			}
		}
	}
	return rows, probedIDs, swRows
}

func buildOSPlanRows(h *hostPlan) []any {
	rows := make([]any, 0, len(h.OS))
	for _, o := range h.OS {
		rows = append(rows, map[string]any{
			"id": o.ID, "cpe": nilIfEmpty(o.CPE), "vendor": nilIfEmpty(o.Vendor),
			"family": nilIfEmpty(o.Family), "generation": nilIfEmpty(o.Generation),
			"kind": nilIfEmpty(o.Type), "match_name": o.MatchName, "accuracy": int64(o.Accuracy),
		})
	}
	return rows
}

// hostnames returns the distinct, lower-case DNS names of a host. A name
// that is just the IP address (a "user" target given as an address) is not
// a name.
func hostnames(in []NmapHostname) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range in {
		n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h.Name)), ".")
		if n == "" || seen[n] {
			continue
		}
		if _, err := netip.ParseAddr(n); err == nil {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
