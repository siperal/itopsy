// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// parseTargetPrefixes extracts CIDR targets from an nmap command line. Best effort: hostnames,
// ranges (10.0.0-3.*) and -iL files are not resolvable from args alone.
func parseTargetPrefixes(args string) []netip.Prefix {
	var out []netip.Prefix
	skipNext := false
	for _, f := range strings.Fields(args) {
		if skipNext {
			skipNext = false
			continue
		}
		if f == "--exclude" || f == "--excludefile" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(f, "-") {
			continue
		}
		if pf, err := netip.ParsePrefix(f); err == nil {
			out = append(out, pf)
		}
	}
	return out
}

func uniqueMasked(in []netip.Prefix) []netip.Prefix {
	set := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		m := p.Masked()
		if !set[m] {
			set[m] = true
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func mostSpecific(ip netip.Addr, prefixes []netip.Prefix) string {
	best := -1
	var cidr string
	for _, p := range prefixes {
		if p.Contains(ip) && p.Bits() > best {
			best, cidr = p.Bits(), p.String()
		}
	}
	return cidr
}

func parsePortRanges(s string) ([]portRange, error) {
	var out []portRange
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		loS, hiS, isRange := strings.Cut(tok, "-")
		lo, err := strconv.Atoi(loS)
		if err != nil {
			return nil, fmt.Errorf("bad token %q", tok)
		}
		hi := lo
		if isRange {
			if hi, err = strconv.Atoi(hiS); err != nil {
				return nil, fmt.Errorf("bad token %q", tok)
			}
		}
		if lo < 0 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("out-of-range token %q", tok)
		}
		out = append(out, portRange{lo, hi})
	}
	return out, nil
}

// normalizeMAC returns the lowercase colon form. Group/multicast MACs are rejected (never a NIC
// identity). The locally-administered flag marks likely randomised MACs (unstable identity).
func normalizeMAC(s string) (mac string, locallyAdministered bool, ok bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 || hw[0]&1 == 1 {
		return "", false, false
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
		}
	}
	if allZero {
		return "", false, false
	}
	return hw.String(), hw[0]&2 != 0, true
}

type cpeInfo struct{ Part, Vendor, Product, Version string }

// parseCPE handles nmap's CPE 2.2 URI form (cpe:/a:vendor:product:version) and CPE 2.3 (cpe:2.3:a:...).
func parseCPE(s string) (cpeInfo, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	var f []string
	switch {
	case len(parts) >= 3 && parts[0] == "cpe" && parts[1] == "2.3":
		f = parts[2:]
	case len(parts) >= 3 && parts[0] == "cpe" && strings.HasPrefix(parts[1], "/"):
		f = append([]string{strings.TrimPrefix(parts[1], "/")}, parts[2:]...)
	default:
		return cpeInfo{}, false
	}
	if len(f) < 3 || f[0] == "" || f[1] == "" || f[2] == "" {
		return cpeInfo{}, false
	}
	un := func(v string) string {
		if d, err := url.PathUnescape(v); err == nil {
			return d
		}
		return v
	}
	ci := cpeInfo{Part: f[0], Vendor: un(f[1]), Product: un(f[2])}
	if len(f) > 3 && f[3] != "*" && f[3] != "-" {
		ci.Version = un(f[3])
	}
	return ci, true
}

// buildOSRows keeps every match tied for the best accuracy (no arbitrary threshold).
func buildOSRows(matches []NmapOSMatch) (rows []osRow, topName string, topAcc int) {
	for _, m := range matches {
		if m.Accuracy > topAcc {
			topAcc = m.Accuracy
		}
	}
	if topAcc == 0 {
		return nil, "", 0
	}
	seen := map[string]bool{}
	for _, m := range matches {
		if m.Accuracy != topAcc {
			continue
		}
		if topName == "" {
			topName = m.Name
		}
		for _, c := range m.Classes {
			add := func(id, cpe string) {
				if id == "" || seen[id] {
					return
				}
				seen[id] = true
				rows = append(rows, osRow{ID: id, CPE: cpe, Vendor: c.Vendor, Family: c.Family,
					Generation: c.Generation, Type: c.Type, MatchName: m.Name, Accuracy: m.Accuracy})
			}
			hasCPE := false
			for _, cpe := range c.CPEs {
				if ci, ok := parseCPE(cpe); ok && ci.Part == "o" {
					add(cpe, cpe)
					hasCPE = true
				}
			}
			if !hasCPE && m.Name != "" {
				add("nmap:"+m.Name, "")
			}
		}
	}
	return rows, topName, topAcc
}

// buildHopEdges links consecutive responding hops. Gaps (silent hops) break the chain rather than
// inventing adjacency.
func buildHopEdges(hops []NmapHop) []hopEdge {
	type hop struct {
		ttl int
		ip  netip.Addr
		rtt *float64
	}
	var hs []hop
	for _, h := range hops {
		ip, err := netip.ParseAddr(strings.TrimSpace(h.IPAddr))
		if err != nil || h.TTL < 1 {
			continue
		}
		hh := hop{ttl: h.TTL, ip: ip.WithZone("").Unmap()}
		if v, err := strconv.ParseFloat(strings.TrimSpace(h.RTT), 64); err == nil {
			hh.rtt = &v
		}
		hs = append(hs, hh)
	}
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].ttl < hs[j].ttl })
	var out []hopEdge
	for i := 1; i < len(hs); i++ {
		if hs[i].ttl == hs[i-1].ttl+1 && hs[i].ip != hs[i-1].ip {
			out = append(out, hopEdge{From: hs[i-1].ip, To: hs[i].ip, TTL: hs[i].ttl, RTT: hs[i].rtt})
		}
	}
	return out
}

// Host IDs are a deterministic hash of the identity anchor (MAC when known, else IP) with no
// run-scoped component. This is required for RenderCQL/AppendCQLLog, which cannot look up
// existing nodes: the same anchor must always hash to the same id so re-scans merge into the same
// Host node purely from the ID, without a database round trip. IngestNmapRun uses this only as a
// fallback when its live lookup (by MAC, then by IP) finds no existing host; the two paths are
// kept on the same scheme so a Host written live and one rendered to a .cql file for the same
// observation always agree on the node identity.
//
// Trade-off: an anchor is a fingerprint, not a guarantee of physical identity. If an IP is
// reassigned (DHCP) to a different device and neither observation carries a MAC, both paths will
// merge the new device into the old host's node. IngestNmapRun's live lookup narrows this window
// by preferring an actual MAC match when one exists; RenderCQL cannot narrow it at all.
//
// Loopback addresses exist on every machine, so a device's scan of itself is anchored to the
// device instead.
func (h *hostPlan) anchor() string {
	switch {
	case h.hostId != "":
		return "device:" + h.hostId
	case h.MAC != "":
		return "mac:" + h.MAC
	}
	return "ip:" + h.IP.String()
}

// Host IDs are deterministic (hash of the first anchor + run start) so retries and replays are
// stable, while an orphaned old host can never be "resurrected" by an unrelated new device.
func newHostID(anchor string) string {
	sum := sha256.Sum256([]byte(anchor))
	return "h_" + hex.EncodeToString(sum[:16])
}

func serviceID(hostID, proto string, port int) string {
	return hostID + "|" + proto + "|" + strconv.Itoa(port)
}

// smbSigning reads the SMB signing policy from nmap's host scripts:
// smb2-security-mode ("Message signing enabled and required") or, for SMBv1,
// smb-security-mode ("message_signing: required"). Empty when neither ran.
func smbSigning(scripts []NmapScript) string {
	var v1 string
	for _, s := range scripts {
		out := strings.ToLower(s.Output)
		switch s.ID {
		case "smb2-security-mode":
			switch {
			case strings.Contains(out, "enabled and required"):
				return "required"
			case strings.Contains(out, "enabled but not required"):
				return "enabled"
			case strings.Contains(out, "disabled"):
				return "disabled"
			}
		case "smb-security-mode":
			switch {
			case strings.Contains(out, "message_signing: required"):
				v1 = "required"
			case strings.Contains(out, "message_signing: disabled"):
				v1 = "disabled"
			case strings.Contains(out, "message_signing: supported"):
				v1 = "enabled"
			}
		}
	}
	return v1
}
