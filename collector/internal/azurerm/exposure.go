// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurerm

import (
	"slices"
	"sort"
	"strings"

	"siperal.com/itopsy/collector/internal/netports"
)

// Ports open to the internet, from network security group rules.
//
// Azure evaluates inbound rules by priority (lowest number first); the
// first match decides. The default rules deny the internet, so only custom
// Allow rules open anything, minus Deny rules of a lower number. A NIC with
// both its own and its subnet's NSG needs both to allow. Without any NSG, a
// Basic public IP is open and a Standard one is closed.

func protocols(p string) []string {
	switch strings.ToLower(p) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	case "*", "any", "":
		return []string{"tcp", "udp"}
	}
	return nil // icmp, esp, ah
}

// openPorts is what an NSG lets in from the internet.
func openPorts(n NSG) netports.Set {
	rules := slices.Clone(n.Rules)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	open := netports.Set{}
	denied := map[string][]netports.Span{} // decided by an earlier (lower number) deny
	for _, r := range rules {
		if !strings.EqualFold(r.Direction, "Inbound") || !netports.FromInternet(r.Sources) {
			continue
		}
		for _, proto := range protocols(r.Protocol) {
			for _, sp := range netports.Parse(r.Ports, false) {
				if strings.EqualFold(r.Access, "Deny") {
					denied[proto] = append(denied[proto], sp)
					continue
				}
				add := []netports.Span{sp}
				for _, d := range denied[proto] {
					add = netports.Subtract(add, d)
				}
				open.Add(proto, add...)
			}
		}
	}
	return open
}

// exposure is what reaches one public address: through the NSGs present
// (each must allow), or the public IP's default without any.
func exposure(nsgs []NSG, basicSKU bool) netports.Set {
	if len(nsgs) == 0 {
		if basicSKU {
			return netports.All()
		}
		return netports.Set{}
	}
	set := openPorts(nsgs[0])
	for _, n := range nsgs[1:] {
		set = netports.IntersectSets(set, openPorts(n))
	}
	return set
}
