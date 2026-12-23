// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcp

import (
	"slices"
	"sort"
	"strings"

	"siperal.com/itopsy/collector/internal/netports"
)

// Ports open to the internet, from VPC firewall rules.
//
// Ingress rules apply to an instance on the rule's network when they have no
// target, or a target tag the instance has, or a target service account it
// runs as. They are evaluated by priority (lowest number first), a deny
// winning over an allow of the same priority; the implied rule denies the
// rest. Hierarchical firewall policies are not read.

func protocolsOf(p string) []string {
	switch strings.ToLower(p) {
	case "tcp", "6":
		return []string{"tcp"}
	case "udp", "17":
		return []string{"udp"}
	case "all":
		return []string{"tcp", "udp"}
	}
	return nil
}

func applies(f Firewall, in Instance) bool {
	if f.Disabled || !strings.EqualFold(f.Direction, "INGRESS") || f.Project != in.Project || !slices.Contains(in.Networks, f.Network) {
		return false
	}
	if len(f.TargetTags) == 0 && len(f.TargetSAs) == 0 {
		return true
	}
	for _, t := range f.TargetTags {
		if slices.Contains(in.Tags, t) {
			return true
		}
	}
	for _, sa := range f.TargetSAs {
		for _, a := range in.ServiceAccounts {
			if strings.EqualFold(a.Email, sa) {
				return true
			}
		}
	}
	return false
}

// exposure is what reaches an instance from the internet through the rules.
func exposure(in Instance, firewalls []Firewall) netports.Set {
	var rules []Firewall
	for _, f := range firewalls {
		if applies(f, in) && netports.FromInternet(f.SourceRanges) {
			rules = append(rules, f)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return len(rules[i].Denied) > 0 && len(rules[j].Denied) == 0
	})
	open := netports.Set{}
	denied := map[string][]netports.Span{}
	for _, f := range rules {
		for _, d := range f.Denied {
			for _, proto := range protocolsOf(d.Protocol) {
				denied[proto] = append(denied[proto], netports.Parse(d.Ports, true)...)
			}
		}
		for _, a := range f.Allowed {
			for _, proto := range protocolsOf(a.Protocol) {
				add := netports.Parse(a.Ports, true)
				for _, d := range denied[proto] {
					add = netports.Subtract(add, d)
				}
				open.Add(proto, add...)
			}
		}
	}
	return open
}
