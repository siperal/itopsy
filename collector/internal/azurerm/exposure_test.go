// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurerm

import (
	"slices"
	"testing"
)

func rule(prio int, access, proto string, src string, ports ...string) NSGRule {
	return NSGRule{Name: "r", Priority: prio, Direction: "Inbound", Access: access, Protocol: proto, Sources: []string{src}, Ports: ports}
}

func TestExposure(t *testing.T) {
	web := NSG{Rules: []NSGRule{
		rule(100, "Allow", "Tcp", "*", "22"),
		rule(110, "Allow", "Tcp", "Internet", "80", "443"),
		rule(120, "Allow", "Tcp", "10.0.0.0/8", "3389"), // not from the internet
		rule(130, "Allow", "Udp", "Any", "1000-2000"),
		{Name: "out", Priority: 140, Direction: "Outbound", Access: "Allow", Protocol: "*", Sources: []string{"*"}, Ports: []string{"*"}},
	}}
	if got := exposure([]NSG{web}, false).Strings(); !slices.Equal(got, []string{"tcp/22", "tcp/80", "tcp/443", "udp/1000-2000"}) {
		t.Errorf("web = %v", got)
	}
	// A deny with a lower number wins; a deny after the allow does not.
	deny := NSG{Rules: []NSGRule{rule(100, "Deny", "*", "*", "22"), rule(200, "Allow", "*", "*", "*"), rule(300, "Deny", "Tcp", "*", "443")}}
	if got := exposure([]NSG{deny}, false).Strings(); !slices.Equal(got, []string{"tcp/0-21", "tcp/23-65535", "udp/0-21", "udp/23-65535"}) {
		t.Errorf("deny = %v", got)
	}
	// NIC and subnet NSG: both must allow.
	if got := exposure([]NSG{web, {Rules: []NSGRule{rule(100, "Allow", "Tcp", "*", "443-8443")}}}, false).Strings(); !slices.Equal(got, []string{"tcp/443"}) {
		t.Errorf("both = %v", got)
	}
	// No NSG: Basic is open, Standard closed.
	if got := exposure(nil, true).Strings(); !slices.Equal(got, []string{"all"}) {
		t.Errorf("basic = %v", got)
	}
	if got := exposure(nil, false).Strings(); len(got) != 0 {
		t.Errorf("standard = %v", got)
	}
}
