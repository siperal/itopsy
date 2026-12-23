// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package correlate

import (
	"reflect"
	"testing"
)

func TestMatchByFQDN(t *testing.T) {
	cs := []Computer{{ID: "S-1", Name: "WS01.LAB.LOCAL"}}
	ds := []Device{{ID: "ws01.lab.local", Hostname: "ws01.lab.local"}}
	hs := []Host{{ID: "h1", Hostnames: []string{"ws01.lab.local"}}}
	r := Match(cs, ds, hs)
	if want := []Link{{"S-1", "ws01.lab.local", "fqdn"}}; !reflect.DeepEqual(r.ComputerDevice, want) {
		t.Fatalf("computer-device %v, want %v", r.ComputerDevice, want)
	}
	if want := []Link{{"S-1", "h1", "fqdn"}}; !reflect.DeepEqual(r.ComputerHost, want) {
		t.Fatalf("computer-host %v, want %v", r.ComputerHost, want)
	}
}

func TestMatchShortName(t *testing.T) {
	// Windows agents report the NetBIOS name ("WS01"), AD the FQDN.
	cs := []Computer{{ID: "S-1", Name: "WS01.LAB.LOCAL"}, {ID: "S-2", Name: "DC01.LAB.LOCAL"}}
	ds := []Device{{ID: "WS01", Hostname: "WS01"}}
	r := Match(cs, ds, nil)
	if want := []Link{{"S-1", "WS01", "hostname"}}; !reflect.DeepEqual(r.ComputerDevice, want) {
		t.Fatalf("got %v, want %v", r.ComputerDevice, want)
	}
}

func TestNoMatchWhenFQDNsDiffer(t *testing.T) {
	cs := []Computer{{ID: "S-1", Name: "WEB01.LAB.LOCAL"}}
	hs := []Host{{ID: "h1", Hostnames: []string{"web01.dmz.example.com"}}}
	ds := []Device{{ID: "d1", Hostname: "web01.dmz.example.com"}}
	r := Match(cs, ds, hs)
	if len(r.ComputerHost) != 0 || len(r.ComputerDevice) != 0 {
		t.Fatalf("different FQDNs linked: %+v", r)
	}
}

func TestNoMatchWhenShortNameIsAmbiguous(t *testing.T) {
	// Two domains, same computer name: a bare "web01" is not placeable.
	cs := []Computer{{ID: "S-1", Name: "WEB01.LAB.LOCAL"}, {ID: "S-2", Name: "WEB01.CORP.LOCAL"}}
	ds := []Device{{ID: "web01", Hostname: "web01"}}
	if r := Match(cs, ds, nil); len(r.ComputerDevice) != 0 {
		t.Fatalf("ambiguous short name linked: %v", r.ComputerDevice)
	}
	// Two devices with the same bare name are ambiguous as well.
	cs = cs[:1]
	ds = []Device{{ID: "a", Hostname: "web01"}, {ID: "b", Hostname: "WEB01"}}
	if r := Match(cs, ds, nil); len(r.ComputerDevice) != 0 {
		t.Fatalf("ambiguous devices linked: %v", r.ComputerDevice)
	}
}

func TestMultiHomedHostLinksTwice(t *testing.T) {
	cs := []Computer{{ID: "S-1", Name: "SQL01.LAB.LOCAL"}}
	hs := []Host{
		{ID: "h1", Hostnames: []string{"sql01.lab.local"}},
		{ID: "h2", Hostnames: []string{"sql01.lab.local"}},
	}
	if r := Match(cs, nil, hs); len(r.ComputerHost) != 2 {
		t.Fatalf("want both interfaces linked, got %v", r.ComputerHost)
	}
}

func TestStubAndAddressNamesIgnored(t *testing.T) {
	cs := []Computer{{ID: "S-1", Name: "10.0.0.5"}}
	hs := []Host{{ID: "h1", Hostnames: []string{"10.0.0.5"}}}
	if r := Match(cs, nil, hs); len(r.ComputerHost) != 0 {
		t.Fatalf("addresses treated as names: %v", r.ComputerHost)
	}
}

func TestSAMAccountFallback(t *testing.T) {
	cs := []Computer{{ID: "S-1", SAMAccount: "FILE01$"}}
	ds := []Device{{ID: "file01", Hostname: "file01"}}
	if r := Match(cs, ds, nil); len(r.ComputerDevice) != 1 || r.ComputerDevice[0].Method != "hostname" {
		t.Fatalf("got %v", r.ComputerDevice)
	}
}

func TestHostDeviceByUniqueIP(t *testing.T) {
	ds := []Device{
		{ID: "a", IPs: []string{"10.0.0.5", "172.17.0.1"}},
		{ID: "b", IPs: []string{"10.0.0.6", "172.17.0.1"}},
	}
	hs := []Host{
		{ID: "h5", IPs: []string{"10.0.0.5"}},
		{ID: "hdocker", IPs: []string{"172.17.0.1"}},
	}
	r := Match(nil, ds, hs)
	if want := []Link{{"h5", "a", "ip"}}; !reflect.DeepEqual(r.HostDevice, want) {
		t.Fatalf("got %v, want %v", r.HostDevice, want)
	}
}

func TestInterfaceIPs(t *testing.T) {
	in := "eth0:aa:bb:cc:dd:ee:ff:10.0.0.5, eth0:aa:bb:cc:dd:ee:ff:fe80::1, " +
		"eth0:aa:bb:cc:dd:ee:ff:2001:db8::5, tun0::10.8.0.2, lo:00:00:00:00:00:00:127.0.0.1, garbage"
	got := InterfaceIPs(in)
	want := []string{"10.0.0.5", "2001:db8::5", "10.8.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
