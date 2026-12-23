// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"reflect"
	"testing"

	"siperal.com/itopsy/collector/pkg/host"
)

func TestXMLHostnamesReachThePlan(t *testing.T) {
	xml := `<?xml version="1.0"?>
<nmaprun args="nmap -sV 10.0.0.0/24" start="1700000000">
  <host endtime="1700000100"><status state="up" reason="arp-response"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames>
      <hostname name="10.0.0.5" type="user"/>
      <hostname name="DC01.Lab.Local." type="PTR"/>
      <hostname name="dc01.lab.local" type="PTR"/>
    </hostnames>
  </host>
  <runstats><finished time="1700000200"/></runstats>
</nmaprun>`
	run, err := ParseXML([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := buildPlan(&run, host.Host{ID: "agent-01"}, IngestOptions{})
	if len(p.Hosts) != 1 {
		t.Fatalf("want 1 host, got %d", len(p.Hosts))
	}
	if got, want := p.Hosts[0].Hostnames, []string{"dc01.lab.local"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("hostnames = %v, want %v", got, want)
	}
}
