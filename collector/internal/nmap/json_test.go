// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import "testing"

const sampleXML = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.0/24" start="1700000000" version="7.94">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<host starttime="1700000001" endtime="1700000005"><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="10.0.0.5" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/>
<service name="ssh" product="OpenSSH" version="9.0" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.0</cpe></service></port></ports>
</host>
<runstats><finished time="1700000010"/><hosts up="1" down="255" total="256"/></runstats>
</nmaprun>`

func TestParseXML(t *testing.T) {
	run, err := ParseXML([]byte(sampleXML))
	if err != nil {
		t.Fatal(err)
	}
	if run.Start != 1700000000 || run.RunStats.Finished.Time != 1700000010 {
		t.Fatalf("timestamps: %+v", run)
	}
	if len(run.Hosts) != 1 || len(run.Hosts[0].Ports) != 1 {
		t.Fatalf("hosts/ports not parsed: %+v", run.Hosts)
	}
	if run.Hosts[0].Ports[0].Service.Product != "OpenSSH" {
		t.Fatalf("service: %+v", run.Hosts[0].Ports[0].Service)
	}
	if run.ScanInfo.Protocol != "tcp" {
		t.Fatalf("scaninfo: %+v", run.ScanInfo)
	}
}

func TestSMBSigningFromXML(t *testing.T) {
	raw := []byte(`<?xml version="1.0"?>
<nmaprun args="nmap -A 10.0.0.0/24" start="1700000000">
  <host><status state="up" reason="syn-ack"/><address addr="10.0.0.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds"/></port></ports>
    <hostscript><script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    Message signing enabled but not required"/></hostscript>
  </host>
</nmaprun>`)
	run, err := ParseXML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Hosts) != 1 || smbSigning(run.Hosts[0].HostScripts) != "enabled" {
		t.Fatalf("hosts=%+v", run.Hosts)
	}
	for out, want := range map[string]string{
		"3:1:1: Message signing enabled and required": "required",
		"2:0:2: Message signing disabled":             "disabled",
	} {
		if got := smbSigning([]NmapScript{{ID: "smb2-security-mode", Output: out}}); got != want {
			t.Errorf("%q = %q", out, got)
		}
	}
	if got := smbSigning([]NmapScript{{ID: "smb-security-mode", Output: "account_used: guest\n  message_signing: disabled (dangerous, but default)"}}); got != "disabled" {
		t.Errorf("smbv1 = %q", got)
	}
	if got := smbSigning(nil); got != "" {
		t.Errorf("no scripts = %q", got)
	}
}
