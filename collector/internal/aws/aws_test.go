// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package aws

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *Snapshot {
	t.Helper()
	f, err := os.Open("testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseRejects(t *testing.T) {
	for _, doc := range []string{`{}`, `{"format":"itopsy-aws","version":9,"account":{"id":"123456789012"}}`, `{"format":"itopsy-aws","version":1,"account":{"id":"12"}}`, `[`} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

func TestBuild(t *testing.T) {
	g := build(load(t))
	count := map[string]int{}
	for _, n := range g.nodes {
		count[n.label]++
	}
	want := map[string]int{"AWSAccount": 1, "AWSVPC": 1, "AWSSubnet": 2, "AWSSecurityGroup": 2, "AWSInstance": 2,
		"AWSIAMUser": 3, "AWSIAMGroup": 1, "AWSIAMRole": 4, "AWSIAMPolicy": 1, "AWSS3Bucket": 2}
	for l, n := range want {
		if count[l] != n {
			t.Errorf("%s: %d, want %d", l, count[l], n)
		}
	}
	p := func(id string) map[string]any { return g.nodes[id].props }
	sg := p("arn:aws:ec2:eu-west-1:123456789012:security-group/sg-web")
	if !slices.Equal(sg["open_ports"].([]string), []string{"tcp/22", "tcp/443"}) || sg["open_all"] != false {
		t.Errorf("sg-web = %v", sg)
	}
	if alice := p("arn:aws:iam::123456789012:user/alice"); alice["admin"] != true || !slices.Contains(alice["privileged_via"].([]string), "group admins") || alice["name"] != "ALICE@123456789012" {
		t.Errorf("alice = %v", alice)
	}
	if ci := p("arn:aws:iam::123456789012:user/ci"); ci["admin"] != false || ci["escalate"] != true {
		t.Errorf("ci = %v", ci)
	}
	if r := p("arn:aws:iam::123456789012:role/vendor-audit"); !slices.Equal(r["trust_accounts"].([]string), []string{"999988887777"}) || r["trust_external_id"] != true || r["admin"] != true {
		t.Errorf("vendor-audit = %v", r)
	}
	if r := p("arn:aws:iam::123456789012:role/open"); r["trust_anyone"] != true {
		t.Errorf("open = %v", r)
	}
	if i := p("arn:aws:ec2:eu-west-1:123456789012:instance/i-web"); i["imds_v1"] != true || !slices.Equal(i["ips"].([]string), []string{"10.0.1.5", "203.0.113.10"}) {
		t.Errorf("i-web = %v", i)
	}
	if b := p("arn:aws:s3:::public-site"); b["public"] != true {
		t.Errorf("public-site = %v", b)
	}
	if !slices.Equal(g.stubs, []string{"999988887777"}) {
		t.Errorf("stubs = %v", g.stubs)
	}
	var edges []string
	for _, e := range g.edges {
		if e.kind != "AWSContains" {
			edges = append(edges, e.kind+" "+e.from[strings.LastIndexAny(e.from, "/:")+1:]+" -> "+e.to[strings.LastIndexAny(e.to, "/:")+1:])
		}
	}
	for _, w := range []string{"AWSMemberOf alice -> admins", "AWSCanAssume alice -> deployer", "AWSCanAssume 123456789012 -> deployer",
		"AWSCanAssume 999988887777 -> vendor-audit", "AWSInstanceRole i-web -> web", "AWSHasSecurityGroup i-db -> sg-db",
		"AWSAttachedPolicy admins -> AdministratorAccess", "AWSInSubnet i-web -> subnet-pub", "AWSInVPC sg-web -> vpc-1"} {
		if !slices.Contains(edges, w) {
			t.Errorf("missing edge %q in %v", w, edges)
		}
	}
}

func TestOpenToInternet(t *testing.T) {
	ports, all := openToInternet(SecurityGroup{Ingress: []Rule{{Protocol: "-1", FromPort: -1, ToPort: -1, CIDRs: []string{"0.0.0.0/0"}}, {Protocol: "udp", FromPort: 1000, ToPort: 2000, IPv6CIDRs: []string{"::/0"}}, {Protocol: "tcp", FromPort: 22, ToPort: 22, CIDRs: []string{"10.0.0.0/8"}}}})
	if !all || !slices.Equal(ports, []string{"all", "udp/1000-2000"}) {
		t.Errorf("%v %v", ports, all)
	}
}

func TestReadFailures(t *testing.T) {
	f := readFailures(&Snapshot{Errors: []string{"ec2:DescribeVpcs ap-east-1: UnauthorizedOperation: x", "s3:ListBuckets: AccessDenied: y"}})
	if !slices.Equal(f.regions, []string{"ap-east-1"}) || !f.s3 || f.iam {
		t.Errorf("%+v", f)
	}
}
