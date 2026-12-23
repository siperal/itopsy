// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package vex

import (
	"reflect"
	"testing"
)

func TestParseOpenVEX(t *testing.T) {
	doc := `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/1",
  "author": "Example Security",
  "timestamp": "2026-11-01T10:00:00Z",
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-1111", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
      "products": [{"@id": "pkg:deb/debian/openssl@3.0.11?arch=amd64"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "The affected function is never called."
    },
    {
      "vulnerability": {"name": "CVE-2026-2222"},
      "products": [{"@id": "https://example.com/product/app", "subcomponents": [{"@id": "pkg:npm/%40scope/lib@1.2.3"}]}],
      "status": "fixed",
      "timestamp": "2026-11-02T10:00:00Z"
    },
    {"vulnerability": {"name": "CVE-2026-3333"}, "products": [{"@id": "pkg:golang/x"}], "status": "bogus"},
    {"vulnerability": {"name": "CVE-2026-4444"}, "products": [{"@id": "https://not-a-purl"}], "status": "affected"}
  ]
}`
	got, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []Statement{
		{Vuln: "CVE-2026-1111", Product: "pkg:deb/debian/openssl@3.0.11", Status: NotAffected, Justification: "vulnerable_code_not_in_execute_path", Detail: "The affected function is never called.", Source: "Example Security", Timestamp: "2026-11-01T10:00:00Z"},
		{Vuln: "GHSA-aaaa-bbbb-cccc", Product: "pkg:deb/debian/openssl@3.0.11", Status: NotAffected, Justification: "vulnerable_code_not_in_execute_path", Detail: "The affected function is never called.", Source: "Example Security", Timestamp: "2026-11-01T10:00:00Z"},
		{Vuln: "CVE-2026-2222", Product: "pkg:npm/%40scope/lib@1.2.3", Status: Fixed, Source: "Example Security", Timestamp: "2026-11-02T10:00:00Z"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseCycloneDX(t *testing.T) {
	doc := `{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:1234",
  "components": [{"bom-ref": "lib-1", "purl": "pkg:maven/org.example/lib@2.0.0"}],
  "vulnerabilities": [
    {"id": "CVE-2026-5555", "analysis": {"state": "false_positive", "detail": "Not reachable"}, "affects": [{"ref": "lib-1"}]},
    {"id": "CVE-2026-6666", "analysis": {"state": "exploitable"}, "affects": [{"ref": "urn:cdx:urn:uuid:9999/1#pkg:pypi/requests@2.0.0"}]},
    {"id": "CVE-2026-7777", "affects": [{"ref": "lib-1"}]}
  ]
}`
	got, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Product != "pkg:maven/org.example/lib@2.0.0" || got[0].Status != NotAffected || got[0].Detail != "Not reachable" {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Product != "pkg:pypi/requests@2.0.0" || got[1].Status != Affected {
		t.Errorf("second = %+v", got[1])
	}
}

func TestParseRejects(t *testing.T) {
	for _, doc := range []string{`{"matches": []}`, `not json`, `{"bomFormat": "SPDX"}`} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

func TestProductKey(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:deb/debian/openssl@3.0.11?arch=amd64&distro=debian-12": "pkg:deb/debian/openssl@3.0.11",
		"pkg:golang/github.com/x/y@v1.0.0#sub/dir":                  "pkg:golang/github.com/x/y@v1.0.0",
		"pkg:npm/lodash": "pkg:npm/lodash",
	} {
		if got := ProductKey(in); got != want {
			t.Errorf("ProductKey(%q) = %q", in, got)
		}
	}
}
