// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package opengraph

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	p, err := Parse([]byte(`{"metadata": {"source_kind": "GitHub"}, "graph": {"nodes": [{"id": "u1", "kinds": ["GH_User"], "properties": {"stars": 3}}], "edges": []}}`))
	if err != nil {
		t.Fatal(err)
	}
	if *p.Metadata.SourceKind != "GitHub" || len(p.Graph.Nodes) != 1 || p.Graph.Nodes[0].Properties["stars"] != json.Number("3") {
		t.Errorf("payload = %+v", p)
	}
	for _, bad := range []string{`{"nodes": []}`, `{"graph": null}`, `[1,2]`, `not json`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCleanProps(t *testing.T) {
	var st Stats
	in := map[string]any{
		"name":     "alice@corp.local",
		"count":    json.Number("42"),
		"ratio":    json.Number("0.5"),
		"active":   true,
		"tags":     []any{"a", "b"},
		"nums":     []any{json.Number("1"), json.Number("2.5")},
		"mixed":    []any{"a", json.Number("1")},
		"nested":   map[string]any{"x": "y"},
		"objectid": "S-1-5-21-1",
		"og_id":    "spoof",
		"bad key!": "x",
		"nothing":  nil,
	}
	got := cleanProps(in, &st, "node x")
	want := map[string]any{
		"name": "ALICE@CORP.LOCAL", "count": int64(42), "ratio": 0.5, "active": true,
		"tags": []string{"a", "b"}, "nums": []float64{1, 2.5},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
	if len(st.Warnings) != 5 {
		t.Errorf("warnings = %v", st.Warnings)
	}
}

func TestKindsAndModes(t *testing.T) {
	for k, ok := range map[string]bool{"GH_User": true, "Okta_Group": true, "User": false, "host": false, "tag_x": false, "Tag_Tier0": false, "1abc": false, "a-b": false, "OpenGraph": false} {
		if validKind(k) != ok {
			t.Errorf("validKind(%q) = %v", k, !ok)
		}
	}
	m := []Matcher{{Key: "email", Operator: "equals", Value: "a@b"}}
	for _, c := range []struct {
		ep   Endpoint
		want string
	}{
		{Endpoint{Value: "x"}, "id"},
		{Endpoint{MatchBy: "id", Value: "x"}, "id"},
		{Endpoint{MatchBy: "name", Value: "ALICE"}, "property"},
		{Endpoint{MatchBy: "property", PropertyMatchers: m}, "property"},
		{Endpoint{MatchBy: "property", Value: "x", PropertyMatchers: m}, ""},
		{Endpoint{MatchBy: "name", Value: "x", PropertyMatchers: m}, ""},
		{Endpoint{}, ""},
		{Endpoint{MatchBy: "guess", Value: "x"}, ""},
	} {
		if got := mode(c.ep); got != c.want {
			t.Errorf("mode(%+v) = %q, want %q", c.ep, got, c.want)
		}
	}
	if !strings.Contains(upsertNodesQuery([]string{"GH_User", "GitHub"}), "SET n:`GH_User`:`GitHub`") {
		t.Error("labels not set")
	}
}
