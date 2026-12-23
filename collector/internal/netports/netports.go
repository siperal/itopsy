// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package netports does set arithmetic on port ranges per protocol, for the
// cloud ingesters that work out what firewall rules let in from the internet
// (Azure network security groups, GCP firewall rules).
package netports

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Span is an inclusive port range.
type Span struct{ From, To int }

// Full is every port.
var Full = Span{0, 65535}

// Set holds open ranges per protocol ("tcp", "udp"), normalized.
type Set map[string][]Span

// Protocols are the protocols a Set tracks; others (icmp, esp…) have no ports.
var Protocols = []string{"tcp", "udp"}

// Parse reads "22", "1000-2000" or "*" (and an empty list as "every port"
// when emptyIsAll is set, as GCP firewall rules mean it).
func Parse(ports []string, emptyIsAll bool) []Span {
	if len(ports) == 0 && emptyIsAll {
		return []Span{Full}
	}
	var out []Span
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if p == "*" {
			out = append(out, Full)
			continue
		}
		a, b, ok := strings.Cut(p, "-")
		from, err1 := strconv.Atoi(a)
		to := from
		var err2 error
		if ok {
			to, err2 = strconv.Atoi(b)
		}
		if err1 == nil && err2 == nil && from <= to {
			out = append(out, Span{from, to})
		}
	}
	return out
}

// Normalize sorts and merges ranges.
func Normalize(ss []Span) []Span {
	if len(ss) == 0 {
		return nil
	}
	ss = slices.Clone(ss)
	sort.Slice(ss, func(i, j int) bool { return ss[i].From < ss[j].From })
	out := []Span{ss[0]}
	for _, s := range ss[1:] {
		last := &out[len(out)-1]
		if s.From <= last.To+1 {
			last.To = max(last.To, s.To)
		} else {
			out = append(out, s)
		}
	}
	return out
}

// Subtract removes cut from ss.
func Subtract(ss []Span, cut Span) []Span {
	var out []Span
	for _, s := range ss {
		if cut.To < s.From || cut.From > s.To {
			out = append(out, s)
			continue
		}
		if s.From < cut.From {
			out = append(out, Span{s.From, cut.From - 1})
		}
		if s.To > cut.To {
			out = append(out, Span{cut.To + 1, s.To})
		}
	}
	return out
}

// Intersect is what both lists cover.
func Intersect(a, b []Span) []Span {
	var out []Span
	for _, x := range a {
		for _, y := range b {
			if lo, hi := max(x.From, y.From), min(x.To, y.To); lo <= hi {
				out = append(out, Span{lo, hi})
			}
		}
	}
	return Normalize(out)
}

// All is every port of every tracked protocol.
func All() Set { return Set{"tcp": {Full}, "udp": {Full}} }

// Add opens ranges for a protocol.
func (s Set) Add(proto string, spans ...Span) {
	s[proto] = Normalize(append(slices.Clone(s[proto]), spans...))
}

// Minus removes ranges of a protocol.
func (s Set) Minus(proto string, cut Span) {
	s[proto] = Subtract(s[proto], cut)
	if len(s[proto]) == 0 {
		delete(s, proto)
	}
}

// Union is what either set opens.
func Union(a, b Set) Set {
	out := Set{}
	for _, p := range Protocols {
		if r := Normalize(append(slices.Clone(a[p]), b[p]...)); len(r) > 0 {
			out[p] = r
		}
	}
	return out
}

// IntersectSets is what both sets open.
func IntersectSets(a, b Set) Set {
	out := Set{}
	for _, p := range Protocols {
		if r := Intersect(a[p], b[p]); len(r) > 0 {
			out[p] = r
		}
	}
	return out
}

// Strings renders a set as "tcp/22", "tcp/1000-2000", or "all" when every
// port of every protocol is open.
func (s Set) Strings() []string {
	if slices.Equal(s["tcp"], []Span{Full}) && slices.Equal(s["udp"], []Span{Full}) {
		return []string{"all"}
	}
	var out []string
	for _, p := range Protocols {
		for _, r := range s[p] {
			if r.From == r.To {
				out = append(out, fmt.Sprintf("%s/%d", p, r.From))
			} else {
				out = append(out, fmt.Sprintf("%s/%d-%d", p, r.From, r.To))
			}
		}
	}
	return out
}

// InternetSources are the source prefixes that mean "anywhere".
var InternetSources = []string{"*", "internet", "any", "0.0.0.0/0", "0.0.0.0", "::/0"}

// FromInternet reports whether any source means "anywhere".
func FromInternet(sources []string) bool {
	for _, s := range sources {
		if slices.Contains(InternetSources, strings.ToLower(strings.TrimSpace(s))) {
			return true
		}
	}
	return false
}
