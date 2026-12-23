// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package correlate links the same machine across data sources, so the
// graph answers questions that span them ("which computers with a Domain
// Admin session have a critical vulnerability?").
//
// Three kinds of node describe machines:
//
//	(:Computer)  an Active Directory computer object (RustHound, SharpHound)
//	(:Host)      a machine seen on the network (nmap)
//	(:Device)    a machine an agent runs on (syft, grype, host facts)
//
// The links it maintains:
//
//	(:Computer)-[:SAME_AS {method}]->(:Device)   by DNS name
//	(:Computer)-[:SAME_AS {method}]->(:Host)     by DNS name (nmap reverse DNS)
//	(:Host)-[:ASSIGNED_TO {method:"ip"}]->(:Device)  by IP address
//
// and the links between AD and Entra ID (see entra.go).
//
// Matching is deliberately conservative: a wrong link is worse than a
// missing one, because findings are built on top of it. See Match.
package correlate

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Computer is an AD computer object.
type Computer struct {
	ID          string // objectid (SID)
	Name        string // "WS01.LAB.LOCAL"
	DNSHostName string // "ws01.lab.local", when the collector exports it
	SAMAccount  string // "WS01$"
}

// Device is a machine an agent runs on.
type Device struct {
	ID       string
	Hostname string // os.Hostname(): short ("ws01") or fully qualified
	IPs      []string
}

// Host is a machine nmap found.
type Host struct {
	ID        string
	Hostnames []string // reverse DNS names
	IPs       []string
}

// Link connects two nodes. Method says why: "fqdn" (same fully qualified
// name), "hostname" (same unique short name) or "ip" (same address).
type Link struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Method string `json:"method"`
}

// Result of a matching run.
type Result struct {
	ComputerDevice []Link
	ComputerHost   []Link
	HostDevice     []Link
}

// Stats summarises a run for the ingestion job log.
type Stats struct {
	ComputerDevice, ComputerHost, HostDevice int
	EntraUser, EntraDevice                   int
	CloudHost, CloudDevice                   int
}

func (s Stats) String() string {
	out := fmt.Sprintf("computer-device=%d computer-host=%d host-device=%d", s.ComputerDevice, s.ComputerHost, s.HostDevice)
	if s.EntraUser+s.EntraDevice > 0 {
		out += fmt.Sprintf(" entra-user=%d entra-device=%d", s.EntraUser, s.EntraDevice)
	}
	if s.CloudHost+s.CloudDevice > 0 {
		out += fmt.Sprintf(" cloud-host=%d cloud-device=%d", s.CloudHost, s.CloudDevice)
	}
	return out
}

type names struct {
	fqdns map[string]bool
	short string
}

func normalize(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

func (n *names) add(name string) {
	name = normalize(name)
	if name == "" {
		return
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return // an address is not a name
	}
	label, _, dotted := strings.Cut(name, ".")
	if dotted {
		n.fqdns[name] = true
	}
	if n.short == "" {
		n.short = label
	}
}

func newNames(list ...string) names {
	n := names{fqdns: map[string]bool{}}
	for _, s := range list {
		n.add(s)
	}
	return n
}

func computerNames(c Computer) names {
	n := newNames(c.DNSHostName, c.Name)
	if n.short == "" {
		n.short = normalize(strings.TrimSuffix(c.SAMAccount, "$"))
	}
	return n
}

// compare decides whether two machines are the same.
//
//   - Both have fully qualified names: they match only if one is shared.
//     Different FQDNs mean different machines, even with the same short
//     name (web01.dmz.example is not web01.lab.local).
//   - Otherwise the short names must be equal and unique among the AD
//     computers (and, for devices, among the devices): with two "web01"
//     computers in two domains, a bare "web01" cannot be placed.
func compare(a, b names, shortUnique bool) string {
	if len(a.fqdns) > 0 && len(b.fqdns) > 0 {
		for f := range a.fqdns {
			if b.fqdns[f] {
				return "fqdn"
			}
		}
		return ""
	}
	if a.short != "" && a.short == b.short && shortUnique {
		return "hostname"
	}
	return ""
}

// Match computes every link. It is a pure function so the rules are easy
// to test and to reason about.
func Match(computers []Computer, devices []Device, hosts []Host) Result {
	var res Result

	cNames := make([]names, len(computers))
	shortComputers := map[string]int{}
	for i, c := range computers {
		cNames[i] = computerNames(c)
		if cNames[i].short != "" {
			shortComputers[cNames[i].short]++
		}
	}
	dNames := make([]names, len(devices))
	shortDevices := map[string]int{}
	for i, d := range devices {
		dNames[i] = newNames(d.Hostname)
		if dNames[i].short != "" {
			shortDevices[dNames[i].short]++
		}
	}

	for i, c := range computers {
		cn := cNames[i]
		uniqueC := shortComputers[cn.short] == 1
		for j, d := range devices {
			if m := compare(cn, dNames[j], uniqueC && shortDevices[dNames[j].short] == 1); m != "" {
				res.ComputerDevice = append(res.ComputerDevice, Link{From: c.ID, To: d.ID, Method: m})
			}
		}
		for _, h := range hosts {
			// A machine with two interfaces is two Host nodes with the same
			// name, so uniqueness is only required on the AD side.
			if m := compare(cn, newNames(h.Hostnames...), uniqueC); m != "" {
				res.ComputerHost = append(res.ComputerHost, Link{From: c.ID, To: h.ID, Method: m})
			}
		}
	}

	// An address links a host to a device only when exactly one device
	// claims it: container bridges (172.17.0.1) and similar addresses exist
	// on many machines at once.
	owners := map[string][]string{}
	for _, d := range devices {
		seen := map[string]bool{}
		for _, ip := range d.IPs {
			if !seen[ip] {
				seen[ip] = true
				owners[ip] = append(owners[ip], d.ID)
			}
		}
	}
	for _, h := range hosts {
		linked := map[string]bool{}
		for _, ip := range h.IPs {
			if o := owners[ip]; len(o) == 1 && !linked[o[0]] {
				linked[o[0]] = true
				res.HostDevice = append(res.HostDevice, Link{From: h.ID, To: o[0], Method: "ip"})
			}
		}
	}
	return res
}

// InterfaceIPs extracts the usable addresses from a Device's interfaces
// string ("eth0:aa:bb:cc:dd:ee:ff:10.0.0.5, ..."). Loopback, link-local and
// unspecified addresses never identify a machine and are skipped.
func InterfaceIPs(interfaces string) []string {
	var out []string
	seen := map[string]bool{}
	for _, entry := range strings.Split(interfaces, ",") {
		entry = strings.TrimSpace(entry)
		_, rest, ok := strings.Cut(entry, ":") // drop the interface name
		if !ok {
			continue
		}
		addr := ""
		if strings.HasPrefix(rest, ":") { // no MAC address
			addr = rest[1:]
		} else {
			// The MAC contains colons itself: find the split where the left
			// part is a MAC and the right part an address.
			for i := 0; i < len(rest); i++ {
				if rest[i] != ':' {
					continue
				}
				if _, err := net.ParseMAC(rest[:i]); err != nil {
					continue
				}
				if _, err := netip.ParseAddr(rest[i+1:]); err == nil {
					addr = rest[i+1:]
					break
				}
			}
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Graph I/O
// ---------------------------------------------------------------------------

const (
	qComputers = `
MATCH (c:Computer)
WHERE c.name IS NOT NULL AND coalesce(c.stub, false) = false
RETURN c.objectid AS id, c.name AS name, coalesce(c.dnshostname, '') AS dns,
       coalesce(c.samaccountname, '') AS sam`
	qDevices = `
MATCH (d:Device)
RETURN d.id AS id, coalesce(d.hostname, d.id) AS hostname, coalesce(d.ips, []) AS ips`
	qHosts = `
MATCH (h:Host)
OPTIONAL MATCH (h)-[:HAS_IP]->(ip:IPAddress)
RETURN h.id AS id, coalesce(h.hostnames, []) AS names, collect(ip.address) AS ips`

	qLinkComputerDevice = `
UNWIND $links AS l
MATCH (c:Base {objectid: l.from}) WHERE c:Computer
MATCH (d:Device {id: l.to})
MERGE (c)-[r:SAME_AS]->(d)
SET r.method = l.method, r.auto = true, r.run = $run`
	qLinkComputerHost = `
UNWIND $links AS l
MATCH (c:Base {objectid: l.from}) WHERE c:Computer
MATCH (h:Host {id: l.to})
MERGE (c)-[r:SAME_AS]->(h)
SET r.method = l.method, r.auto = true, r.run = $run`
	qLinkHostDevice = `
UNWIND $links AS l
MATCH (h:Host {id: l.from})
MATCH (d:Device {id: l.to})
MERGE (h)-[r:ASSIGNED_TO]->(d)
ON CREATE SET r.method = l.method, r.auto = true
SET r.run = CASE WHEN r.auto THEN $run ELSE r.run END`

	// Links this package made earlier that no longer hold are removed.
	// Links written by the collectors themselves (no r.auto) are kept.
	qPrune = `
MATCH (a)-[r:SAME_AS|ASSIGNED_TO]->(b)
WHERE r.auto = true AND r.run <> $run
DELETE r`
)

func strList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func read(ctx context.Context, s neo4j.SessionWithContext, q string, each func(*neo4j.Record)) error {
	_, err := s.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		res, err := tx.Run(ctx, q, nil)
		if err != nil {
			return nil, err
		}
		for res.Next(ctx) {
			each(res.Record())
		}
		return nil, res.Err()
	})
	return err
}

func get(r *neo4j.Record, k string) any {
	v, _ := r.Get(k)
	return v
}

// Run reads machines from the graph, matches them and replaces the links
// it maintains. It is idempotent and safe to run after every ingestion.
func Run(ctx context.Context, s neo4j.SessionWithContext) (Stats, error) {
	var computers []Computer
	var devices []Device
	var hosts []Host
	if err := read(ctx, s, qComputers, func(r *neo4j.Record) {
		computers = append(computers, Computer{ID: str(get(r, "id")), Name: str(get(r, "name")), DNSHostName: str(get(r, "dns")), SAMAccount: str(get(r, "sam"))})
	}); err != nil {
		return Stats{}, fmt.Errorf("read computers: %w", err)
	}
	if err := read(ctx, s, qDevices, func(r *neo4j.Record) {
		devices = append(devices, Device{ID: str(get(r, "id")), Hostname: str(get(r, "hostname")), IPs: strList(get(r, "ips"))})
	}); err != nil {
		return Stats{}, fmt.Errorf("read devices: %w", err)
	}
	if err := read(ctx, s, qHosts, func(r *neo4j.Record) {
		hosts = append(hosts, Host{ID: str(get(r, "id")), Hostnames: strList(get(r, "names")), IPs: strList(get(r, "ips"))})
	}); err != nil {
		return Stats{}, fmt.Errorf("read hosts: %w", err)
	}

	res := Match(computers, devices, hosts)
	run := time.Now().UTC().Format(time.RFC3339Nano)
	rows := func(ls []Link) []any {
		sort.Slice(ls, func(i, j int) bool { return ls[i].From+ls[i].To < ls[j].From+ls[j].To })
		out := make([]any, len(ls))
		for i, l := range ls {
			out[i] = map[string]any{"from": l.From, "to": l.To, "method": l.Method}
		}
		return out
	}
	var entraUsers, entraDevices, cloudHosts, cloudDevices int
	_, err := s.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		for _, st := range []struct {
			q     string
			links []Link
		}{
			{qLinkComputerDevice, res.ComputerDevice},
			{qLinkComputerHost, res.ComputerHost},
			{qLinkHostDevice, res.HostDevice},
		} {
			if len(st.links) == 0 {
				continue
			}
			r, err := tx.Run(ctx, st.q, map[string]any{"links": rows(st.links), "run": run})
			if err != nil {
				return nil, err
			}
			if _, err := r.Consume(ctx); err != nil {
				return nil, err
			}
		}
		r, err := tx.Run(ctx, qPrune, map[string]any{"run": run})
		if err != nil {
			return nil, err
		}
		if _, err = r.Consume(ctx); err != nil {
			return nil, err
		}
		if entraUsers, entraDevices, err = linkEntra(ctx, tx, run); err != nil {
			return nil, err
		}
		cloudHosts, cloudDevices, err = linkCloud(ctx, tx, run)
		return nil, err
	})
	if err != nil {
		return Stats{}, fmt.Errorf("write links: %w", err)
	}
	return Stats{ComputerDevice: len(res.ComputerDevice), ComputerHost: len(res.ComputerHost), HostDevice: len(res.HostDevice),
		EntraUser: entraUsers, EntraDevice: entraDevices, CloudHost: cloudHosts, CloudDevice: cloudDevices}, nil
}
