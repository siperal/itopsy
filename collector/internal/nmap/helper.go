// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"net/netip"
	"sort"
	"strings"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func exec(ctx context.Context, tx neo4j.ManagedTransaction, q string, params map[string]any) error {
	r, err := tx.Run(ctx, q, params)
	if err != nil {
		return err
	}
	_, err = r.Consume(ctx)
	return err
}

func findHost(ctx context.Context, tx neo4j.ManagedTransaction, q string, params map[string]any) (*existingHost, error) {
	r, err := tx.Run(ctx, q, params)
	if err != nil {
		return nil, err
	}
	recs, err := r.Collect(ctx)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	rec := recs[0]
	eh := &existingHost{}
	if v, ok := rec.Get("id"); ok {
		eh.ID, _ = v.(string)
	}
	if eh.ID == "" {
		return nil, nil
	}
	if v, ok := rec.Get("last_seen"); ok {
		if n, isInt := v.(int64); isInt {
			eh.LastSeen, eh.HasLastSeen = n, true
		}
	}
	if v, ok := rec.Get("macs"); ok {
		if n, isInt := v.(int64); isInt {
			eh.MACs = int(n)
		}
	}
	return eh, nil
}

func nilIfEmpty(s string) any {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return s
}

func nilIfZero(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

func ipVersion(ip netip.Addr) int64 {
	if ip.Is4() {
		return 4
	}
	return 6
}

// setToAny returns the set's members as []any, sorted so callers that render this into a query
// (literal list, or a driver param compared for test/debug equality) get reproducible output
// rather than Go's unspecified map iteration order.
func setToAny(m map[string]struct{}) []any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = k
	}
	return out
}
