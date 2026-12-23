// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"fmt"
	"testing"
	"time"

	_nmap "github.com/Ullaakut/nmap/v4"
)

// A large subnet must not deadlock the scan (more hosts than any queue holds).
func TestScanAllManyHosts(t *testing.T) {
	const n = 5000
	scan := func(_ context.Context, _, target string) (*_nmap.Run, error) {
		run := &_nmap.Run{}
		if target == "10.0.0.0/16" {
			for i := range n {
				run.Hosts = append(run.Hosts, _nmap.Host{Addresses: []_nmap.Address{{Addr: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)}}})
			}
		}
		return run, nil
	}
	type result struct {
		runs []*_nmap.Run
		err  error
	}
	done := make(chan result, 1)
	go func() {
		runs, err := scanAll(context.Background(), "", "10.0.0.0/16", 1, scan)
		done <- result{runs, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || len(r.runs) != n+2 {
			t.Fatalf("got %d runs, error %v; want %d", len(r.runs), r.err, n+2)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scan did not finish")
	}
}
