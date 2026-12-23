// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	_nmap "github.com/Ullaakut/nmap/v4"
	"siperal.com/itopsy/collector/pkg/config"
	"siperal.com/itopsy/collector/pkg/term"
)

func Run(ctx context.Context, cfg config.Config, subnet string) error {
	program, err := term.Resolve("nmap")
	if err != nil {
		return err
	}
	if err := verifyNmapCapabilities(program); err != nil {
		slog.Warn("nmap pre-flight capability check failed; scan may fail unless running as root", "error", err)
	}

	if len(subnet) <= 1 {
		slog.Info("no subnet given - searching...")
		find, err := FindSubnet()
		if err != nil {
			return fmt.Errorf("automatic subnet search failed: %v", err)
		}
		if len(find) == 0 {
			return fmt.Errorf("automatic subnet search found no active subnet")
		}
		subnet = find[0]
	}

	results, err := scanAll(ctx, program, subnet, cfg.Nmap.Depth, runScan)
	if err != nil {
		return err
	}
	slog.Info("all asynchronous recursive scans finalized successfully")
	return saveResultsToJSON(results)
}

type scanFunc func(ctx context.Context, program, target string) (*_nmap.Run, error)

// scanAll scans this machine and subnet, then follows the private hosts it
// finds up to depth levels.
func scanAll(ctx context.Context, program, subnet string, depth int, scan scanFunc) ([]*_nmap.Run, error) {
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		visited    = map[string]bool{subnet: true}
		allResults []*_nmap.Run
	)

	// Max concurrent scans running at once (adjust to prevent resource exhaustion)
	semaphore := make(chan struct{}, 5)

	// Every target waits for a slot in its own goroutine. A bounded queue
	// deadlocks here: a scan that finds more hosts than the queue holds blocks
	// while the scans that would drain it wait for the lock or a slot.
	var explore func(target ScanTarget)
	explore = func(target ScanTarget) {
		select {
		case semaphore <- struct{}{}:
		case <-ctx.Done():
			return
		}
		slog.Info("Starting async scan tier", "depth", target.Depth, "CIDR", target.CIDR)
		result, err := scan(ctx, program, target.CIDR)
		<-semaphore
		if err != nil {
			slog.Error("nmap scan error", "CIDR", target.CIDR, "error", err)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		allResults = append(allResults, result)

		// Stop exploring deeper if threshold met
		if target.Depth >= depth {
			return
		}
		for _, host := range result.Hosts {
			if len(host.Addresses) == 0 || !isPrivateIP(host.Addresses[0].Addr) {
				continue
			}
			next := host.Addresses[0].Addr + "/32"
			if !visited[next] {
				visited[next] = true
				wg.Go(func() { explore(ScanTarget{CIDR: next, Depth: target.Depth + 1}) })
			}
		}
	}

	// The machine itself, then the initial subnet
	wg.Go(func() { explore(ScanTarget{CIDR: "127.0.0.1"}) })
	wg.Go(func() { explore(ScanTarget{CIDR: subnet}) })
	wg.Wait()

	return allResults, ctx.Err()
}
