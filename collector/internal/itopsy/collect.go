// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"context"
	"log/slog"
	"sync"

	"siperal.com/itopsy/collector/pkg/awscollect"
	"siperal.com/itopsy/collector/pkg/azurecollect"
	"siperal.com/itopsy/collector/pkg/azurehound"
	"siperal.com/itopsy/collector/pkg/config"
	"siperal.com/itopsy/collector/pkg/gcpcollect"
	"siperal.com/itopsy/collector/pkg/grype"
	"siperal.com/itopsy/collector/pkg/nmap"
	"siperal.com/itopsy/collector/pkg/peass"
	"siperal.com/itopsy/collector/pkg/rusthound"
	"siperal.com/itopsy/collector/pkg/syft"
)

// Collect all possible/allowed intel in parallel
func Collect(ctx context.Context, errChan chan error) {
	slog.Info("collecting intel...")

	if err := CollectHost(ctx); err != nil {
		errChan <- err
		return
	}

	var wg sync.WaitGroup

	// Worker 1: SYFT (+ GRYPE on the SBOM it produces)
	if isCollectAllowed("syft") || isCollectAllowed("grype") {
		wg.Go(func() {
			if isCollectAllowed("syft") {
				if err := syft.Host(ctx, cfg.Syft.Dir); err != nil {
					errChan <- err
					return
				}
			}
			if isCollectAllowed("grype") {
				if err := grype.Run(ctx); err != nil {
					errChan <- err
				}
			}
		})
	}

	// Worker 2: PEASS
	if isCollectAllowed("peass") {
		wg.Go(func() {
			if err := peass.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 3: RustHound
	if isCollectAllowed("rusthound") {
		wg.Go(func() {
			if err := rusthound.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 3b: AzureHound (Entra ID, needs internet access)
	if isCollectAllowed("azurehound") {
		wg.Go(func() {
			if err := azurehound.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 3c: AWS (reads the account through the AWS APIs)
	if isCollectAllowed("aws") {
		wg.Go(func() {
			if err := awscollect.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 3d: Azure resources (reads the subscriptions through Resource Manager)
	if isCollectAllowed("azure") {
		wg.Go(func() {
			if err := azurecollect.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 3e: Google Cloud (reads the projects through the Google Cloud APIs)
	if isCollectAllowed("gcp") {
		wg.Go(func() {
			if err := gcpcollect.Run(ctx, cfg); err != nil {
				errChan <- err
			}
		})
	}

	// Worker 4: Nmap
	if isCollectAllowed("nmap") {
		wg.Go(func() {
			if err := nmap.Run(ctx, cfg, cfg.Nmap.Subnet); err != nil {
				errChan <- err
			}
		})
	}

	wg.Wait()
}

func isCollectAllowed(action string) bool {
	return config.Allowed(cfg.Collect, action)
}
