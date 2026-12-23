// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ad

import (
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

func importFile(im *Importer, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var probe probeMeta
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("invalid JSON / not a BloodHound export: %w", err)
	}

	metaType := strings.ToLower(probe.Meta.Type)
	log.Printf("importing %s (meta.type=%q)", filepath.Base(path), metaType)

	switch metaType {
	case "users":
		var f UsersFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportUsers(f)
	case "computers":
		var f ComputersFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportComputers(f)
	case "groups":
		var f GroupsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportGroups(f)
	case "domains":
		var f DomainsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportDomains(f)
	case "ous":
		var f OusFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportOus(f)
	case "containers":
		var f ContainersFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportContainers(f)
	case "gpos":
		var f GPOsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportGPOs(f)
	case "enterprisecas":
		var f EnterpriseCAsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportEnterpriseCAs(f)
	case "rootcas":
		var f RootCAsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportRootCAs(f)
	case "ntauthstores":
		var f NTAuthStoresFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportNTAuthStores(f)
	case "certtemplates":
		var f CertTemplatesFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportCertTemplates(f)
	case "aiacas":
		var f AIACAsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		return im.ImportAIACAs(f)
	default:
		slog.Debug("skipping", "filepath", filepath.Base(path), "unrecognized meta.type", metaType)
		return nil
	}
}
