// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package rusthound

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"siperal.com/itopsy/collector/pkg/config"
	"siperal.com/itopsy/collector/pkg/term"
)

// removeOldExports deletes the JSON files of earlier runs. RustHound puts the
// time in its file names, so they would pile up and be uploaded every round.
func removeOldExports(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// cmd executes the binary
func cmd(ctx context.Context, cfg config.Config) error {
	program, err := term.Resolve("rusthound-ce")
	if err != nil {
		if program, err = term.Resolve("rusthound"); err != nil {
			return err
		}
	}
	if cfg.Rusthound.Domain == "" || cfg.Rusthound.Domain == "localhost" {
		return fmt.Errorf("rusthound: no Active Directory domain configured (rusthound.domain)")
	}
	if err := os.MkdirAll(OUTPUT_FOLDER, 0o700); err != nil {
		return err
	}
	if !cfg.Rusthound.Resume {
		if err := removeOldExports(OUTPUT_FOLDER); err != nil {
			return err
		}
	}
	slog.Debug("executing rusthound...", "binary", program)
	args := []string{
		"-o",
		OUTPUT_FOLDER,
		"-d",
		cfg.Rusthound.Domain,
		"-u",
		cfg.Rusthound.Ldapusername,
	}
	if cfg.Rusthound.Ldappassword != "" {
		args = append(args, "-p", cfg.Rusthound.Ldappassword)
	}

	if cfg.Rusthound.Hashes != "" {
		args = append(args, []string{"-H", cfg.Rusthound.Hashes}...)
	}
	if cfg.Rusthound.Ldapfqdn != "" {
		args = append(args, []string{"-f", cfg.Rusthound.Ldapfqdn}...)
	}
	if cfg.Rusthound.Ldapip != "" {
		args = append(args, []string{"-i", cfg.Rusthound.Ldapip}...)
	}
	if cfg.Rusthound.Ldapport != 0 {
		args = append(args, []string{"-P", strconv.Itoa(cfg.Rusthound.Ldapport)}...)
	}
	if cfg.Rusthound.Pfx != "" {
		args = append(args, []string{"--pfx", cfg.Rusthound.Pfx}...)
	}
	if cfg.Rusthound.Pfxpass != "" {
		args = append(args, []string{"--pfx-pass", cfg.Rusthound.Pfxpass}...)
	}
	if cfg.Rusthound.Crt != "" {
		args = append(args, []string{"--crt", cfg.Rusthound.Crt}...)
	}
	if cfg.Rusthound.Key != "" {
		args = append(args, []string{"--key", cfg.Rusthound.Key}...)
	}

	if cfg.Rusthound.Kerberos {
		args = append(args, "-k")
	}
	if cfg.Rusthound.Dnstcp {
		args = append(args, "--dns-tcp")
	}
	if cfg.Rusthound.Resume {
		args = append(args, "--resume")
	}

	if err := term.Execute(
		ctx,
		"rusthound",
		program,
		args,
	); err != nil {
		return err
	}
	slog.Debug("rusthound command executed")
	return nil
}
