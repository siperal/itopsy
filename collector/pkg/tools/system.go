// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package tools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// packageManagers lists the install command for nmap per package manager,
// in the order they are tried.
var packageManagers = []struct {
	bin  string
	args [][]string
}{
	{"dnf", [][]string{{"install", "-y", "nmap"}}},
	{"apt-get", [][]string{{"update", "-qq"}, {"install", "-y", "nmap"}}},
	{"zypper", [][]string{{"--non-interactive", "install", "nmap"}}},
	{"apk", [][]string{{"add", "--no-cache", "nmap", "nmap-scripts"}}},
	{"pacman", [][]string{{"-S", "--noconfirm", "nmap"}}},
	{"brew", [][]string{{"install", "nmap"}}},
}

// ErrNeedsPrivileges is returned when nmap could be installed, but only with
// root rights the agent does not have.
var ErrNeedsPrivileges = errors.New("installing nmap needs root (or password-less sudo)")

// InstallNmap installs nmap with the system package manager. The package
// comes from the OS repositories the machine is configured with, so an
// internal mirror works in air-gapped networks. On Linux it also grants
// nmap the raw-socket capabilities OS detection needs.
func InstallNmap(ctx context.Context) error {
	if runtime.GOOS == "windows" {
		return errors.New("install Nmap with Npcap from https://nmap.org/download (Npcap cannot be installed silently)")
	}
	var prefix []string
	if os.Geteuid() != 0 {
		// brew refuses to run as root and needs no sudo.
		if _, err := exec.LookPath("brew"); err != nil {
			if exec.CommandContext(ctx, "sudo", "-n", "true").Run() != nil {
				return ErrNeedsPrivileges
			}
			prefix = []string{"sudo", "-n"}
		}
	}
	for _, pm := range packageManagers {
		bin, err := exec.LookPath(pm.bin)
		if err != nil {
			continue
		}
		for _, a := range pm.args {
			argv := append(append([]string{}, prefix...), append([]string{bin}, a...)...)
			if pm.bin == "brew" {
				argv = append([]string{bin}, a...)
			}
			slog.Info("installing nmap", "command", argv)
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %w: %s", pm.bin, err, tail(out))
			}
		}
		grantCapabilities(ctx, prefix)
		return nil
	}
	return errors.New("no supported package manager found (dnf, apt-get, zypper, apk, pacman, brew); install nmap manually")
}

// grantCapabilities lets a non-root agent run SYN scans and OS detection.
func grantCapabilities(ctx context.Context, prefix []string) {
	if runtime.GOOS != "linux" {
		return
	}
	nmap, err := exec.LookPath("nmap")
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(nmap); err == nil {
		nmap = real
	}
	setcap, err := exec.LookPath("setcap")
	if err != nil {
		return
	}
	argv := append(append([]string{}, prefix...), setcap, "cap_net_raw,cap_net_admin,cap_net_bind_service+eip", nmap)
	if out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput(); err != nil {
		slog.Warn("could not grant raw-socket capabilities to nmap; run the agent as root for OS detection", "error", err, "output", tail(out))
	}
}

func tail(b []byte) string {
	if len(b) > 400 {
		b = b[len(b)-400:]
	}
	return string(b)
}
