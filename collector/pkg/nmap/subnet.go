// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"fmt"
	"log/slog"
	"net"
)

func FindSubnet() ([]string, error) {
	cidrs := make([]string, 0)

	// Get the local IP address used to route internet traffic
	// Setting 8.8.8.8 (Google DNS) as a target. No packets are actually sent.
	conn, err := net.Dial("udp4", "8.8.8.8:80")
	if err != nil {
		return cidrs, err
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	activeIP := localAddr.IP

	slog.Info("active internet", "ip", activeIP)

	// Find the matching interface and its subnet mask
	interfaces, err := net.Interfaces()
	if err != nil {
		return cidrs, err
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			// Check if the address is an IP network
			if ipNet, ok := addr.(*net.IPNet); ok {
				// Match the active IP with this interface's network
				if ipNet.IP.Equal(activeIP) {
					cidr := ipNet.String()     // E.g., "192.168.1.50/24"
					mask := net.IP(ipNet.Mask) // E.g., "255.255.255.0"

					slog.Debug("active cidr detected", "interface", iface.Name, "subnet mask (hex)", ipNet.Mask, "subnet mask (ip)", fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3]), "cidr", cidr)
					slog.Info("active cidr detected", "cidr", cidr)
					cidrs = append(cidrs, cidr)
				}
			}
		}
	}

	return cidrs, nil
}
