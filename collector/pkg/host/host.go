// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package host

import (
	"net"
	"os"
	"os/user"
	"strings"

	"github.com/shirou/gopsutil/host"
	"github.com/shirou/gopsutil/mem"
)

type Host struct {
	ID         string     `json:"id"`
	Os         string     `json:"os"`
	Platform   string     `json:"platform"`
	Kernel     string     `json:"kernel"`
	Ram        float64    `json:"ram"`
	Hostname   string     `json:"hostname"`
	Interfaces string     `json:"interfaces"` // name:mac:(addresses)
	User       *user.User `json:"user"`
}

func HostInfo() (Host, error) {
	var device Host

	// Get general OS and platform information
	// - - - - - - - - - - - - - - - - - - - - - - - - - -
	hostInfo, err := host.Info()
	if err != nil {
		return device, err
	}
	device.Os = hostInfo.OS
	device.Platform = hostInfo.Platform
	device.Kernel = hostInfo.KernelVersion

	// Retrieve the hostname of the current machine
	if device.Hostname, err = os.Hostname(); err != nil {
		return device, err
	}
	device.ID = device.Hostname

	// Get RAM allocation
	// - - - - - - - - - - - - - - - - - - - - - - - - - -
	vMem, err := mem.VirtualMemory()
	if err != nil {
		return device, err
	}
	device.Ram = float64(vMem.Total) / 1024 / 1024

	// Network Interfaces
	// - - - - - - - - - - - - - - - - - - - - - - - - - -

	// Fetch all network interfaces available on the machine
	addresses := make([]string, 0)
	interfaces, err := net.Interfaces()
	if err != nil {
		return device, err
	}
	for _, iface := range interfaces {
		// Skip interfaces that are down or loopback (127.0.0.1)
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		// Fetch addresses associated with the interface
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		// Filter for interfaces that actually have active IP addresses assigned
		if len(addrs) == 0 {
			continue
		}

		// Interface addresses
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip != nil {
				if ip.To4() != nil {
					addresses = append(addresses, iface.Name+":"+iface.HardwareAddr.String()+":"+ip.String())
				} else if ip.To16() != nil {
					addresses = append(addresses, iface.Name+":"+iface.HardwareAddr.String()+":"+ip.String())
				}
			}
		}
	}
	device.Interfaces = strings.Join(addresses, ", ")

	// Retrieve the current user
	currentUser, err := user.Current()
	if err != nil {
		return device, err
	}
	device.User = currentUser

	return device, nil
}
