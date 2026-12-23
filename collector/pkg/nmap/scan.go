// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"fmt"
	"log/slog"
	"net"

	_nmap "github.com/Ullaakut/nmap/v4"
)

// scanPorts is nmap's top 100 TCP ports (nmap --top-ports 100) plus ports of
// AI services that are not in it: Ollama 11434, Ray dashboard 8265, Gradio
// 7860, ComfyUI 8188, Qdrant 6333-6334, Milvus 19530, LiteLLM 4000, LM
// Studio 1234, Streamlit 8501. --top-ports cannot be combined with extra
// ports, hence the explicit list.
const scanPorts = "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157," +
	"1234,4000,6333-6334,7860,8188,8265,8501,11434,19530"

// Run a pre-configured scan for Itopsy
func runScan(ctx context.Context, program, target string) (*_nmap.Run, error) {
	scanner, err := _nmap.NewScanner(
		_nmap.WithBinaryPath(program),
		_nmap.WithTargets(target),
		// TODO
		/*_nmap.WithTraceRoute(),  // discover hops
		_nmap.WithFastMode(),    // fast mode
		_nmap.WithOSDetection(), // OS detection
		_nmap.WithSYNScan(),
		_nmap.WithServiceInfo(), // Service info
		// Filter out hosts that don't have any open ports
		_nmap.WithFilterHost(func(h _nmap.Host) bool {
			// Filter out hosts with no open ports.
			for idx := range h.Ports {
				if h.Ports[idx].Status() == "open" {
					return true
				}
			}

			return false
		}),

		_nmap.WithCustomArguments("-sS"),
		*/
		_nmap.WithPrivileged(),
		_nmap.WithCustomArguments("-sV", "-O", "-A", "-T4", "-p", scanPorts),
	)
	if err != nil {
		slog.Error("error while creating nmap scanner", "error", err)
		return nil, err
	}

	stdout, stderr, resultCh, err := scanner.RunAsync(ctx)
	if err != nil {
		slog.Error("error starting nmap scanner", "error", err)
		return nil, err
	}

	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("scan timed out: %v", ctx.Err())
		case out, ok := <-stdout:
			if !ok {
				stdout = nil // closed: stop selecting it, or this loop spins
				continue
			}
			if len(out) > 0 {
				slog.Debug(string(out))
			}
		case errOut, ok := <-stderr:
			if !ok {
				stderr = nil
				continue
			}
			if len(errOut) > 0 {
				// Don't necessarily return early here unless it's fatal;
				// minor nmap warnings often pipe to stderr.
				slog.Warn("nmap stderr log", "msg", string(errOut))
			}
		case result, ok := <-resultCh:
			if !ok {
				return nil, fmt.Errorf("result channel closed unexpectedly")
			}
			if result.Err != nil {
				return nil, result.Err
			}

			slog.Info("nmap scan done", "target", target, "hosts_found", len(result.Result.Hosts))
			return result.Result, nil
		}
	}
}

// isPrivateIP checks if an IP belongs to RFC 1918 (Intranet)
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate()
}
