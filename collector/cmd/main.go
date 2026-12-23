// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"siperal.com/itopsy/collector/internal/itopsy"
)

const LOGFILE = "./intel/debrief.log"

func main() {
	// `itopsy-collector tools ...` manages third-party tools without a hub.
	if len(os.Args) > 1 && os.Args[1] == "tools" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := itopsy.ToolsCommand(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	fmt.Print(`
                                      
██ ██████ ▄████▄ █████▄ ▄█████ ██  ██ 
██   ██   ██  ██ ██▄▄█▀ ▀▀▀▄▄▄  ▀██▀  
██   ██   ▀████▀ ██     █████▀   ██   

         ▄▖▄▖▖ ▖ ▄▖▄▖▄▖▄▖▄▖         
         ▌ ▌▌▌ ▌ ▙▖▌ ▐ ▌▌▙▘
         ▙▖▙▌▙▖▙▖▙▖▙▖▐ ▙▌▌▌
                              

Autopsy of Information Technologies  
Website: www.itopsy.com
Copyright: Siperal Bilisim LTD <siperal.com>
Author: Murat Aydin <a@siperal.com>


`)

	// Program log
	// - - - - - - - - - - - - - - - - - - - - - - - - - -

	// Open or create the log file
	// Results hold scan data and possibly credentials: keep them private, also
	// in folders created by earlier versions.
	if err := os.MkdirAll(itopsy.INTEL_DIR, 0o700); err != nil {
		panic("failed to create intel folder: " + err.Error())
	}
	if err := os.Chmod(itopsy.INTEL_DIR, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "cannot restrict access to the intel folder:", err)
	}
	level := slog.LevelInfo
	if os.Getenv("ITOPSY_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	file, err := os.OpenFile(LOGFILE, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		panic("failed to create log file: " + err.Error())
	}
	defer file.Close()

	// Create a MultiWriter that duplicates writes to stdout and the file
	multiWriter := io.MultiWriter(os.Stdout, file)

	// Initialize the slog handler using the MultiWriter
	// (Works with both NewTextHandler and NewJSONHandler)
	logger := slog.New(slog.NewTextHandler(multiWriter, &slog.HandlerOptions{
		Level: level,
	}))

	// Set as default or use directly
	slog.SetDefault(logger)

	// Signals and Channels
	// - - - - - - - - - - - - - - - - - - - - - - - - - -
	slog.Debug("preparing signals and channels")

	// Program main context
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel() // cleans up resources

	// Error channel
	errChan := make(chan error) // error channel
	failures := 0
	done := make(chan struct{})
	go func() {
		// Log at once: with agent.interval set the program does not end.
		for err := range errChan {
			failures++
			slog.Error("collection error", "error", err)
		}
		close(done) // Signal that all errors are drained
	}()

	// Main execution
	// - - - - - - - - - - - - - - - - - - - - - - - - - -
	slog.Debug("ready for main execution")

	itopsy.Run(ctx, errChan)

	// Cleanup
	// - - - - - - - - - - - - - - - - - - - - - - - - - -

	slog.Debug("cleaning up")

	// Closing the channel AFTER all wg.Wait() finishes.
	// No more goroutines will write to errChan, so it is safe to close.
	close(errChan)

	<-done
	if failures > 0 {
		slog.Error("finished with errors", "count", failures)
	}
}
