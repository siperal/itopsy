// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package term

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
)

// Execute runs a program, streams its output to the console and keeps a copy
// in intel/<id>.log.
func Execute(ctx context.Context, id, program string, args []string) error {
	return execute(ctx, id, program, args, true)
}

// ExecuteQuiet is Execute without console streaming (noisy tools like linpeas).
func ExecuteQuiet(ctx context.Context, id, program string, args []string) error {
	return execute(ctx, id, program, args, false)
}

// ExecuteEnv is Execute with extra environment variables, for credentials
// that must not appear on the command line (visible to every local user).
func ExecuteEnv(ctx context.Context, id, program string, args, env []string) error {
	return execute(ctx, id, program, args, true, env...)
}

func execute(ctx context.Context, id, program string, args []string, stream bool, env ...string) error {
	cmd := exec.CommandContext(ctx, program, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}

	var logBuffer bytes.Buffer
	if stream {
		cmd.Stdout = io.MultiWriter(os.Stdout, &logBuffer)
		cmd.Stderr = io.MultiWriter(os.Stderr, &logBuffer)
	} else {
		cmd.Stdout = &logBuffer
		cmd.Stderr = &logBuffer
	}

	// Arguments are never logged: they can hold credentials (RustHound).
	slog.Debug("executing program", "program", program)
	err := cmd.Run()
	_ = save(id, logBuffer.String()) // logs its own errors
	if err != nil {
		slog.Error("program execution failed", "program", program, "error", err)
		return err
	}
	slog.Info("program executed successfully", "program", program)
	return nil
}
