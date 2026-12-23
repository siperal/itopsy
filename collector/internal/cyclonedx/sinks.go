// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package cyclonedx

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// drain keeps the producer from blocking on a sink that has already failed.
func drain(in <-chan Stmt) {
	for range in {
	}
}

// fileSink writes the .cypherl to <path>.tmp and renames it on success, so an
// aborted or failed run never leaves a truncated export behind.
func FileSink(ctx context.Context, path string, in <-chan Stmt) error {
	slog.Debug("sinking into a file")
	defer drain(in)

	// Temporary file
	slog.Debug("creating a temporary file")
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(tmp)
			slog.Debug("temporary file cleared")
		}
	}()

	w := bufio.NewWriterSize(f, 1<<20)
	for st := range in {
		line, err := renderStmt(st)
		if err != nil {
			return err
		}
		w.WriteString(line)
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	// The producer only closes early when ctx is cancelled.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	done = true
	slog.Info("file sinked")
	return nil
}

// uploadSink runs schema statements in auto-commit mode, then every data
// statement inside ONE explicit transaction. Any failure rolls back, so the
// previous state of the root is never left half-replaced.
func UploadSink(ctx context.Context, session neo4j.SessionWithContext, in <-chan Stmt) (err error) {
	slog.Debug("sinking into graph db")
	defer drain(in)

	bg := context.WithoutCancel(ctx) // cleanup must survive Ctrl-C

	// Rollback setup
	slog.Debug("rollback set up")
	var tx neo4j.ExplicitTransaction
	defer func() {
		if tx != nil && err != nil {
			rctx, c := context.WithTimeout(bg, 10*time.Second)
			defer c()
			_ = tx.Rollback(rctx)
		}
	}()

	n := 0
	for st := range in {
		n++
		if st.Kind == kindSchema {
			if tx != nil {
				return fmt.Errorf("stmt %d: schema statement after data statements", n)
			}
			res, e := session.Run(ctx, st.Query, st.Params)
			if e == nil {
				_, e = res.Consume(ctx)
			}
			if e != nil {
				// Existing indexes/constraints are notifications on Memgraph,
				// but an unsupported one must not abort the import.
				fmt.Fprintf(os.Stderr, "warn: %s: %v\n", brief(st), e)
			}
			continue
		}

		if tx == nil {
			t, e := session.BeginTransaction(ctx)
			if e != nil {
				return fmt.Errorf("begin transaction: %w", e)
			}
			tx = t
		}
		slog.Debug("running statement", "query", st.Query)
		res, e := tx.Run(ctx, st.Query, st.Params)
		if e == nil {
			_, e = res.Consume(ctx)
		}
		if e != nil {
			return fmt.Errorf("stmt %d (%s): %w", n, brief(st), e)
		}
	}

	if err = ctx.Err(); err != nil { // producer aborted: roll back
		return err
	}
	if tx != nil {
		slog.Debug("db commit")
		if err = tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit: %w", err)
		}
		slog.Info("db transation completed")
		tx = nil
	}
	return nil
}
