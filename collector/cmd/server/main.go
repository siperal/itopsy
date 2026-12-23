// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

// itopsy-server: the central hub. Agents upload collected intel here and the
// hub merges it into the shared Memgraph security graph.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/hub"
	"siperal.com/itopsy/collector/pkg/buildinfo"
)

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// token returns the configured token or creates (and persists) a random one.
func token(key, dataDir, file string) string {
	if v := env(key, ""); v != "" {
		// The placeholders of .env.example are public.
		if strings.HasPrefix(v, "CHANGE_ME") {
			slog.Error("refusing to start with a placeholder token; set a random value (openssl rand -hex 32)", "env", key)
			os.Exit(1)
		}
		return v
	}
	p := filepath.Join(dataDir, file)
	if raw, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		return strings.TrimSpace(string(raw))
	}
	t := hub.RandomToken()
	if err := os.WriteFile(p, []byte(t+"\n"), 0o600); err != nil {
		slog.Error("cannot persist generated token", "file", p, "error", err)
	}
	slog.Warn("generated token; set it explicitly in production", "env", key, "file", p)
	return t
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		slog.Error("not a number", "value", s)
		os.Exit(1)
	}
	return n
}

func main() {
	level := slog.LevelInfo
	if env("ITOPSY_LOG_LEVEL", "") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})))

	dataDir := env("ITOPSY_HUB_DATA", "./data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		slog.Error("data dir", "error", err)
		os.Exit(1)
	}

	cfg := hub.Config{
		Addr:       env("ITOPSY_HUB_ADDR", ":8090"),
		DataDir:    dataDir,
		AgentToken: token("ITOPSY_AGENT_TOKEN", dataDir, "agent.token"),
		AdminToken: token("ITOPSY_ADMIN_TOKEN", dataDir, "admin.token"),
		Version:    buildinfo.Version,
		SecretsKey: token("ITOPSY_SECRETS_KEY", dataDir, "secrets.key"),
		SMTP: hub.SMTPConfig{
			Host:     env("ITOPSY_SMTP_HOST", ""),
			Port:     atoi(env("ITOPSY_SMTP_PORT", "0")),
			Username: env("ITOPSY_SMTP_USERNAME", ""),
			Password: env("ITOPSY_SMTP_PASSWORD", ""),
			From:     env("ITOPSY_SMTP_FROM", ""),
			TLS:      env("ITOPSY_SMTP_TLS", "starttls"),
		},
		PublicURL: env("ITOPSY_PUBLIC_URL", ""),
	}

	if cfg.AgentToken == cfg.AdminToken {
		slog.Warn("the agent and admin tokens are the same: every agent has admin access; set different values")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var driver neo4j.DriverWithContext
	uri := env("ITOPSY_GRAPHDB_URI", "bolt://localhost:7687")
	if uri != "off" {
		d, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(env("ITOPSY_GRAPHDB_USERNAME", ""), env("ITOPSY_GRAPHDB_PASSWORD", ""), ""))
		if err != nil {
			slog.Error("graph db driver", "error", err)
			os.Exit(1)
		}
		defer d.Close(context.Background())
		// Memgraph may still be starting: wait for it, but do not block forever.
		for i := 0; i < 30; i++ {
			if err = d.VerifyConnectivity(ctx); err == nil {
				break
			}
			slog.Warn("waiting for graph db", "uri", uri, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		driver = d
	}

	srv, err := hub.New(cfg, driver)
	if err != nil {
		slog.Error("hub init", "error", err)
		os.Exit(1)
	}
	go srv.Worker(ctx)
	go srv.TicketLoop(ctx)
	go srv.ReportLoop(ctx)
	go srv.ConnectorLoop(ctx)

	httpSrv := &http.Server{Addr: cfg.Addr, Handler: srv.Handler(), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		_ = httpSrv.Shutdown(sctx)
	}()

	slog.Info("itopsy hub listening", "version", buildinfo.Version, "addr", cfg.Addr, "data", dataDir, "graphdb", uri)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("http server", "error", err)
		os.Exit(1)
	}
	<-stopped // ListenAndServe returns before running requests have finished
}
