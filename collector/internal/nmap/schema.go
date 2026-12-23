// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"log/slog"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// indexes cover every property the statements in cql.go look nodes up by.
var indexes = []string{
	"CREATE INDEX ON :Device(id)",
	"CREATE INDEX ON :Host(id)",
	"CREATE INDEX ON :IPAddress(address)",
	"CREATE INDEX ON :MACAddress(address)",
	"CREATE INDEX ON :Subnet(cidr)",
	"CREATE INDEX ON :Service(id)",
	"CREATE INDEX ON :Service(port)",
	"CREATE INDEX ON :Software(cpe)",
	"CREATE INDEX ON :OperatingSystem(id)",
}

// ensureIndexes creates the indexes; existing ones are left alone. It needs an
// auto-commit session: Memgraph does not allow DDL inside explicit transactions.
// Without an index ingestion is slow but correct, so a failure is only logged.
func ensureIndexes(ctx context.Context, session neo4j.SessionWithContext) {
	for _, stmt := range indexes {
		res, err := session.Run(ctx, stmt, nil)
		if err == nil {
			_, err = res.Consume(ctx)
		}
		if err != nil {
			slog.Warn("nmap: cannot create index", "statement", stmt, "error", err)
		}
	}
}
