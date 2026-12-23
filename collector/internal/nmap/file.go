// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"siperal.com/itopsy/collector/pkg/host"
)

// ---------------------------------------------------------------------------
// Offline rendering: same statements as IngestNmapRun, literal values inlined, no database.
// ---------------------------------------------------------------------------

// paramToken matches a bind-parameter reference in one of the query constants above, e.g.
// "$host_id". Matching the full identifier (not a fixed-length substring) is what makes
// "$ip" and "$ip_version" resolve independently despite one being a prefix of the other.
var paramToken = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)

// RenderCQL builds the same write statements IngestNmapRun would send to Memgraph for this run,
// with every bind parameter inlined as a literal Cypher value, and returns them as one script
// (one statement per line pair, each terminated with ";").
//
// This never touches a database. Host identity is the anchor hash described at newHostID, not a
// live lookup, so it cannot detect that an IP now belongs to a different physical host, and there
// is no staleness check against previously stored state — every host in the run is included,
// consistent with the "latest write wins" model. Index DDL (ensureIndexes) is not included.
//
// Service fingerprint fields (product, version, extra_info, hostname, ...) come verbatim from
// whatever the remote host chose to send in response to a probe, and here they are inlined as
// literal query text rather than passed as bind parameters — the one place in this package where
// untrusted network input becomes part of a query string instead of a parameter. Every string
// value is escaped (quotes, backslashes, control bytes) before inlining specifically to prevent a
// crafted banner from closing its string literal and injecting Cypher; treat the output file as
// generated, not as something to hand-edit or build from a less trusted source than nmap's own
// XML.
func RenderCQL(run *NmapRun, host host.Host, opts IngestOptions) (script string, warnings []string, err error) {
	if run == nil {
		return "", nil, errors.New("nmap: nil run")
	}
	plan, warns := buildPlan(run, host, opts)
	for _, h := range plan.Hosts {
		h.id, h.skip = newHostID(h.anchor()), false
	}

	var b strings.Builder
	for _, s := range planStatements(plan) {
		rendered, rerr := renderStatement(s.query, s.params)
		if rerr != nil {
			return "", warns, fmt.Errorf("nmap: render %s: %w", s.label, rerr)
		}
		b.WriteString(rendered)
		b.WriteString("\n\n")
	}
	return b.String(), warns, nil
}

// AppendCQLLog renders run (see RenderCQL) and appends it, as one block behind a header comment,
// to a single shared .cql log at path. The block is written with one Write call so that appends
// from concurrent callers are not interleaved mid-statement: POSIX guarantees a single write(2) to
// an O_APPEND file descriptor is atomic with respect to other writers of a regular file (NFS and
// similar network filesystems are a known exception).
//
// This function never touches a database: it is meant to be called unconditionally, independent
// of whether IngestNmapRun is called, succeeds, or Memgraph is reachable at all.
func AppendCQLLog(path string, run *NmapRun, host host.Host, opts IngestOptions) ([]string, error) {
	script, warns, err := RenderCQL(run, host, opts)
	if err != nil {
		return warns, err
	}
	header := fmt.Sprintf("// --- nmap run: start=%d finished=%d hosts=%d rendered=%d ---\n",
		run.Start, run.RunStats.Finished.Time, len(run.Hosts), time.Now().Unix())

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return warns, fmt.Errorf("nmap: open cql log %s: %w", path, err)
	}
	defer f.Close()
	if _, err := f.WriteString(header + script); err != nil {
		return warns, fmt.Errorf("nmap: write cql log %s: %w", path, err)
	}
	return warns, nil
}

// renderStatement substitutes every $param in query with a literal Cypher value from params,
// erroring rather than silently leaving a token unresolved.
func renderStatement(query string, params map[string]any) (string, error) {
	var firstErr error
	rendered := paramToken.ReplaceAllStringFunc(query, func(tok string) string {
		if firstErr != nil {
			return tok
		}
		name := tok[1:]
		v, ok := params[name]
		if !ok {
			firstErr = fmt.Errorf("no value supplied for parameter %s", tok)
			return tok
		}
		lit, err := cypherLiteral(v)
		if err != nil {
			firstErr = fmt.Errorf("parameter %s: %w", tok, err)
			return tok
		}
		return lit
	})
	if firstErr != nil {
		return "", firstErr
	}
	return strings.TrimSpace(rendered) + ";", nil
}

// cypherLiteral renders a Go value used in this package's query params as literal Cypher text.
// Covers every type that actually appears in params maps above: nil, bool, int/int64, float64,
// string, and []any / map[string]any built from those (the UNWIND $rows-style parameters).
func cypherLiteral(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case string:
		return cypherStringLiteral(t), nil
	case int:
		return strconv.Itoa(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case float64:
		s := strconv.FormatFloat(t, 'f', -1, 64)
		if !strings.ContainsAny(s, ".eE") {
			s += ".0" // keep it a Cypher float, not an integer, even when the value is whole
		}
		return s, nil
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			lit, err := cypherLiteral(e)
			if err != nil {
				return "", err
			}
			parts[i] = lit
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // deterministic output, independent of Go map iteration order
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			lit, err := cypherLiteral(t[k])
			if err != nil {
				return "", err
			}
			parts = append(parts, cypherMapKey(k)+": "+lit)
		}
		return "{" + strings.Join(parts, ", ") + "}", nil
	default:
		return "", fmt.Errorf("cypherLiteral: unsupported type %T", v)
	}
}

var plainMapKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func cypherMapKey(k string) string {
	if plainMapKey.MatchString(k) {
		return k
	}
	return "`" + strings.ReplaceAll(k, "`", "``") + "`"
}

// cypherStringLiteral double-quotes s for inclusion in generated Cypher text, escaping backslash,
// double-quote, and control bytes. This is the only defence between an attacker-controlled nmap
// service banner and breaking out of its string literal in a rendered .cql file — see RenderCQL.
func cypherStringLiteral(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
