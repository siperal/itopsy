#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Siperal Bilisim LTD
# Additional terms under AGPL section 7(b) apply: see NOTICE.
# Developer helper: build the collector and run one of the common modes.
#   ./test-collector.sh collect     # collect only (syft + grype + nmap), no upload
#   ./test-collector.sh upload      # collect and upload to the hub (ITOPSY_SERVER_URL / _TOKEN)
#   ./test-collector.sh serialize   # ingest ./intel straight into Memgraph (no hub)
#   ./test-collector.sh hub         # run the hub locally against Memgraph on localhost
set -euo pipefail
cd "$(dirname "$0")"
[[ -f .env ]] && set -a && . ./.env && set +a

(cd collector && go build -o ../bin/itopsy-collector ./cmd && go build -o ../bin/itopsy-server ./cmd/server)

case "${1:-collect}" in
  collect)
    ITOPSY_COLLECT="${ITOPSY_COLLECT:-syft,grype,nmap}" ITOPSY_SERIALIZE="!" ./bin/itopsy-collector ;;
  upload)
    ITOPSY_COLLECT="${ITOPSY_COLLECT:-syft,grype,nmap}" ITOPSY_SERIALIZE="!" \
    ITOPSY_SERVER_URL="${ITOPSY_SERVER_URL:-http://127.0.0.1:8090}" \
    ITOPSY_SERVER_TOKEN="${ITOPSY_SERVER_TOKEN:-${ITOPSY_AGENT_TOKEN:-}}" ./bin/itopsy-collector ;;
  serialize)
    ITOPSY_COLLECT="!" ITOPSY_SERIALIZE="${ITOPSY_SERIALIZE:-}" ITOPSY_GRAPHDB_ACTIVE=true \
    ITOPSY_GRAPHDB_USERNAME="${MEMGRAPH_USER:-}" ITOPSY_GRAPHDB_PASSWORD="${MEMGRAPH_PASSWORD:-}" ./bin/itopsy-collector ;;
  hub)
    ITOPSY_HUB_DATA=./data ITOPSY_GRAPHDB_USERNAME="${MEMGRAPH_USER:-}" ITOPSY_GRAPHDB_PASSWORD="${MEMGRAPH_PASSWORD:-}" ./bin/itopsy-server ;;
  *) echo "usage: $0 collect|upload|serialize|hub"; exit 1 ;;
esac
