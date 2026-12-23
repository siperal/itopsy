#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Siperal Bilisim LTD
#
# Collects the licenses that must accompany the binaries: Itopsy's own, Go's,
# and those of every module compiled in. GOOS selects the platform.
#
#   sh licenses.sh OUTPUT_DIR
set -eu
out=${1:?usage: licenses.sh OUTPUT_DIR}
mkdir -p "$out/itopsy/hub" "$out/go"
cp LICENSE NOTICE "$out/itopsy/"
cp internal/hub/LICENSE internal/hub/NOTICE "$out/itopsy/hub/"

goroot=$(go env GOROOT)
cp "$goroot/LICENSE" "$out/go/"

list=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd ./cmd/server | sort -u)
echo "$list" | while read -r module dir; do
  [ -n "$module" ] || continue
  mkdir -p "$out/$module"
  found=
  for f in "$dir"/LICEN[SC]E* "$dir"/COPYING* "$dir"/NOTICE*; do
    [ -f "$f" ] || continue
    install -m 644 "$f" "$out/$module/"
    found=1
  done
  [ -n "$found" ] || { echo "licenses.sh: no license file in $module" >&2; exit 1; }
done
