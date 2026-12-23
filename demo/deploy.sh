#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Siperal Bilisim LTD
# Additional terms under AGPL section 7(b) apply: see NOTICE.
#
# Builds the demo and copies it to the web server:
#
#   demo/deploy.sh user@siperal.com:/var/www/demo.itopsy.com
#
# The target can also be set as DEMO_TARGET in demo/deploy.env (not committed).
# Pass --no-build to send the existing demo/dist/.
set -euo pipefail
cd "$(dirname "$0")"

build=1
if [[ "${1:-}" == --no-build ]]; then build=0; shift; fi
if [[ -f deploy.env ]]; then source ./deploy.env; fi
target="${1:-${DEMO_TARGET:-}}"
if [[ ! "$target" =~ ^([^:/]+):(/[A-Za-z0-9._/-]+)$ ]]; then
  echo "usage: demo/deploy.sh [--no-build] user@host:/absolute/path" >&2
  exit 2
fi
host="${BASH_REMATCH[1]}" dir="${BASH_REMATCH[2]%/}"

if ((build)); then node build.mjs; fi
[[ -f dist/.itopsy-demo ]] || { echo "demo/dist is missing: run without --no-build" >&2; exit 1; }

# Old files are deleted on the server, so only touch an empty directory or an earlier demo.
if ! ssh "$host" "test -d '$dir' && { test -e '$dir/.itopsy-demo' || test -z \"\$(ls -A '$dir')\"; }"; then
  echo "$dir on $host is neither an empty directory nor an earlier demo: nothing copied" >&2
  exit 1
fi
rsync -rltz --chmod=D755,F644 --delay-updates --delete-after --stats dist/ "$host:$dir/"
echo "Deployed to $host:$dir"
