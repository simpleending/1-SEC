#!/usr/bin/env bash
# get.sh URL SHA256 OUT: download one pinned file and check it before use.
set -euo pipefail
curl -fsSL --retry 5 --retry-all-errors -o "$3" "$1"
echo "$2  $3" | sha256sum -c -
