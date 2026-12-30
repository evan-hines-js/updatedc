#!/usr/bin/env bash
# Write the chart's CRDs from the types in crates/updatec, to the chart or to FILE.
# usage: scripts/generate-crds.sh [FILE]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
crds="$(cargo run -q -p updatec --example crdgen)"
printf '%s\n' "$crds" >"${1:-deploy/charts/updatec/crds/updated.dev_crds.yaml}"
