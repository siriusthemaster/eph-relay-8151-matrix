#!/usr/bin/env bash
# Reproduce the StealthForwarder x EIP-8151 matrix on hegota-devnet-0.
# Clones the public eph-relay at the pinned commit, overlays the files in ./overlay, builds, and runs the matrix.
# Usage: ./reproduce.sh --block 6646
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE=8090a18f859df4adc05482e9eb0aaf830e5af241
WORK="$HERE/work"
export FORGE="${FORGE:-$(command -v forge || echo "$HOME/.foundry/bin/forge")}"

[ -d "$WORK/.git" ] || git clone https://github.com/siriusthemaster/eph-relay.git "$WORK"
cd "$WORK"
git checkout -q "$BASE"
git submodule update --init --recursive
cp -r "$HERE/overlay/." "$WORK/"
"$FORGE" build
cd client
npm ci
npx tsx devnet/matrix.mjs "$@" --out "$HERE/results/RESULTS.md"
