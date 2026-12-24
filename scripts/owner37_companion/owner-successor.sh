#!/usr/bin/env bash
# Separate onsite read-only TEST candidate preview; never starts watcher or activates.
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ "$(id -u)" != 0 ]] || { echo 'Run as normal owner user, not sudo.' >&2; exit 2; }
[[ "$#" == 1 && "$1" == preview ]] || { echo 'Usage: bash owner-successor.sh preview'; exit 2; }
read -r -p 'Absolute independent P-256 public key path: ' public
read -r -p 'Independently reviewed P-256 public SHA-256: ' p256
read -r -p 'Actual committed recovery sequence 6 manifest SHA-256: ' current
read -r -p 'Independently reviewed approved Owner37 candidate manifest SHA-256: ' target
[[ "$public" == /* && "$p256" =~ ^[0-9a-f]{64}$ && "$current" =~ ^[0-9a-f]{64}$ && "$target" =~ ^[0-9a-f]{64}$ ]] || { echo 'Exact path/pins required.' >&2; exit 2; }
exec bash bench.sh --recovery recovery-owner-successor-preview \
  --trusted-native-p256-key "$public" --trusted-native-p256-key-sha256 "$p256" \
  --expected-current-manifest-sha256 "$current" --expected-candidate-manifest-sha256 "$target"
