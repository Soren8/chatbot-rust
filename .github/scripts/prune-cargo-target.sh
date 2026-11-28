#!/usr/bin/env bash
# Shrink the compose test suite's Cargo target dir before CI saves it.
# Keeps compiled dependencies; drops workspace-crate units, test executables
# and incremental state, which every commit rebuilds anyway. Handles both the
# per-package build-dir layout (<profile>/build/<pkg>/<hash>/) and the older
# flat one (<profile>/deps, <profile>/.fingerprint).
# Usage: prune-cargo-target.sh TARGET_DIR (files are root-owned: run via sudo).
set -euo pipefail

target="${1:?usage: prune-cargo-target.sh TARGET_DIR}"
[ -d "$target" ] || exit 0

for profile in "$target"/*/; do
  [ -d "$profile/build" ] || [ -d "$profile/deps" ] || continue
  rm -rf "$profile/incremental" "$profile/examples"
  find "$profile" -maxdepth 1 -type f -delete
  for dir in build .fingerprint; do
    [ -d "$profile/$dir" ] && find "$profile/$dir" -mindepth 1 -maxdepth 1 -name 'chatbot-*' -exec rm -rf {} +
  done
  if [ -d "$profile/deps" ]; then
    # Test executables have no extension; dependency outputs are .rlib/.rmeta/.so/.d.
    find "$profile/deps" -maxdepth 1 -type f ! -name '*.*' -delete
    find "$profile/deps" -maxdepth 1 -name '*chatbot_*' -exec rm -rf {} +
  fi
done

du -sh "$target"
