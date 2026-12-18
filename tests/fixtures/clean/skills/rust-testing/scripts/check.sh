#!/usr/bin/env bash
set -euo pipefail

echo "Running clean helper check"
cargo test --quiet
