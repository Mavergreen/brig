#!/usr/bin/env bash
# platform: host-agnostic
# Run the whole test suite.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

go vet ./...
go test ./...
