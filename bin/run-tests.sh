#!/usr/bin/env bash
# platform: host-agnostic
#   usage: bin/run-tests.sh
#          Vets and runs every package's unit tests. The vm-tagged tests need a prepared image and run by hand.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

go vet ./...
go test ./...
