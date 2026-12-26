#!/usr/bin/env bash
# Runs the full GCP-2025-059 / CVE-2025-11915 desync lab verification:
# go vet, the automated tests (vulnerable = leak, fixed = no leak), and
# the standalone PoC runner. The lab uses random ports on 127.0.0.1.
# Go modules must already be cached because GOPROXY is off.
set -euo pipefail
cd "$(dirname "$0")"

export GOPROXY=off
export GOTOOLCHAIN=local
export CGO_ENABLED=0

mkdir -p results

echo "## go vet"
go vet ./...

echo
echo "## go test"
go test -count=1 -v ./... 2>&1 | tee results/test-output.log

echo
echo "## poc runner"
go run ./cmd/poc 2>&1 | tee results/poc-output.log
