#!/usr/bin/env bash
# Independent pure-Go verifier driver for verifier-vectors/finos-mi24-decision-record.
# Verifies all v1.1.0 (31 cases) and v1.2.0 (50 cases) FINOS MI-24 / A-DoA vectors
# plus deterministic Ed25519 signature & chain-link parity using pinned commit 52952705c2cdd8a76e31b74cfad82ebb1b75700b.
# Exit 77 if go or git is unavailable.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"

command -v go >/dev/null 2>&1 || { echo "skip: go toolchain required"; exit 77; }
command -v git >/dev/null 2>&1 || { echo "skip: git required"; exit 77; }

RCF_REPO="https://github.com/TheAICompanyLabs/mcp-proxy-open-source.git"
RCF_COMMIT="52952705c2cdd8a76e31b74cfad82ebb1b75700b"
TMP_SRC="$(mktemp -d)"
trap 'rm -rf "$TMP_SRC"' EXIT

echo "rcf-mi24-go: $(go version) | pinned commit ${RCF_COMMIT}"
git init -q "$TMP_SRC"
git -C "$TMP_SRC" remote add origin "$RCF_REPO"
git -C "$TMP_SRC" fetch -q --depth 1 origin "$RCF_COMMIT" || { echo "skip: unable to fetch pinned commit ${RCF_COMMIT}"; exit 77; }
git -C "$TMP_SRC" checkout -q FETCH_HEAD

(cd "$TMP_SRC" && SCOPEBLIND_VECTORS_DIR="$REPO_ROOT" CGO_ENABLED=0 go test -v -count=1 ./internal/mi24/...)
