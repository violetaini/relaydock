#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
VERSION="${1:-}"
VERSION_SOURCE="$PROJECT_ROOT/internal/version/version.go"
FRONTEND_DIR="$PROJECT_ROOT/internal/web/dist"

if [ -z "$VERSION" ]; then
    VERSION="$(sed -n 's/.*const Version = "\([^"]*\)".*/\1/p' "$VERSION_SOURCE")"
fi

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "ERROR: expected a RelayDock version in X.Y.Z form" >&2
    exit 1
fi

API_CONTRACT="$(tr -d '\r' < "$VERSION_SOURCE" | sed -nE 's/^const APIContract = ([1-9][0-9]*)$/\1/p')"
if [[ ! "$API_CONTRACT" =~ ^[1-9][0-9]*$ ]] || [[ ! -s "$FRONTEND_DIR/index.html" ]]; then
    echo "ERROR: release requires an API contract and a built frontend" >&2
    exit 1
fi

sed -i "s/const Version = \".*\"/const Version = \"$VERSION\"/" \
    "$VERSION_SOURCE"
printf '%s\n' "$VERSION" > "$PROJECT_ROOT/cmd/relaydock-speedtester/VERSION"
printf '{\n  "schema": 1,\n  "release_id": "v%s",\n  "api_contract": %s\n}\n' \
    "$VERSION" "$API_CONTRACT" > "$FRONTEND_DIR/relaydock-release.json"

echo "RelayDock versions synchronized: $VERSION"
