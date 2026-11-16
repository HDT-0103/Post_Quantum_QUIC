#!/usr/bin/env bash
# Build all binaries into bin/, plus bin/server-noamp: the same server compiled
# with quic-go's amplificationFactor raised from 3 to 1000 (via `go build
# -overlay`, so the vendored source is never modified). The control server
# isolates the extra RTT caused by the 3x limit from any other effect.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/local/go/bin:$PATH

go build -o bin/ ./cmd/...

SRC=vendor/github.com/quic-go/quic-go/internal/ackhandler/sent_packet_handler.go
grep -q 'amplificationFactor = 3$' "$SRC" || { echo "build.sh: amplificationFactor constant not found in $SRC" >&2; exit 1; }
mkdir -p build/noamp
sed 's/amplificationFactor = 3$/amplificationFactor = 1000/' "$SRC" > build/noamp/sent_packet_handler.go
printf '{"Replace":{"%s":"%s"}}\n' "$PWD/$SRC" "$PWD/build/noamp/sent_packet_handler.go" > build/noamp/overlay.json
go build -overlay build/noamp/overlay.json -o bin/server-noamp ./cmd/server
echo "built: $(ls bin | tr '\n' ' ')"
