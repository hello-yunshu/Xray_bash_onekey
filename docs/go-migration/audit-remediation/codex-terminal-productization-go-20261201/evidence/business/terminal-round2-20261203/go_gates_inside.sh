#!/usr/bin/env bash
# In-container Go gates: format check, build, vet, unit tests.
set -uo pipefail
cd /src || exit 1
git config --global --add safe.directory /src >/dev/null 2>&1
rc=0

say() { printf '%s\n' "$*"; }

say "=== gofmt ==="
unformatted=$(gofmt -l ./cmd ./internal 2>&1)
if [[ -n "$unformatted" ]]; then
    say "$unformatted"
    rc=1
else
    say "gofmt: clean"
fi

say "=== go build ==="
say "toolchain: $(go version)"
if CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo ./cmd/idleleo; then
    say "build: ok sha256=$(sha256sum /out/idleleo | cut -d' ' -f1)"
else
    say "build: FAILED"
    rc=1
fi
if CGO_ENABLED=0 go build -mod=vendor -trimpath -o /out/idleleo-recover ./cmd/idleleo-recover; then
    say "recover build: ok sha256=$(sha256sum /out/idleleo-recover | cut -d' ' -f1)"
else
    say "recover build: FAILED"
    rc=1
fi

say "=== go vet ==="
if go vet -mod=vendor ./...; then say "vet: ok"; else say "vet: FAILED"; rc=1; fi

say "=== go test ==="
if go test -mod=vendor ./... 2>&1 | tail -40; then :; else rc=1; fi
say "test rc chain: $rc"
exit "$rc"
