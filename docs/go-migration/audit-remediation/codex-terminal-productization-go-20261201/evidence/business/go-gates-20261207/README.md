# Go gate evidence · 2026-12-07

This evidence was produced on Ubuntu `192.168.3.223` using Docker `golang:1.27.4` (`linux/amd64`), not by the Mac host. The source snapshot is repository docs HEAD `16e7dc39dbb7735b1cf30a08c888e94446d5dba5`; its product files match candidate source commit `963a6f841305762b9fdf47e4cb6d734b9e082fe0`.

## Preserved initial failure

`repro-missing-fixtures/` retains the first complete-package attempt. `go vet` returned 0; `go test` returned 1 because the temporary source archive omitted `tests/fixtures/legacy/reality-direct/install_config.json`. Six `internal/legacybridge` fixture-based tests therefore failed to open their input. This was an evidence-packaging defect, not recorded as a product pass or product regression.

## Corrected full package run

`full-run/` is the rerun after adding the repository's 64 KiB `tests/fixtures/` tree to the same source snapshot. `go test -mod=vendor ./... -count=1` returned 0 across all repository packages; `go vet -mod=vendor ./...` returned 0. Exact source commit, toolchain, rc files and raw logs are retained alongside this README.

## Build

The same Docker toolchain built `./cmd/idleleo` for the Ubuntu amd64 runtime with `-trimpath -buildvcs=false`. Its SHA-256 is in `idleleo.sha256`. This build validates compilation of the docs-HEAD product tree; it is a fresh local verification artifact, not the frozen downloadable candidate and not a release artifact.

No tests used fake output or unit-test substitutes for this Go gate. This gate alone does not close the open migration, certificate handoff, update parity, visual signoff, or platform qualification rows in Round20.

## Final committed source gate

`final-source-71a/` is the authoritative post-UX11 source verification for product commit `71a11ed94966f59628dfca0ca6e568d45b654dac`. It was freshly archived from that commit, including the actual `.github/workflows/go-i18n.yml` needed by the Python tests. On Ubuntu amd64 with Go 1.27.4 Docker, full `go test ./...`, full `go vet ./...`, race tests for `internal/cli`, `internal/i18n`, `internal/componentupdate`, `internal/release`, `internal/schedule`, and `internal/legacybridge`, gofmt diff, and both `idleleo`/`idleleo-recover` builds all returned zero. The exact final summaries, package logs, and binary hashes are in that directory.

The first Python i18n test attempt against this archive omitted only `.github/workflows/go-i18n.yml`; it produced 41 passes and three missing-file errors. After archiving the actual workflow from the same commit, the rerun returned 44/44 passing. The corrected rerun is preserved; the packaging failure remains visible in the first-run logs. Catalog `--check`, user-message scan, workflow safety validation and Go formatting checks all pass on the corrected tree.
