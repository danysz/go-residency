# Contributing to go-residency

Thank you for your interest in contributing to `go-residency`! This guide covers our design principles, local setup, testing requirements, and pull request workflow.

## Prerequisites

- **Go 1.24 or later** (see [go.mod](go.mod))
- **Git**

## Core Design Principles

All contributions must uphold the core invariants of `go-residency`:

1. **Strict Zero-PII Isolation**
   - Never parse, store, log, or forward personally identifiable information (emails, names, phone numbers, IP addresses, or raw bearer tokens/secrets).
   - Only opaque user identifiers (`uid` / `sub`), normalized region IDs, normalized domain hosts, and opaque link codes may be processed or persisted in the global discovery plane.
2. **Go Standard Library Only**
   - `go-residency` intentionally has **zero external dependencies** in `go.mod`.
   - New features and backends should use only the Go standard library unless an explicit exception is discussed and approved in an issue first.
3. **Idiomatic, Production-Grade Go**
   - Add clear Go doc comments on all exported packages, types, functions, methods, constants, and variables.
   - Write thorough unit and concurrency tests covering happy paths, edge cases, and error paths.

## Development Workflow

1. **Fork & Branch**: Fork the repository and create a topic branch from `main` (e.g., `feat/...`, `fix/...`, `docs/...`).
2. **Discuss Large Changes**: For breaking API changes or new packages/backends, open an issue first to align on design.
3. **Implement & Test**: Keep changes focused and well-tested.
4. **Verify Locally**: Before pushing, run the full verification suite:

```bash
go vet ./...
go test -race -count=1 ./...
go build ./...
```

5. **Open a Pull Request**: Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) and link any related issues.

## Pull Request Checklist

- [ ] `go vet ./...` passes with no warnings
- [ ] `go test -race -count=1 ./...` passes with no data races
- [ ] `go build ./...` succeeds
- [ ] Zero-PII invariant preserved (no PII stored, parsed, or logged)
- [ ] Zero external dependencies added to `go.mod`
- [ ] Doc comments added/updated for all exported symbols
- [ ] Documentation (`README.md` or package docs) updated if behavior or APIs changed
