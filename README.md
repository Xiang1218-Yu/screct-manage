# Screct Manage

Screct Manage is a local command-line password manager written in Go. It stores each profile's vault as AES-256-GCM encrypted data and supports interactive use as well as individual commands.

## Features

- Multiple password-vault profiles
- AES-256-GCM encrypted vault files with PBKDF2-derived keys
- Add, retrieve, update, delete, list, and search password entries
- Encrypted CSV export and import
- Configurable session auto-lock timeout
- Password generation and an interactive shell

## Project layout

```text
cmd/screct/             CLI entry point
internal/cli/           Cobra commands and interactive shell
internal/crypto/        Encryption and key derivation helpers
internal/csvio/         Encrypted CSV import/export
internal/session/       Session timeout handling
internal/storage/       Profile, configuration, and vault persistence
internal/vault/         Password-entry operations
tests/run_tests.go      Integration-style test program
```

## Requirements

- Go 1.26.5 or later

## Build and test

```bash
go build ./...
go test ./...
go run ./tests/run_tests.go
```

The integration program creates its data under a temporary home directory, so it does not use or modify your normal Screct Manage profile data.

## Run the CLI

```bash
go run ./cmd/screct
```

Useful commands include:

```bash
go run ./cmd/screct init
go run ./cmd/screct profile list
go run ./cmd/screct unlock
go run ./cmd/screct add
go run ./cmd/screct list
go run ./cmd/screct timeout 300
```

Vault configuration and encrypted profile files are stored below `~/.screct-manage`.
