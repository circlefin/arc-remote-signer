# Development

Local development uses `deployments/docker-compose.yaml`. The default configuration uses LocalStack to simulate AWS services. All workflows use `make` targets, which handle dependency ordering.

For architecture, deployment topology, and the security model, see [architecture.md](architecture.md).
For test conventions and coverage expectations, see [testing.md](testing.md).

## Prerequisites

- Go 1.26+
- Docker and Docker Compose
- Make
- `pre-commit` (install via `brew install pre-commit`, then `pre-commit install`)

## Common Tasks

### Dependencies

| Command | Description |
|---------|-------------|
| `make up` | Build the local `signer-dev` image. Start LocalStack. |
| `make down` | Tear down the local environment: stop the app (via `app.pid`) and run `docker-compose down --remove-orphans` |
| `make dev` | `make up` + launch the app (typical dev entry point) |

The development settings use separate provider switches:

- `APP_PROVIDER_SECRETS_LOCALSTACK_ENABLED` selects LocalStack for Secrets Manager.
- `APP_PROVIDER_AWSKMS_LOCALSTACK_ENABLED` selects LocalStack for KMS.

The default LocalStack watermark table name is `watermarks`. Override it with
`provider.dynamodb.tableName` or `APP_PROVIDER_DYNAMODB_TABLENAME`, and provision
the selected table using the schema in [architecture.md](architecture.md#dynamodb-table-for-version-2).
The local initialization scripts provision the default table and
`watermarks-smoke-custom` for smoke coverage. The repository uses the
host AWS configuration. In local development,
`APP_PROVIDER_SECRETS_LOCALSTACK_REGION` sets the region. Its default value is
`us-east-1`. The LocalStack initialization scripts create the table. The host
constructs the durable repository during startup. The version 2 signer uses the
durable repository for each request that requires watermark enforcement.

The signer-dev image can use standard AWS KMS while `APP_ENV=dev`. Set
`APP_PROVIDER_AWSKMS_LOCALSTACK_ENABLED=false` and provide
`APP_PROVIDER_AWSKMS_ARNS` and AWS credentials. The development compose stack
still starts LocalStack, but the KMS proxy does not use it. Standard AWS KMS in
non-Nitro mode does not send enclave attestation.

### Build

| Command | Description |
|---------|-------------|
| `make proto` | Regenerate protocol buffer Go code |
| `make build` | Generate protos and build binary to `./bin/app` |

### Test

See [testing.md](testing.md) for the full test matrix and conventions. Top-level entry points:

| Command | Scope |
|---------|-------|
| `make test` | Unit + lint |
| `make test-it` | Unit + integration (starts localstack) |
| `make smoke` | Smoke tests against a running service |
| `make test-all` | All of the above |

## Conventions

- **Go version**: 1.26
- **Copyright header**: All `.go` files except generated `*_mock.go` files must carry the Circle Internet Group Apache 2.0 license header. The exception matches the `check-copyright-golang` pre-commit hook.
- **Commit messages**: Use `type(scope): description`. Use the `type` values from [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- **Mocking**: `github.com/golang/mock` (v1.6.0). Mocks are `*_mock.go` files co-located with the interfaces they mock; regenerate with `mockgen`.
- **Config**: Viper-based, env var prefix `APP_`. See [architecture.md#common-production-settings](architecture.md#common-production-settings).
- **Logging**: Use the repo-local logger in `internal/common/logging/`.
- **Protocol Buffers**: Managed by `buf` (config version v2), definitions in `proto/`. Run `make proto` after editing.
- **gRPC**: Shared foundation in `internal/common/grpc/` with standardized client/server lifecycle and error normalization.

## Pre-commit Hooks

Enforced via `.pre-commit-config.yaml`:

- `go-fmt`, `golangci-lint`, `go-mod-tidy`, `go-unit-tests`
- `no-go-testing` — scans files named `test_*.go` for the literal `testing.T`; it does not parse imports, enforce Testify assertion style, or match the repository's standard `*_test.go` filenames
- `check-copyright-golang` — Circle copyright header on `.go` files except generated `*_mock.go`
- `terraform_fmt` — for `deploy/` configs

Run `pre-commit install` once after cloning to enable the hooks locally.

## Verification Before PR

1. `make build` — confirm the binary compiles (includes proto generation)
2. `make test` — unit tests + lint for code changes
3. `make test-it` — when changes touch provider integrations, gRPC behavior, enclave communication, or config
4. `make test-all` — for high-risk or release-critical changes

Signing-critical and signer-image changes also rely on the CI-only `smoke_eif`
job, which has no equivalent local `make` target. See
[CI-only EIF Image Validation](testing.md#ci-only-eif-image-validation).

## Project Structure

```
.
├── cmd/                    # CLI entry points (app, run-vsockproxy)
├── internal/
│   ├── app/                # Host application (app run)
│   │   ├── public/         # gRPC handlers
│   │   ├── service/        # Business logic for each signer API version
│   │   ├── provider/       # Secrets Manager + enclave client (no KMS on the host)
│   │   ├── repository/     # Atomic persistence for host-side domain state
│   │   └── metrics/        # API metrics
│   ├── enclave/            # Enclave-side (inside Nitro Enclave)
│   │   ├── public/         # Enclave gRPC handlers
│   │   ├── service/        # Enclave business logic
│   │   ├── provider/       # awskms (KMS client), awsproxy, enclave (NSM)
│   │   └── common/crypto/  # In-enclave AES, BLS, Ed25519 primitives
│   ├── vsockproxy/         # Host-side vsock↔AWS KMS bridge (app run-vsockproxy)
│   ├── common/             # Shared infrastructure and watermark domain model
│   │   ├── byteproxy/      # vsock byte proxy + AWS route framing
│   │   ├── config/         # Viper config loader
│   │   ├── crypto/         # AES, random generation
│   │   ├── grpc/           # gRPC client/server/interceptors
│   │   ├── lifecycle/      # Runnable lifecycle management
│   │   ├── logging/        # Structured logging
│   │   ├── metric/         # Datadog metrics
│   │   └── telemetry/      # OpenTelemetry
│   └── smoke/              # End-to-end smoke tests
├── proto/                  # Protocol buffers
│   ├── arc/signer/v1/      # SignerService version 1 (external API)
│   ├── arc/signer/v2/      # SignerService version 2 with watermark enforcement
│   └── arc/enclave/v1/     # EnclaveService (internal API)
├── docker/                 # Docker build configuration
├── deploy/                 # Terraform deployment configs
├── deployments/            # Docker Compose (localstack)
└── scripts/                # Build and utility scripts
```
