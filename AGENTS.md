# Repository Guidelines

## Project overview and fork policy

Design changes for Arsolitt/nylon and its users. Do not tailor changes for compatibility with encodeous/nylon, future upstream merges, or upstream pull requests. Evaluate backward compatibility against this fork’s releases and deployed configurations.

The Go module path is still `github.com/encodeous/nylon`. Use it for imports. Nylon runs a routed mesh over Polyamide, the in-tree WireGuard implementation.

## Architecture and data flow

`nylon run` passes the central and node YAML paths to `Bootstrap` (`core/entrypoint.go:128`). It expands and validates configuration before `NewNylon` sets up the device, peers and workers. `Start` runs the dispatch loop.

```mermaid
flowchart LR
    A[Authenticated mesh updates] --> B[Dispatch loop]
    B --> C[Route selection]
    C --> D[Forward and Exit snapshot]
    D --> E[Polyamide traffic control]
    B --> F[OS reconciliation worker]
    F --> G[System routes and aliases]
```

| Change area | Start here |
| --- | --- |
| Commands and output | `cmd/nylon/main.go`, `internal/cli/root.go`, `internal/cli/render.go` |
| YAML, validation and link scheduling | `state/config.go`, `state/validation.go`, `state/link_schedule.go` |
| Route selection and publication | `core/router_algo.go` for `ComputeRoutes`, `core/router.go` for callbacks and control queues |
| Packet handling and OS state | `core/nylon_tc.go`, `polyamide/device/traffic_control.go`, `core/system_apply.go` |
| AWG profile generation | `cmd/nylon-genesis/` produces YAML fragments, not complete configurations |
| Kubernetes LoadBalancer | `cmd/nylon-lb/` allocates addresses, updates Service status and advertises per-node prefixes |

## Routing and buffer invariants

- Keep mutable `RouterState` and per-neighbour queues on dispatch. Packet readers consume the atomically published `Forward` and `Exit` pair. Hand snapshots to the OS worker rather than blocking dispatch on system calls.
- Batch only contiguous route updates. A repeated prefix or different opcode ends the batch. Preserve exact-prefix blackholes for held retractions.
- Keep unsent control entries pending when the device budget is exhausted. Data traffic must leave room for control sends. Return each admission token with its buffer, including on error paths (`polyamide/device/pools.go`).

## Development commands

Use `go.mod` for the Go version and `mise.toml` for tool pins. From the repository root:

```sh
make build
./bin/nylon verify central.yaml --node node.yaml
golangci-lint run
```

`make build` writes all three binaries to `bin/`. Use `verify` for offline checks (`internal/cli/verify.go:12`); omitting `--node` checks only the central file. See `example/` for YAML examples. Lint and formatting checks in `.golangci.yml` exclude `polyamide/`; check changed Go files there separately.

## Testing and QA

Choose the narrowest check that exercises the change. For example:

```sh
go test ./state -run '^TestSchedPlannerClock$'
go test -tags router_test ./core -run '^TestRouter_FeasibilityDistanceRecoversOnLowerMetricOrNewerSeqno$'
go test -count=1 -tags integration ./integration -run '^TestMultiPortMeshUsesEveryPortPair$'
```

Use injected clocks for scheduling tests and a fresh `RouterHarness` per routing case. Check selected routes and emitted messages. For multi-node behavior, `integration/harness.go` runs real instances over channel-backed transports without Docker or kernel TUN.

- Before a PR, run `make test` and `make test-integration`. Both enable the race detector. Plain `go test ./...` misses tagged cases.
- `make test-e2e` requires privileged Docker networking. Even a filtered run builds `nylon-debug:latest` and replaces the selected test’s directory under `e2e/runs/`. `make test-all` includes this suite.
- AWG reference interop is separate: `go test -count=1 -tags awg_ref_interop ./interop/awgref`. It uses real loopback UDP ports 57310–57313.

## Protocol and dependency changes

- Edit `protocol/nylon.proto` for binary mesh bundles or `protocol/nylon_ipc.proto` for local newline-delimited protobuf JSON over UAPI. Regenerate both with `make proto` using `protoc` and `protoc-gen-go`; do not hand-edit `.pb.go` files.
- After dependency changes, run `go mod download` then `make notice`. Include regenerated `NOTICE` and `licenses/` changes. CI checks for drift in `.github/workflows/ci.yml`.
- Update `docs/guides/` or `docs/reference/` for user-visible changes. Use Conventional Commits.

## Live-operation gotchas

`nylon run -c central.yaml -n node.yaml` starts the daemon and can change host networking. `reload` changes live configuration; `probe` and `techinfo` send probes. For a read-only status query, use `nylon status -i nylon --json` with the intended interface.

Do not start `nylon-lb` as a configuration check. It can bind addresses and update Kubernetes resources. Without `--lb-class` it accepts all LoadBalancer classes.
