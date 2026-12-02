# nylon-lb — LoadBalancer controller for the nylon mesh

## Purpose

nylon-lb allocates an IPv4 address from a configured pool for every Service of
`type=LoadBalancer` and writes it to `status.loadBalancer.ingress`. It also
announces the allocated /32 into the nylon mesh: it binds the address on the
loopback interface and writes a dynamic-prefix file (`lb-<base64url(ns/name)>.json`,
opaque and injective) into the node's `prefixes.d` directory, which the nylon daemon watches and
propagates — the same reference pattern as `nylon-vip.service` +
`prefixes.d/00-vip.json`. Cilium in kube-proxy-replacement mode consumes
`status.loadBalancer.ingress` for the data plane; nylon-lb owns no datapath.

## Flags

| Flag | Default | Description |
|---|---|---|
| `--pool` | (required) | Named IPv4 pool to allocate LoadBalancer addresses from, as `name=cidr` (e.g. `--pool=shared=10.110.0.0/24`); repeatable. |
| `--exclude` | — | Repeatable IPv4 address never to allocate, e.g. a probe address that must stay free. |
| `--lb-class` | — | `loadBalancerClass` to claim. Empty claims all `type=LoadBalancer` Services; set it to coexist with other class-scoped LB controllers. |
| `--prefixes-dir` | `/etc/nylon/prefixes.d` | Directory nylon-lb writes `lb-*.json` dynamic-prefix files to. |
| `--bind-interface` | `lo` | Interface to bind allocated addresses on; empty string disables binding. |
| `--kubeconfig` | — | Path to a kubeconfig; falls back to in-cluster config, `$KUBECONFIG`, then `~/.kube/config`. |
| `--node-name` | hostname | Node name used for `externalTrafficPolicy=Local` endpoint matching. |
| `--leader-elect` | `true` | Run the allocator under leader election (one active allocator at a time). |
| `--leader-namespace` | in-cluster SA namespace, else `kube-system` | Namespace holding the `nylon-lb-allocator` Lease. |
| `--resync` | `30s` | Informer resync period. |
| `--health-addr` | `:9633` | Listen address for the `/healthz`, `/readyz`, and `/metrics` endpoints (empty disables the server). |
| `--speaker` | `true` | Announce/withdraw per-node /32s (prefix files + address binding). Set `false` for an allocator-only replica. |
| `--allocator` | `true` | Allocate addresses and update Service status. Set `false` for an announce-only replica. |
| `--log-level` | env `NYLON_LOG_LEVEL`, else `info` | Log level: `debug`, `info`, `warn`, or `error`. |
| `-v` / `--verbose` | `false` | Shorthand for debug-level logging. |
| `--json` | `false` | Log to stderr as JSON instead of tinted text. |

## Pool selection

- Every `type=LoadBalancer` Service this controller owns must carry the
  `nylon.io/lb-pool` annotation naming one of the configured pools.
- Selection is fail-closed: a Service with no annotation
  (`MissingPoolAnnotation` event) or naming an unknown pool (`UnknownPool`
  event) gets no address and stays `<pending>`; an ingress address this
  controller previously allocated for it is released.
- Allocation picks the lowest free address within the Service's selected pool.
- The taken set is global across all pools, so overlapping pools never
  double-assign an address.
- Each `--exclude` address applies to every pool that contains it.

## Announce semantics

- `externalTrafficPolicy: Cluster` (default): every node announces the Service's
  /32 — Babel anycast across the mesh, with automatic failover when a node goes
  down. Traffic enters at the nearest announcing gateway.
- `externalTrafficPolicy: Local`: only nodes holding at least one ready local
  endpoint announce the /32; the announcement is withdrawn when the last ready
  endpoint leaves the node. Pass `--node-name` correctly (see the DaemonSet
  `NODE_NAME` note) or no node will ever match its endpoints.
- `nylon.io/announce: single` (requires `Local`): exactly one of the eligible
  nodes announces, elected deterministically from the sorted eligible node list
  — the option for Services whose flows must not re-home, such as a database
  endpoint in the middle of `pg_basebackup`. The elected node withdraws when its
  direct API probe has been failing for 30 s (a bounded black-hole beats two
  owners for a stateful path). With `Cluster` policy, or any unknown value, the
  annotation is ignored with a warning and the Service is announced anycast.
- Withdrawing an announce keeps the address bound for a 60-second drain window
  before unbinding it, so flows the mesh still routes here survive until it
  converges on the withdrawal; re-announcing cancels the pending drain.

## Logging

nylon-lb logs through the shared nylon logging pipeline. Every record carries
`component=nylon-lb` and `node=<name>` attributes; allocator records add
`module=allocator`, speaker records `module=speaker`.

- `--log-level debug|info|warn|error` sets the level (default `info`).
- `NYLON_LOG_LEVEL` is consulted when the flag is empty.
- `-v`/`--verbose` is a shorthand for debug level.
- `--json` switches stderr output from tinted text to JSON.

client-go internals (informer reflections, leader-election transitions) log
through klog; a klog bridge routes that chatter into the same slog pipeline,
so a single `--log-level` controls everything. `--version` prints exactly
`Version: <version> (commit <commit>)` — the same `buildinfo.String()` format
as the other nylon CLIs; the commit comes from link-time `-ldflags` (see the
`Makefile`), falling back to the `vcs.revision` build setting when it is unset.

## Metrics and health endpoints

`--health-addr` (default `:9633`) serves three endpoints:

- `/healthz` — liveness. Always `200` once the process is serving; it does
  not check cluster connectivity.
- `/readyz` — readiness. `503` ("informer caches not synced") until the
  Service and EndpointSlice informer caches have synced, `200` afterwards.
  The DaemonSet readiness probe points here.
- `/metrics` — Prometheus text format:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `nylon_lb_build_info` | gauge | `version`, `commit` | Build stamp; always `1`. |
| `nylon_lb_leader` | gauge | `node` | `1` while this replica holds the allocator Lease. |
| `nylon_lb_allocated_ips` | gauge | — | Distinct pool addresses currently held by owned Services' `status.loadBalancer.ingress` — the VIPs this controller has handed out. |
| `nylon_lb_services` | gauge | — | `type=LoadBalancer` Services owned by this controller (empty `--lb-class`: all of them). |
| `nylon_lb_announces` | gauge | — | LoadBalancer /32s this node currently announces. |
| `nylon_lb_allocations_total` | counter | — | Fresh ingress assignments since start. |
| `nylon_lb_releases_total` | counter | — | Ingress clearances since start: a Service stopped being a LoadBalancer or lost a valid pool selection (missing/unknown annotation). A deleted Service is not counted — there is nothing left to clear; the speaker's garbage collection withdraws its announce. |
| `nylon_lb_announce_writes_total` | counter | — | Successful announce-file writes since start. |
| `nylon_lb_errors_total` | counter | `kind` | Failed operations since start; `kind` is one of `bind` (address bind failure), `write` (announce-file write failure), `reconcile` (Service reconcile error), `list` (informer lister failure), `glob` (announce-file glob failure). |

`nylon_lb_services` and `nylon_lb_allocated_ips` are cluster-wide and every
replica reports the same values (they are read off the Service informer
cache, not off this replica's own actions); subtracting them yields the
number of managed Services still waiting for an address — a missing or
unknown `nylon.io/lb-pool` annotation, an exhausted pool, or a status write
not yet observed. `nylon_lb_leader` only ever becomes `1` on the
leader-elected allocator replica.

## Deployment

DaemonSet (recommended):

```bash
# local image (native platform, loaded into the daemon):
make image-nylon-lb REGISTRY=ghcr.io/arsolitt/nylon IMAGE_TAG=latest
# multi-arch build & push to any registry:
make push-nylon-lb REGISTRY=ghcr.io/arsolitt/nylon IMAGE_TAG=v0.4.0
# edit --pool/--exclude/--lb-class in deploy/daemonset.yaml (identical --pool set on every node)
kubectl apply -f cmd/nylon-lb/deploy/rbac.yaml
kubectl apply -f cmd/nylon-lb/deploy/daemonset.yaml
```

The speaker must run in the node's network namespace: the DaemonSet sets
`hostNetwork: true` so the netlink bind puts each announced `/32` on the node's
`lo`, and `dnsPolicy: ClusterFirstWithHostNet` keeps cluster DNS working for it.

Bare binary / systemd (run as root on each node — the loopback binding needs
`NET_ADMIN`; for an allocator-only replica pass `--speaker=false
--bind-interface=` — it needs neither root, `NET_ADMIN`, nor the prefixes
directory):

```ini
[Service]
ExecStart=/usr/local/bin/nylon-lb \
  --pool=shared=10.110.0.0/24 \
  --exclude=10.110.0.1 \
  --prefixes-dir=/etc/nylon/prefixes.d \
  --bind-interface=lo \
  --node-name=%H \
  --kubeconfig=/etc/nylon/kubeconfig
Restart=always
```

## Requirements and caveats

- Every pool must be inside every receiver's `dynamic_prefix_ranges`; peers
  reject announced prefixes outside it (receiver-side fail-closed). Cross-zone
  traffic follows the gateway's static aggregate first, then the intra-zone
  /32.
- With `--lb-class` set, nylon-lb owns only Services carrying exactly that
  `spec.loadBalancerClass`; Services with another or no class are left to their
  own controllers (unclassed ones stay `<pending>`), so other class-scoped
  LoadBalancer controllers can coexist. With the flag empty it claims ALL
  `type=LoadBalancer` Services and must be the only LoadBalancer controller in
  the cluster: running claim-all next to another controller (servicelb,
  MetalLB, kube-vip) corrupts allocations.
- Allocation state is derived from live Services, never stored. An IP can leak
  (stay unused) only if a Service is deleted while every replica is down; the
  next allocation still cannot collide, because announce files are garbage
  collected together with the Service. Same caveat as kube-vip.
- IPv4 only; every replica must run the identical `--pool` set.

## Build

```bash
go build ./cmd/nylon-lb
# cross-compile for Linux hosts:
GOOS=linux GOARCH=amd64 go build ./cmd/nylon-lb
```
