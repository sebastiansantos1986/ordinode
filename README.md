# mdm

An open-source mobile device management server for **macOS** (Apple MDM
protocol: SCEP-based enrollment profiles, check-in, command queue, APNs push)
and **Windows** (MS-MDE2 enrollment with Discovery/XCEP/WSTEP and OMA-DM
management over SyncML), written in Go using only the standard library. It
ships as a single binary with an admin REST API (`/api/v1`) and an embedded
web UI (`/ui/`), backed by an in-memory store for development or PostgreSQL
for production.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design, request flows and
module contracts.

```sh
make check   # go vet + go test + gofmt check
make build   # bin/mdmserver
```
