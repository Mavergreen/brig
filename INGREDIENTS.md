# Ingredients

Every input baked into what this project produces: where it is pinned, its
Renovate status, and what a bump does.

An ingredient with neither a tracker nor a written reason is a silent
staleness hole, so every row below has one or the other.

## Declared state

The inputs whose movement should cut a release.

- upstream: UPSTREAM_VERSION

## The registry

| Ingredient | Pinned in | Renovate | On bump |
|---|---|---|---|
| go-nfs (willscott) | vendored at v0.0.4 in `internal/third_party/go-nfs/` (see its `ORIGIN.md`) | none: carries local patches, so a bump is a hand merge | re-apply the local changes in `ORIGIN.md`, rerun the unit tests and the `vm` workspace test |
| Go modules (go-billy, filepath-securejoin, go-nfs-client, golang-lru, go-xdr, x/sys) | `go.mod` / `go.sum` | gomod manager, once Renovate is set up | `go mod tidy`, rerun `bin/run-tests.sh` |
