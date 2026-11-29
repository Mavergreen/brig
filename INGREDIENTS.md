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
| packer-plugin-macosx (plugin binary, mavericks and mavericks-aquatransport templates) and the family's 10.9 products (claude-code, codex-cli, pi and what each needs, shipyard, cmake, clang22, rg, fd) | `pins/products.tsv`: tag, asset and the sha256 from each release's `SHA256SUMS` | none yet: a custom manager is Task 13's | the prepared image goes stale: brig says so, and `brig setup` builds a new one |
| hashicorp/qemu and hashicorp/vagrant Packer plugins | not by brig: the pinned templates' `required_plugins` (`~> 1`), resolved by `packer init` at `brig setup` | none: the plugin release that brig pins chooses them | a new `brig setup` may use a newer 1.x |
| Aqua Transport | not by brig: the pinned mavericks-aquatransport template's `aquatransport.pkr.hcl` (version and sha256) | none: moves with the plugin pin | as the plugin pin |
