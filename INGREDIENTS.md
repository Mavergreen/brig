# Ingredients

Every input baked into what this project produces: where it is pinned, its
Renovate status, and what a bump does.

An ingredient with neither a tracker nor a written reason is a silent
staleness hole, so every row below has one or the other.

## Declared state

The inputs whose movement should cut a release. The pins are here because
the binary carries them: a moved pin is a different brig, whose users need a
new prepared image.

- upstream: UPSTREAM_VERSION
- pins: pins/products.tsv

## Versioning

- self-upstream-date

brig is its own upstream, not a repackage of someone else's release, so it
versions as `YYYYMMDD.N` with no `-mavericks.N` axis: shipyard's
`release-version.sh` derives it from the day brig's own code last changed.
`UPSTREAM_VERSION` stays the declared `upstream` entry.

## Trust

- trust: deviates: its Go fetches verify TLS with the platform verifier and no ca-certs bundle, with no trust test of its own (shipyard QUEUE 219 part 3)

## The registry

| Ingredient | Pinned in | Renovate | On bump |
|---|---|---|---|
| go-nfs (willscott) | vendored at v0.0.4 in `internal/third_party/go-nfs/` (see its `ORIGIN.md`) | none: carries local patches, so a bump is a hand merge | re-apply the local changes in `ORIGIN.md`, rerun the unit tests and the `vm` workspace test |
| Go modules (go-billy, filepath-securejoin, go-nfs-client, golang-lru, go-xdr, x/sys) | `go.mod` / `go.sum` | gomod manager | `go mod tidy`, rerun `bin/run-tests.sh` and `build/third-party-licenses.sh` (ci.yml fails until `THIRD_PARTY_LICENSES` is regenerated) |
| Go toolchain | `go.mod`'s `toolchain` line, which `actions/setup-go` reads in CI and `go` itself honours locally | gomod manager | rebuild; the unit tests run on the PR |
| packer-plugin-macosx (plugin binary, mavericks and mavericks-aquatransport templates) and the family's 10.9 products (claude-code, codex-cli, pi and what each needs, computer-use-macosx among it, shipyard, cmake, clang22, rg, fd, longboat) | `pins/products.tsv`: tag, asset and the sha256 from each release's `SHA256SUMS`, embedded in the binary | two regex managers (`.github/renovate.json`) move each row's tag; automerge is off for the file | fill the row's asset and sha256 from the new release's `SHA256SUMS` (ci.yml's `pins` job checks every row against it and stays red until they match, and checks that each pkg's `requires` are pinned above it at a version meeting their floors), run `brig setup` and merge. The prepared image goes stale: brig says so, and `brig setup` builds a new one |
| hashicorp/qemu and hashicorp/vagrant Packer plugins | not by brig: the pinned templates' `required_plugins` (`~> 1`), resolved by `packer init` at `brig setup` | none: the plugin release that brig pins chooses them | a new `brig setup` may use a newer 1.x |
| Aqua Transport | not by brig: the pinned mavericks-aquatransport template's `aquatransport.pkr.hcl` (version and sha256) | none: moves with the plugin pin | as the plugin pin |
| the agents' upstream builds, longboat's 10.9 SDK sources | not by brig: each family wrapper fetches its upstream at first run, and longboat its `latest`, while `brig setup` builds | none: chosen by the pinned products, at setup time (README, "brig setup") | nothing in brig moves; a new `brig setup` may fetch newer bytes |

## Conformance deviations

- sparkle-updater: brig runs on a Linux host, where Sparkle does not exist, and a user updates by unpacking a newer archive. The family's .pkg and Sparkle updater arrive with the 10.9 Mac host, the VMware Fusion backend; exit: that backend's .pkg
- release-assets: a standalone Linux x86_64 archive, laid out under opt/mavergreen/brig as fleet's Linux tarball is, plus the SHA256SUMS publish-release.yml writes; no .pkg, because nothing of brig installs on 10.9 until the Fusion backend; exit: that backend's .pkg
- deliberate-publish: release.yml builds and checks the version and notes on every push and pull request, and publishes only from a workflow_dispatch with local_release=true on main, as packer-plugin-macosx does: brig is its own upstream, and a person decides when its code ships. So there is no reconcile.yml caller, whose nightly dispatch would publish a moved declared state unasked, and no retry-release.yml caller, which re-dispatches with the reconcile input that only that backstop sets; exit: the owner asks for publish-on-push
- on-target: brig ships no .pkg and nothing that runs on 10.9; its 10.9 guest is exercised by the vm-tagged tests, run by hand on a KVM host after brig setup, because a CI run would need a fresh hour-long brig setup; exit: the Fusion backend's .pkg gets a mavericks-vm job

## No upstream release notes

No upstream release notes: brig is its own upstream, so there is no one else's release to link.
