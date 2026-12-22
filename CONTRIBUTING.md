# Contributing

Start with [AGENTS.md](AGENTS.md): what the tool owns, its invariants, and where each concern
lives. This file holds only the git and release rules.

## Verify

```
scripts/check.sh           # format, clippy (warnings are errors), tests, repository scans
scripts/check.sh --netns   # the above plus the namespace suites (root; never the host namespace)
```

Both print one JSON summary line and exit non-zero on failure. No namespace suite is ever
skipped: each one passes or fails.

CI (`.github/workflows/ci.yml`) runs `scripts/check.sh` on every push to `main` and every pull
request, with the pinned toolchain; its actions are pinned to commit SHAs and check out without
persisted credentials.

## Branches

- `main` is always releasable. No direct pushes, no force-push, no history rewrite.
- Work branches: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `test/<topic>`, `chore/<topic>`,
  `release/X.Y.Z` (the version bump).

## Commits

- Conventional Commits: `type(scope): subject`.
  Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`, `build`.
  Scope: a crate (`core`, `state`, `dataset`, `kernel`, `ops`, `cli`) or an area (`netns`, `plan`,
  `config`).
- Subject: imperative, lower case, no trailing period, at most 72 characters.
- Body: why the change exists, and the invariant or test that covers it.
- One logical change per commit. Golden files and vectors change in the commit that causes the change.
- No work-in-progress commits on a branch at merge time.
- Fixes that need isolation are developed in git worktrees under `target/wt/` and reach the
  branch by cherry-pick.

## Before pushing

- `scripts/check.sh` passes.
- If the change touches `crates/geoblock-kernel`, `crates/geoblock-core/src/compile`, `crates/geoblock-ops`
  or `tests/netns`: `scripts/check.sh --netns` passes.
- The diff contains no secrets, datasets, databases, or addresses and host names of a real
  deployment. Examples use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `198.18.0.0/15`
  and `2001:db8::/32`.

## Pull requests

- Title: a Conventional Commit subject.
- Body: what changed, how it was verified (commands and results), and the line
  `Merging does not deploy.`
- Merge with a merge commit when every commit is clean, otherwise squash.
- The author may merge when CI is green and the local suites required above passed.
- Delete the branch after merging.

## Releases

- SemVer tags on `main`, annotated: `vX.Y.Z`; pre-releases `vX.Y.Z-rc.N`.
- A release tag names the merge commit of the release pull request. It says nothing about a
  deployment.
- Tags and releases are published only on the owner's word.
- Pushing the tag publishes the release (`.github/workflows/release.yml`): static binaries
  for x86_64 and aarch64, `install.sh` and `SHA256SUMS`. The tag must be the version of
  `Cargo.toml` (`[workspace.package]`), so the release commit bumps it first.
- A change to the JSON envelope, an error code, an exit code or the kernel layout is a breaking
  change unless it only adds optional fields.

## Dependencies

- No automated dependency-update service is used. A dependency or a pinned action changes only
  by an ordinary commit under the rules above.
- New dependencies need a reason in the commit body. `unsafe` stays forbidden in this workspace.
